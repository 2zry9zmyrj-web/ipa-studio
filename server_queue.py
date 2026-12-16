#!/usr/bin/env python3
"""Trusted GitHub-only coordinator. Never imports or executes uploaded project code.
Queue records use Contents API compare-and-swap on the default branch. The workflow
serializes coordinators; a dispatch intent is durable BEFORE the non-idempotent POST.
An ambiguous POST is reconciled, never automatically repeated.
"""
import base64, datetime, hashlib, json, os, re, time, urllib.error, urllib.parse, urllib.request, uuid
from fetch_transfer import validate_manifest

VERSION='3.0.8'
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
class API:
    def __init__(self):
        self.repo=os.environ['GITHUB_REPOSITORY'];self.token=os.environ['GH_QUEUE_TOKEN']
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', self.repo): raise ValueError('Invalid repository')
    def call(self,path,method='GET',body=None):
        # Never follow credential-bearing redirects. Only GitHub API paths are accepted.
        if (path and not path.startswith('/')) or '://' in path: raise ValueError('Invalid API path')
        data=None if body is None else json.dumps(body).encode()
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**kw): return None
        req=urllib.request.Request('https://api.github.com/repos/'+self.repo+path,data=data,method=method,headers={'Authorization':'Bearer '+self.token,'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','Content-Type':'application/json','User-Agent':'IPA-Studio-Queue/'+VERSION})
        # Retry only safe observations, never POST dispatch or an ambiguous mutation.
        for attempt in range(4):
            try:
                with urllib.request.build_opener(NoRedirect).open(req,timeout=45) as r:
                    raw=r.read(8*1024*1024+1)
                    if len(raw)>8*1024*1024: raise ValueError('API response too large')
                    return json.loads(raw) if raw else None
            except urllib.error.HTTPError as e:
                if method!='GET' or e.code not in (408,429,500,502,503,504) or attempt==3: raise
                delay=min(30,max(2**attempt,float(e.headers.get('Retry-After','0'))))
                time.sleep(delay)
    def pages(self,path,key=None):
        out=[];seen=set()
        for page in range(1,11):
            batch=self.call(path+('&' if '?' in path else '?')+f'per_page=100&page={page}')
            batch=batch[key] if key else batch
            if not isinstance(batch,list): raise ValueError('Invalid page')
            for row in batch:
                if row['id'] in seen: raise ValueError('Repeated API page')
                seen.add(row['id'])
            out.extend(batch)
            if len(batch)<100:return out
        raise ValueError('Pagination incomplete; no dispatch is safe')
    def get_state(self,identity,branch):
        try:
            row=self.call('/contents/.studio/jobs/'+identity+'.json?ref='+urllib.parse.quote(branch,safe=''))
            state=json.loads(base64.b64decode(row['content'],validate=False))
            if state.get('id')!=identity:raise ValueError('Invalid queue identity')
            return state,row['sha']
        except urllib.error.HTTPError as e:
            if e.code==404:return None,None
            raise
    def save(self,state,sha,branch):
        body={'message':'IPA Studio queue '+state['id'],'content':base64.b64encode(json.dumps(state,sort_keys=True).encode()).decode(),'branch':branch}
        if sha:body['sha']=sha
        # Any conflict/uncertain response ends this tick before dispatch.
        result=self.call('/contents/.studio/jobs/'+state['id']+'.json','PUT',body)
        return result['content']['sha']
    def manifest(self,asset):
        # JSON metadata only; bytes are bounded and its API digest must match.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**kw):return None
        req=urllib.request.Request('https://api.github.com/repos/'+self.repo+'/releases/assets/'+str(asset['id']),headers={'Authorization':'Bearer '+self.token,'Accept':'application/octet-stream','User-Agent':'IPA-Studio-Queue/'+VERSION})
        try:response=urllib.request.build_opener(NoRedirect).open(req,timeout=45)
        except urllib.error.HTTPError as e:
            if e.code!=302:raise
            url=e.headers.get('Location','');parts=urllib.parse.urlparse(url)
            if parts.scheme!='https' or parts.hostname not in ('release-assets.githubusercontent.com','objects.githubusercontent.com') or parts.username or parts.password:raise ValueError('Untrusted asset redirect')
            response=urllib.request.urlopen(urllib.request.Request(url,headers={'Accept':'application/octet-stream'}),timeout=45)
        with response as r:raw=r.read(131073)
        if len(raw)>131072 or len(raw)!=asset['size'] or asset.get('digest')!='sha256:'+hashlib.sha256(raw).hexdigest():raise ValueError('Invalid manifest digest/size')
        return json.loads(raw)

def validate_request(manifest,release,assets):
    identity=manifest['build_id'];canonical=str(uuid.UUID(identity)).upper()
    if identity!=canonical or release['tag_name']!='studio-transfer-'+identity or not release.get('draft'):raise ValueError('Invalid build identity')
    digest=manifest['sha256']
    if release.get('body')!='sha256:'+digest:raise ValueError('Wrong archive hash')
    chunks=validate_manifest(manifest,identity,digest)
    request=manifest['request'];ref=request['ref']
    if not isinstance(ref,str) or not re.fullmatch(r'[A-Za-z0-9_./-]{1,200}',ref) or '..' in ref or ref.startswith(('/','.')):raise ValueError('Invalid branch')
    inputs=request['inputs']
    if set(inputs)!={'build_id','source_sha','configuration','runner','timeout_minutes','build_mode','project_id'}:raise ValueError('Invalid dispatch inputs')
    if inputs['build_id']!=identity or inputs['source_sha']!=f"release:{release['id']}:{digest}":raise ValueError('Wrong dispatch source')
    if inputs['runner'] not in ('macos-latest','macos-15-intel','macos-26-intel') or inputs['configuration'] not in ('Release','Debug') or inputs['build_mode'] not in ('Auto','Ultra Fast','Clean Build','Debug') or inputs['timeout_minutes'] not in ('10','20','30','45','60'):raise ValueError('Invalid build configuration')
    uuid.UUID(inputs['project_id'])
    for chunk in chunks:
        matches=[a for a in assets if a['name']==chunk['name']]
        if len(matches)!=1 or matches[0].get('state')!='uploaded' or matches[0]['size']!=chunk['bytes'] or matches[0].get('digest')!='sha256:'+chunk['sha256']:raise ValueError('Missing, duplicate or unverified chunk')
    if set(a['name'] for a in assets)!={c['name'] for c in chunks}|{'transfer.json'}:raise ValueError('Unexpected transfer asset')
    return request

def reconcile(api,release,manifest,assets,runs,branch):
    request=validate_request(manifest,release,assets);identity=manifest['build_id']
    state,sha=api.get_state(identity,branch)
    if state and state.get('source')!=request['inputs']['source_sha']:raise ValueError('Queue source changed')
    if state and state.get('status') == 'cancelled':return state
    matches=[r for r in runs if r.get('display_title','').strip().lower()=='studio:'+identity.lower()]
    if state and state.get('cancelRequested'):
        if matches:
            for run in matches:
                if run['status']!='completed':api.call('/actions/runs/'+str(run['id'])+'/cancel','POST',{})
            state.update(status='cancelled' if all(r['status']=='completed' for r in matches) else 'cancel_requested',observedAt=now())
        elif not state.get('intentAt'):state.update(status='cancelled',observedAt=now())
        else:state.update(status='cancel_requested',observedAt=now())
        api.save(state,sha,branch);return state
    if matches:
        # Duplicate discovery stops automatic actions; never cancel or rerun user work blindly.
        if len({r['id'] for r in matches})>1:
            state={**(state or {}),'id':identity,'source':request['inputs']['source_sha'],'status':'needs_attention','reason':'Multiple existing runs; manual review required','observedAt':now()}
        else:
            run=matches[0];state={**(state or {}),'id':identity,'source':request['inputs']['source_sha'],'status':run['status'],'runID':run['id'],'conclusion':run.get('conclusion'),'runAttempt':run.get('run_attempt',1),'createdAt':run.get('created_at'),'runStartedAt':run.get('run_started_at'),'updatedAt':run.get('updated_at'),'observedAt':now()}
            if run['status']=='completed':
                state['artifacts']=[{k:a.get(k) for k in ('id','name','size_in_bytes','expired','created_at','expires_at','digest')} for a in api.pages('/actions/runs/'+str(run['id'])+'/artifacts',key='artifacts')]
        api.save(state,sha,branch);return state
    if state:
        # Durable dispatch intent might have been sent: reconcile only, even after process death.
        age=time.time()-datetime.datetime.fromisoformat(state['intentAt']).timestamp()
        if age>1800 and state.get('status')!='needs_attention':
            state.update(status='needs_attention',reason='Dispatch outcome unknown; inspect Actions before retry',observedAt=now());api.save(state,sha,branch)
        return state
    state={'id':identity,'source':request['inputs']['source_sha'],'status':'dispatch_intent','intentAt':now(),'observedAt':now(),'attempt':1}
    sha=api.save(state,None,branch)  # CAS claim before non-idempotent dispatch.
    try:
        api.call('/actions/workflows/project-build.yml/dispatches','POST',{'ref':request['ref'],'inputs':request['inputs']})
    except Exception:
        # Do not print exception bodies which may contain URLs or sensitive server details.
        return state
    state.update(status='submitted',observedAt=now());api.save(state,sha,branch)
    return state

def main():
    api=API();repo=api.call('')
    if not repo.get('private'):raise ValueError('Autonomous builds require a private repository')
    branch=repo['default_branch']
    runs=api.pages('/actions/workflows/project-build.yml/runs',key='workflow_runs')
    for release in api.pages('/releases'):
        if not release.get('draft') or not release.get('tag_name','').startswith('studio-transfer-'):continue
        assets=api.pages('/releases/'+str(release['id'])+'/assets')
        markers=[a for a in assets if a['name']=='transfer.json' and a.get('state')=='uploaded']
        if len(markers)!=1:continue
        try:
            manifest=api.manifest(markers[0])
            if 'request' not in manifest:continue  # Older clients remain client-dispatched.
            state=reconcile(api,release,manifest,assets,runs,branch)
            print('queue',state['id'],state['status'])
        except (ValueError,KeyError,TypeError,urllib.error.URLError):print('queue: invalid or incomplete metadata; dispatch blocked')
if __name__=='__main__': main()
