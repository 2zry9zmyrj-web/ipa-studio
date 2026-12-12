#!/usr/bin/env python3
"""Trusted prepare-stage transfer receiver. Never execute this with project code."""
import http.client
import hashlib
import json
import os
import pathlib
import re
import shutil
import time
import tempfile
import zipfile
import urllib.error
import urllib.parse
import urllib.request

MAX_ZIP = 1024**3
MAX_CHUNK = 32 * 1024**2
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def checked(condition, message):
    if not condition:
        raise ValueError(message)

def signed_host(url):
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ''
    return parts.scheme == 'https' and not parts.username and any(host.endswith(s) for s in ('.githubusercontent.com','.blob.core.windows.net','.amazonaws.com'))

def open_asset(api_url, token):
    checked(api_url.startswith('https://api.github.com/repos/'), 'Invalid API origin')
    request = urllib.request.Request(api_url,headers={'Authorization':'Bearer '+token,'Accept':'application/octet-stream','X-GitHub-Api-Version':'2022-11-28'})
    try:
        return urllib.request.build_opener(NoRedirect).open(request,timeout=90)
    except urllib.error.HTTPError as error:
        if error.code not in (301,302,303,307,308):
            raise
        location = error.headers.get('Location','')
        checked(signed_host(location), 'Untrusted asset redirect')
        # No Authorization or cookies on signed storage requests, including subsequent redirects.
        for _ in range(5):
            try:
                return urllib.request.build_opener(NoRedirect).open(location,timeout=90)
            except urllib.error.HTTPError as next_error:
                checked(next_error.code in (301,302,303,307,308), 'Asset download failed')
                location = next_error.headers.get('Location','')
                checked(signed_host(location), 'Untrusted secondary redirect')
        raise ValueError('Too many redirects')

def api(path,token,method='GET'):
    request = urllib.request.Request('https://api.github.com'+path,method=method,headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'})
    with urllib.request.build_opener(NoRedirect).open(request,timeout=90) as response:
        data = response.read(2*1024**2+1)
    checked(len(data)<=2*1024**2,'API response too large')
    return json.loads(data) if data else None

def validate_manifest(manifest,build_id,expected):
    checked(manifest.get('version') == 1 and manifest.get('build_id') == build_id,'Transfer identity mismatch')
    checked(manifest.get('sha256') == expected,'Transfer checksum mismatch')
    size = manifest.get('bytes')
    checked(type(size) is int and 0 < size <= MAX_ZIP,'Transfer exceeds 1 GiB')
    chunks = manifest.get('chunks')
    checked(isinstance(chunks,list) and 1 <= len(chunks) <= 256,'Invalid chunk count')
    total = 0
    for index,chunk in enumerate(chunks):
        checked(chunk.get('name') == f'part-{index:05d}','Invalid chunk sequence')
        checked(type(chunk.get('bytes')) is int and 0 < chunk['bytes'] <= MAX_CHUNK,'Invalid chunk size')
        checked(isinstance(chunk.get('sha256'),str) and re.fullmatch('[a-f0-9]{64}',chunk['sha256']),'Invalid chunk hash')
        total += chunk['bytes']
    checked(total == size,'Chunk sizes do not match archive')
    return chunks

class TransferPending(ValueError):
    """Incomplete publication/eventual visibility. Retrying reads never changes source data."""


def assemble(manifest,build_id,expected,assets,opener,destination):
    chunks = validate_manifest(manifest,build_id,expected)
    checked(shutil.disk_usage(destination.parent).free > manifest['bytes']*2+100*1024**2,'Insufficient disk space')
    cache = destination.parent / ('.'+destination.name+'.parts426')
    checked(not cache.is_symlink(),"Unsafe chunk cache")
    cache.mkdir(exist_ok=True)
    digest = hashlib.sha256()
    writer = destination.open('xb')
    try:
        with writer:
            for chunk in chunks:
                matches = [a for a in assets if a.get('name') == chunk['name'] and a.get('state') == 'uploaded']
                if not matches: raise TransferPending('Missing chunk: '+chunk['name'])
                # GitHub can retain starter/duplicate metadata after interrupted requests. Only exact digests qualify.
                if len(matches)>1:
                    valid=[a for a in matches if a.get('size')==chunk['bytes'] and a.get('digest')=='sha256:'+chunk['sha256']]
                    checked(valid and len(valid)==len(matches),'Missing or duplicate chunk')
                    matches=valid[:1]
                asset = matches[0]
                checked(asset.get('size') == chunk['bytes'],'Remote size mismatch')
                verified = cache / (chunk['sha256']+'.part')
                checked(not verified.is_symlink(),'Unsafe cached chunk')
                if verified.exists():
                    h=hashlib.sha256()
                    with verified.open('rb') as reader:
                        while data:=reader.read(1024**2):h.update(data)
                    if verified.stat().st_size!=chunk['bytes'] or h.hexdigest()!=chunk['sha256']:verified.unlink()
                if not verified.exists():
                    temporary=verified.with_suffix('.partial');temporary.unlink(missing_ok=True)
                    h=hashlib.sha256();size=0
                    try:
                        with opener(asset) as reader,temporary.open('xb') as output:
                            while data:=reader.read(1024**2):
                                size+=len(data);checked(size<=chunk['bytes'],'Chunk grew during download');h.update(data);output.write(data)
                        if size<chunk['bytes']:raise TransferPending('Incomplete chunk: '+chunk['name'])
                        checked(size==chunk['bytes'] and h.hexdigest()==chunk['sha256'],'Chunk integrity mismatch')
                        temporary.replace(verified)
                    except BaseException:
                        temporary.unlink(missing_ok=True);raise
                with verified.open('rb') as reader:
                    while data:=reader.read(1024**2):digest.update(data);writer.write(data)
        checked(destination.stat().st_size == manifest['bytes'] and digest.hexdigest() == expected,'Archive integrity mismatch')
        shutil.rmtree(cache)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise

def fetch(repo,build_id,source,token,destination):
    checked(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo),'Invalid repository')
    checked(re.fullmatch(r'[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}',build_id),'Invalid build ID')
    root = '/repos/'+repo
    destination.parent.mkdir(parents=True,exist_ok=True)
    if re.fullmatch('[a-fA-F0-9]{40}',source):
        # Existing 2.0 records retain immutable commit support.
        with open_asset('https://api.github.com'+root+'/contents/inbox/'+build_id+'.zip?ref='+source,token) as reader, destination.open('xb') as out:
            total = 0
            while data := reader.read(1024**2):
                total += len(data); checked(total <= MAX_ZIP,'Legacy archive too large'); out.write(data)
        return
    reused = re.fullmatch(r'artifact:([1-9][0-9]*):([a-f0-9]{64})',source)
    if reused:
        artifact_id, expected = reused.groups()
        metadata = api(root+'/actions/artifacts/'+artifact_id,token)
        checked(metadata.get('expired') is False and metadata.get('name','').startswith('source-'),'Invalid source artifact')
        size = metadata.get('size_in_bytes',0)
        checked(type(size) is int and 0 <= size <= MAX_ZIP+8*1024**2,'Invalid source artifact size')
        checked(shutil.disk_usage(destination.parent).free > size+50*1024**2,'Insufficient space for source artifact')
        with tempfile.TemporaryFile(dir=destination.parent) as staging:
            with open_asset('https://api.github.com'+root+'/actions/artifacts/'+artifact_id+'/zip',token) as reader:
                total = 0
                while chunk := reader.read(1024**2):
                    total += len(chunk); checked(total <= MAX_ZIP+8*1024**2,'Source artifact too large'); staging.write(chunk)
            staging.seek(0)
            with zipfile.ZipFile(staging) as archive:
                entries = [e for e in archive.infolist() if e.filename == 'project.zip']
                checked(len(entries)==1 and entries[0].file_size <= MAX_ZIP,'Source artifact needs one project.zip')
                checked(shutil.disk_usage(destination.parent).free > entries[0].file_size+50*1024**2,'Insufficient space for reused project')
                checksum = hashlib.sha256(); written = 0
                try:
                    with archive.open(entries[0]) as reader, destination.open('xb') as output:
                        while chunk := reader.read(1024**2):
                            written += len(chunk); checked(written <= MAX_ZIP,'Project archive too large'); checksum.update(chunk); output.write(chunk)
                    checked(checksum.hexdigest() == expected,'Reused source SHA-256 mismatch')
                except BaseException:
                    destination.unlink(missing_ok=True); raise
        return
    match = re.fullmatch(r'release:([1-9][0-9]*):([a-f0-9]{64})',source)
    checked(match,'Invalid release transfer reference')
    release_id,expected = match.groups()
    release = api(root+'/releases/'+release_id,token)
    checked(release.get('draft') is True and release.get('tag_name') == 'studio-transfer-'+build_id and release.get('body') == 'sha256:'+expected,'Release is not this temporary transfer')
    assets = []; page = 1
    while True:
        values = api(root+f'/releases/{release_id}/assets?per_page=100&page={page}',token)
        assets += values
        checked(len(assets) <= 300,'Too many assets')
        if len(values) < 100: break
        page += 1
    def opener(asset):
        checked(type(asset['id']) is int,'Invalid asset ID')
        return open_asset('https://api.github.com'+root+'/releases/assets/'+str(asset['id']),token)
    manifests = [a for a in assets if a.get('name') == 'transfer.json' and a.get('state') == 'uploaded']
    if not manifests:raise TransferPending('Transfer is not complete')
    checked(len(manifests)==1,'Duplicate transfer manifest')
    with opener(manifests[0]) as reader:
        raw = reader.read(128*1024+1)
    checked(len(raw)<=128*1024,'Manifest too large')
    assemble(json.loads(raw),build_id,expected,assets,opener,destination)


def cleanup(repo, build_id, source, token):
    checked(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo),'Invalid repository')
    match = re.fullmatch(r'release:([1-9][0-9]*):([a-f0-9]{64})',source)
    if not match: return
    release_id, expected = match.groups()
    path = '/repos/'+repo+'/releases/'+release_id
    release = api(path,token)
    checked(release.get('draft') is True and release.get('tag_name') == 'studio-transfer-'+build_id and release.get('body') == 'sha256:'+expected,'Refusing to delete unrelated release')
    api(path,token,method='DELETE')

def receive_with_wait(repo,build_id,source,token,destination,wait_seconds=0,clock=time.monotonic,sleep=time.sleep):
    """Bounded read-only retry; verified chunk cache survives outages and process restarts."""
    deadline=clock()+(wait_seconds if wait_seconds>0 else 90 if source.startswith("release:") else 0)
    while True:
        try: return fetch(repo,build_id,source,token,destination)
        except (ValueError,urllib.error.URLError,TimeoutError,ConnectionError,http.client.IncompleteRead) as error:
            pending=isinstance(error,TransferPending) or str(error)=='Transfer is not complete'
            transient=isinstance(error,(TimeoutError,ConnectionError,urllib.error.URLError,http.client.IncompleteRead))
            delay=5
            if isinstance(error,urllib.error.HTTPError):
                headers=error.headers or {}
                transient=error.code in (404,408,429,500,502,503,504) or (error.code==403 and headers.get('Retry-After') is not None)
                if headers.get('Retry-After'):
                    try:delay=max(5,float(headers['Retry-After']))
                    except ValueError:pass
            if not (pending or transient) or clock()>=deadline or delay>max(5,deadline-clock()):raise
            sleep(min(delay,max(0,deadline-clock())))

if __name__ == '__main__':
    import sys
    if '--cleanup' in sys.argv:
        cleanup(os.environ['GITHUB_REPOSITORY'],os.environ['BUILD_ID'],os.environ['SOURCE_SHA'],os.environ['GH_READ_TOKEN'])
    else:
        wait=1500 if os.environ.get('WAIT_FOR_SOURCE') == 'true' else 0
        receive_with_wait(os.environ['GITHUB_REPOSITORY'],os.environ['BUILD_ID'],os.environ['SOURCE_SHA'],os.environ['GH_READ_TOKEN'],pathlib.Path('input/project.zip'),wait_seconds=wait)
