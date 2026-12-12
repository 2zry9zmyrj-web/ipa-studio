#!/usr/bin/env python3
"""Deterministic preflight and copy-on-write repairs. Never alter app business logic."""
import hashlib,json,pathlib,re,shutil,uuid
MAX_TEXT=1024**2

def digest(data):return hashlib.sha256(data).hexdigest()
def safe(root,path):
 if not isinstance(path,str) or not path or '\\' in path or ':' in path or any(ord(c)<32 for c in path) or any(p in ('','..','.') for p in path.split('/')):raise ValueError('Unsafe repair path')
 file=(root/path).resolve()
 if not file.is_relative_to(root.resolve()) or any(p.is_symlink() for p in [root/path,*list((root/path).parents)[:len(pathlib.PurePosixPath(path).parts)-1]]):raise ValueError('Repair escapes project')
 return file
def read(file):
 if file.stat().st_size>MAX_TEXT:raise ValueError('Text budget exceeded')
 return file.read_text(encoding='utf-8')
def analyze(root,config=None):
 root=pathlib.Path(root).resolve();config=config or {};findings=[];patches=[];paths=set()
 for file in root.rglob('*'):
  if file.is_symlink():raise ValueError('Symlink forbidden')
  if file.is_file():paths.add(str(file.relative_to(root)))
 def issue(code,severity,path,message,solution):findings.append(dict(code=code,severity=severity,path=path,message=message,solution=solution))
 app=config.get('app',{})
 if 'studio.json' in paths:
  try:
   m=json.loads(read(root/'studio.json'));app={**m.get('app',{}),**app}
  except (ValueError,UnicodeError):issue('MANIFEST_JSON','error','studio.json','Invalid JSON','Fix the existing manifest; it is not overwritten')
 else:
  m={'schemaVersion':2,'name':app.get('displayName','App'),'app':app}
  patches.append(dict(path='studio.json',reason='Restore missing manifest from saved configuration',beforeHash=None,after=json.dumps(m,indent=2)))
 if app.get('bundleID') and not re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+',app['bundleID']):issue('BUNDLE_ID','error','studio.json','Invalid Bundle ID','Use stable reverse-domain identifier')
 if app.get('version') and not re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,2}',str(app['version'])):issue('VERSION','error','studio.json','Invalid version','Use numeric version components')
 if {'pubspec.yaml','lib/main.dart','ios/Runner.xcodeproj/project.pbxproj'} <= paths:
  issue('FLUTTER_BETA','info','pubspec.yaml','Flutter iOS Runner project','Flutter SDK and Xcode validate dependencies and build; native settings preserved')
  return dict(findings=findings,patches=[],scannedFiles=len(paths))
 swift=[p for p in paths if p.endswith('.swift') and not p.startswith(('server/','Tests/'))]
 entries=[]
 for p in swift:
  try:
   if re.search(r'(?m)^\s*@(?:main|UIApplicationMain)\b',read(root/p)):entries.append(p)
  except (ValueError,UnicodeError):issue('SOURCE_BUDGET','warning',p,'Entry scan skipped','Inspect this large/non-UTF8 source manually')
 has_spec=any(p in ('project.yml','project.yaml') or p.endswith(('/project.yml','/project.yaml','project.pbxproj','contents.xcworkspacedata')) for p in paths)
 if not swift and not has_spec and not any(p.endswith('.html') or pathlib.PurePosixPath(p).name=='package.json' for p in paths):issue('ENTRY_MISSING','error','project','No supported app entry','Provide HTML, Swift app entry or explicit Xcode project')
 if swift and not has_spec:
  if len(entries)!=1:issue('NATIVE_ENTRY','error','Sources','Ambiguous or missing app entry','Provide explicit project.yml/shared scheme; no code is removed')
  elif 'Package.swift' not in paths:
   target={'type':'application','platform':'iOS','sources':[{'path':'.','excludes':['server','backend','Tests','.studio-icon-original']}],'settings':{'base':{'PRODUCT_BUNDLE_IDENTIFIER':app.get('bundleID','app.example.generated'),'GENERATE_INFOPLIST_FILE':True,'SWIFT_VERSION':'5.0'}}}
   plists=[p for p in paths if p.endswith('Info.plist')]
   if len(plists)==1:
    target['settings']['base']['INFOPLIST_FILE']=plists[0];target['settings']['base']['GENERATE_INFOPLIST_FILE']=False
   if len(plists)>1:issue('PLIST_AMBIGUOUS','error','Info.plist','Multiple Info.plist files','Provide explicit target configuration')
   else:
    spec={'name':'StudioProject','options':{'deploymentTarget':{'iOS':str(app.get('minimumIOS','16.0'))}},'targets':{'App':target},'schemes':{'App':{'build':{'targets':{'App':'all'}}}}}
    patches.append(dict(path='project.yml',reason='Generate configuration for one app entry without editing Swift',beforeHash=None,after=json.dumps(spec,indent=2)))
 if 'package.json' in paths and 'package-lock.json' not in paths and 'dist/index.html' not in paths:issue('NPM_LOCK','error','package.json','No lockfile or prebuilt dist','Provide lockfile or built dist; dependency versions are not guessed')
 if app.get('iconPath') and app['iconPath'] not in paths:issue('ICON_MISSING','error',app['iconPath'],'Icon file is missing','Use Icon Studio; config is not silently removed')
 for p in paths:
  if not p.endswith('.html'):continue
  try:value=read(root/p)
  except (ValueError,UnicodeError):continue
  def resource(match):
   path=match.group(2)
   if any(c in path for c in ':?#') or path.startswith('/'):return match.group(0)
   cleaned=path.replace('\\','/');candidate=(root/p).parent/cleaned
   if not candidate.resolve().is_relative_to(root):issue('RESOURCE_ESCAPE','error',p,'Resource escapes root','Move resource inside project');return match.group(0)
   if candidate.is_file():return match.group(1)+cleaned+match.group(3)
   issue('RESOURCE_MISSING','warning',p,'Missing resource: '+path,'Check case and resource folder');return match.group(0)
  fixed=re.sub(r'''((?:src|href)\s*=\s*["'])([^"']+)(["'])''',resource,value,flags=re.I)
  if fixed!=value:patches.append(dict(path=p,reason='Normalize existing HTML resource separator',beforeHash=digest(value.encode()),after=fixed))
 return dict(findings=findings,patches=patches,scannedFiles=len(paths))
def apply(root,patches,history):
 root=pathlib.Path(root).resolve();history=pathlib.Path(history).resolve()
 if history.is_relative_to(root):raise ValueError('History must be outside source tree')
 if not patches:raise ValueError('No selected repairs')
 if len({p['path'] for p in patches})!=len(patches):raise ValueError('Duplicate patch')
 for patch in patches:
  file=safe(root,patch['path']);expected=patch['beforeHash']
  if expected is None:
   if file.exists():raise ValueError('Repair conflict: existing file')
  else:
   if not file.is_file() or file.stat().st_size>MAX_TEXT or digest(file.read_bytes())!=expected:raise ValueError('Repair conflict')
  if len(patch['after'].encode())>MAX_TEXT:raise ValueError('Repair budget')
 for candidate in root.rglob("*"):
  if candidate.is_symlink():raise ValueError("Symlink forbidden")
 target=history/str(uuid.uuid4());target.parent.mkdir(parents=True,exist_ok=True)
 try:
  shutil.copytree(root,target,symlinks=False)
  for patch in patches:
   file=safe(target,patch['path']);file.parent.mkdir(parents=True,exist_ok=True);file.write_text(patch['after'],encoding='utf-8')
  return target
 except BaseException:shutil.rmtree(target,ignore_errors=True);raise
def undo_file(current,before,patch,history):
 current=pathlib.Path(current).resolve();before=pathlib.Path(before).resolve();file=safe(current,patch['path'])
 if file.stat().st_size>MAX_TEXT or digest(file.read_bytes())!=digest(patch['after'].encode()):raise ValueError('File changed after repair')
 destination=pathlib.Path(history).resolve()/str(uuid.uuid4())
 if destination.is_relative_to(current):raise ValueError('History must be outside current source')
 for candidate in current.rglob("*"):
  if candidate.is_symlink():raise ValueError("Symlink forbidden")
 shutil.copytree(current,destination);output=safe(destination,patch['path']);output.unlink();original=safe(before,patch['path'])
 if original.exists():shutil.copyfile(original,output)
 return destination
