#!/usr/bin/env python3
"""IPA Studio 2.0 unprivileged project builder. Standard library only.

prepare validates/extracts a project, build invokes actual Apple tools, and inspect
performs validation without claiming a successful native compilation.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import pathlib
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import struct
import uuid
import unicodedata
import zipfile
import time
import datetime

VERSION = "3.0.8"
MAX_ARCHIVE = 1024 * 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024 * 1024
MAX_FILE = MAX_ARCHIVE
MAX_ENTRIES = 100000
SKIP = {"__MACOSX", ".DS_Store", ".git", "node_modules"}
SENSITIVE = {".env", ".env.local", ".env.production", "credentials.json", "id_rsa", "id_ed25519"}

class BuildError(Exception):
    pass

def require(condition, message):
    if not condition:
        raise BuildError(message)

def safe_relative(name: str) -> pathlib.PurePosixPath:
    require(isinstance(name, str) and name and "\\" not in name and "\0" not in name and not any(ord(c) < 32 for c in name),
            "Invalid ZIP path")
    p = pathlib.PurePosixPath(name)
    require(not p.is_absolute() and not any(x in ("..", "") for x in p.parts)
            and not re.match(r"^[A-Za-z]:", name), f"Unsafe path: {name!r}")
    require(len(name.encode("utf-8")) <= 1000, "Path is too long")
    return p

def contained(root: pathlib.Path, name: str) -> pathlib.Path:
    rel = safe_relative(name)
    result = (root / rel).resolve()
    require(result.is_relative_to(root.resolve()), "Path escapes project")
    return result

FLUTTER_GENERATED = ("ios/.symlinks", "ios/Pods", "ios/Flutter/ephemeral", ".dart_tool", "build", ".git", "android/.gradle", "macos/Flutter/ephemeral", "linux/flutter/ephemeral", "windows/flutter/ephemeral",
                     "ios/Flutter/Generated.xcconfig", "ios/Flutter/flutter_export_environment.sh",
                     ".flutter-plugins", ".flutter-plugins-dependencies")

def flutter_root(names):
    names = set(names)
    roots = [p[:-len("pubspec.yaml")] for p in names if p == "pubspec.yaml" or p.endswith("/pubspec.yaml")]
    roots = [p for p in roots if p+"lib/main.dart" in names and p+"ios/Runner.xcodeproj/project.pbxproj" in names]
    return roots[0] if len(roots) == 1 else None

def flutter_generated(path, root):
    if root is None or not path.startswith(root): return False
    relative = path[len(root):]
    return any(relative == p or relative.startswith(p+"/") for p in FLUTTER_GENERATED)

def extract_checked(source: pathlib.Path, destination: pathlib.Path):
    require(source.stat().st_size <= MAX_ARCHIVE, "ZIP exceeds 1 GiB transfer limit")
    require(not destination.exists() or not any(destination.iterdir()), "Extraction destination must be empty")
    destination.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(source) as archive:
            entries = archive.infolist()
            require(len(entries) <= MAX_ENTRIES, "ZIP contains too many entries")
            flutter = flutter_root(str(safe_relative(e.filename)) for e in entries if not e.is_dir() and not stat.S_ISLNK(e.external_attr >> 16))
            seen, total, retained_total = set(), 0, 0
            # Validate the entire central directory BEFORE writing any files.
            for entry in entries:
                path = safe_relative(entry.filename)
                key = unicodedata.normalize("NFC", str(path)).casefold()
                require(key not in seen, f"Duplicate or case-colliding ZIP entry: {entry.filename}")
                seen.add(key)
                mode = entry.external_attr >> 16
                require(not stat.S_ISLNK(mode) or flutter_generated(str(path), flutter), "Symbolic links are not allowed outside regenerated Flutter caches")
                require(stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR) or (stat.S_ISLNK(mode) and flutter_generated(str(path), flutter)), "Special file is not allowed")
                require(not entry.flag_bits & 1, "Encrypted ZIP archives are not supported")
                require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "Unsupported ZIP compression")
                require(entry.file_size <= MAX_FILE, "ZIP entry exceeds 1 GiB")
                total += entry.file_size
                if not any(x in SKIP for x in path.parts) and not flutter_generated(str(path), flutter): retained_total += entry.file_size
                require(total <= MAX_TOTAL, "Expanded ZIP exceeds 4 GiB")
                require(entry.file_size <= 1024 * 1024 or entry.file_size / max(1, entry.compress_size) <= 300,
                        "Suspicious ZIP expansion ratio")
            free = shutil.disk_usage(destination).free
            require(free > retained_total + 100 * 1024 * 1024, "Insufficient free disk space")
            actual_total = 0
            for entry in entries:
                path = safe_relative(entry.filename)
                if any(x in SKIP for x in path.parts) or flutter_generated(str(path), flutter):
                    continue
                target = contained(destination, str(path))
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                name = path.name.lower()
                env_secret = name == ".env" or (name.startswith(".env.") and name not in (".env.example", ".env.sample", ".env.template"))
                require(not env_secret and name not in SENSITIVE and path.suffix.lower() not in (".p12", ".p8", ".mobileprovision", ".pem", ".key", ".pfx"),
                        "Credentials/certificates must not be included in source ZIPs")
                target.parent.mkdir(parents=True, exist_ok=True)
                size = 0
                with archive.open(entry) as reader, target.open("xb") as writer:
                    while chunk := reader.read(1024 * 1024):
                        size += len(chunk)
                        actual_total += len(chunk)
                        require(size <= min(MAX_FILE, entry.file_size) and actual_total <= MAX_TOTAL,
                                "ZIP data exceeded its declared size")
                        writer.write(chunk)
                require(size == entry.file_size, "ZIP size mismatch")
                # Preserve executable bit for legitimate checked-in helper files, never special bits.
                target.chmod(0o755 if (entry.external_attr >> 16) & 0o111 else 0o644)
    except (zipfile.BadZipFile, RuntimeError, EOFError, OSError) as exc:
        raise BuildError(f"Cannot extract ZIP: {exc}") from exc
    return destination

def load_json(path: pathlib.Path) -> dict:
    if not path.exists():
        return {}
    require(path.stat().st_size <= 256 * 1024, f"Configuration is too large: {path.name}")
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise BuildError(f"Invalid JSON: {path.name}") from exc
    require(isinstance(result, dict), f"{path.name} must contain an object")
    return result

def merge_dict(base: dict, override: dict) -> dict:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = merge_dict(result[key], value)
        else:
            result[key] = value
    return result

def normalized_root(extracted: pathlib.Path) -> pathlib.Path:
    root = extracted
    # A config at the outer ZIP root belongs to the project, even with wrappers.
    for _ in range(12):
        children = [p for p in root.iterdir() if p.name not in SKIP and p.name not in (".studio-config.json", ".studio-icon.png")]
        if len(children) == 1 and children[0].is_dir() and children[0].suffix not in (".xcodeproj", ".xcworkspace"):
            root = children[0]
        else:
            break
    return root

def detect(root: pathlib.Path, config: dict) -> dict:
    root = root.resolve()
    build = config.get("build", {})
    require(isinstance(build, dict), "build must be an object")
    if (root / "pubspec.yaml").is_file() and (root / "lib/main.dart").is_file():
        require((root / "ios/Runner.xcodeproj/project.pbxproj").is_file(), "Flutter requires a standard iOS Runner project; modules/custom layouts are not supported")
        return {"type": "flutter", "entry": "."}
    explicit = build.get("workspace") or build.get("project")
    if explicit:
        entry = contained(root, explicit)
        require(entry.exists(), f"Configured build project does not exist: {explicit}")
        if entry.suffix == ".xcworkspace":
            kind = "workspace"
        elif entry.suffix == ".xcodeproj":
            kind = "xcodeproj"
        elif entry.name in ("project.yml", "project.yaml"):
            kind = "xcodegen"
        else:
            raise BuildError("build.project must be an XcodeGen spec or .xcodeproj")
        return {"type": kind, "entry": str(entry.relative_to(root))}
    specs = [p for p in root.rglob("project.y*ml") if p.name in ("project.yml", "project.yaml")]
    specs = [p for p in specs if len(p.relative_to(root).parts) <= 4]
    for suffix, kind in (("*.xcworkspace", "workspace"), ("*.xcodeproj", "xcodeproj")):
        candidates = [p for p in root.rglob(suffix) if not any(x in ("Pods", ".swiftpm", ".xcodeproj") for x in p.relative_to(root).parts[:-1])]
        if len(candidates) == 1 and config.get("type") != "web":
            return {"type": kind, "entry": str(candidates[0].relative_to(root))}
        require(len(candidates) <= 1 or config.get("type") == "web", "Multiple Xcode projects: set build.project/workspace in studio.json")
    if len(specs) == 1 and config.get("type") != "web":
        return {"type": "xcodegen", "entry": str(specs[0].relative_to(root))}
    require(len(specs) <= 1 or config.get("type") == "web", "Multiple XcodeGen projects: set build.project")
    web = config.get("web", {})
    require(isinstance(web, dict), "web must be an object")
    if "root" not in web and not (root / web.get("entry", "index.html")).is_file() and web.get("prebuilt") is not False:
        candidates = [p for p in ("dist", "web", "public", "client/dist", "frontend/dist")
                      if (root / p / web.get("entry", "index.html")).is_file()]
        require(len(candidates) <= 1, "Multiple web entries: set web.root in studio.json")
        if candidates:
            web = dict(web); web["root"] = candidates[0]; web["prebuilt"] = True; config["web"] = web
    webroot = contained(root, web.get("root", "."))
    if (webroot / web.get("entry", "index.html")).is_file() or (webroot / "package.json").is_file():
        return {"type": "web", "entry": str(webroot.relative_to(root)) or "."}
    swift = list(root.rglob("*.swift"))
    if swift:
        require(any("@main" in p.read_text(errors="replace") for p in swift),
                "Loose Swift sources need an @main SwiftUI App/UIKit entry point")
        return {"type": "swift", "entry": "."}
    raise BuildError("No supported app found. Supply project.yml, .xcodeproj, studio.json, or index.html")

def validated_config(config: dict, flutter=False) -> dict:
    app = config.get("app", {})
    require(isinstance(app, dict), "app must be an object")
    # Flat keys are also accepted for mobile client convenience.
    app = merge_dict({k: v for k, v in config.items() if k in {
        "name", "displayName", "bundleID", "version", "buildNumber", "minimumIOS", "devices", "orientation",
        "fullScreen", "permissions", "urlSchemes", "apiBaseURL", "allowHTTP", "iconPath", "statusBarStyle"}}, app)
    if "bundleID" in app:
        require(bool(re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", str(app["bundleID"]))), "Invalid Bundle ID")
    if "minimumIOS" in app:
        require(bool(re.fullmatch(r"\d{2}(?:\.\d{1,2}){0,2}", str(app["minimumIOS"])))
                and float(".".join(str(app["minimumIOS"]).split(".")[:2])) >= (12 if flutter else 16), "Invalid minimumIOS for this project type")
    if "version" in app:
        require(bool(re.fullmatch(r"\d+(?:\.\d+){0,2}", str(app["version"]))), "Invalid app version")
    if "buildNumber" in app:
        require(bool(re.fullmatch(r"\d+(?:\.\d+){0,2}", str(app["buildNumber"]))), "Invalid build number")
    require(app.get("orientation", "portrait") in ("portrait", "landscape", "all"), "Unsupported orientation")
    require(app.get("devices", "iphone") in ("iphone", "ipad", "universal"), "Unsupported device family")
    require(isinstance(app.get("permissions", {}), dict), "permissions must be an object")
    schemes = app.get("urlSchemes", [])
    if isinstance(schemes, str):
        schemes = [s.strip() for s in schemes.split(",") if s.strip()]
        app["urlSchemes"] = schemes
    require(isinstance(schemes, list) and all(isinstance(s, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", s) for s in schemes), "Invalid URL schemes")
    capabilities = app.get("capabilities", []) or config.get("capabilities", [])
    require(not capabilities, "Automatic capabilities/signing are not supported. Configure entitlements and sign externally")
    env = config.get("environment", {})
    require(isinstance(env, dict) and all(re.fullmatch(r"[A-Z_][A-Z_0-9]*", k) and isinstance(v, str) for k,v in env.items()),
            "environment must contain uppercase names and string values")
    require(len(json.dumps(env)) <= 32768, "Environment configuration is too large")
    config = dict(config)
    config["app"] = app
    return config

def prepare(source: pathlib.Path, work: pathlib.Path) -> tuple[pathlib.Path, dict, dict]:
    work = work.resolve()
    extracted = work / "source"
    extract_checked(source, extracted)
    root = normalized_root(extracted)
    config = load_json(root / "studio.json")
    override = load_json(extracted / ".studio-config.json")
    if root != extracted:
        override = merge_dict(override, load_json(root / ".studio-config.json"))
    config = validated_config(merge_dict(config, override), flutter=(root / "pubspec.yaml").is_file() and (root / "lib/main.dart").is_file())
    outer_icon = extracted / ".studio-icon.png"
    if root != extracted and outer_icon.is_file():
        shutil.copyfile(outer_icon, root / ".studio-icon.png")
    if (root / ".studio-icon.png").is_file():
        config["app"]["iconPath"] = ".studio-icon.png"
    elif "icon" in config["app"] and "iconPath" not in config["app"]:
        config["app"]["iconPath"] = config["app"]["icon"]
    info = detect(root, config)
    return root, config, info

# No inherited runner/token variables reach user tools (npm, xcodebuild, build scripts).
# The hosted runner itself remains the isolation boundary, not a local code sandbox.
def clean_env(work: pathlib.Path, extra: dict | None = None):
    home = work / "home"
    home.mkdir(parents=True, exist_ok=True)
    node_dir = str(pathlib.Path(shutil.which("node") or "/usr/bin/node").parent)
    env = {"HOME": str(home), "TMPDIR": str(work / "tmp"), "PATH": node_dir + ":/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
           "LANG": "en_US.UTF-8", "CI": "true", "DEVELOPER_DIR": os.environ.get("DEVELOPER_DIR", "")}
    import pwd
    username = pwd.getpwuid(os.getuid()).pw_name
    env.update(USER=username, LOGNAME=username)
    pathlib.Path(env["TMPDIR"]).mkdir(parents=True, exist_ok=True)
    if not env["DEVELOPER_DIR"]:
        env.pop("DEVELOPER_DIR")
    flutter_sdk = os.environ.get("IPA_STUDIO_FLUTTER_SDK")
    if flutter_sdk:
        sdk = pathlib.Path(flutter_sdk).resolve()
        require((sdk / "bin/flutter").is_file(), "Flutter SDK is not installed")
        env["PATH"] = str(sdk / "bin") + ":" + env["PATH"]
        env["FLUTTER_ROOT"] = str(sdk)
        env["PUB_CACHE"] = str(work / "pub-cache")
        env["FLUTTER_SUPPRESS_ANALYTICS"] = "true"
    if extra:
        # Only app public values, never credentials. Avoid PATH/HOME/loader overrides.
        for k, v in extra.items():
            require(k.startswith("STUDIO_"), "Environment names must start with STUDIO_ (public compile-time values only)")
            env[k] = v
    return env

def swift_version429(text):
    match=re.search(r"(?:swift-tools-version\s*:\s*|Swift version\s+)([0-9]+(?:\.[0-9]+){1,2})",text,re.I)
    return tuple(int(v) for v in match.group(1).split("."))+((0,) if match and len(match.group(1).split("."))==2 else ()) if match else None

def archive_swift429(archive):
    minimum=(0,0,0);packages=[];budget=0
    with zipfile.ZipFile(archive) as z:
        require(len(z.infolist())<=MAX_ENTRIES,"Too many ZIP entries")
        for entry in z.infolist():
            path=safe_relative(entry.filename)
            if path.name not in ("Package.swift","Package.resolved") or any(v in SKIP for v in path.parts):continue
            require(entry.file_size<=512*1024,"Package metadata too large")
            budget+=entry.file_size;require(budget<=8*1024*1024,"Too much package metadata")
            text=z.read(entry).decode("utf-8",errors="replace")
            if path.name=="Package.swift":
                version=swift_version429(text[:8192])
                if version:minimum=max(minimum,version)
            else:
                value=json.loads(text);pins=value.get("pins",value.get("object",{}).get("pins",[]))
                for pin in pins:
                    packages.append({"identity":pin.get("identity",pin.get("package","")),"state":pin.get("state",{}),"location":pin.get("location",pin.get("repositoryURL",""))})
    return {"minimumSwift":list(minimum),"packages":packages,"remoteRequirementsKnown":False}

def dependency_swift429(requirements, fetch=None):
    # Read only exact pinned public GitHub manifests. Never send tokens or execute Swift.
    import urllib.request,concurrent.futures
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**kw):return None
    def read(url):
        with urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url,headers={"User-Agent":"IPA-Studio-Toolchain"}),timeout=4) as response:
            data=response.read(524289)
            require(len(data)<=524288,"Remote Package.swift too large")
            return data.decode("utf-8",errors="replace")
    def inspect(pin):
        match=re.fullmatch(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?",pin.get("location", ""))
        revision=pin.get("state",{}).get("revision", "")
        result={"identity":pin.get("identity",""),"verified":False}
        if not match or not re.fullmatch(r"[a-fA-F0-9]{40}",revision):return result
        url="https://raw.githubusercontent.com/"+match[1]+"/"+match[2]+"/"+revision+"/Package.swift"
        try:
            version=swift_version429((fetch or read)(url)[:8192])
            if version:result.update(verified=True,minimumSwift=list(version),revision=revision)
        except Exception:pass  # Unknown private/offline manifests are not guessed or blocked.
        return result
    pins=requirements["packages"][:8]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:findings=list(pool.map(inspect,pins))
    value=dict(requirements);value["dependencies"]=findings
    value["minimumSwift"]=list(max([tuple(requirements["minimumSwift"])]+[tuple(v["minimumSwift"]) for v in findings if v["verified"]]))
    value["remoteRequirementsKnown"]=len(requirements["packages"])==len(findings) and all(v["verified"] for v in findings)
    return value

def select_toolchain429(minimum, candidates):
    # Candidates are observed installed toolchains, never assumed from a runner label.
    valid=[v for v in candidates if tuple(v["swift"])>=tuple(minimum) and v.get("iphoneOS")]
    require(bool(valid),"SWIFT_TOOLCHAIN_INCOMPATIBLE: required Swift "+".".join(map(str,minimum))+"; no compatible installed iOS Xcode toolchain. Select a newer compatible runner or confirm a dependency change.")
    return sorted(valid,key=lambda v:tuple(v["swift"]))[-1]

def installed_toolchains429():
    found=[]
    for app in sorted(pathlib.Path("/Applications").glob("Xcode*.app")):
        developer=app/"Contents/Developer"
        env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","DEVELOPER_DIR":str(developer)}
        try:
            result=subprocess.run(["/usr/bin/xcrun","swift","--version"],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            sdk=subprocess.run(["/usr/bin/xcrun","--sdk","iphoneos","--show-sdk-version"],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            version=swift_version429(result.stdout)
            if result.returncode==0 and sdk.returncode==0 and version:found.append({"path":str(developer),"swift":version,"iphoneOS":sdk.stdout.strip()})
        except (OSError,subprocess.TimeoutExpired):continue
    return found

def toolchain_plan429(archive):
    sidecar=archive.parent/"toolchain-requirements.json"
    requirements=json.loads(sidecar.read_text()) if sidecar.is_file() and sidecar.stat().st_size<=131072 else dependency_swift429(archive_swift429(archive))
    require(sys.platform=="darwin","Toolchain validation requires macOS")
    candidates=installed_toolchains429()
    choice=select_toolchain429(requirements["minimumSwift"],candidates)
    return {"requirements":requirements,"installed":candidates,"selected":choice}

def archive_requirements(archive: pathlib.Path) -> dict:
    """Metadata only. No extraction, package install, or execution of project code."""
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        require(len(entries)<=100_000, "Too many ZIP entries")
        names=[]
        for entry in entries:
            path=safe_relative(entry.filename)
            names.append(path)
        flutter = flutter_root(str(safe_relative(e.filename)) for e in entries if not e.is_dir() and not stat.S_ISLNK(e.external_attr >> 16)) is not None
        needs_node=not flutter and any(p.name=="package.json" and not any(x in SKIP for x in p.parts) for p in names)
        return {"node":needs_node, "flutter":flutter,"pods":any(p.name=="Podfile" and not any(x in SKIP for x in p.parts) for p in names)}

def record_tool_timing(work: pathlib.Path,stage: str,started: str,elapsed: float,status: int):
    # Diagnostic telemetry is best effort; failure to save it must not change compilation behavior.
    try:
        target=work/"tool-timings.json"
        values=json.loads(target.read_text()) if target.is_file() else []
        values.append({"stage":stage,"startedAt":started,"completedAt":datetime.datetime.now(datetime.timezone.utc).isoformat(),"seconds":round(elapsed,3),"exitCode":status})
        target.write_text(json.dumps(values[-100:],indent=2))
    except (OSError,ValueError,TypeError):
        pass

def cache_plan429(archive, project, mode, configuration, xcode, sdk, arch):
    require(mode in ("Auto", "Ultra Fast", "Clean Build", "Debug"), "Invalid build mode")
    require(configuration in ("Debug", "Release"), "Invalid cache configuration")
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", project), "Invalid cache project identity")
    compatibility = hashlib.sha256(json.dumps([VERSION, project, configuration, xcode, sdk, arch], sort_keys=True).encode())
    dependencies = hashlib.sha256();content=hashlib.sha256();names=set();unlocked=False
    sensitive = {"Package.resolved", "Package.swift", "Podfile", "Podfile.lock", "pubspec.yaml", "pubspec.lock", "package-lock.json", "project.yml", "project.yaml", "project.pbxproj", "studio.json", ".studio-config.json"}
    with zipfile.ZipFile(archive) as z:
        require(len(z.infolist())<=MAX_ENTRIES, "Too many entries for cache plan")
        require(sum(e.file_size for e in z.infolist())<=MAX_TOTAL,"Cache input exceeds expanded limit")
        for entry in sorted(z.infolist(), key=lambda e:e.filename):
            path=safe_relative(entry.filename);names.add(path.name)
            if not entry.is_dir():
                content.update(json.dumps([str(path),entry.file_size],ensure_ascii=True).encode());file_digest=hashlib.sha256();length=0
                with z.open(entry) as reader:
                    while block:=reader.read(1024**2):
                        length+=len(block);require(length<=MAX_FILE,"Cache input entry too large");file_digest.update(block)
                content.update(file_digest.digest())
            if path.name in sensitive:
                require(entry.file_size<=4*1024**2, "Cache configuration file too large")
                value=z.read(entry)
                dependencies.update(str(path).encode()+b"\0"+value)
    unlocked=("Package.swift" in names and "Package.resolved" not in names) or ("Podfile" in names and "Podfile.lock" not in names) or ("pubspec.yaml" in names and "pubspec.lock" not in names)
    compatibility.update(dependencies.digest())
    prefix="studio429-"+compatibility.hexdigest()+"-"
    return {"key":prefix+content.hexdigest(), "prefix":prefix, "enabled":mode not in ("Clean Build", "Debug") and not unlocked and all(v!="unknown" for v in (xcode,sdk,arch))}


def restore_file_stamps429(directory, work):
    path=work/"file-stamps.json"
    previous={}
    if path.exists() and not path.is_symlink() and path.stat().st_size<=20*1024**2:
        try:previous=json.loads(path.read_text())
        except (ValueError,OSError):pass
    if not isinstance(previous,dict):previous={}
    result={}
    for file in directory.rglob("*"):
        if file.is_symlink() or not file.is_file():continue
        relative=str(file.relative_to(directory));digest=sha256(file);old=previous.get(relative)
        if isinstance(old,dict) and old.get("sha")==digest and isinstance(old.get("mtime"),(int,float)) and 0<old["mtime"]<=time.time():
            os.utime(file,(old["mtime"],old["mtime"]))
        result[relative]={"sha":digest,"mtime":file.stat().st_mtime}
        require(len(result)<=MAX_ENTRIES,"Too many files for incremental manifest")
    path.write_text(json.dumps(result,sort_keys=True))


def cold_retry429(command, directory, work, extra, cache_hit):
    try:
        return run(command, directory, work, extra=extra)
    except BuildError as error:
        diagnostic=str(error).lower()
        deterministic=("error:","swift tools version","swift_toolchain_incompatible","no such module","could not resolve package","undeclared","cannot find","syntax error","deployment target","no such file")
        if not cache_hit or any(v in diagnostic for v in deterministic):raise
        # One clean retry, never recursive. The failing log remains in compile.log.
        for name in ("DerivedData", "SourcePackages", "pub-cache", "home/Library/Caches/CocoaPods"):
            path=work/name
            if path.is_symlink():path.unlink()
            elif path.exists():shutil.rmtree(path)
        if pathlib.Path(command[0]).name=="flutter":run([command[0],"pub","get"],directory,work)
        (work/"cache-retry.json").write_text(json.dumps({"cleanRetry":True,"time":time.time()}))
        return run(command, directory, work, extra=extra)


def run(command: list[str], cwd: pathlib.Path, work: pathlib.Path, capture=False, extra=None):
    print("$ " + " ".join(command[:3]) + (" …" if len(command) > 3 else ""), flush=True)
    start=time.monotonic();stamp=datetime.datetime.now(datetime.timezone.utc).isoformat()
    if capture:
        result = subprocess.run(command,cwd=cwd,env=clean_env(work,extra),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    else:
        tail=""
        with subprocess.Popen(command,cwd=cwd,env=clean_env(work,extra),text=True,errors="replace",stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as process:
            while True:
                block=process.stdout.read(8192)
                if not block:break
                print(block,end="",flush=True);tail=(tail+block)[-6000:]
            result=subprocess.CompletedProcess(command,process.wait(),stdout="",stderr=tail)
    label = "dependencies" if pathlib.Path(command[0]).name in ("pod", "npm") or "pub" in command else "compilation" if (command[0]=="xcodebuild" or pathlib.Path(command[0]).name=="flutter") and "build" in command else "packaging" if command[0]=="/usr/bin/zip" else "environment"
    record_tool_timing(work,label,stamp,time.monotonic()-start,result.returncode)
    require(result.returncode == 0, f"Command failed ({result.returncode}): {command[0]}" +
            (f"\n{result.stderr[-6000:]}" if result.stderr else " — see build log"))
    return result.stdout if capture else ""

WEB_SWIFT = r'''import SwiftUI
import UIKit
import WebKit
@main struct StudioWebApp: App {
    var body: some Scene { WindowGroup { WebScreen() } }
}
struct WebScreen: UIViewRepresentable {
    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeUIView(context: Context) -> WKWebView {
        let c = WKWebViewConfiguration(); c.websiteDataStore = .default()
        let config = Bundle.main.object(forInfoDictionaryKey:"StudioConfiguration") as? [String:Any] ?? [:]
        let encoded = (try? JSONSerialization.data(withJSONObject:config)) ?? Data("{}".utf8)
        c.userContentController.addUserScript(WKUserScript(source:"window.IPA_STUDIO = " + String(decoding:encoded,as:UTF8.self) + ";",injectionTime:.atDocumentStart,forMainFrameOnly:true))
        let web = WKWebView(frame:.zero,configuration:c); web.navigationDelegate = context.coordinator; web.uiDelegate = context.coordinator
        if let root = Bundle.main.url(forResource:"Web",withExtension:nil) {
            let savedPort = UInt16(exactly:UserDefaults.standard.integer(forKey:"studio.http.port")) ?? 0
            let server = WebRuntimeServer(root:root,port:savedPort); context.coordinator.server = server
            server.start { [weak web, weak coordinator = context.coordinator] result in DispatchQueue.main.async {
                guard let web, let coordinator else { return }
                switch result {
                case .success(let base): UserDefaults.standard.set(base.port,forKey:"studio.http.port"); let url = base.appendingPathComponent("__ENTRY__"); coordinator.url = url; web.load(URLRequest(url:url))
                case .failure: web.loadHTMLString("<h1>Не удалось запустить локальный веб-сервер</h1><p>Закройте и откройте приложение.</p>",baseURL:nil)
                }
            } }
        } else { web.loadHTMLString("<h1>Отсутствуют ресурсы Web</h1>",baseURL:nil) }
        return web
    }
    func updateUIView(_ web: WKWebView,context: Context) {}
    static func dismantleUIView(_ web: WKWebView,coordinator: Coordinator) { coordinator.server?.stop(); web.stopLoading(); web.navigationDelegate = nil; web.uiDelegate = nil }
    final class Coordinator: NSObject,WKNavigationDelegate,WKUIDelegate {
        var server: WebRuntimeServer?; var url: URL?
        func webView(_ webView: WKWebView,decidePolicyFor action: WKNavigationAction,decisionHandler: @escaping (WKNavigationActionPolicy)->Void) {
            guard let url = action.request.url else { decisionHandler(.cancel); return }
            let local = url.scheme == "http" && url.host == "127.0.0.1" && url.port == self.url?.port
            decisionHandler(local || url.absoluteString == "about:blank" ? .allow : .cancel)
        }
        func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
            guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
                  let host = scene.windows.first(where: { $0.isKeyWindow })?.rootViewController else { completionHandler(); return }
            let alert = UIAlertController(title: nil, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler() })
            host.present(alert, animated: true)
        }
        func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
            guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
                  let host = scene.windows.first(where: { $0.isKeyWindow })?.rootViewController else { completionHandler(false); return }
            let alert = UIAlertController(title: nil, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in completionHandler(false) })
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler(true) })
            host.present(alert, animated: true)
        }
        func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String,
                     defaultText: String?, initiatedByFrame frame: WKFrameInfo,
                     completionHandler: @escaping (String?) -> Void) {
            guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
                  let host = scene.windows.first(where: { $0.isKeyWindow })?.rootViewController else { completionHandler(nil); return }
            let alert = UIAlertController(title: nil, message: prompt, preferredStyle: .alert)
            alert.addTextField { $0.text = defaultText }
            alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in completionHandler(nil) })
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler(alert.textFields?.first?.text) })
            host.present(alert, animated: true)
        }
    }
}
'''

LOCAL_HTTP_SWIFT = r'''import Foundation
import Network
import UniformTypeIdentifiers

/// Loopback only. No credentials, native bridge, directory listing or write methods.
final class WebRuntimeServer {
    private var listener: NWListener?
    private let queue = DispatchQueue(label:"studio.web.runtime.http",qos:.utility)
    private var connections: [UUID:NWConnection] = [:]
    private var root: URL
    private let requestedPort: UInt16
    private let nonce = UUID().uuidString
    var log: ((String)->Void)?
    init(root: URL,port: UInt16 = 0) { self.requestedPort = port; self.root = root.resolvingSymlinksInPath().standardizedFileURL }
    func start(completion: @escaping (Result<URL,Error>)->Void) {
        queue.async {
            do {
                let parameters = NWParameters.tcp
                parameters.requiredLocalEndpoint = .hostPort(host:"127.0.0.1",port:NWEndpoint.Port(rawValue:self.requestedPort) ?? .any)
                let listener = try NWListener(using:parameters)
                self.listener = listener
                var reported = false
                listener.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        guard !reported, let port = listener.port else { return }; reported = true
                        completion(.success(URL(string:"http://127.0.0.1:\(port.rawValue)/\(self.nonce)/")!))
                    case .failed(let error): if !reported { reported = true; completion(.failure(error)) }
                    default: break
                    }
                }
                listener.newConnectionHandler = { connection in
                    guard self.connections.count < 32 else { connection.cancel(); return }
                    let id = UUID(); self.connections[id] = connection
                    connection.stateUpdateHandler = { state in
                        if case .cancelled = state { self.connections.removeValue(forKey:id) }
                        if case .failed = state { connection.cancel() }
                    }
                    connection.start(queue:self.queue); self.receive(connection,buffer:Data())
                    self.queue.asyncAfter(deadline:.now()+60) { [weak connection] in connection?.cancel() }
                }
                listener.start(queue:self.queue)
            } catch { completion(.failure(error)) }
        }
    }
    func stop() { queue.async { self.listener?.cancel(); self.listener = nil; for connection in self.connections.values { connection.cancel() }; self.connections.removeAll() } }
    private func receive(_ connection: NWConnection,buffer: Data) {
        connection.receive(minimumIncompleteLength:1,maximumLength:8192) { data,_,complete,error in
            var buffer = buffer; if let data { buffer.append(data) }
            guard buffer.count <= 32768 else { self.respond(connection,code:431); return }
            if buffer.range(of:Data("\r\n\r\n".utf8)) != nil { self.serve(connection,request:String(decoding:buffer,as:UTF8.self)) }
            else if error == nil && !complete { self.receive(connection,buffer:buffer) }
            else { connection.cancel() }
        }
    }
    private func respond(_ connection: NWConnection,code: Int) {
        let data = Data("HTTP/1.1 \(code) Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".utf8)
        connection.send(content:data,completion:.contentProcessed { _ in connection.cancel() })
    }
    private func serve(_ connection: NWConnection,request: String) {
        let lines = request.components(separatedBy:"\r\n"); let first = (lines.first ?? "").split(separator:" ")
        guard first.count == 3, ["GET","HEAD"].contains(String(first[0])) else { respond(connection,code:405); return }
        let raw = String(first[1]).components(separatedBy:"?")[0]
        guard let decoded = raw.removingPercentEncoding, !decoded.contains("\\"), !decoded.contains("\0") else { respond(connection,code:403); return }
        let authenticated = lines.contains { $0.lowercased().hasPrefix("cookie:") && $0.contains("studioPreview="+nonce) }
        guard decoded.hasPrefix("/\(nonce)/") || authenticated else { respond(connection,code:403); return }
        let relative = decoded.hasPrefix("/\(nonce)/") ? String(decoded.dropFirst(nonce.count+2)) : String(decoded.dropFirst())
        guard !relative.split(separator:"/",omittingEmptySubsequences:false).contains("..") else { respond(connection,code:403); return }
        let file = root.appendingPathComponent(relative.isEmpty ? "index.html" : relative).resolvingSymlinksInPath().standardizedFileURL
        guard file.path.hasPrefix(root.path+"/"), let values = try? file.resourceValues(forKeys:[.isRegularFileKey,.fileSizeKey]), values.isRegularFile == true, let size = values.fileSize else {
            log?("HTTP 404 · \(relative.prefix(300))"); respond(connection,code:404); return
        }
        // Cross-site pages cannot read private project resources through the loopback server.
        if let origin = lines.first(where:{$0.lowercased().hasPrefix("origin:")})?.dropFirst(7).trimmingCharacters(in:.whitespaces),
           origin != "http://127.0.0.1:\(listener?.port?.rawValue ?? 0)" { respond(connection,code:403); return }
        var start = 0; var end = max(0,size-1); var status = 200
        if let header = lines.first(where:{$0.lowercased().hasPrefix("range: bytes=")}) {
            let range = header.dropFirst("range: bytes=".count).split(separator:"-",omittingEmptySubsequences:false)
            guard range.count == 2, !header.contains(","), size > 0 else { respond(connection,code:416); return }
            if range[0].isEmpty { guard let suffix = Int(range[1]), suffix > 0 else { respond(connection,code:416); return }; start = max(0,size-suffix) }
            else { guard let value = Int(range[0]), value >= 0 else { respond(connection,code:416); return }; start = value; if !range[1].isEmpty { guard let value = Int(range[1]) else { respond(connection,code:416); return }; end = min(end,value) } }
            guard start < size, start <= end else { respond(connection,code:416); return }; status = 206
        }
        let length = size == 0 ? 0 : end-start+1
        let known = ["js":"text/javascript","mjs":"text/javascript","css":"text/css","html":"text/html; charset=utf-8","json":"application/json","wasm":"application/wasm","svg":"image/svg+xml","woff":"font/woff","woff2":"font/woff2"]
        let mime = known[file.pathExtension.lowercased()] ?? UTType(filenameExtension:file.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
        var headers = "HTTP/1.1 \(status) OK\r\nContent-Type: \(mime)\r\nContent-Length: \(length)\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nSet-Cookie: studioPreview=\(nonce); Path=/; HttpOnly; SameSite=Strict\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n"
        if status == 206 { headers += "Content-Range: bytes \(start)-\(end)/\(size)\r\n" }
        log?("HTTP \(status) · \(relative.prefix(300))")
        do {
            let handle = try FileHandle(forReadingFrom:file); try handle.seek(toOffset:UInt64(start))
            connection.send(content:Data((headers+"\r\n").utf8),completion:.contentProcessed { error in
                guard error == nil, first[0] != "HEAD" else { try? handle.close(); connection.cancel(); return }
                self.sendFile(connection,handle:handle,remaining:length)
            })
        } catch { respond(connection,code:500) }
    }
    private func sendFile(_ connection: NWConnection,handle: FileHandle,remaining: Int) {
        guard remaining > 0 else { try? handle.close(); connection.cancel(); return }
        do {
            guard let data = try handle.read(upToCount:min(65536,remaining)), !data.isEmpty else { try? handle.close(); connection.cancel(); return }
            connection.send(content:data,completion:.contentProcessed { error in
                if error != nil { try? handle.close(); connection.cancel() }
                else { self.sendFile(connection,handle:handle,remaining:remaining-data.count) }
            })
        } catch { try? handle.close(); connection.cancel() }
    }
}
'''


def swift_literal(value: str) -> str:
    # Used only for entry path inside the generated Swift string, not source injection.
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")

def generate_spec(destination: pathlib.Path, sources, resources=None, app=None):
    app = app or {}
    spec = {"name": "StudioProject", "options": {"deploymentTarget": {"iOS": str(app.get("minimumIOS", "16.0"))}},
            "targets": {"App": {"type": "application", "platform": "iOS", "sources": sources,
                                  "settings": {"base": {"PRODUCT_BUNDLE_IDENTIFIER": app.get("bundleID", "app.ipastudio.generated"),
                                                        "PRODUCT_NAME": "App", "SWIFT_VERSION": "5.0", "GENERATE_INFOPLIST_FILE": True,
                                                        "INFOPLIST_KEY_UILaunchScreen_Generation": True,
                                                        "CODE_SIGNING_ALLOWED": False}}}},
            "schemes": {"App": {"build": {"targets": {"App": "all"}}}}}
    if resources:
        spec["targets"]["App"]["sources"] += resources
        spec["targets"]["App"]["settings"]["base"]["GENERATE_INFOPLIST_FILE"] = False
        spec["targets"]["App"]["info"] = {"path":"Info.plist","properties":{"NSAppTransportSecurity":{"NSAllowsLocalNetworking":True},"UILaunchScreen":{}}}
    destination.write_text(json.dumps(spec, indent=2), encoding="utf-8") # JSON is a valid YAML 1.2 document.

def wrap_web(root: pathlib.Path, config: dict, work: pathlib.Path, execute=True):
    web = config.get("web", {})
    source = contained(root, web.get("root", "."))
    entry = web.get("entry", "index.html")
    if (source / "package.json").is_file() and not web.get("prebuilt", False):
        pkg = load_json(source / "package.json")
        require(isinstance(pkg.get("scripts"), dict) and "build" in pkg["scripts"],
                "Web package needs a build script or prebuilt index.html")
        require((source / "package-lock.json").is_file(), "React/Vue/Svelte source builds require package-lock.json (npm ci)")
        if execute:
            run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], source, work, extra=config.get("environment"))
            run(["npm", "run", "build", "--ignore-scripts"], source, work, extra=config.get("environment"))
        source = contained(source, web.get("output", "dist"))
    require((source / entry).is_file() or not execute, "Web entry was not produced. Check web.root/output/entry and use relative asset URLs")
    wrapper = work / "web-wrapper"
    wrapper.mkdir(parents=True, exist_ok=True)
    target = wrapper / "Web"
    if source.exists():
        # Never ship package dependencies/source credentials as web resources.
        shutil.copytree(source, target, ignore=shutil.ignore_patterns("node_modules", ".git", ".studio-config.json", "studio.json", "package-lock.json", "package.json", ".env*"))
    else:
        target.mkdir()
    safe_relative(entry)
    (wrapper / "WebApp.swift").write_text(WEB_SWIFT.replace("__ENTRY__", swift_literal(entry)), encoding="utf-8")
    (wrapper / "WebRuntimeServer.swift").write_text(LOCAL_HTTP_SWIFT,encoding="utf-8")
    generate_spec(wrapper / "project.yml", ["WebApp.swift", "WebRuntimeServer.swift"], [{"path": "Web", "type": "folder", "buildPhase": "resources"}], config["app"])
    return wrapper

def info_overrides(app: dict) -> dict:
    result = {}
    mapping = {"displayName": "CFBundleDisplayName", "bundleID": "CFBundleIdentifier", "version": "CFBundleShortVersionString",
               "buildNumber": "CFBundleVersion", "minimumIOS": "MinimumOSVersion"}
    for key, plist_key in mapping.items():
        if key in app and app[key] != "":
            result[plist_key] = str(app[key])
    if "devices" in app:
        result["UIDeviceFamily"] = {"iphone": [1], "ipad": [2], "universal": [1,2]}[app["devices"]]
    if "orientation" in app:
        orientations = {"portrait": ["UIInterfaceOrientationPortrait"],
                        "landscape": ["UIInterfaceOrientationLandscapeLeft", "UIInterfaceOrientationLandscapeRight"],
                        "all": ["UIInterfaceOrientationPortrait", "UIInterfaceOrientationPortraitUpsideDown", "UIInterfaceOrientationLandscapeLeft", "UIInterfaceOrientationLandscapeRight"]}[app["orientation"]]
        result["UISupportedInterfaceOrientations"] = orientations
        result["UISupportedInterfaceOrientations~ipad"] = orientations
    if "fullScreen" in app:
        result["UIRequiresFullScreen"] = bool(app["fullScreen"])
    if "statusBarStyle" in app:
        require(app["statusBarStyle"] in ("default", "light", "dark"), "Invalid statusBarStyle")
        result["UIViewControllerBasedStatusBarAppearance"] = False
        result["UIStatusBarStyle"] = {"default": "UIStatusBarStyleDefault", "light": "UIStatusBarStyleLightContent", "dark": "UIStatusBarStyleDarkContent"}[app["statusBarStyle"]]
    permissions = {"camera": "NSCameraUsageDescription", "microphone": "NSMicrophoneUsageDescription",
                   "locationWhenInUse": "NSLocationWhenInUseUsageDescription", "photoLibrary": "NSPhotoLibraryUsageDescription",
                   "photoLibraryAdd": "NSPhotoLibraryAddUsageDescription", "location": "NSLocationWhenInUseUsageDescription", "photos": "NSPhotoLibraryUsageDescription"}
    for key, value in app.get("permissions", {}).items():
        if value in ("", None, False):
            continue
        require(key in permissions, f"Unsupported permission: {key}")
        require(isinstance(value, str) and len(value.strip()) >= 5, f"Add a meaningful usage description for {key}")
        result[permissions[key]] = value
    if app.get("allowHTTP"):
        result["NSAppTransportSecurity"] = {"NSAllowsArbitraryLoads": True}
    if "urlSchemes" in app:
        result["CFBundleURLTypes"] = [{"CFBundleURLName": app.get("bundleID", "studio"), "CFBundleURLSchemes": app["urlSchemes"]}]
    result["StudioConfiguration"] = {"apiBaseURL": app.get("apiBaseURL", "")}
    return result

def ipa_filename(name):
    stem = "".join(c if c.isalnum() or c in "-_" else "-" for c in str(name))[:60].strip("-_")
    return (stem if stem and stem.lower() != "app" else "Project") + ".ipa"


def patch_ipa_app(app_dir: pathlib.Path, config: dict):
    info_file = app_dir / "Info.plist"
    require(info_file.is_file(), "Compiled app is missing Info.plist")
    with info_file.open("rb") as reader:
        info = plistlib.load(reader)
    info.update(info_overrides(config["app"]))
    name = info.get("CFBundleDisplayName") or info.get("CFBundleName")
    if not name or name.strip().lower() == "app":
        name = config.get("name") or app_dir.stem
        if name.strip().lower() == "app":
            name = app_dir.stem if app_dir.stem.lower() != "app" else "Project"
    info["CFBundleDisplayName"] = name
    info["CFBundleName"] = name
    with info_file.open("wb") as writer:
        plistlib.dump(info, writer, fmt=plistlib.FMT_BINARY)
    # All products created here are explicitly unsigned; remove stale embedded signatures.
    for path in app_dir.rglob("_CodeSignature"):
        if path.is_dir():
            shutil.rmtree(path)
    embedded = app_dir / "embedded.mobileprovision"
    if embedded.exists():
        embedded.unlink()
    return info

def validate_icon(source: pathlib.Path):
    require(source.is_file() and source.suffix.lower() == ".png" and source.stat().st_size <= 10 * 1024 * 1024,
            "Custom icon must be a PNG no larger than 10 MiB")
    with source.open("rb") as reader:
        header = reader.read(24)
    require(len(header) == 24 and header[:8] == b"\x89PNG\r\n\x1a\n" and header[12:16] == b"IHDR", "Invalid PNG icon")
    width, height = struct.unpack(">II", header[16:24])
    require(width == height and 32 <= width <= 4096, "Icon must be square, between 32 and 4096 pixels")
    return width

def prepare_icon_catalog(root: pathlib.Path, config: dict, work: pathlib.Path):
    icon = config["app"].get("iconPath")
    if not icon:
        return None
    source = contained(root, icon)
    validate_icon(source)
    assets = work / "StudioIconAssets.xcassets"
    iconset = assets / "StudioAppIcon.appiconset"
    iconset.mkdir(parents=True)
    images = []
    for idiom, sizes in (("iphone", [(20,[2,3]),(29,[2,3]),(40,[2,3]),(60,[2,3])]), ("ipad", [(20,[1,2]),(29,[1,2]),(40,[1,2]),(76,[1,2]),(83.5,[2])]), ("ios-marketing", [(1024,[1])])):
        for size, scales in sizes:
            for scale in scales:
                filename = f"icon-{idiom}-{size}-{scale}.png"
                pixels = str(int(size * scale))
                run(["sips", "-z", pixels, pixels, str(source), "--out", str(iconset / filename)], root, work, capture=True)
                images.append({"idiom": idiom, "size": f"{size}x{size}", "scale": f"{scale}x", "filename": filename})
    (iconset / "Contents.json").write_text(json.dumps({"images": images, "info": {"version":1,"author":"IPAStudio"}}))
    (assets / "Contents.json").write_text(json.dumps({"info": {"version":1,"author":"IPAStudio"}}))
    return assets

def edit_icon_project(project: dict, target_name: str, catalog: pathlib.Path):
    objects = project.get("objects", {})
    targets = [v for v in objects.values() if v.get("isa") == "PBXNativeTarget" and v.get("name") == target_name]
    require(len(targets) == 1, "Cannot identify app target for custom icon")
    target = targets[0]
    phases = [objects[i] for i in target.get("buildPhases", []) if i in objects and objects[i].get("isa") == "PBXResourcesBuildPhase"]
    require(len(phases) == 1, "App target must have one resources build phase for custom icon")
    ref_id, build_id = uuid.uuid4().hex[:24].upper(), uuid.uuid4().hex[:24].upper()
    objects[ref_id] = {"isa":"PBXFileReference", "lastKnownFileType":"folder.assetcatalog", "name":catalog.name,
                       "path":str(catalog.resolve()), "sourceTree":"<absolute>"}
    objects[build_id] = {"isa":"PBXBuildFile", "fileRef":ref_id}
    phases[0].setdefault("files", []).append(build_id)
    root = objects.get(project.get("rootObject"), {})
    group = objects.get(root.get("mainGroup"), {})
    group.setdefault("children", []).append(ref_id)
    configurations = objects.get(target.get("buildConfigurationList"), {}).get("buildConfigurations", [])
    require(bool(configurations), "App target has no build configurations")
    for identifier in configurations:
        objects[identifier].setdefault("buildSettings", {})["ASSETCATALOG_COMPILER_APPICON_NAME"] = "StudioAppIcon"
    return project

def inject_icon_catalog(project_args, scheme, configuration, catalog, directory, work):
    settings = parse_xcode_json(run(["xcodebuild", *project_args, "-scheme", scheme, "-configuration", configuration, "-sdk", "iphoneos", "-showBuildSettings", "-json"], directory, work, capture=True))
    apps = [s for s in settings if s.get("buildSettings", {}).get("WRAPPER_EXTENSION") == "app"]
    require(len(apps) == 1, "Custom icon requires one app target in the selected scheme")
    app = apps[0]
    project_path = pathlib.Path(app["buildSettings"]["PROJECT_FILE_PATH"]).resolve()
    require(project_path.is_relative_to(work.resolve()), "App project is outside the isolated build directory")
    pbx = project_path / "project.pbxproj"
    data = json.loads(run(["/usr/bin/plutil", "-convert", "json", "-o", "-", str(pbx)], directory, work, capture=True))
    edit_icon_project(data, app["target"], catalog)
    # Xcode accepts XML property lists; this preserves every existing object and resource.
    # Compiling the additional catalog together with the original catalogs avoids
    # overwriting Assets.car and losing the app's original image/color resources.
    with pbx.open("wb") as writer:
        plistlib.dump(data, writer, fmt=plistlib.FMT_XML, sort_keys=False)


def parse_xcode_json(value: str):
    # Xcode tools sometimes prepend status lines before the JSON body.
    decoder = json.JSONDecoder()
    for i,c in enumerate(value):
        if c in "[{":
            try:
                return decoder.raw_decode(value[i:])[0]
            except ValueError:
                pass
    raise BuildError("Xcode did not return valid project JSON")

def has_ios_application(settings):
    require(isinstance(settings, list), "Xcode did not return build settings array")
    return any(isinstance(item, dict) and item.get("buildSettings", {}).get("PRODUCT_TYPE") == "com.apple.product-type.application" and
               any(p in item.get("buildSettings", {}).get("SUPPORTED_PLATFORMS", "") for p in ("iphoneos", "iphonesimulator")) for item in settings)


def choose_scheme(data: dict, requested=None, application_schemes=None):
    body = data.get("workspace", data.get("project", {}))
    schemes = body.get("schemes", [])
    if requested:
        require(requested in schemes, f"Scheme {requested!r} does not exist; available: {', '.join(schemes)}")
        return requested
    if application_schemes is not None:
        schemes = [s for s in schemes if s in application_schemes]
    require(len(schemes) == 1, f"Choose build.scheme in studio.json; available schemes: {', '.join(schemes)}")
    return schemes[0]

def compile_project(root: pathlib.Path, config: dict, info: dict, work: pathlib.Path, output: pathlib.Path, configuration=None):
    require(sys.platform == "darwin", "Native compilation requires a macOS runner with Xcode")
    kind = info["type"]
    build = config.get("build", {})
    if kind == "flutter":
        return compile_flutter(root, config, work, output, configuration)
    if kind == "web":
        directory = wrap_web(root, config, work)
        entry = directory / "project.yml"
        kind = "xcodegen"
    elif kind == "swift":
        directory = root
        require(not (root / "Package.swift").exists(), "Swift packages need an explicit iOS application target")
        entry = root / ".studio-generated.yml"
        generate_spec(entry, [{"path": ".", "excludes": ["server", "backend", "Tests", "Resources/Builder"]}], app=config["app"])
        kind = "xcodegen"
    else:
        entry = contained(root, info["entry"])
        directory = entry.parent
    if kind == "xcodegen":
        require(shutil.which("xcodegen"), "XcodeGen is missing on the runner")
        run(["xcodegen", "generate", "--spec", str(entry)], directory, work)
        projects = list(directory.glob("*.xcodeproj"))
        require(len(projects) == 1, "XcodeGen must produce exactly one project")
        project_args = ["-project", str(projects[0])]
    else:
        project_args = ["-workspace" if kind == "workspace" else "-project", str(entry)]
    if (directory/"Podfile").is_file():
        require(shutil.which("pod"), "CocoaPods is required by this project")
        command=["pod", "install"]+(["--deployment"] if (directory/"Podfile.lock").exists() else [])
        run(command,directory,work)
        workspaces=list(directory.glob("*.xcworkspace"))
        if len(workspaces)==1:project_args=["-workspace",str(workspaces[0])]
    listing = parse_xcode_json(run(["xcodebuild", *project_args, "-list", "-json"], directory, work, capture=True))
    requested = build.get("scheme")
    candidates = listing.get("workspace", listing.get("project", {})).get("schemes", [])
    applications = []
    for candidate in ([requested] if requested else candidates):
        require(candidate in candidates, "Requested scheme does not exist")
        settings = parse_xcode_json(run(["xcodebuild", *project_args, "-scheme", candidate, "-showBuildSettings", "-json", "-destination", "generic/platform=iOS"], directory, work, capture=True))
        if has_ios_application(settings):
            applications.append(candidate)
    require(not requested or requested in applications, "Selected scheme has no iOS application target")
    scheme = choose_scheme(listing, requested, applications)
    configuration = "Debug" if os.environ.get("IPA_STUDIO_BUILD_MODE")=="Debug" else (configuration or build.get("configuration", "Release"))
    require(configuration in ("Debug", "Release"), "Only Debug and Release are supported")
    app = config["app"]
    catalog = prepare_icon_catalog(root, config, work)
    if catalog:
        inject_icon_catalog(project_args, scheme, configuration, catalog, directory, work)
    derived = work / "DerivedData"
    arguments = ["xcodebuild", *project_args, "-scheme", scheme, "-configuration", configuration,
                 "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-derivedDataPath", str(derived),
                 "-clonedSourcePackagesDirPath", str(work / "SourcePackages"), "CODE_SIGNING_ALLOWED=NO",
                 "CODE_SIGNING_REQUIRED=NO", "CODE_SIGN_IDENTITY=", "COMPILER_INDEX_STORE_ENABLE=NO", "-showBuildTimingSummary"]
    for key, setting in (("bundleID", "PRODUCT_BUNDLE_IDENTIFIER"), ("minimumIOS", "IPHONEOS_DEPLOYMENT_TARGET"),
                         ("version", "MARKETING_VERSION"), ("buildNumber", "CURRENT_PROJECT_VERSION")):
        if key in app and app[key] != "":
            arguments.append(f"{setting}={app[key]}")
    if "devices" in app:
        arguments.append("TARGETED_DEVICE_FAMILY=" + {"iphone":"1", "ipad":"2", "universal":"1,2"}[app["devices"]])
    restore_file_stamps429(directory,work)
    cold_retry429([*arguments, "build"], directory, work,config.get("environment"),os.environ.get("IPA_STUDIO_CACHE_HIT")=="true")
    products = list((derived / "Build/Products" / f"{configuration}-iphoneos").glob("*.app"))
    require(len(products) == 1, f"Expected one device .app, found {len(products)}")
    output.mkdir(parents=True, exist_ok=True)
    payload = work / "package" / "Payload"
    payload.mkdir(parents=True)
    app_dir = payload / products[0].name
    shutil.copytree(products[0], app_dir, symlinks=True)
    final_info = patch_ipa_app(app_dir, config)
    # zip preserves executable permissions and framework symlinks unlike a default ZipFile write.
    ipa = output / ipa_filename(final_info.get("CFBundleDisplayName") or final_info.get("CFBundleName") or "Project")
    run(["/usr/bin/zip", "-qry", "-1", str(ipa), "Payload"], payload.parent, work)
    manifest = {"builderVersion": VERSION, "filename": ipa.name, "sha256": sha256(ipa), "size": ipa.stat().st_size,
                "bundleID": final_info.get("CFBundleIdentifier", ""), "displayName": final_info.get("CFBundleDisplayName", final_info.get("CFBundleName", "App")),
                "version": final_info.get("CFBundleShortVersionString", ""), "buildNumber": final_info.get("CFBundleVersion", ""),
                "minimumIOS": final_info.get("MinimumOSVersion", ""), "scheme": scheme, "configuration": configuration, "signing": "unsigned"}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest

def compile_flutter(root, config, work, output, configuration=None):
    """Standard single Runner target. Preserve Flutter/native metadata and entitlements."""
    sdk = pathlib.Path(os.environ.get("IPA_STUDIO_FLUTTER_SDK", "/nonexistent"))
    flutter = sdk / "bin/flutter"
    require(flutter.is_file(), "Flutter SDK missing: update IPA Studio project builder to 3.0.2")
    mode = configuration or config.get("build", {}).get("configuration", "Release")
    require(mode in ("Release", "Debug"), "Unsupported Flutter build mode")
    # Debug Flutter device builds need a development runtime; distribute only release artifacts.
    require(mode == "Release", "Flutter Beta requires Release configuration for a standalone device IPA")
    require(not config.get("build", {}).get("scheme") or config["build"]["scheme"] == "Runner", "Flutter Beta supports the default Runner scheme only")
    run([str(flutter), "--version"], root, work)
    run([str(flutter), "pub", "get"], root, work)
    cold_retry429([str(flutter), "build", "ios", "--release", "--no-codesign", "--no-pub"], root, work,None,os.environ.get("IPA_STUDIO_CACHE_HIT")=="true")
    products = list((root / "build/ios/iphoneos").glob("*.app"))
    require(len(products) == 1, f"Expected one Flutter device .app, found {len(products)}")
    payload = work / "package/Payload"
    payload.mkdir(parents=True)
    app_dir = payload / products[0].name
    shutil.copytree(products[0], app_dir, symlinks=True)
    with (app_dir / "Info.plist").open("rb") as reader: info = plistlib.load(reader)
    executable = info.get("CFBundleExecutable", "")
    require(isinstance(executable, str) and executable and pathlib.Path(executable).name == executable and (app_dir / executable).is_file(), "Flutter device app is missing its executable")
    require(info.get("CFBundleIdentifier"), "Flutter app has no Bundle ID")
    expected = config.get("app", {}).get("bundleID")
    require(not expected or expected == info["CFBundleIdentifier"], "Flutter Runner Bundle ID differs from source configuration; use a literal Runner Release Bundle ID")
    output.mkdir(parents=True, exist_ok=True)
    ipa = output / ipa_filename(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "Flutter")
    run(["/usr/bin/zip", "-qry", "-1", str(ipa), "Payload"], payload.parent, work)
    manifest = {"builderVersion": VERSION, "filename": ipa.name, "sha256": sha256(ipa), "size": ipa.stat().st_size,
                "bundleID": info.get("CFBundleIdentifier", ""), "displayName": info.get("CFBundleDisplayName", info.get("CFBundleName", "Flutter")),
                "version": info.get("CFBundleShortVersionString", ""), "buildNumber": info.get("CFBundleVersion", ""),
                "minimumIOS": info.get("MinimumOSVersion", ""), "scheme": "Runner", "configuration": mode, "signing": "unsigned"}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest

def sha256(path: pathlib.Path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while data := f.read(1024 * 1024):
            digest.update(data)
    return digest.hexdigest()

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("inspect", "build", "requirements", "cache-plan", "toolchain", "swift-requirements"))
    parser.add_argument("archive", type=pathlib.Path)
    parser.add_argument("--work", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument("--configuration", choices=("Debug", "Release"))
    args = parser.parse_args(argv)
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    try:
        if args.command == "swift-requirements":
            value=dependency_swift429(archive_swift429(args.archive.resolve()))
            if args.output is not None:args.output.write_text(json.dumps(value))
            else:print(json.dumps(value))
            return 0
        if args.command == "toolchain":
            value=toolchain_plan429(args.archive.resolve())
            print(json.dumps({"minimumSwift":value["requirements"]["minimumSwift"],"remoteRequirementsKnown":value["requirements"]["remoteRequirementsKnown"],"selected":value["selected"]}))
            if args.output is not None:
                with args.output.open("a") as writer:writer.write("DEVELOPER_DIR="+value["selected"]["path"]+"\n")
            return 0
        if args.command == "cache-plan":
            mode=os.environ.get("IPA_STUDIO_BUILD_MODE", "Auto")
            identity=os.environ.get("IPA_STUDIO_PROJECT_ID", "") or sha256(args.archive.resolve())
            value=cache_plan429(args.archive.resolve(),identity,mode,args.configuration or "Release",os.environ.get("IPA_STUDIO_XCODE", "unknown"),os.environ.get("IPA_STUDIO_SDK", "unknown"),os.environ.get("IPA_STUDIO_ARCH", "unknown"))
            require(args.output is not None, "Missing cache plan output")
            args.output.write_text("key="+value["key"]+"\nprefix="+value["prefix"]+"\nenabled="+str(value["enabled"]).lower()+"\n")
            return 0
        if args.command == "requirements":
            value=archive_requirements(args.archive.resolve())
            if args.output is not None:args.output.write_text("node="+str(value["node"]).lower()+"\nflutter="+str(value["flutter"]).lower()+"\npods="+str(value["pods"]).lower()+"\n")
            else:print(json.dumps(value))
            return 0
        if args.command=="build" and os.environ.get("IPA_STUDIO_BUILD_MODE")=="Auto" and os.environ.get("IPA_STUDIO_CACHE_EXACT")!="true":
            path=args.work/"DerivedData"
            if path.is_symlink():path.unlink()
            elif path.exists():shutil.rmtree(path)
        if args.command=="build" and os.environ.get("IPA_STUDIO_BUILD_MODE") in ("Clean Build","Debug"):
            for name in ("DerivedData","SourcePackages","pub-cache","home/Library/Caches"):
                path=args.work/name
                if path.is_symlink():path.unlink()
                elif path.exists():shutil.rmtree(path)
        root, config, info = prepare(args.archive.resolve(), args.work)
        from smart_build import analyze
        preflight = analyze(root, config)
        print(json.dumps({"smartPreflight":preflight["findings"]}, ensure_ascii=False))
        require(not any(f["severity"] == "error" for f in preflight["findings"]), "Smart preflight found blocking configuration issues")
        print(json.dumps({"builderVersion":VERSION, "detected":info, "app":{k:config["app"][k] for k in ("bundleID", "version", "minimumIOS") if k in config["app"]}}, ensure_ascii=False, indent=2))
        if args.command == "build":
            require(args.output is not None, "--output is required for build")
            compile_project(root, config, info, args.work, args.output.resolve(), args.configuration)
        return 0
    except (BuildError, ValueError, OSError, TypeError) as exc:
        print(f"IPA Studio: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
