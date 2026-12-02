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

VERSION = "2.0.0"
MAX_ARCHIVE = 25 * 1024 * 1024
MAX_TOTAL = 250 * 1024 * 1024
MAX_FILE = 100 * 1024 * 1024
MAX_ENTRIES = 10000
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

def extract_checked(source: pathlib.Path, destination: pathlib.Path):
    require(source.stat().st_size <= MAX_ARCHIVE, "ZIP exceeds 25 MiB upload limit")
    require(not destination.exists() or not any(destination.iterdir()), "Extraction destination must be empty")
    destination.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(source) as archive:
            entries = archive.infolist()
            require(len(entries) <= MAX_ENTRIES, "ZIP contains too many entries")
            seen, total = set(), 0
            # Validate the entire central directory BEFORE writing any files.
            for entry in entries:
                path = safe_relative(entry.filename)
                key = unicodedata.normalize("NFC", str(path)).casefold()
                require(key not in seen, f"Duplicate or case-colliding ZIP entry: {entry.filename}")
                seen.add(key)
                mode = entry.external_attr >> 16
                require(not stat.S_ISLNK(mode), "Symbolic links are not allowed")
                require(stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR), "Special file is not allowed")
                require(not entry.flag_bits & 1, "Encrypted ZIP archives are not supported")
                require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "Unsupported ZIP compression")
                require(entry.file_size <= MAX_FILE, "ZIP entry exceeds 100 MiB")
                total += entry.file_size
                require(total <= MAX_TOTAL, "Expanded ZIP exceeds 250 MiB")
                require(entry.file_size <= 1024 * 1024 or entry.file_size / max(1, entry.compress_size) <= 300,
                        "Suspicious ZIP expansion ratio")
            free = shutil.disk_usage(destination).free
            require(free > total + 100 * 1024 * 1024, "Insufficient free disk space")
            actual_total = 0
            for entry in entries:
                path = safe_relative(entry.filename)
                if any(x in SKIP for x in path.parts):
                    continue
                target = contained(destination, str(path))
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                require(path.name not in SENSITIVE and path.suffix.lower() not in (".p12", ".p8", ".mobileprovision"),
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
                target.chmod(0o755 if mode & 0o111 else 0o644)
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

def validated_config(config: dict) -> dict:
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
                and float(".".join(str(app["minimumIOS"]).split(".")[:2])) >= 16, "minimumIOS must be 16.0 or later")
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
    config = validated_config(merge_dict(config, override))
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
    if extra:
        # Only app public values, never credentials. Avoid PATH/HOME/loader overrides.
        for k, v in extra.items():
            require(k.startswith("STUDIO_"), "Environment names must start with STUDIO_ (public compile-time values only)")
            env[k] = v
    return env

def run(command: list[str], cwd: pathlib.Path, work: pathlib.Path, capture=False, extra=None):
    print("$ " + " ".join(command[:3]) + (" …" if len(command) > 3 else ""), flush=True)
    result = subprocess.run(command, cwd=cwd, env=clean_env(work, extra), text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None)
    require(result.returncode == 0, f"Command failed ({result.returncode}): {command[0]}" +
            (f"\n{result.stderr[-6000:]}" if capture else " — see build log"))
    return result.stdout if capture else ""

WEB_SWIFT = r'''import SwiftUI
import UIKit
import WebKit
import UniformTypeIdentifiers
@main struct StudioWebApp: App {
    var body: some Scene { WindowGroup { WebScreen() } }
}
struct WebScreen: UIViewRepresentable {
    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeUIView(context: Context) -> WKWebView {
        let c = WKWebViewConfiguration()
        c.websiteDataStore = .default()
        c.setURLSchemeHandler(context.coordinator, forURLScheme: "studio-web")
        let config = Bundle.main.object(forInfoDictionaryKey: "StudioConfiguration") as? [String: Any] ?? [:]
        let encoded = (try? JSONSerialization.data(withJSONObject: config)) ?? Data("{}".utf8)
        c.userContentController.addUserScript(WKUserScript(source: "window.IPA_STUDIO = " + String(decoding: encoded, as: UTF8.self) + ";", injectionTime: .atDocumentStart, forMainFrameOnly: true))
        let web = WKWebView(frame: .zero, configuration: c)
        web.navigationDelegate = context.coordinator
        web.uiDelegate = context.coordinator
        if #available(iOS 16.4, *) { web.isInspectable = false }
        var components = URLComponents()
        components.scheme = "studio-web"; components.host = "local"; components.path = "/__ENTRY__"
        if let url = components.url { web.load(URLRequest(url: url)) }
        return web
    }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKURLSchemeHandler {
        func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
            guard let url = task.request.url, url.host == "local",
                  let root = Bundle.main.url(forResource: "Web", withExtension: nil) else {
                task.didFailWithError(URLError(.badURL)); return
            }
            var relative = String(url.path.dropFirst())
            if relative.isEmpty { relative = "__ENTRY__" }
            let file = root.appendingPathComponent(relative).standardizedFileURL.resolvingSymlinksInPath()
            guard file.path.hasPrefix(root.standardizedFileURL.resolvingSymlinksInPath().path + "/"),
                  let data = try? Data(contentsOf: file) else {
                task.didFailWithError(URLError(.fileDoesNotExist)); return
            }
            let ext = file.pathExtension.lowercased()
            let mime = ["js": "application/javascript", "mjs": "application/javascript", "css": "text/css", "html": "text/html", "json": "application/json", "wasm": "application/wasm"][ext] ?? UTType(filenameExtension: ext)?.preferredMIMEType ?? "application/octet-stream"
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": mime, "Access-Control-Allow-Origin": "*", "Content-Length": String(data.count)])!
            task.didReceive(response); task.didReceive(data); task.didFinish()
        }
        func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}
        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let url = action.request.url else { decisionHandler(.cancel); return }
            // Top-level pages stay in the application bundle. HTTPS API requests are unaffected.
            if url.scheme == "studio-web" && url.host == "local" || url.absoluteString == "about:blank" { decisionHandler(.allow) }
            else { decisionHandler(.cancel) }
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
    generate_spec(wrapper / "project.yml", ["WebApp.swift"], [{"path": "Web", "type": "folder", "buildPhase": "resources"}], config["app"])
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

def patch_ipa_app(app_dir: pathlib.Path, config: dict):
    info_file = app_dir / "Info.plist"
    require(info_file.is_file(), "Compiled app is missing Info.plist")
    with info_file.open("rb") as reader:
        info = plistlib.load(reader)
    info.update(info_overrides(config["app"]))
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

def choose_scheme(data: dict, requested=None):
    body = data.get("workspace", data.get("project", {}))
    schemes = body.get("schemes", [])
    if requested:
        require(requested in schemes, f"Scheme {requested!r} does not exist; available: {', '.join(schemes)}")
        return requested
    if "App" in schemes:
        return "App"
    require(len(schemes) == 1, f"Choose build.scheme in studio.json; available schemes: {', '.join(schemes)}")
    return schemes[0]

def compile_project(root: pathlib.Path, config: dict, info: dict, work: pathlib.Path, output: pathlib.Path, configuration=None):
    require(sys.platform == "darwin", "Native compilation requires a macOS runner with Xcode")
    kind = info["type"]
    build = config.get("build", {})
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
    listing = parse_xcode_json(run(["xcodebuild", *project_args, "-list", "-json"], directory, work, capture=True))
    scheme = choose_scheme(listing, build.get("scheme"))
    configuration = configuration or build.get("configuration", "Release")
    require(configuration in ("Debug", "Release"), "Only Debug and Release are supported")
    app = config["app"]
    catalog = prepare_icon_catalog(root, config, work)
    if catalog:
        inject_icon_catalog(project_args, scheme, configuration, catalog, directory, work)
    derived = work / "DerivedData"
    arguments = ["xcodebuild", *project_args, "-scheme", scheme, "-configuration", configuration,
                 "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-derivedDataPath", str(derived),
                 "-clonedSourcePackagesDirPath", str(work / "SourcePackages"), "CODE_SIGNING_ALLOWED=NO",
                 "CODE_SIGNING_REQUIRED=NO", "CODE_SIGN_IDENTITY=", "COMPILER_INDEX_STORE_ENABLE=NO"]
    for key, setting in (("bundleID", "PRODUCT_BUNDLE_IDENTIFIER"), ("minimumIOS", "IPHONEOS_DEPLOYMENT_TARGET"),
                         ("version", "MARKETING_VERSION"), ("buildNumber", "CURRENT_PROJECT_VERSION")):
        if key in app and app[key] != "":
            arguments.append(f"{setting}={app[key]}")
    if "devices" in app:
        arguments.append("TARGETED_DEVICE_FAMILY=" + {"iphone":"1", "ipad":"2", "universal":"1,2"}[app["devices"]])
    run([*arguments, "build"], directory, work, extra=config.get("environment"))
    products = list((derived / "Build/Products" / f"{configuration}-iphoneos").glob("*.app"))
    require(len(products) == 1, f"Expected one device .app, found {len(products)}")
    output.mkdir(parents=True, exist_ok=True)
    payload = work / "package" / "Payload"
    payload.mkdir(parents=True)
    app_dir = payload / products[0].name
    shutil.copytree(products[0], app_dir, symlinks=True)
    final_info = patch_ipa_app(app_dir, config)
    # zip preserves executable permissions and framework symlinks unlike a default ZipFile write.
    ipa = output / "App.ipa"
    run(["/usr/bin/zip", "-qry", str(ipa), "Payload"], payload.parent, work)
    manifest = {"builderVersion": VERSION, "filename": "App.ipa", "sha256": sha256(ipa), "size": ipa.stat().st_size,
                "bundleID": final_info.get("CFBundleIdentifier", ""), "displayName": final_info.get("CFBundleDisplayName", final_info.get("CFBundleName", "App")),
                "version": final_info.get("CFBundleShortVersionString", ""), "buildNumber": final_info.get("CFBundleVersion", ""),
                "minimumIOS": final_info.get("MinimumOSVersion", ""), "scheme": scheme, "configuration": configuration, "signing": "unsigned"}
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
    parser.add_argument("command", choices=("inspect", "build"))
    parser.add_argument("archive", type=pathlib.Path)
    parser.add_argument("--work", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument("--configuration", choices=("Debug", "Release"))
    args = parser.parse_args(argv)
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    try:
        root, config, info = prepare(args.archive.resolve(), args.work)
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
