"""Bosun as an app: an icon that opens the dashboard in its own window, starting the dashboard first if it isn't
running. No bundled browser: the window is the Chrome, Edge, Brave or Chromium already installed (`--app` drops the
tabs and address bar), else a tab in the default browser. The icon runs this checkout, so it updates with it."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import webbrowser
from pathlib import Path

from . import auth, machine, proc, selfupdate
from .config import PROJECT_ROOT

log = logging.getLogger(__name__)

STATIC = Path(__file__).with_name("static")
START_WAIT_S = 60.0  # a cold `uv run` plus a dashboard waiting for its port

# most likely to be the browser you use first; Edge comes with Windows
WINDOWS_BROWSERS = (r"{ProgramFiles}\Google\Chrome\Application\chrome.exe",
                    r"{ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
                    r"{LOCALAPPDATA}\Google\Chrome\Application\chrome.exe",
                    r"{ProgramFiles}\BraveSoftware\Brave-Browser\Application\brave.exe",
                    r"{LOCALAPPDATA}\BraveSoftware\Brave-Browser\Application\brave.exe",
                    r"{ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                    r"{ProgramFiles}\Microsoft\Edge\Application\msedge.exe")
MAC_BROWSERS = ("Google Chrome.app/Contents/MacOS/Google Chrome", "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "Brave Browser.app/Contents/MacOS/Brave Browser", "Chromium.app/Contents/MacOS/Chromium")
LINUX_BROWSERS = ("google-chrome", "google-chrome-stable", "microsoft-edge", "microsoft-edge-stable", "brave-browser",
                  "chromium", "chromium-browser")


def dashboard_up(url: str, timeout: float = 2.0) -> bool:
    """Bosun answering on its port (not just anything listening there)."""
    try:
        with urllib.request.urlopen(f"{url.rstrip('/')}/health", timeout=timeout) as r:
            return b'"bosun"' in r.read(200)
    except OSError:
        return False


def start_dashboard() -> str:
    """Ask whatever keeps the dashboard running to start it now, else start it ourselves. Says which."""
    if machine.IS_LINUX and proc.run(["systemctl", "--user", "start", "bosun-serve.service"], timeout=30).ok:
        return "systemd"
    if machine.IS_MAC:
        plist = Path.home() / "Library" / "LaunchAgents" / "com.bosun.serve.plist"
        domain = f"gui/{os.getuid()}"
        if plist.exists() and (proc.run(["launchctl", "kickstart", f"{domain}/com.bosun.serve"], timeout=30).ok
                               or proc.run(["launchctl", "bootstrap", domain, str(plist)], timeout=30).ok):
            return "launchd"
    selfupdate.spawn_dashboard()
    return "spawned"


def find_browser(env: dict[str, str] | None = None, exists=os.path.exists, which=shutil.which) -> str | None:
    """A Chromium-family browser that can open a page as an app window."""
    env = dict(os.environ if env is None else env)
    if machine.IS_WINDOWS:
        for pattern in WINDOWS_BROWSERS:
            key = pattern[1:pattern.index("}")]
            if env.get(key) and exists(path := pattern.replace("{" + key + "}", env[key])):
                return path
        return None
    if machine.IS_MAC:
        roots = ("/Applications", str(Path.home() / "Applications"))
        return next((p for name in MAC_BROWSERS for root in roots if exists(p := f"{root}/{name}")), None)
    return next((p for name in LINUX_BROWSERS if (p := which(name))), None)


def open_window(url: str) -> str:
    """The dashboard in its own window; says how it was opened."""
    browser = find_browser()
    if browser:
        from .config import load_settings

        profile = machine.private_dir(load_settings().data_dir / "browser-profile")
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS if machine.IS_WINDOWS else 0
        subprocess.Popen([browser, f"--user-data-dir={profile}", f"--app={url}"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=flags, start_new_session=not machine.IS_WINDOWS)
        return browser
    if machine.IS_MAC:  # webbrowser can pick Safari's AppleScript path, which asks for automation permission
        proc.run(["open", url], timeout=30)
    else:
        webbrowser.open(url)
    return "default browser"


def open_dashboard(url: str, wait: float = START_WAIT_S, data_dir: Path | None = None, print_url: bool = False) -> bool:
    """`data_dir`: where this user's dashboard key is, to sign the browser in (see auth.py).
    `print_url`: don't open anything; print the sign-in address (Bosun's own window on macOS asks for it this way)."""
    if not dashboard_up(url):
        how = start_dashboard()
        log.info("dashboard wasn't running: started it (%s)", how)
        deadline = time.monotonic() + wait
        while not dashboard_up(url):
            if time.monotonic() > deadline:
                return False
            time.sleep(0.5)
    target = auth.login_url(url, data_dir) if data_dir else url
    if print_url:
        print(target, flush=True)
        if data_dir:
            # Detach any stale-binary rebuild so stdout closes immediately and Bosun.app opens without a 5-10s freeze
            refresh_mac_app_background(data_dir)
        return True
    if machine.IS_MAC and native_app_installed():  # Bosun's own window signs itself in
        proc.run(["open", str(MAC_APP)], timeout=30)
        log.info("opened the dashboard in Bosun's own window")
        return True
    log.info("opened the dashboard with %s", open_window(target))
    return True


# --- the icon -------------------------------------------------------------------------------------------------

def _desktop_quote(arg: str) -> str:
    """One word of a .desktop Exec line: quoted, with the spec's escapes, and % doubled (field codes)."""
    inner = arg.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$")
    return '"' + inner.replace("\\", "\\\\").replace("%", "%%") + '"'


def desktop_entry(uv: str, root: str) -> str:
    exec_line = " ".join(_desktop_quote(a) for a in (uv, "run", "--project", root, "bosun", "open"))
    icon = Path(root) / "src" / "bosun" / "static" / "icon-512.png"
    return ("[Desktop Entry]\nType=Application\nName=Bosun\n"
            "Comment=What's outdated or vulnerable on this computer and in your projects\n"
            f"Exec={exec_line}\nIcon={icon}\nTerminal=false\nCategories=System;Monitor;\n"
            "Keywords=updates;security;vulnerabilities;\n")


def mac_script(uv: str, root: str, log_file: Path, *extra: str) -> str:
    argv = " ".join(shlex.quote(a) for a in (uv, "run", "--project", root, "bosun", "open", *extra))
    return f"#!/bin/sh\nexec {argv} 2>>{shlex.quote(str(log_file))}\n" if extra else \
        f"#!/bin/sh\nexec {argv} >>{shlex.quote(str(log_file))} 2>&1\n"


MAC_APP = Path.home() / "Applications" / "Bosun.app"
MAC_SOURCE = Path(__file__).with_name("mac") / "BosunWindow.swift"
MAC_INFO = {"CFBundleName": "Bosun", "CFBundleDisplayName": "Bosun", "CFBundleIdentifier": "com.bosun.launcher",
            "CFBundleExecutable": "bosun", "CFBundleIconFile": "bosun", "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "1.0", "LSUIElement": True}  # the script needs no Dock icon of its own
# Bosun's own window: a real app with a Dock icon. It only ever loads the dashboard on this machine.
MAC_INFO_NATIVE = {**{k: v for k, v in MAC_INFO.items() if k != "LSUIElement"}, "NSHighResolutionCapable": True,
                   "LSMinimumSystemVersion": "12.0", "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True}}


def swiftc() -> str | None:
    """The Swift compiler, if the Xcode command line tools are installed (asking `swiftc` directly on a Mac
    without them pops up an install dialog, so ask xcode-select first)."""
    if not proc.run(["xcode-select", "-p"], timeout=15).ok:
        return None
    found = proc.run(["xcrun", "--find", "swiftc"], timeout=30)
    path = found.stdout.strip()
    return path if found.ok and path and Path(path).exists() else None


def source_hash() -> str:
    return hashlib.sha256(MAC_SOURCE.read_bytes()).hexdigest()


def native_app_installed(app: Path | None = None) -> bool:
    return ((app or MAC_APP) / "Contents" / "Resources" / "source.sha256").is_file()


_IDENTITY_RE = re.compile(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"([^"]+)"')


def signing_identity() -> tuple[str, bool]:
    """Choose a persistent code-signing identity for Bosun.app so macOS keeps notification and TCC
    permissions stable across rebuilds (Apple TN3127). Returns (identity, is_persistent)."""
    explicit = os.environ.get("BOSUN_CODESIGN_IDENTITY", "").strip()
    if explicit:
        return (explicit, explicit != "-")
    r = proc.run(["security", "find-identity", "-v", "-p", "codesigning"], timeout=10)
    if r.ok and r.stdout:
        found: list[tuple[str, str]] = []
        for line in r.stdout.splitlines():
            m = _IDENTITY_RE.match(line)
            if m:
                found.append((m.group(1), m.group(2)))
        for matcher in (
            lambda name: "bosun" in name.lower(),
            lambda name: "apple development" in name.lower(),
            lambda name: "developer id application" in name.lower(),
        ):
            for sha, name in found:
                if matcher(name):
                    return (sha, True)
    return ("-", False)


def sign_mac_app(app: Path) -> tuple[bool, bool]:
    """Sign Bosun.app with a persistent identity when available, else ad-hoc. Returns (ok, is_persistent)."""
    identity, persistent = signing_identity()
    r = proc.run(["codesign", "--force", "--deep", "--sign", identity, str(app)], timeout=60)
    if not r.ok:
        log.warning("codesign for %s failed: %s", app, (r.stderr or r.stdout).strip()[:200])
        return False, persistent
    if not persistent:
        log.info("Bosun.app signed ad-hoc; create a local 'Bosun' Code Signing certificate in Keychain Access "
                 "or set BOSUN_CODESIGN_IDENTITY to keep macOS notification permissions stable across updates")
    return True, persistent


def build_native(app: Path, compiler: str, *, write_hash: bool = True) -> str:
    """Compile Bosun's window into the bundle. "" on success, else what the compiler said.
    Callers that sign the bundle afterward pass `write_hash=False` and call `_mark_source_hash(app)` only after
    `sign_mac_app(app)` succeeds so a failed codesign never suppresses retry."""
    binary = app / "Contents" / "MacOS" / "bosun"
    tmp = binary.with_name("bosun.build")
    # through xcrun, which tells the compiler where the macOS SDK is; the bare compiler can't find its standard library
    r = proc.run(["xcrun", compiler, "-swift-version", "5", "-O", "-o", str(tmp), str(MAC_SOURCE), "-framework", "Cocoa",
                  "-framework", "WebKit", "-framework", "UserNotifications"], timeout=300)
    if not r.ok:
        tmp.unlink(missing_ok=True)
        return (r.stderr or r.stdout).strip()[-400:] or f"swiftc exit {r.returncode}"
    os.replace(tmp, binary)  # a running window keeps the old file; the next launch gets this one
    if write_hash:
        (app / "Contents" / "Resources" / "source.sha256").write_text(source_hash(), encoding="utf-8")
    return ""


def needs_mac_app_refresh(app: Path | None = None) -> bool:
    """True only when a native Bosun.app exists and BosunWindow.swift changed since it was last compiled."""
    app = app or MAC_APP
    marker = app / "Contents" / "Resources" / "source.sha256"
    if not machine.IS_MAC or not marker.is_file():
        return False
    try:
        return marker.read_text(encoding="utf-8").strip() != source_hash()
    except OSError:
        return False


def _sign_and_stamp(app: Path) -> tuple[bool, bool]:
    """Write `source.sha256` BEFORE signing so `codesign` seals it as a valid bundle resource, and restore/remove
    the marker if `codesign` fails so future refreshes retry."""
    marker = app / "Contents" / "Resources" / "source.sha256"
    prev: str | None = None
    if marker.is_file():
        try:
            prev = marker.read_text(encoding="utf-8")
        except OSError:
            prev = None
    marker.write_text(source_hash(), encoding="utf-8")
    ok, persistent = sign_mac_app(app)
    if not ok:
        if prev is not None:
            marker.write_text(prev, encoding="utf-8")
        else:
            marker.unlink(missing_ok=True)
    return ok, persistent


def refresh_mac_app(data_dir: Path, app: Path | None = None) -> None:
    """After Bosun updates itself, the window app may be built from older source: rebuild and re-sign it. Never raises."""
    try:
        app = app or MAC_APP
        if not needs_mac_app_refresh(app):
            return
        compiler = swiftc()
        problem = build_native(app, compiler, write_hash=False) if compiler else "the Xcode command line tools are gone"
        if not problem:
            signed_ok, _ = _sign_and_stamp(app)
            if not signed_ok:
                problem = "codesign failed"
        log.info("Bosun's window app rebuilt for the new version" if not problem else f"window app not rebuilt: {problem}")
    except Exception:
        log.exception("refreshing Bosun's window app failed")


def refresh_mac_app_background(data_dir: Path, app: Path | None = None) -> bool:
    """Kick off a detached rebuild when BosunWindow.swift changed so `bosun open --print-url` never blocks."""
    app = app or MAC_APP
    if not needs_mac_app_refresh(app):
        return False
    try:
        subprocess.Popen(
            [sys.executable, "-c",
             "import sys; from pathlib import Path; from bosun.launcher import refresh_mac_app; "
             "refresh_mac_app(Path(sys.argv[1]), Path(sys.argv[2]))",
             str(data_dir), str(app)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except OSError:
        log.exception("could not start background rebuild for Bosun.app")
        return False


def _install_linux(uv: str) -> list[str]:
    apps = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "applications"
    apps.mkdir(parents=True, exist_ok=True)
    path = apps / "bosun.desktop"
    path.write_text(desktop_entry(uv, str(PROJECT_ROOT)), encoding="utf-8")
    return [f"App icon: {path} (search for Bosun in your apps; right-click it in the dock to pin it)"]


def _mac_icon(dest: Path) -> bool:
    """bosun.icns from the 512px logo, with the tools every Mac has."""
    with tempfile.TemporaryDirectory() as tmp:
        iconset = Path(tmp) / "bosun.iconset"
        iconset.mkdir()
        for size in (16, 32, 128, 256, 512):
            for scale in (1, 2):
                px = size * scale
                if px > 512:
                    continue
                name = f"icon_{size}x{size}{'@2x' if scale == 2 else ''}.png"
                if not proc.run(["sips", "-z", str(px), str(px), str(STATIC / "icon-512.png"), "--out",
                                 str(iconset / name)], timeout=30).ok:
                    return False
        return proc.run(["iconutil", "-c", "icns", str(iconset), "-o", str(dest)], timeout=30).ok


def _install_mac(uv: str, data_dir: Path) -> list[str]:
    import plistlib

    app = MAC_APP
    contents = app / "Contents"
    (contents / "MacOS").mkdir(parents=True, exist_ok=True)
    (contents / "Resources").mkdir(exist_ok=True)
    log_file = data_dir / "launcher.log"
    # Bosun's own window, when it can be built here; otherwise the script that opens a browser window
    helper = contents / "Resources" / "login-url"
    helper.write_text(mac_script(uv, str(PROJECT_ROOT), log_file, "--print-url"), encoding="utf-8")
    helper.chmod(0o755)
    compiler = swiftc()
    problem = build_native(app, compiler, write_hash=False) if compiler else "the Xcode command line tools aren't installed"
    native = not problem
    if not native:
        (contents / "Resources" / "source.sha256").unlink(missing_ok=True)
        script = contents / "MacOS" / "bosun"
        script.write_text(mac_script(uv, str(PROJECT_ROOT), log_file), encoding="utf-8")
        script.chmod(0o755)
    with open(contents / "Info.plist", "wb") as fh:
        plistlib.dump(MAC_INFO_NATIVE if native else MAC_INFO, fh)
    icon = _mac_icon(contents / "Resources" / "bosun.icns")
    signed_ok, signed_persistent = (True, False)
    if native:
        signed_ok, signed_persistent = _sign_and_stamp(app)
    app.touch()  # Finder caches icons by the bundle's date
    lsregister = ("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/"
                  "lsregister")
    proc.run([lsregister, "-f", str(app)], timeout=60)  # Spotlight and Launchpad see it now, not later
    sig_note = "" if not native or signed_persistent else " (ad-hoc signed; add a local 'Bosun' code-signing cert to keep macOS notification permissions across updates)"
    how = (f"its own window, menu bar companion, and Dock icon{sig_note}" if native else
           f"opens in a browser window; no Dock icon of its own because {problem.splitlines()[-1][:160]}")
    return [f"App: {app}{'' if icon else ' (without its icon: sips/iconutil failed)'}: {how} "
            "(Spotlight or Launchpad: Bosun; drag it to the Dock to keep it there)"]


WIN_SHORTCUT = ("$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:BOSUN_LNK); "
                "$s.TargetPath = 'conhost.exe'; $s.Arguments = $env:BOSUN_ARGS; $s.WorkingDirectory = $env:BOSUN_ROOT; "
                "$s.WindowStyle = 7; $s.Description = $env:BOSUN_DESC; $s.IconLocation = $env:BOSUN_ICON; $s.Save()")


def windows_command(uv_exe: str, command: str, env: dict[str, str] | None = None) -> str:
    """What conhost runs, with no console window: `bosun <command>`. With an `env` (the update channel, the wait
    for a release), cmd sets it first, because a shortcut and a scheduled task cannot carry an environment of
    their own. The values are words and numbers the caller has already checked (cli.service_env), so they are
    safe inside the cmd line."""
    run = f'"{uv_exe}" run --project "{PROJECT_ROOT}" bosun {command}'
    if not env:
        return f"--headless {run}"
    sets = "".join(f"set {k}={v}&& " for k, v in env.items())
    return f'--headless cmd.exe /d /c "{sets}{run}"'


def windows_shortcut(lnk: Path, uv_exe: str, command: str, description: str,
                     env: dict[str, str] | None = None) -> proc.Result:
    """A shortcut running `bosun <command>` with no console window, with Bosun's icon (not conhost's)."""
    script_env = {"BOSUN_LNK": str(lnk), "BOSUN_ARGS": windows_command(uv_exe, command, env),
                  "BOSUN_ROOT": str(PROJECT_ROOT), "BOSUN_DESC": description,
                  "BOSUN_ICON": f"{STATIC / 'favicon.ico'},0"}
    # passed via env so paths with quotes/spaces can't break the script
    return proc.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WIN_SHORTCUT], timeout=60,
                    env=script_env)


def start_menu() -> Path:
    return Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs"


STARTUP_NAME = "Bosun in the background.lnk"  # not "Bosun": Start search would offer it next to the app


def _install_windows(uv_exe: str) -> list[str]:
    old = start_menu() / "Startup" / "Bosun.lnk"
    if old.exists():
        old.replace(old.with_name(STARTUP_NAME))
    lnk = start_menu() / "Bosun.lnk"
    r = windows_shortcut(lnk, uv_exe, "open", "Open the Bosun dashboard")
    return [f"Start menu: {'ok' if r.ok else 'FAILED ' + r.stderr.strip()[:200]} {lnk} "
            "(type Bosun in Start; right-click it to pin it to Start or the taskbar)"]


def stable_uv() -> str | None:
    """The uv an icon should keep using. Under `uv run`, $UV is uv's resolved path (e.g. inside pipx's venv), so look
    for the usual install first; on Windows other apps put their own uv on PATH ahead of it."""
    standard = Path.home() / ".local" / "bin" / ("uv.exe" if machine.IS_WINDOWS else "uv")
    if standard.exists():
        return str(standard)
    return shutil.which("uv") or selfupdate.uv_bin()


def install(data_dir: Path) -> tuple[bool, list[str]]:
    """Put a Bosun icon where this OS keeps apps."""
    uv = stable_uv()
    if not uv:
        return False, ["uv not found: no app icon made"]
    if machine.IS_WINDOWS:
        lines = _install_windows(uv)
    elif machine.IS_MAC:
        lines = _install_mac(uv, data_dir)
    else:
        lines = _install_linux(uv)
    return not any("FAILED" in line for line in lines), lines
