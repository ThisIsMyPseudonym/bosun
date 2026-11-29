"""Finish an update a self-updating app has already downloaded, by quitting and reopening it.

Browsers stage updates while they run and apply them on the next launch, which for most people
means "never, until a reboot". Bosun spots a staged update and offers a one-click relaunch.
Graceful only: it asks the app to quit (WM_CLOSE on Windows, SIGTERM on macOS) and never force-kills;
if the app won't close, it says so. When given a macOS `bundle_path`, only PIDs whose executable
lives under that exact bundle are inspected and signalled (never by process name).
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType

from . import machine, proc

CLOSE_WAIT_S = 30.0  # how long to wait for the app to quit by itself
SWAP_WAIT_S = 30.0  # Windows: how long the updater may take to swap in the new exe after exit

RunFn = Callable[..., proc.Result]
KillFn = Callable[[int, int], None]
PidsFn = Callable[[Path], tuple[int, ...] | None]
LaunchFn = Callable[["App"], None]
VerifyFn = Callable[[Path], str]


@dataclass(frozen=True)
class App:
    id: str
    name: str
    item_keys: tuple[str, ...]  # snapshot items this app shows up as
    win_dirs: tuple[str, ...]  # candidate Application folders (environment variables expanded at runtime)
    win_exe: str
    win_staged_exe: str  # present while a downloaded update waits for a restart
    mac_bundle: str
    mac_process: str
    mac_framework: str  # running helpers live under <framework>/Versions/<version>/
    args: tuple[str, ...] = ("--restore-last-session",)
    bundle_scoped: bool = False


APPS: Mapping[str, App] = MappingProxyType({
    "chrome": App(
        id="chrome", name="Google Chrome",
        item_keys=("winget:Google.Chrome", "winget:Google.Chrome.EXE", "mac-app:com.google.Chrome", "brew-cask:google-chrome"),
        win_dirs=(r"%ProgramFiles%\Google\Chrome\Application", r"%ProgramFiles(x86)%\Google\Chrome\Application",
                  r"%LOCALAPPDATA%\Google\Chrome\Application"),
        win_exe="chrome.exe", win_staged_exe="new_chrome.exe",
        mac_bundle="/Applications/Google Chrome.app", mac_process="Google Chrome",
        mac_framework="Google Chrome Framework.framework"),
    "brave": App(
        id="brave", name="Brave Browser",
        item_keys=("winget:Brave.Brave", "mac-app:com.brave.Browser", "brew-cask:brave-browser"),
        win_dirs=(r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application",
                  r"%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application",
                  r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application"),
        win_exe="brave.exe", win_staged_exe="new_brave.exe",
        mac_bundle="/Applications/Brave Browser.app", mac_process="Brave Browser",
        mac_framework="Brave Browser Framework.framework"),
})

_VERSION_DIR = re.compile(r"^\d+(\.\d+){1,3}$")


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _bundle_prefixes(bundle: str) -> tuple[str, ...]:
    raw = bundle.rstrip("/")
    if not raw:
        return ()
    resolved = str(Path(raw).resolve()).rstrip("/")
    return (f"{raw}/", f"{resolved}/") if resolved != raw else (f"{raw}/",)


# ---------- is an update staged? ----------
def win_staged(app: App, app_dir: Path) -> str | None:
    """The staged version if <app_dir>/new_chrome.exe exists (the newest version folder), else None."""
    if not (app_dir / app.win_staged_exe).exists():
        return None
    versions = [p.name for p in app_dir.iterdir() if p.is_dir() and _VERSION_DIR.match(p.name)]
    return max(versions, key=_vkey) if versions else "a new version"


def mac_staged(app: App, bundle_version: str | None, ps_text: str) -> str | None:
    """The on-disk version if this exact `app.mac_bundle` is running an older framework version."""
    prefixes = _bundle_prefixes(app.mac_bundle)
    pat = re.compile(rf"{re.escape(app.mac_framework)}/Versions/([\d.]+)/")
    running: set[str] = set()
    for line in ps_text.splitlines():
        stripped = line.lstrip()
        if prefixes and not any(stripped.startswith(pfx) for pfx in prefixes):
            continue
        running.update(pat.findall(stripped))
    if not bundle_version or not running or bundle_version in running:
        return None
    return bundle_version


def _win_dir(app: App) -> Path | None:
    for d in app.win_dirs:
        p = Path(os.path.expandvars(d))
        if (p / app.win_exe).exists():
            return p
    return None


def _mac_bundle_version(app: App) -> str | None:
    from .collectors.mac import plist_text, read_plist  # late: the Mac collector is not needed to relaunch
    return plist_text(read_plist(Path(app.mac_bundle) / "Contents" / "Info.plist") or {},
                      "CFBundleShortVersionString") or None


def staged(app: App, ps_text: str | None = None, *, run: RunFn | None = None) -> str | None:
    run_fn = run or proc.run
    if machine.IS_WINDOWS:
        d = _win_dir(app)
        return win_staged(app, d) if d else None
    if machine.IS_MAC:
        if ps_text is None:
            ps_text = run_fn(["ps", "-axo", "command="], timeout=15).stdout
        return mac_staged(app, _mac_bundle_version(app), ps_text)
    return None


_last_pending: list[dict] = []


def pending(*, run: RunFn | None = None) -> list[dict]:
    """Apps with a downloaded update waiting for a restart (cheap enough to check on every page poll). On a Mac
    that is one process listing for all apps; when the listing fails (it has timed out on a busy machine) the
    last answer stands, so a waiting relaunch does not blink off the page."""
    global _last_pending
    run_fn = run or proc.run
    ps_text = None
    if machine.IS_MAC:
        if not any(Path(app.mac_bundle).exists() for app in APPS.values()):
            return []
        listing = run_fn(["ps", "-axo", "command="], timeout=15)
        if listing.returncode != 0:
            return list(_last_pending)
        ps_text = listing.stdout
    out = []
    for app in APPS.values():
        version = staged(app, ps_text, run=run_fn)
        if version:
            out.append({"app": app.id, "name": app.name, "version": version, "keys": list(app.item_keys)})
    _last_pending = out
    return list(out)


# ---------- relaunch ----------
def _bundle_pids(bundle_path: Path, run: RunFn) -> tuple[int, ...] | None:
    from .computer_use import guard  # late: keep relaunch lightweight on non-Mac platforms
    return guard.bundle_pids(bundle_path, run=run)


def _bundle_running(bundle_path: Path, *, run: RunFn, pids_fn: PidsFn | None = None) -> bool:
    pids = pids_fn(bundle_path) if pids_fn is not None else _bundle_pids(bundle_path, run)
    return True if pids is None else bool(pids)


def _bundle_quit(
    bundle_path: Path, *, run: RunFn, pids_fn: PidsFn | None = None, kill_fn: KillFn | None = None,
) -> bool:
    pids = pids_fn(bundle_path) if pids_fn is not None else _bundle_pids(bundle_path, run)
    if pids is None:
        return False
    sender = kill_fn or os.kill
    all_sent = True
    for pid in pids:
        try:
            sender(pid, signal.SIGTERM)
        except ProcessLookupError:
            continue
        except OSError:
            all_sent = False
    return all_sent


def _running(app: App) -> bool:
    if machine.IS_WINDOWS:
        return app.win_exe.removesuffix(".exe").lower() in machine.parse_tasklist(
            proc.run(["tasklist", "/FO", "CSV", "/NH", "/FI", f"IMAGENAME eq {app.win_exe}"], timeout=30).stdout)
    if machine.IS_MAC or app.bundle_scoped:
        return _bundle_running(Path(app.mac_bundle), run=proc.run)
    return proc.run(["pgrep", "-x", app.mac_process], timeout=15).ok


def _staged_exe_present(app: App) -> bool:
    d = _win_dir(app) if machine.IS_WINDOWS else None
    return bool(d and (d / app.win_staged_exe).exists())


def _ask_to_quit(app: App) -> None:
    if machine.IS_WINDOWS:
        proc.run(["taskkill", "/IM", app.win_exe], timeout=30)  # no /F: closes windows, Chrome saves its session
    elif machine.IS_MAC or app.bundle_scoped:
        _bundle_quit(Path(app.mac_bundle), run=proc.run)
    else:
        proc.run(["pkill", "-TERM", "-x", app.mac_process], timeout=15)


def _launch(app: App) -> None:
    if machine.IS_MAC:
        proc.run(["open", "-a", app.mac_bundle, "--args", *app.args], timeout=30)
        return
    d = _win_dir(app)
    if d is None:
        raise RuntimeError(f"{app.name} is no longer installed where Bosun found it")
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 1  # SW_SHOWNORMAL: the dashboard itself runs minimized; the browser shouldn't
    subprocess.Popen([str(d / app.win_exe), *app.args], startupinfo=si, close_fds=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)


def _wait(
    cond: Callable[[], bool],
    seconds: float,
    *,
    pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> bool:
    end = clock() + seconds
    while clock() < end:
        if cond():
            return True
        pause(min(0.5, max(0.05, seconds / 4)))
    return cond()


def relaunch(
    app_id: str,
    *,
    bundle_path: Path | None = None,
    run: RunFn | None = None,
    pids_fn: PidsFn | None = None,
    kill_fn: KillFn | None = None,
    launch_fn: LaunchFn | None = None,
    verify_fn: VerifyFn | None = None,
    pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[bool, str]:
    """-> (ok, message for the user). Raises KeyError for an unknown app."""
    app = APPS[app_id]
    scoped = False
    if machine.IS_MAC:
        if bundle_path is None:
            return False, f"Refusing to relaunch {app.name}: app bundle path is unknown."
        app = replace(app, mac_bundle=str(bundle_path), bundle_scoped=True)
        scoped = True
    use_injected = scoped and (run is not None or pids_fn is not None or kill_fn is not None)
    run_fn = run or proc.run
    target_path = Path(app.mac_bundle)
    is_running_cb: Callable[[], bool] = (
        (lambda: _bundle_running(target_path, run=run_fn, pids_fn=pids_fn))
        if use_injected else (lambda: _running(app))
    )
    quit_cb: Callable[[], object] = (
        (lambda: _bundle_quit(target_path, run=run_fn, pids_fn=pids_fn, kill_fn=kill_fn))
        if use_injected else (lambda: _ask_to_quit(app))
    )
    if is_running_cb():
        quit_cb()
        if not _wait(lambda: not is_running_cb(), CLOSE_WAIT_S, pause=pause, clock=clock):
            return False, (f"{app.name} didn't close (a download, a dialog, or an unsaved form may be holding it open). "
                           f"Close it yourself and reopen it; the update finishes then.")
    if machine.IS_WINDOWS:
        _wait(lambda: not _staged_exe_present(app), SWAP_WAIT_S, pause=pause, clock=clock)
    if verify_fn is not None:
        verify_err = verify_fn(target_path)
        if verify_err:
            return False, verify_err
    (launch_fn or _launch)(app)
    return True, f"{app.name} reopened."
