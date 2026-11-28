"""Before/after safety checks and automatic rollback for in-app updates.

Mirrors `caskguard.py` using the before-signer pattern:
- `before()` validates the bundle under Applications, records version, Developer ID Team ID,
  and Gatekeeper assessment, and keeps an APFS clone via `appguard.keep()`.
- `after()` verifies the updated bundle is newer, signed by the same developer, passes
  Gatekeeper (with one 8-second retry when the old copy passed), and launches cleanly.
- On failure, missing bundle, signer mismatch, Gatekeeper failure, or crash on start,
  gracefully quits the app via the helper's bundle-path `quit` verb, puts the kept copy back
  through `appguard.restore(..., team=before.team, deep=before.deep_passed)`, records the
  rollback in `goback.remember()`, and reports why (falling back to `appguard.set_aside()`
  if restore fails, or pointing the user to Go back if the app won't quit).
"""

from __future__ import annotations

import logging
import os
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .. import appguard, goback, proc
from ..collectors.mac import App, app_is_newer, read_app
from ..store import Store

log = logging.getLogger(__name__)

GATEKEEPER_RETRY_S = 8
DEFAULT_QUIT_WAIT_S = 15.0
DEFAULT_LAUNCH_WAIT_S = 20.0
POLL_INTERVAL_S = 0.5

RunFn = Callable[..., proc.Result]
ReadFn = Callable[[Path], App | None]
QuitFn = Callable[[], Any]
IsRunningFn = Callable[[], bool]
LaunchFn = Callable[[Path], None]


@dataclass(frozen=True)
class BeforeSnapshot:
    """Verified pre-update identity, signature, Gatekeeper status, and kept copy of a Mac app bundle."""

    bundle_path: Path
    bundle_id: str
    app_name: str
    version: str
    build: str
    team: str
    authority: str
    deep_passed: bool
    kept_copy: Path | None
    note: str = ""


@dataclass(frozen=True)
class AfterResult:
    """Final verdict produced by Bosun's own post-update check (never the agent's word)."""

    ok: bool
    status: Literal["ok", "not_offered", "restored", "failed"]
    version_after: str
    restored: bool
    reason: str


def kept_root_for(data_dir: Path) -> Path:
    return data_dir / "kept-apps"


def _default_is_running(bundle_path: Path, run: RunFn) -> bool:
    ps = run([goback.PS, "-axo", "comm="], timeout=15)
    return bool(ps.ok and appguard.running(bundle_path, ps.stdout))


def _default_launch(bundle_path: Path) -> None:
    subprocess.Popen(
        ["/usr/bin/open", "-g", str(bundle_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _wait_for(
    cond: Callable[[], bool],
    *,
    timeout_s: float,
    pause: Callable[[float], None],
    clock: Callable[[], float],
) -> bool:
    if cond():
        return True
    if timeout_s <= 0:
        return False
    end = clock() + timeout_s
    while clock() < end:
        pause(min(POLL_INTERVAL_S, max(0.05, end - clock())))
        if cond():
            return True
    return cond()


def before(
    bundle_path: Path | str,
    *,
    kept_root: Path,
    app_name: str = "",
    run: RunFn = proc.run,
    read: ReadFn = read_app,
    home: Path | None = None,
) -> tuple[BeforeSnapshot | None, str]:
    """Verify bundle path, read version/signer/Gatekeeper, and keep an APFS copy before clicking."""
    raw = Path(str(bundle_path or ""))
    if raw.is_absolute() and raw.suffix == ".app" and raw.parent in appguard.roots(home):
        appguard.recover(raw)
    path = appguard.bundle(str(bundle_path or ""), home=home)
    if path is None:
        return None, "Not run: target app is not a real bundle inside Applications."
    try:
        if hasattr(os, "getuid") and os.stat(path).st_uid != os.getuid():
            return None, f"Not run: {app_name or path.stem} belongs to another user and cannot be replaced without admin rights."
    except OSError as exc:
        return None, f"Not run: could not inspect {path.name}: {exc}"
    was = read(path)
    if was is None or not was.bundle_id:
        return None, f"Not run: could not read Info.plist for {app_name or path.stem}."
    name = app_name or was.name or path.stem
    who, known = appguard.described(path, run)
    if not known:
        return None, (
            f"Not run: Bosun could not read who signed {name}, so it could not check the update against it. "
            "Nothing was changed."
        )
    note = ""
    if who is None:
        note = f"Updating without developer check: {name} had no developer signature to compare with."
    elif not appguard.signed_by(path, who.team, run):
        who = None
        note = (
            f"Updating without developer check: the signature of {name} could not be tied to a developer "
            "(an App Store app, or a damaged signature)."
        )
    deep_passed = who is not None and appguard.assess(path, run) == ""
    copy: Path | None = None
    try:
        appguard.prune(kept_root)
        copy = appguard.keep(path, kept_root, was.bundle_id, was.version, run)
    except (appguard.GuardError, OSError) as exc:
        log.warning("could not keep a copy of %s %s before in-app update: %s", name, was.version, exc)
    return (
        BeforeSnapshot(
            bundle_path=path,
            bundle_id=was.bundle_id,
            app_name=name,
            version=was.version,
            build=was.build,
            team=who.team if who else "",
            authority=who.authority if who else "",
            deep_passed=deep_passed,
            kept_copy=copy,
            note=note,
        ),
        "",
    )


def _quit_for_rollback(
    snap: BeforeSnapshot,
    *,
    quit_fn: QuitFn | None,
    is_running: IsRunningFn,
    quit_wait_s: float,
    pause: Callable[[float], None],
    clock: Callable[[], float],
) -> bool:
    """Ask the app to quit gracefully via the helper and wait until no process inside its bundle is alive."""
    if not is_running():
        return True
    if quit_fn is not None:
        try:
            quit_fn()
        except Exception as exc:
            log.warning("helper quit for %s failed during rollback: %s", snap.app_name, exc)
    return _wait_for(lambda: not is_running(), timeout_s=quit_wait_s, pause=pause, clock=clock)


def _rollback(
    snap: BeforeSnapshot,
    why: str,
    *,
    rejected_version: str,
    store: Store | None,
    kept_root: Path,
    run: RunFn,
    quit_fn: QuitFn | None,
    is_running: IsRunningFn,
    quit_wait_s: float,
    pause: Callable[[float], None],
    clock: Callable[[], float],
) -> AfterResult:
    """Quit the target app, put the kept copy back with before-signer verification, and record in `goback`."""
    if not _quit_for_rollback(
        snap, quit_fn=quit_fn, is_running=is_running, quit_wait_s=quit_wait_s, pause=pause, clock=clock,
    ):
        return AfterResult(
            ok=False,
            status="failed",
            version_after=rejected_version,
            restored=False,
            reason=(
                f"{why} {snap.app_name} didn't quit so Bosun could not put {snap.version} back. "
                f"Quit {snap.app_name} and click Go back in Bosun."
            ),
        )
    problem = "Bosun has no kept copy to put back"
    if snap.kept_copy is not None:
        try:
            appguard.restore(snap.kept_copy, snap.bundle_path, run, team=snap.team, deep=snap.deep_passed)
            if store is not None:
                goback.remember(store, str(snap.bundle_path), rejected_version or snap.version, snap.version)
            return AfterResult(
                ok=False,
                status="restored",
                version_after=snap.version,
                restored=True,
                reason=f"{why} Bosun put {snap.app_name} {snap.version} back.",
            )
        except (appguard.GuardError, OSError) as exc:
            problem = f"Bosun could not put {snap.version} back ({exc})"

    try:
        if snap.bundle_path.exists():
            moved = appguard.set_aside(snap.bundle_path, kept_root)
            return AfterResult(
                ok=False,
                status="failed",
                version_after="",
                restored=False,
                reason=(
                    f"{why} {problem}, so Bosun moved the new {snap.app_name} out of Applications to {moved}. "
                    f"Reinstall {snap.app_name} from its maker."
                ),
            )
    except OSError as exc:
        problem += f", and could not move the new one out of Applications ({exc})"
    return AfterResult(
        ok=False,
        status="failed",
        version_after=rejected_version,
        restored=False,
        reason=f"{why} {problem}: do not open {snap.app_name} until you have reinstalled it from its maker.",
    )


def _verify_signature_and_gatekeeper(
    snap: BeforeSnapshot,
    run: RunFn,
    pause: Callable[[float], None],
) -> str:
    """Return empty string when the updated bundle passes signer and Gatekeeper checks, else why it failed."""
    if not snap.team:
        return ""
    if not appguard.signed_by(snap.bundle_path, snap.team, run, deep=snap.deep_passed):
        claims = appguard.signer(snap.bundle_path, run)
        return (
            f"Stopped: the new {snap.app_name} is signed by {claims.team if claims else 'nobody'}, "
            f"not by {snap.team} as your copy was, or its signature does not verify."
        )
    if snap.deep_passed:
        bad = appguard.assess(snap.bundle_path, run)
        if bad:
            pause(GATEKEEPER_RETRY_S)
            bad = appguard.assess(snap.bundle_path, run)
        if bad:
            return f"Stopped: the new {snap.app_name} did not check out: {bad}."
    return ""


def _check_launch_health(
    snap: BeforeSnapshot,
    *,
    is_running: IsRunningFn,
    launch_fn: LaunchFn,
    wait_running_s: float,
    pause: Callable[[float], None],
    clock: Callable[[], float],
) -> bool:
    """Verify the updated app is running (re-launching it if needed) and stays alive without crashing."""
    if _wait_for(is_running, timeout_s=min(wait_running_s, 3.0), pause=pause, clock=clock):
        return True
    try:
        launch_fn(snap.bundle_path)
    except OSError as exc:
        log.warning("launching updated %s failed: %s", snap.app_name, exc)
        return False
    return _wait_for(is_running, timeout_s=wait_running_s, pause=pause, clock=clock)


def after(
    snap: BeforeSnapshot,
    *,
    store: Store | None,
    kept_root: Path,
    ok: bool = True,
    mutated: bool = True,
    failure_reason: str = "",
    quit_fn: QuitFn | None = None,
    is_running_fn: IsRunningFn | None = None,
    launch_fn: LaunchFn | None = None,
    run: RunFn = proc.run,
    read: ReadFn = read_app,
    pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    wait_running_s: float = DEFAULT_LAUNCH_WAIT_S,
    quit_wait_s: float = DEFAULT_QUIT_WAIT_S,
) -> AfterResult:
    """Verify on-disk version, developer signature, Gatekeeper, and launch health; restore kept copy on failure."""
    is_running = is_running_fn or (lambda: _default_is_running(snap.bundle_path, run))
    launcher = launch_fn or _default_launch

    def do_rollback(why: str, rejected_ver: str = "") -> AfterResult:
        return _rollback(
            snap,
            why,
            rejected_version=rejected_ver,
            store=store,
            kept_root=kept_root,
            run=run,
            quit_fn=quit_fn,
            is_running=is_running,
            quit_wait_s=quit_wait_s,
            pause=pause,
            clock=clock,
        )

    try:
        if not (snap.bundle_path.exists() or snap.bundle_path.is_symlink()):
            return do_rollback(f"Update failed and left no {snap.app_name} in Applications.")
        now_app = read(snap.bundle_path)
        if now_app is None:
            return do_rollback(f"Stopped: the updated {snap.app_name} bundle could not be read.")
        sig_err = _verify_signature_and_gatekeeper(snap, run, pause)
        if sig_err:
            return do_rollback(sig_err, rejected_ver=now_app.version)
        if not ok:
            why = failure_reason or f"Updating {snap.app_name} failed."
            if mutated:
                return do_rollback(why, rejected_ver=now_app.version)
            return AfterResult(ok=False, status="failed", version_after=now_app.version, restored=False, reason=why)
        if not app_is_newer(now_app.version, snap.version, snap.build):
            return AfterResult(
                ok=False,
                status="not_offered",
                version_after=now_app.version,
                restored=False,
                reason=f"{snap.app_name} is still {now_app.version}. Its updater may not offer the newer version yet.",
            )
        if not _check_launch_health(
            snap, is_running=is_running, launch_fn=launcher, wait_running_s=wait_running_s, pause=pause, clock=clock,
        ):
            return do_rollback(
                f"Stopped: {snap.app_name} {now_app.version} failed to start after updating.",
                rejected_ver=now_app.version,
            )
        return AfterResult(
            ok=True,
            status="ok",
            version_after=now_app.version,
            restored=False,
            reason=f"Updated {snap.app_name} from {snap.version} to {now_app.version}.",
        )
    except Exception as exc:
        log.exception("post-update check for %s crashed", snap.app_name)
        return do_rollback(f"Stopped: Bosun's check of {snap.app_name} failed ({exc.__class__.__name__}).")
