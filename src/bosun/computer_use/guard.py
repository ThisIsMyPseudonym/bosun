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
import signal
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .. import appguard, goback, proc
from ..collectors.mac import App, app_is_newer, read_app
from ..store import Store
from . import staging

log = logging.getLogger(__name__)

GATEKEEPER_RETRY_S = 8
DEFAULT_QUIT_WAIT_S = 15.0
DEFAULT_LAUNCH_WAIT_S = 20.0
POLL_INTERVAL_S = 0.5
NO_SIGNER_MSG = "Bosun can't check who signed this app's updates, so it won't click its updater. Update it yourself."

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


@dataclass(frozen=True)
class AfterResult:
    """Final verdict produced by Bosun's own post-update check (never the agent's word)."""

    ok: bool
    status: Literal["ok", "not_offered", "restored", "failed", "partial"]
    version_after: str
    restored: bool
    reason: str


@dataclass(frozen=True)
class _AfterCtx:
    store: Store | None
    kept_root: Path
    run: RunFn
    read: ReadFn
    quit_fn: QuitFn | None
    is_running: IsRunningFn
    is_running_strict: IsRunningFn
    launch_fn: LaunchFn
    pause: Callable[[float], None]
    clock: Callable[[], float]
    wait_running_s: float
    quit_wait_s: float


def kept_root_for(data_dir: Path) -> Path:
    return data_dir / "kept-apps"


def _default_is_running(bundle_path: Path, run: RunFn, *, on_error: bool = False) -> bool:
    ps = run([goback.PS, "-axo", "comm="], timeout=15)
    if not ps.ok:
        return on_error
    return appguard.running(bundle_path, ps.stdout)


def bundle_pids(bundle_path: Path, run: RunFn = proc.run) -> tuple[int, ...] | None:
    """PIDs of this user's processes running from `bundle_path`, or None if `ps` failed (fail closed)."""
    ps = run([goback.PS, "-axo", "pid=,uid=,comm="], timeout=15)
    if not ps.ok:
        return None
    prefixes = {f"{bundle_path}/", f"{bundle_path.resolve()}/"}
    my_uid = os.getuid() if hasattr(os, "getuid") else None
    my_pid = os.getpid()
    found: list[int] = []
    for line in ps.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid, uid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        if pid <= 0 or pid == my_pid or (my_uid is not None and uid != my_uid):
            continue
        if any(parts[2].startswith(pfx) for pfx in prefixes):
            found.append(pid)
    return tuple(found)


def quit_bundle(bundle_path: Path, run: RunFn = proc.run) -> bool:
    """Gracefully ask every process running from `bundle_path` to quit via SIGTERM (never force-kills)."""
    pids = bundle_pids(bundle_path, run)
    if pids is None:
        return False
    all_sent = True
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            continue
        except OSError as exc:
            log.warning("SIGTERM to pid %d for %s failed: %s", pid, bundle_path.stem, exc)
            all_sent = False
    return all_sent


def _default_launch(bundle_path: Path) -> None:
    subprocess.Popen(
        ["/usr/bin/open", "-g", str(bundle_path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )


def _wait_for(
    cond: Callable[[], bool], *, timeout_s: float, pause: Callable[[float], None], clock: Callable[[], float],
) -> bool:
    if cond() or timeout_s <= 0:
        return cond()
    end = clock() + timeout_s
    while clock() < end:
        pause(min(POLL_INTERVAL_S, max(0.05, end - clock())))
        if cond():
            return True
    return cond()


def _validate_before_bundle(bundle_path: Path | str, app_name: str, home: Path | None) -> tuple[Path | None, str]:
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
        return None, f"Not run: could not inspect {app_name or path.stem} ({exc.__class__.__name__})."
    return path, ""


def _resolve_before_signer(path: Path, name: str, run: RunFn) -> tuple[appguard.Signer | None, str]:
    """Return `(verified_signer, error)`. Refuses unsigned, ad-hoc, or unverifiable bundles (fail-closed)."""
    who, known = appguard.described(path, run)
    if not known:
        return None, (
            f"Not run: Bosun could not read who signed {name}, so it could not check the update against it. "
            "Nothing was changed."
        )
    if who is None or not who.team or not appguard.signed_by(path, who.team, run):
        return None, NO_SIGNER_MSG
    return who, ""


def before(
    bundle_path: Path | str, *, kept_root: Path, app_name: str = "",
    run: RunFn | None = None, read: ReadFn | None = None, home: Path | None = None,
) -> tuple[BeforeSnapshot | None, str]:
    """Verify bundle path, read version/signer/Gatekeeper, and keep an APFS copy before clicking."""
    run_fn, read_fn = run or proc.run, read or read_app
    path, err = _validate_before_bundle(bundle_path, app_name, home)
    if err or path is None:
        return None, err
    was = read_fn(path)
    if was is None or not was.bundle_id:
        return None, f"Not run: could not read Info.plist for {app_name or path.stem}."
    name = app_name or was.name or path.stem
    who, sig_err = _resolve_before_signer(path, name, run_fn)
    if sig_err or who is None:
        return None, sig_err or NO_SIGNER_MSG
    deep_passed = appguard.assess(path, run_fn) == ""
    copy: Path | None = None
    try:
        copy = staging.stage_before_copy(
            path, kept_root, bundle_id=was.bundle_id, app_name=name, version=was.version,
            build=was.build, team=who.team, authority=who.authority, deep_passed=deep_passed, run=run_fn,
        )
    except (appguard.GuardError, OSError) as exc:
        log.warning("could not keep a copy of %s %s before in-app update: %s", name, was.version, exc)
    return BeforeSnapshot(
        bundle_path=path, bundle_id=was.bundle_id, app_name=name, version=was.version, build=was.build,
        team=who.team, authority=who.authority, deep_passed=deep_passed, kept_copy=copy,
    ), ""


def _quit_for_rollback(snap: BeforeSnapshot, ctx: _AfterCtx) -> bool:
    if not ctx.is_running_strict():
        return True
    try:
        if ctx.quit_fn is not None:
            ctx.quit_fn()
        else:
            quit_bundle(snap.bundle_path, ctx.run)
    except Exception as exc:
        log.warning("quit for %s failed during rollback: %s", snap.app_name, exc)
    return _wait_for(lambda: not ctx.is_running_strict(), timeout_s=ctx.quit_wait_s, pause=ctx.pause, clock=ctx.clock)


def _set_aside_fallback(snap: BeforeSnapshot, why: str, problem: str, rejected_ver: str, kept_root: Path) -> AfterResult:
    try:
        if snap.bundle_path.exists():
            appguard.set_aside(snap.bundle_path, kept_root)
            return AfterResult(
                ok=False, status="failed", version_after="", restored=False,
                reason=(
                    f"{why} {problem}, so Bosun moved the new {snap.app_name} out of Applications "
                    f"to Bosun's rejected-apps folder. Reinstall {snap.app_name} from its maker."
                ),
            )
    except OSError as exc:
        problem += f", and could not move the new one out of Applications ({exc.__class__.__name__})"
    return AfterResult(
        ok=False, status="failed", version_after=rejected_ver, restored=False,
        reason=f"{why} {problem}: do not open {snap.app_name} until you have reinstalled it from its maker.",
    )


def _rollback(snap: BeforeSnapshot, why: str, rejected_ver: str, ctx: _AfterCtx) -> AfterResult:
    """Quit the target app, put the kept copy back with before-signer verification, and record in `goback`."""
    if not _quit_for_rollback(snap, ctx):
        staging.promote_copy(
            snap.kept_copy, ctx.kept_root,
            bundle_id=snap.bundle_id, version=snap.version, bundle_path=snap.bundle_path,
        )
        if ctx.store is not None and rejected_ver:
            goback.remember(ctx.store, str(snap.bundle_path), rejected_ver, snap.version)
        running_label = f"{snap.app_name} {rejected_ver}" if rejected_ver else snap.app_name
        return AfterResult(
            ok=False, status="failed", version_after=rejected_ver, restored=False,
            reason=(
                f"{why} {running_label} failed Bosun's check and is still running because it didn't quit, "
                f"so Bosun could not put {snap.version} back. "
                f"Quit {snap.app_name} and click Go back in Bosun."
            ),
        )
    problem = "Bosun has no kept copy to put back"
    if snap.kept_copy is not None:
        try:
            appguard.restore(snap.kept_copy, snap.bundle_path, ctx.run, team=snap.team, deep=snap.deep_passed)
            staging.discard_copy(snap.kept_copy)
            if ctx.store is not None:
                goback.remember(ctx.store, str(snap.bundle_path), rejected_ver or snap.version, snap.version)
            return AfterResult(
                ok=False, status="restored", version_after=snap.version, restored=True,
                reason=f"{why} Bosun put {snap.app_name} {snap.version} back.",
            )
        except (appguard.GuardError, OSError) as exc:
            problem = f"Bosun could not put {snap.version} back ({exc.__class__.__name__})"
    staging.discard_copy(snap.kept_copy)
    return _set_aside_fallback(snap, why, problem, rejected_ver, ctx.kept_root)


def _verify_signature_and_gatekeeper(snap: BeforeSnapshot, run: RunFn, pause: Callable[[float], None]) -> str:
    if not snap.team:
        return f"Stopped: Bosun has no reference developer signature for {snap.app_name}."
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


def _check_launch_health(snap: BeforeSnapshot, ctx: _AfterCtx) -> bool:
    if _wait_for(ctx.is_running, timeout_s=min(ctx.wait_running_s, 3.0), pause=ctx.pause, clock=ctx.clock):
        return True
    try:
        ctx.launch_fn(snap.bundle_path)
    except OSError as exc:
        log.warning("launching updated %s failed: %s", snap.app_name, exc)
        return False
    return _wait_for(ctx.is_running, timeout_s=ctx.wait_running_s, pause=ctx.pause, clock=ctx.clock)


def _judge_after(
    snap: BeforeSnapshot, ctx: _AfterCtx, *,
    ok: bool, mutated: bool, failure_reason: str, helper_died: bool = False,
) -> AfterResult:
    if not (snap.bundle_path.exists() or snap.bundle_path.is_symlink()):
        return _rollback(snap, f"Update failed and left no {snap.app_name} in Applications.", "", ctx)
    now_app = ctx.read(snap.bundle_path)
    if now_app is None:
        return _rollback(snap, f"Stopped: the updated {snap.app_name} bundle could not be read.", "", ctx)
    if now_app.bundle_id != snap.bundle_id:
        return _rollback(
            snap,
            f"Stopped: the updated {snap.app_name} changed bundle identifier from {snap.bundle_id} "
            f"to {now_app.bundle_id or 'none'}.",
            now_app.version,
            ctx,
        )
    sig_err = _verify_signature_and_gatekeeper(snap, ctx.run, ctx.pause)
    if sig_err:
        return _rollback(snap, sig_err, now_app.version, ctx)
    newer = app_is_newer(now_app.version, snap.version, snap.build)
    if not ok:
        if helper_died and mutated and newer:
            return _finish_newer(snap, now_app.version, ctx)
        why = failure_reason or f"Updating {snap.app_name} failed."
        if mutated and newer:
            return _rollback(snap, why, now_app.version, ctx)
        staging.discard_copy(snap.kept_copy)
        status: Literal["failed", "partial"] = "partial" if (mutated and helper_died) else "failed"
        return AfterResult(ok=False, status=status, version_after=now_app.version, restored=False, reason=why)
    if not newer:
        staging.discard_copy(snap.kept_copy)
        if mutated:
            return AfterResult(
                ok=False, status="partial", version_after=now_app.version, restored=False,
                reason=f"{snap.app_name} is still installing (still {now_app.version}); check back after it finishes.",
            )
        return AfterResult(
            ok=False, status="not_offered", version_after=now_app.version, restored=False,
            reason=f"{snap.app_name} is still {now_app.version}. Its updater may not offer the newer version yet.",
        )
    return _finish_newer(snap, now_app.version, ctx)


def _finish_newer(snap: BeforeSnapshot, new_ver: str, ctx: _AfterCtx) -> AfterResult:
    if not _check_launch_health(snap, ctx):
        return _rollback(snap, f"Stopped: {snap.app_name} {new_ver} failed to start after updating.", new_ver, ctx)
    staging.promote_copy(
        snap.kept_copy, ctx.kept_root,
        bundle_id=snap.bundle_id, version=snap.version, bundle_path=snap.bundle_path,
    )
    return AfterResult(
        ok=True, status="ok", version_after=new_ver, restored=False,
        reason=f"Updated {snap.app_name} from {snap.version} to {new_ver}.",
    )


def after(
    snap: BeforeSnapshot, *, store: Store | None, kept_root: Path, ok: bool = True, mutated: bool = True,
    failure_reason: str = "", helper_died: bool = False, quit_fn: QuitFn | None = None,
    is_running_fn: IsRunningFn | None = None, launch_fn: LaunchFn | None = None, run: RunFn | None = None,
    read: ReadFn | None = None, pause: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
    wait_running_s: float = DEFAULT_LAUNCH_WAIT_S, quit_wait_s: float = DEFAULT_QUIT_WAIT_S,
) -> AfterResult:
    """Verify on-disk version, developer signature, Gatekeeper, and launch health; restore kept copy on failure."""
    run_fn, read_fn = run or proc.run, read or read_app
    ctx = _AfterCtx(
        store=store, kept_root=kept_root, run=run_fn, read=read_fn, quit_fn=quit_fn,
        is_running=is_running_fn or (lambda: _default_is_running(snap.bundle_path, run_fn, on_error=False)),
        is_running_strict=is_running_fn or (lambda: _default_is_running(snap.bundle_path, run_fn, on_error=True)),
        launch_fn=launch_fn or _default_launch, pause=pause, clock=clock,
        wait_running_s=wait_running_s, quit_wait_s=quit_wait_s,
    )
    try:
        return _judge_after(snap, ctx, ok=ok, mutated=mutated, failure_reason=failure_reason, helper_died=helper_died)
    except Exception as exc:
        log.exception("post-update check for %s crashed", snap.app_name)
        return _rollback(snap, f"Stopped: Bosun's check of {snap.app_name} failed ({exc.__class__.__name__}).", "", ctx)
