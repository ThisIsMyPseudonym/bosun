"""Startup crash recovery for interrupted in-app update runs that left a kept copy and a changed bundle."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import appguard, config, goback, proc
from ..collectors.mac import App, app_is_newer, read_app
from ..store import Store
from . import guard, staging, store as cu_store, verify

log = logging.getLogger(__name__)

RunFn = Callable[..., proc.Result]
ReadFn = Callable[[Path], App | None]
IsRunningPathFn = Callable[[Path], bool]


def _snapshot_from_kept(
    row: dict[str, Any], kept_root: Path, *, run: RunFn, read: ReadFn, home: Path | None,
) -> guard.BeforeSnapshot | None:
    bundle_id = str(row.get("bundle_id") or "")
    app_name = str(row.get("app_name") or "")
    meta = staging.find_staged(kept_root, bundle_id)
    if meta is not None:
        raw_path = meta.bundle_path
        valid_parent = raw_path.is_absolute() and raw_path.suffix == ".app" and raw_path.parent in appguard.roots(home)
        if not valid_parent or not meta.team:
            return None
        return guard.BeforeSnapshot(
            bundle_path=raw_path, bundle_id=meta.bundle_id, app_name=meta.app_name or app_name or raw_path.stem,
            version=meta.version, build=meta.build, team=meta.team, authority=meta.authority,
            deep_passed=meta.deep_passed, kept_copy=meta.kept_copy,
        )
    found = appguard.kept(kept_root, bundle_id)
    if found is None:
        return None
    copy, _ = found
    origin = appguard.origin(copy, home=home)
    was = read(copy)
    who, known = appguard.described(copy, run)
    if origin is None or was is None or not known or who is None or not who.team:
        return None
    deep_passed = appguard.assess(copy, run) == ""
    return guard.BeforeSnapshot(
        bundle_path=origin, bundle_id=was.bundle_id, app_name=app_name or was.name or origin.stem,
        version=was.version, build=was.build, team=who.team, authority=who.authority,
        deep_passed=deep_passed, kept_copy=copy,
    )


def _handle_bad_bundle(
    store: Store, row_id: int, snap: guard.BeforeSnapshot, kept_root: Path, *,
    why: str, rejected_ver: str, run: RunFn, is_running: IsRunningPathFn, ts: float,
) -> None:
    if not is_running(snap.bundle_path) and snap.kept_copy is not None:
        try:
            appguard.restore(snap.kept_copy, snap.bundle_path, run, team=snap.team, deep=snap.deep_passed)
            staging.discard_copy(snap.kept_copy)
            goback.remember(store, str(snap.bundle_path), rejected_ver or snap.version, snap.version)
            cu_store.finish_run(
                store, row_id, status="restored", step="recovery", version_after=snap.version,
                reason=f"{why} Bosun put {snap.app_name} {snap.version} back after restart.",
                restored=True, now=ts,
            )
            return
        except (appguard.GuardError, OSError) as exc:
            log.warning("crash recovery restore failed for %s: %s", snap.app_name, exc)
    staging.promote_copy(
        snap.kept_copy, kept_root, bundle_id=snap.bundle_id, version=snap.version, bundle_path=snap.bundle_path,
    )
    if rejected_ver:
        goback.remember(store, str(snap.bundle_path), rejected_ver, snap.version)
    running_label = f"{snap.app_name} {rejected_ver}" if rejected_ver else snap.app_name
    cu_store.finish_run(
        store, row_id, status="failed", step="recovery", version_after=rejected_ver,
        reason=(
            f"{why} {running_label} failed Bosun's check after restart and is still running. "
            f"Quit {snap.app_name} and click Go back in Bosun."
        ),
        restored=False, now=ts,
    )


def _recover_one(
    store: Store, row: dict[str, Any], kept_root: Path, *,
    run: RunFn, read: ReadFn, is_running: IsRunningPathFn, home: Path | None,
    pause: Callable[[float], None], ts: float,
) -> None:
    row_id = int(row["id"])
    snap = _snapshot_from_kept(row, kept_root, run=run, read=read, home=home)
    if snap is None:
        cu_store.finish_run(
            store, row_id, status="interrupted", reason="Bosun restarted before this finished", restored=False, now=ts,
        )
        return
    exists = snap.bundle_path.exists() or snap.bundle_path.is_symlink()
    now_app = read(snap.bundle_path) if exists else None
    if not exists or now_app is None:
        why = f"Stopped: {snap.app_name} was missing or unreadable after Bosun restarted."
        _handle_bad_bundle(store, row_id, snap, kept_root, why=why, rejected_ver="", run=run, is_running=is_running, ts=ts)
        return
    if now_app.bundle_id != snap.bundle_id:
        why = (
            f"Stopped: the updated {snap.app_name} changed bundle identifier from {snap.bundle_id} "
            f"to {now_app.bundle_id or 'none'}."
        )
        _handle_bad_bundle(
            store, row_id, snap, kept_root, why=why, rejected_ver=now_app.version, run=run, is_running=is_running, ts=ts,
        )
        return
    sig_err = guard._verify_signature_and_gatekeeper(snap, run, pause)
    if sig_err:
        _handle_bad_bundle(
            store, row_id, snap, kept_root, why=sig_err, rejected_ver=now_app.version, run=run, is_running=is_running, ts=ts,
        )
        return
    if app_is_newer(now_app.version, snap.version, snap.build):
        staging.promote_copy(
            snap.kept_copy, kept_root, bundle_id=snap.bundle_id, version=snap.version, bundle_path=snap.bundle_path,
        )
        cu_store.finish_run(
            store, row_id, status="ok", step="recovery", version_after=now_app.version,
            reason=f"Recovered after restart: updated {snap.app_name} from {snap.version} to {now_app.version}.",
            restored=False, now=ts,
        )
        return
    staging.discard_copy(snap.kept_copy)
    cu_store.finish_run(
        store, row_id, status="interrupted", version_after=now_app.version,
        reason="Bosun restarted before this finished", restored=False, now=ts,
    )


def _reconcile_one_pending(
    store: Store, row: dict[str, Any], kept_root: Path, *,
    run: RunFn, read: ReadFn, is_running: IsRunningPathFn, home: Path | None,
    pause: Callable[[float], None], ts: float, ttl_s: float, force_settle: bool,
) -> bool:
    row_id = int(row["id"])
    snap = _snapshot_from_kept(row, kept_root, run=run, read=read, home=home)
    if snap is None:
        cu_store.finish_run(
            store, row_id, status="stopped", step="pending_verify",
            reason=str(row.get("reason") or "Kept copy no longer available for verification."),
            restored=False, now=ts,
        )
        return True
    now_app, verify_err = verify.inspect_and_verify(snap, run=run, read=read, pause=pause)
    if verify_err or now_app is None:
        why = verify_err or f"Stopped: {snap.app_name} failed post-password verification."
        _handle_bad_bundle(
            store, row_id, snap, kept_root, why=why,
            rejected_ver=now_app.version if now_app else "", run=run, is_running=is_running, ts=ts,
        )
        return True
    if app_is_newer(now_app.version, snap.version, snap.build):
        staging.promote_copy(
            snap.kept_copy, kept_root, bundle_id=snap.bundle_id, version=snap.version, bundle_path=snap.bundle_path,
        )
        cu_store.finish_run(
            store, row_id, status="ok", step="pending_verify", version_after=now_app.version,
            reason=f"Verified update of {snap.app_name} from {snap.version} to {now_app.version}.",
            restored=False, now=ts,
        )
        return True
    recorded_at = float(row.get("finished") or row.get("created") or 0.0)
    if force_settle or (ts - recorded_at >= ttl_s):
        staging.discard_copy(snap.kept_copy)
        cu_store.finish_run(
            store, row_id, status="stopped", step="pending_verify", version_after=now_app.version,
            reason=str(row.get("reason") or f"{snap.app_name} remained at {now_app.version}; discarded kept copy."),
            restored=False, now=ts,
        )
        return True
    return False


def reconcile_pending_verifications(
    store: Store, *, kept_root: Path, bundle_id: str | None = None, now: float | None = None,
    ttl_s: float = config.PENDING_VERIFY_TTL_S, run_cmd: RunFn | None = None,
    read_app_fn: ReadFn | None = None, is_running_fn: IsRunningPathFn | None = None,
    home: Path | None = None, pause: Callable[[float], None] = time.sleep, force_settle: bool = False,
) -> int:
    """Verify pending post-password updates (promote or roll back) and clean up expired kept copies."""
    if store.read_only:
        return 0
    ts = time.time() if now is None else now
    rows = cu_store.pending_verifications(store, bundle_id=bundle_id)
    settled = 0
    if rows:
        run, read = run_cmd or proc.run, read_app_fn or read_app
        running_check: IsRunningPathFn = is_running_fn or (lambda p: guard._default_is_running(p, run, on_error=True))
        for row in rows:
            if _reconcile_one_pending(
                store, row, kept_root, run=run, read=read, is_running=running_check,
                home=home, pause=pause, ts=ts, ttl_s=ttl_s, force_settle=force_settle,
            ):
                settled += 1
    staging.prune_expired_staging(kept_root, max_age_s=ttl_s, now=ts)
    return settled


def recover_interrupted_runs(
    store: Store, *, kept_root: Path, now: float | None = None,
    run_cmd: RunFn | None = None, read_app_fn: ReadFn | None = None,
    is_running_fn: IsRunningPathFn | None = None, home: Path | None = None,
    pause: Callable[[float], None] = time.sleep,
) -> int:
    """Reconcile leftover `running` in-app runs on startup, verifying any changed bundle against its kept copy."""
    if store.read_only:
        return 0
    ts = time.time() if now is None else now
    run, read = run_cmd or proc.run, read_app_fn or read_app
    running_check: IsRunningPathFn = is_running_fn or (lambda p: guard._default_is_running(p, run, on_error=True))
    with store._tx() as db:
        rows = [dict(r) for r in db.execute("SELECT * FROM in_app_runs WHERE status = 'running'").fetchall()]
    for row in rows:
        _recover_one(store, row, kept_root, run=run, read=read, is_running=running_check, home=home, pause=pause, ts=ts)
    reconcile_pending_verifications(
        store, kept_root=kept_root, now=ts, run_cmd=run, read_app_fn=read,
        is_running_fn=running_check, home=home, pause=pause,
    )
    return len(rows)
