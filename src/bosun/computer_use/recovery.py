"""Startup crash recovery and guarded pending_verify reconciliation for in-app updates."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import appguard, config, goback, proc
from ..collectors.mac import app_is_newer, read_app
from ..store import Store
from . import guard, reconcile_guards as rg, runner_state, staging, store as cu_store, verify

log = logging.getLogger(__name__)

RunFn = rg.RunFn
ReadFn = rg.ReadFn
IsRunningPathFn = rg.IsRunningPathFn
AuthActiveFn = rg.AuthActiveFn

_RECONCILE_LOCK = threading.Lock()


def _meta_to_snapshot(meta: staging.StagedMeta, app_name: str, home: Path | None) -> guard.BeforeSnapshot | None:
    raw_path = meta.bundle_path
    valid_parent = raw_path.is_absolute() and raw_path.suffix == ".app" and raw_path.parent in appguard.roots(home)
    if not valid_parent or not meta.team:
        return None
    return guard.BeforeSnapshot(
        bundle_path=raw_path, bundle_id=meta.bundle_id, app_name=meta.app_name or app_name or raw_path.stem,
        version=meta.version, build=meta.build, team=meta.team, authority=meta.authority,
        deep_passed=meta.deep_passed, kept_copy=meta.kept_copy,
    )


def _snapshot_from_kept(
    row: dict[str, Any], kept_root: Path, *, run: RunFn, read: ReadFn, home: Path | None,
) -> guard.BeforeSnapshot | None:
    bundle_id = str(row.get("bundle_id") or "")
    app_name = str(row.get("app_name") or "")
    slot_token = str(row.get("kept_slot") or "").strip()
    if slot_token:
        meta = staging.load_staged_slot(kept_root, bundle_id, slot_token)
        return _meta_to_snapshot(meta, app_name, home) if meta is not None else None
    if staging.count_staged(kept_root, bundle_id) > 1:
        return None  # a row without a slot can't tell which copy is its own; never guess
    meta = staging.find_staged(kept_root, bundle_id)
    if meta is not None:
        return _meta_to_snapshot(meta, app_name, home)
    found = appguard.kept(kept_root, bundle_id)
    if found is None:
        return None
    copy, _ = found
    origin, was = appguard.origin(copy, home=home), read(copy)
    who, known = appguard.described(copy, run)
    if origin is None or was is None or not known or who is None or not who.team:
        return None
    return guard.BeforeSnapshot(
        bundle_path=origin, bundle_id=was.bundle_id, app_name=app_name or was.name or origin.stem,
        version=was.version, build=was.build, team=who.team, authority=who.authority,
        deep_passed=appguard.assess(copy, run) == "", kept_copy=copy,
    )


def _handle_bad_bundle(
    store: Store, row_id: int, snap: guard.BeforeSnapshot, kept_root: Path, *,
    why: str, rejected_ver: str, run: RunFn, is_running_state: bool | None, ts: float,
    step: str = "recovery", expected_status: str | None = None, notify_user: bool = False,
) -> bool:
    if is_running_state is None:
        return False
    if expected_status and (cu_store.get_run(store, row_id) or {}).get("status") != expected_status:
        return False
    if not is_running_state and snap.kept_copy is not None:
        try:
            appguard.restore(snap.kept_copy, snap.bundle_path, run, team=snap.team, deep=snap.deep_passed)
            staging.discard_copy(snap.kept_copy)
            goback.remember(store, str(snap.bundle_path), rejected_ver or snap.version, snap.version)
            reason = f"{why} Bosun put {snap.app_name} {snap.version} back."
            settled = cu_store.finish_run(
                store, row_id, status="restored", step=step, version_after=snap.version,
                reason=reason, restored=True, now=ts, expected_status=expected_status,
            )
            if settled and notify_user:
                rg.notify_reconcile(store, f"{snap.app_name} rolled back", reason, ts=ts)
            return settled
        except (appguard.GuardError, OSError) as exc:
            log.warning("recovery restore failed for %s: %s", snap.app_name, exc)
    staging.promote_copy(
        snap.kept_copy, kept_root, bundle_id=snap.bundle_id, version=snap.version, bundle_path=snap.bundle_path,
    )
    if rejected_ver:
        goback.remember(store, str(snap.bundle_path), rejected_ver, snap.version)
    running_label = f"{snap.app_name} {rejected_ver}" if rejected_ver else snap.app_name
    reason = (
        f"{why} {running_label} failed Bosun's check and is still running. "
        f"Quit {snap.app_name} and click Go back in Bosun."
    )
    settled = cu_store.finish_run(
        store, row_id, status="failed", step=step, version_after=rejected_ver,
        reason=reason, restored=False, now=ts, expected_status=expected_status,
    )
    if settled and notify_user:
        rg.notify_reconcile(store, f"{snap.app_name} update failed check", reason, ts=ts)
    return settled


def _recover_one(
    store: Store, row: dict[str, Any], kept_root: Path, *,
    run: RunFn, read: ReadFn, is_running_fn: IsRunningPathFn | None, home: Path | None,
    pause: Callable[[float], None], ts: float,
) -> None:
    row_id = int(row["id"])
    snap = _snapshot_from_kept(row, kept_root, run=run, read=read, home=home)
    if snap is None:
        cu_store.finish_run(
            store, row_id, status="interrupted", reason="Bosun restarted before this finished", restored=False, now=ts,
        )
        return
    running_state = rg.check_is_running(snap.bundle_path, run=run, is_running_fn=is_running_fn)
    now_app, verify_err = verify.inspect_and_verify(snap, run=run, read=read, pause=pause)
    if verify_err or now_app is None:
        why = verify_err or f"Stopped: {snap.app_name} was missing or unreadable after Bosun restarted."
        _handle_bad_bundle(
            store, row_id, snap, kept_root, why=why, rejected_ver=now_app.version if now_app else "",
            run=run, is_running_state=True if running_state is None else running_state, ts=ts, step="recovery",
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


def _settle_bad_pending(
    store: Store, row_id: int, snap: guard.BeforeSnapshot, kept_root: Path, *,
    why: str, rejected_ver: str, run: RunFn, read: ReadFn,
    is_running_fn: IsRunningPathFn | None, ts: float, stable_s: float,
) -> bool:
    obs = rg.bundle_observation(snap.bundle_path, read)
    if stable_s > 0.0 and not rg.is_bundle_stable(store, row_id, obs, ts=ts, stable_s=stable_s):
        return False
    running_state = rg.check_is_running(snap.bundle_path, run=run, is_running_fn=is_running_fn)
    if running_state is None:
        return False
    return _handle_bad_bundle(
        store, row_id, snap, kept_root, why=why, rejected_ver=rejected_ver, run=run,
        is_running_state=running_state, ts=ts, step="pending_verify",
        expected_status="pending_verify", notify_user=True,
    )


def _settle_verified_pending(
    store: Store, row_id: int, row: dict[str, Any], snap: guard.BeforeSnapshot, kept_root: Path,
    now_ver: str, *, ts: float, ttl_s: float, force_settle: bool,
) -> bool:
    if app_is_newer(now_ver, snap.version, snap.build):
        staging.promote_copy(
            snap.kept_copy, kept_root, bundle_id=snap.bundle_id, version=snap.version, bundle_path=snap.bundle_path,
        )
        reason = f"Verified update of {snap.app_name} from {snap.version} to {now_ver}."
        settled = cu_store.finish_run(
            store, row_id, status="ok", step="pending_verify", version_after=now_ver,
            reason=reason, restored=False, now=ts, expected_status="pending_verify",
        )
        if settled:
            rg.notify_reconcile(store, f"{snap.app_name} updated", reason, ts=ts)
        return settled
    recorded_at = float(row.get("finished") or row.get("created") or 0.0)
    if force_settle or (ts - recorded_at >= ttl_s):
        staging.discard_copy(snap.kept_copy)
        return cu_store.finish_run(
            store, row_id, status="stopped", step="pending_verify", version_after=now_ver,
            reason=str(row.get("reason") or f"{snap.app_name} remained at {now_ver}; discarded kept copy."),
            restored=False, now=ts, expected_status="pending_verify",
        )
    return False


def _reconcile_one_pending(
    store: Store, row: dict[str, Any], kept_root: Path, *,
    run: RunFn, read: ReadFn, is_running_fn: IsRunningPathFn | None, auth_active: AuthActiveFn,
    home: Path | None, pause: Callable[[float], None], clock: Callable[[], float],
    ts: float, ttl_s: float, stable_s: float, row_budget_s: float | None, force_settle: bool,
) -> bool:
    row_id = int(row["id"])
    if auth_active():
        return False
    deadline = (clock() + row_budget_s) if (row_budget_s is not None and row_budget_s > 0) else None
    run_b = rg.bounded_run(run, deadline=deadline, clock=clock)
    pause_b = rg.bounded_pause(pause, deadline=deadline, clock=clock)
    try:
        snap = _snapshot_from_kept(row, kept_root, run=run_b, read=read, home=home)
        if snap is None:
            return cu_store.finish_run(
                store, row_id, status="stopped", step="pending_verify",
                reason=str(row.get("reason") or "Kept copy no longer available for verification."),
                restored=False, now=ts, expected_status="pending_verify",
            )
        now_app, verify_err = verify.inspect_and_verify(snap, run=run_b, read=read, pause=pause_b)
    except rg.RowBudgetExceeded:
        log.info("pending_verify row %d exceeded %.1fs budget; deferring to next refresh", row_id, row_budget_s or 0.0)
        return False
    if verify_err or now_app is None:
        why = verify_err or f"Stopped: {snap.app_name} failed post-password verification."
        # The rollback gets the unbounded runner: a copy cut short by the verify budget would never finish.
        return _settle_bad_pending(
            store, row_id, snap, kept_root, why=why, rejected_ver=now_app.version if now_app else "",
            run=run, read=read, is_running_fn=is_running_fn, ts=ts, stable_s=stable_s,
        )
    return _settle_verified_pending(
        store, row_id, row, snap, kept_root, now_app.version, ts=ts, ttl_s=ttl_s, force_settle=force_settle,
    )


def _bundle_is_active(store: Store, bundle_id: str, *, skip_active_lock: bool) -> bool:
    if cu_store.active_run(store, bundle_id=bundle_id) is not None:
        return True
    if not skip_active_lock:
        active = runner_state.active_state()
        if active is not None and active.get("bundle_id") == bundle_id:
            return True
    return False


def _give_up_if_stale(store: Store, row: dict[str, Any], kept_root: Path, *, ts: float, give_up_s: float) -> bool:
    """Close a row Bosun could never check (auth always up, checks always too slow, app never settles).

    Never restores: after this long the user may have finished or replaced the install themselves.
    Only the row's own slot is discarded; a row without one leaves the copies to the staging prune.
    """
    recorded_at = float(row.get("finished") or row.get("created") or 0.0)
    if ts - recorded_at < give_up_s:
        return False
    row_id, bundle_id = int(row["id"]), str(row.get("bundle_id") or "")
    app_name = str(row.get("app_name") or bundle_id)
    reason = (
        f"Bosun couldn't confirm the {app_name} update after the password step, so it stopped checking. "
        f"If {app_name} doesn't work, use Go back."
    )
    settled = cu_store.finish_run(
        store, row_id, status="stopped", step="pending_verify", reason=reason,
        restored=False, now=ts, expected_status="pending_verify",
    )
    if not settled:
        return False
    slot = str(row.get("kept_slot") or "").strip()
    meta = staging.load_staged_slot(kept_root, bundle_id, slot) if slot else None
    if meta is not None:
        staging.discard_copy(meta.kept_copy)
    rg.notify_reconcile(store, f"{app_name} update not confirmed", reason, ts=ts)
    return True


def _is_due_for_reconcile(row: dict[str, Any], *, ts: float, grace_s: float, ttl_s: float, force_settle: bool) -> bool:
    recorded_at = float(row.get("finished") or row.get("created") or 0.0)
    if force_settle or (ts - recorded_at) >= ttl_s:
        return True
    return grace_s <= 0.0 or (ts - recorded_at) >= grace_s


def reconcile_pending_verifications(
    store: Store, *, kept_root: Path, bundle_id: str | None = None, now: float | None = None,
    ttl_s: float = config.PENDING_VERIFY_TTL_S, grace_s: float = config.PENDING_VERIFY_GRACE_S,
    stable_s: float = config.BUNDLE_STABLE_S, max_rows: int | None = config.PENDING_VERIFY_MAX_PER_REFRESH,
    row_budget_s: float | None = config.PENDING_VERIFY_ROW_BUDGET_S,
    give_up_s: float = config.PENDING_VERIFY_GIVE_UP_S,
    run_cmd: RunFn | None = None, read_app_fn: ReadFn | None = None,
    is_running_fn: IsRunningPathFn | None = None, auth_active_fn: AuthActiveFn | None = None,
    home: Path | None = None, pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic, force_settle: bool = False, skip_active_lock: bool = False,
) -> int:
    """Verify pending post-password updates with grace, auth, stability, running, and budget guards."""
    if store.read_only:
        return 0
    ts = time.time() if now is None else now
    with _RECONCILE_LOCK:
        rows = cu_store.pending_verifications(store, bundle_id=bundle_id)
        settled, attempted = 0, 0
        if rows:
            run, read = run_cmd or proc.run, read_app_fn or read_app
            auth_check: AuthActiveFn = auth_active_fn or (lambda: rg.default_auth_active(run))
            for row in rows:
                if _give_up_if_stale(store, row, kept_root, ts=ts, give_up_s=give_up_s):
                    settled += 1
                    continue
                if max_rows is not None and attempted >= max_rows:
                    break
                row_bid = str(row.get("bundle_id") or "")
                if _bundle_is_active(store, row_bid, skip_active_lock=skip_active_lock):
                    continue
                if not _is_due_for_reconcile(row, ts=ts, grace_s=grace_s, ttl_s=ttl_s, force_settle=force_settle):
                    continue
                attempted += 1
                if _reconcile_one_pending(
                    store, row, kept_root, run=run, read=read, is_running_fn=is_running_fn,
                    auth_active=auth_check, home=home, pause=pause, clock=clock, ts=ts,
                    ttl_s=ttl_s, stable_s=stable_s, row_budget_s=row_budget_s, force_settle=force_settle,
                ):
                    settled += 1
        protected_slots, protected_bundles = cu_store.protected_kept_slots(store)
        staging.prune_expired_staging(
            kept_root, max_age_s=ttl_s, now=ts,
            protected_slots=protected_slots, protected_bundles=protected_bundles,
        )
        return settled


def recover_interrupted_runs(
    store: Store, *, kept_root: Path, now: float | None = None,
    run_cmd: RunFn | None = None, read_app_fn: ReadFn | None = None,
    is_running_fn: IsRunningPathFn | None = None, auth_active_fn: AuthActiveFn | None = None,
    home: Path | None = None, pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """Reconcile leftover `running` in-app runs on startup, verifying any changed bundle against its kept copy."""
    if store.read_only:
        return 0
    ts = time.time() if now is None else now
    run, read = run_cmd or proc.run, read_app_fn or read_app
    with store._tx() as db:
        rows = [dict(r) for r in db.execute("SELECT * FROM in_app_runs WHERE status = 'running'").fetchall()]
    for row in rows:
        _recover_one(store, row, kept_root, run=run, read=read, is_running_fn=is_running_fn, home=home, pause=pause, ts=ts)
    reconcile_pending_verifications(
        store, kept_root=kept_root, now=ts, run_cmd=run, read_app_fn=read,
        is_running_fn=is_running_fn, auth_active_fn=auth_active_fn, home=home, pause=pause, clock=clock,
    )
    return len(rows)
