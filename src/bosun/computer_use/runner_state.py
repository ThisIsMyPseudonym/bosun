"""Shared in-app update run lock, outcome model, and finalization helpers (extracted from `inapp.py`)."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import config, proc, registry, trace
from ..collectors.mac import App
from ..store import Store
from . import guard, staging as cu_staging, steps as cu_steps, store as cu_store, wait as cu_wait
from .plans import Plan

OpenSessionFn = Callable[..., Any]
LaunchFn = Callable[[Path], None]
SecurityAgentFn = cu_wait.SecurityAgentFn

_RUN_LOCK = threading.Lock()
_ACTIVE: dict[str, Any] | None = None


@dataclass(frozen=True)
class RunOutcome:
    """Result of one Tier 1 scripted in-app update run."""

    ok: bool
    status: str  # ok | not_offered | no_update_staged | cancelled | stopped | failed | restored | partial
    run_id: int
    trace_id: str
    plan: str
    step: str
    version_before: str
    version_after: str
    restored: bool
    reason: str


@dataclass(frozen=True)
class RunnerDeps:
    """Injected runtime dependencies for one Tier 1 in-app update run."""

    open_session: OpenSessionFn
    run_cmd: Callable[..., proc.Result]
    read_app: Callable[[Path], App | None]
    launch_bg: LaunchFn
    pause: Callable[[float], None]
    clock: Callable[[], float]
    now: Callable[[], float]
    home: Path | None = None
    restart_wait_s: float | None = None
    staged_fn: cu_steps.StagedFn | None = None
    relaunch_fn: cu_steps.RelaunchFn | None = None
    security_agent_fn: SecurityAgentFn | None = None
    staged_stable_s: float = config.BUNDLE_STABLE_S
    no_update_wait_s: float = config.CHROMIUM_NO_UPDATE_WAIT_S


def is_busy() -> bool:
    """True while a machine-wide in-app update run is currently executing."""
    with _RUN_LOCK:
        return _ACTIVE is not None


def active_state() -> dict[str, Any] | None:
    """Current active in-app run metadata (for `/api/state`), or None."""
    with _RUN_LOCK:
        return dict(_ACTIVE) if _ACTIVE is not None else None


def try_acquire(meta: Mapping[str, Any]) -> bool:
    """Acquire the single machine-wide in-app update lock without blocking."""
    global _ACTIVE
    with _RUN_LOCK:
        if _ACTIVE is not None:
            return False
        _ACTIVE = dict(meta)
        return True


def update_active(**fields: Any) -> None:
    """Update live progress metadata on the currently active in-app run."""
    with _RUN_LOCK:
        if _ACTIVE is not None:
            _ACTIVE.update(fields)


def release_lock() -> None:
    """Release the single machine-wide in-app update lock."""
    global _ACTIVE
    with _RUN_LOCK:
        _ACTIVE = None


def reason_for_actor(actor: str) -> str:
    if registry.is_agent(actor):
        return "agent_in_app_update"
    if actor == registry.ASSISTANT:
        return "assistant_in_app_update"
    return "offer_in_app_update" if registry.is_automation(actor) else "in_app_update"


def finalize(
    store: Store, tr: trace.Run, run_id: int, *,
    plan_name: str, step: str, version_before: str, version_after: str,
    status: str, restored: bool, reason: str, now_fn: Callable[[], float], db_status: str | None = None,
) -> RunOutcome:
    clean_reason = cu_store.sanitize_reason(reason)
    if run_id > 0:
        cu_store.finish_run(
            store, run_id, status=db_status or status, step=step, version_after=version_after,
            reason=clean_reason, restored=restored, now=now_fn(),
        )
    if status in ("ok", "not_offered", "no_update_staged"):
        tr.note(clean_reason)
    elif status == "cancelled":
        tr.cancel(clean_reason)
    else:
        tr.fail(clean_reason)
    return RunOutcome(
        ok=status == "ok", status=status, run_id=run_id, trace_id=tr.trace_id, plan=plan_name,
        step=step, version_before=version_before, version_after=version_after, restored=restored, reason=clean_reason,
    )


def pending_verify_stop(
    store: Store, tr: trace.Run, run_id: int, plan: Plan, snap: guard.BeforeSnapshot,
    reason: str, now_fn: Callable[[], float], *, version_after: str = "",
) -> RunOutcome:
    return finalize(
        store, tr, run_id, plan_name=plan.family, step="needs_password", version_before=snap.version,
        version_after=version_after or snap.version, status="stopped", db_status="pending_verify",
        restored=False, reason=reason, now_fn=now_fn,
    )


def discard_and_finalize(
    store: Store, tr: trace.Run, run_id: int, plan: Plan, snap: guard.BeforeSnapshot,
    *, step: str, status: str, reason: str, now_fn: Callable[[], float],
) -> RunOutcome:
    cu_staging.discard_copy(snap.kept_copy)
    return finalize(
        store, tr, run_id, plan_name=plan.family, step=step, version_before=snap.version,
        version_after=snap.version, status=status, restored=False, reason=reason, now_fn=now_fn,
    )
