"""Tier 1 scripted in-app updates: plans, pure AX matcher, single-run lock, and Sparkle/Squirrel runner."""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import config, machine, proc, registry, relaunch, trace
from .collectors.mac import App, read_app
from .computer_use import (
    guard, helper as cu_helper, policy as cu_policy, recovery as cu_recovery,
    staging as cu_staging, steps as cu_steps, store as cu_store, wait as cu_wait,
)
from .computer_use.plans import (
    CHROMIUM_PLAN, DEFAULT_NOT_OFFERED_PHRASES, DOCKER_PLAN, FIREFOX_PLAN, SPARKLE_PLAN,
    SPOTIFY_PLAN, SQUIRREL_PLAN, ZOOM_PLAN, MatchResult, Plan, Step,
    detect_not_offered, match_step, normalize_label, plan_for, sparkle_localized_strings,
)
from .store import Store

log = logging.getLogger(__name__)

POLL_SLEEP_S = cu_steps.POLL_SLEEP_S
LAUNCH_WAIT_S = 15.0
RESTART_WAIT_S = 20.0
BUNDLE_STABLE_S = config.BUNDLE_STABLE_S

_RUN_LOCK = threading.Lock()
_ACTIVE: dict[str, Any] | None = None

OpenSessionFn = Callable[..., Any]
LaunchFn = Callable[[Path], None]
SecurityAgentFn = cu_wait.SecurityAgentFn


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
class _RunnerDeps:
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


def _update_active(**fields: Any) -> None:
    with _RUN_LOCK:
        if _ACTIVE is not None:
            _ACTIVE.update(fields)


def release_lock() -> None:
    """Release the single machine-wide in-app update lock."""
    global _ACTIVE
    with _RUN_LOCK:
        _ACTIVE = None


def _default_staged(app_id: str, bundle_path: Path) -> str | None:
    app = relaunch.APPS.get(app_id)
    return relaunch.staged(replace(app, mac_bundle=str(bundle_path))) if app is not None else None


def _default_relaunch(
    app_id: str, bundle_path: Path, *, verify_fn: relaunch.VerifyFn | None = None,
) -> tuple[bool, str]:
    return relaunch.relaunch(app_id, bundle_path=bundle_path, verify_fn=verify_fn)


def _default_launch_bg(bundle_path: Path) -> None:
    subprocess.Popen(
        ["/usr/bin/open", "-g", "-a", str(bundle_path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )


def _ensure_running(bundle_path: Path, deps: _RunnerDeps) -> tuple[bool, bool, str]:
    """Return `(ok, launched_by_bosun, err)`. Checks running state by bundle path, never helper pinned PIDs."""
    if guard._default_is_running(bundle_path, deps.run_cmd):
        return True, False, ""
    try:
        deps.launch_bg(bundle_path)
    except OSError as exc:
        return False, False, f"Could not launch {bundle_path.stem} ({exc.__class__.__name__})."
    end = deps.clock() + LAUNCH_WAIT_S
    while deps.clock() < end:
        if guard._default_is_running(bundle_path, deps.run_cmd):
            return True, True, ""
        deps.pause(min(0.5, max(0.05, end - deps.clock())))
    alive = guard._default_is_running(bundle_path, deps.run_cmd)
    return alive, True, "" if alive else f"{bundle_path.stem} did not start in time."


def _wait_for_install_completion(
    snap: guard.BeforeSnapshot, overall_deadline: float, deps: _RunnerDeps,
    *, check_auth: SecurityAgentFn | None = None,
) -> str:
    return cu_wait.wait_for_install_completion(
        snap, overall_deadline, read_app=deps.read_app, pause=deps.pause, clock=deps.clock,
        restart_wait_s=deps.restart_wait_s, stable_s=BUNDLE_STABLE_S, check_auth=check_auth,
    )


def _finalize(
    store: Store, tr: trace.Run, run_id: int, *,
    plan_name: str, step: str, version_before: str, version_after: str,
    status: str, restored: bool, reason: str, now_fn: Callable[[], float], db_status: str | None = None,
) -> RunOutcome:
    clean_reason = cu_store.sanitize_reason(reason)
    cu_store.finish_run(store, run_id, status=db_status or status, step=step, version_after=version_after,
                        reason=clean_reason, restored=restored, now=now_fn())
    if status in ("ok", "not_offered", "no_update_staged"):
        tr.note(clean_reason)
    elif status == "cancelled":
        tr.cancel(clean_reason)
    else:
        tr.fail(clean_reason)
    return RunOutcome(ok=status == "ok", status=status, run_id=run_id, trace_id=tr.trace_id, plan=plan_name,
                      step=step, version_before=version_before, version_after=version_after, restored=restored, reason=clean_reason)


def _pending_verify_stop(
    store: Store, tr: trace.Run, run_id: int, plan: Plan, snap: guard.BeforeSnapshot,
    reason: str, now_fn: Callable[[], float], *, version_after: str = "",
) -> RunOutcome:
    return _finalize(
        store, tr, run_id, plan_name=plan.family, step="needs_password", version_before=snap.version,
        version_after=version_after or snap.version, status="stopped", db_status="pending_verify",
        restored=False, reason=reason, now_fn=now_fn,
    )


def _after_stopped_or_not_offered(
    store: Store, data_dir: Path, run_id: int, tr: trace.Run, plan: Plan, snap: guard.BeforeSnapshot,
    step_out: cu_steps.StepOutcome, *, version_wanted: str, launched_by_bosun: bool, deps: _RunnerDeps,
) -> RunOutcome:
    if step_out.status == "stopped" and step_out.mutated and step_out.needs_password:
        return _pending_verify_stop(store, tr, run_id, plan, snap, step_out.reason, deps.now)
    if step_out.status == "stopped" and step_out.mutated:
        cu_store.update_run(store, run_id, step="after_check")
        _update_active(step="after_check")
        with trace.span("inapp", "after_check", plan=plan.family, bundle_id=snap.bundle_id) as sp:
            res = guard.after(
                snap, store=store, kept_root=guard.kept_root_for(data_dir), ok=False, mutated=True,
                failure_reason=step_out.reason, verify_only=True, launch_fn=deps.launch_bg,
                run=deps.run_cmd, read=deps.read_app, pause=deps.pause, clock=deps.clock,
            )
            sp.set(status=res.status, restored=res.restored, version_after=res.version_after)
        return _finalize(
            store, tr, run_id, plan_name=plan.family, step="after_check" if res.restored else step_out.step,
            version_before=snap.version, version_after=res.version_after, status=res.status,
            restored=res.restored, reason=res.reason, now_fn=deps.now,
        )
    if step_out.status == "not_offered" and version_wanted and not step_out.mutated and step_out.acted:
        cu_store.record_verdict(store, snap.bundle_id, snap.version, version_wanted, "not_offered", now=deps.now())
    if launched_by_bosun and step_out.status == "not_offered":
        guard.quit_bundle(snap.bundle_path, deps.run_cmd)
    return _discard_and_finalize(store, tr, run_id, plan, snap, step=step_out.step,
                                 status=step_out.status, reason=step_out.reason, now_fn=deps.now)


def _after_steps(
    store: Store, data_dir: Path, run_id: int, tr: trace.Run, plan: Plan, snap: guard.BeforeSnapshot,
    step_out: cu_steps.StepOutcome, *, version_wanted: str, launched_by_bosun: bool, overall_deadline: float,
    deps: _RunnerDeps, wait_state: str | None = None, check_auth: SecurityAgentFn | None = None,
) -> RunOutcome:
    if step_out.status in ("not_offered", "no_update_staged", "stopped"):
        return _after_stopped_or_not_offered(
            store, data_dir, run_id, tr, plan, snap, step_out,
            version_wanted=version_wanted, launched_by_bosun=launched_by_bosun, deps=deps,
        )
    auth_fn = check_auth or deps.security_agent_fn
    cu_store.update_run(store, run_id, step="after_check")
    _update_active(step="after_check")
    resolved_wait = wait_state if wait_state is not None else (
        _wait_for_install_completion(snap, overall_deadline, deps, check_auth=auth_fn)
        if step_out.mutated and (step_out.ok or step_out.helper_died) else "changed"
    )
    if resolved_wait == "needs_password":
        why = f"{snap.app_name} is asking for your administrator password; finish the update in {snap.app_name}."
        return _pending_verify_stop(store, tr, run_id, plan, snap, why, deps.now)
    if resolved_wait == "mid_swap":
        why = f"{snap.app_name} is still installing; check back after it finishes."
        return _finalize(store, tr, run_id, plan_name=plan.family, step="after_check", version_before=snap.version,
                         version_after="", status="partial", restored=False, reason=why, now_fn=deps.now)
    with trace.span("inapp", "after_check", plan=plan.family, bundle_id=snap.bundle_id) as sp:
        res = guard.after(
            snap, store=store, kept_root=guard.kept_root_for(data_dir), ok=step_out.ok, mutated=step_out.mutated,
            failure_reason=step_out.reason, helper_died=step_out.helper_died, launch_fn=deps.launch_bg,
            check_auth=auth_fn, run=deps.run_cmd, read=deps.read_app, pause=deps.pause, clock=deps.clock,
        )
        sp.set(status=res.status, restored=res.restored, version_after=res.version_after)
    if res.status == "needs_password":
        return _pending_verify_stop(store, tr, run_id, plan, snap, res.reason, deps.now, version_after=res.version_after)
    if res.status == "not_offered" and version_wanted and not step_out.mutated and step_out.acted:
        cu_store.record_verdict(store, snap.bundle_id, snap.version, version_wanted, "not_offered", now=deps.now())
    if launched_by_bosun and res.ok:
        guard.quit_bundle(snap.bundle_path, deps.run_cmd)
    final_step = "after_check" if (step_out.ok or res.ok or res.restored) else step_out.step
    return _finalize(store, tr, run_id, plan_name=plan.family, step=final_step, version_before=snap.version,
                     version_after=res.version_after, status=res.status, restored=res.restored, reason=res.reason, now_fn=deps.now)


def _reason_for_actor(actor: str) -> str:
    if registry.is_agent(actor):
        return "agent_in_app_update"
    if actor == registry.ASSISTANT:
        return "assistant_in_app_update"
    return "offer_in_app_update" if registry.is_automation(actor) else "in_app_update"


def _run_session_body(
    store: Store, run_id: int, sess: Any, plan: Plan, snap: guard.BeforeSnapshot,
    state: dict[str, Any], overall_deadline: float, deps: _RunnerDeps,
) -> tuple[cu_steps.StepOutcome, str | None]:
    step_out = cu_steps.run_plan_steps(
        store, run_id, sess, plan, snap, state, overall_deadline=overall_deadline,
        on_step=lambda name: _update_active(step=name), pause=deps.pause, clock=deps.clock,
        staged_fn=deps.staged_fn, relaunch_fn=deps.relaunch_fn,
        verify_bundle_fn=lambda s: guard.verify_bundle(s, run=deps.run_cmd, read=deps.read_app, pause=deps.pause),
        staged_stable_s=deps.staged_stable_s, no_update_wait_s=deps.no_update_wait_s,
    )
    pre_wait: str | None = None
    if step_out.ok and step_out.mutated:
        check_auth = deps.security_agent_fn or (lambda: cu_steps.security_agent_active(sess))
        pre_wait = _wait_for_install_completion(snap, overall_deadline, deps, check_auth=check_auth)
    return step_out, pre_wait


def _discard_and_finalize(
    store: Store, tr: trace.Run, run_id: int, plan: Plan, snap: guard.BeforeSnapshot,
    *, step: str, status: str, reason: str, now_fn: Callable[[], float],
) -> RunOutcome:
    cu_staging.discard_copy(snap.kept_copy)
    return _finalize(store, tr, run_id, plan_name=plan.family, step=step, version_before=snap.version,
                     version_after=snap.version, status=status, restored=False, reason=reason, now_fn=now_fn)


def _execute_in_session(
    store: Store, data_dir: Path, run_id: int, tr: trace.Run, plan: Plan, snap: guard.BeforeSnapshot,
    *, version_wanted: str, actor: str, deps: _RunnerDeps,
) -> RunOutcome:
    state: dict[str, Any] = {"mutated": False, "acted": False, "last_step": plan.steps[0].name, "activated": [False]}
    launched_by_bosun, overall_deadline, pre_wait = False, deps.clock() + plan.timeout_s, None
    try:
        with deps.open_session(
            data_dir, bundle_id=snap.bundle_id, bundle_path=snap.bundle_path,
            reason=_reason_for_actor(actor), timeout=min(plan.timeout_s, cu_helper.MAX_SESSION_DEADLINE_S),
        ) as sess:
            ok_start, launched_by_bosun, start_err = _ensure_running(snap.bundle_path, deps)
            if not ok_start:
                return _discard_and_finalize(store, tr, run_id, plan, snap, step="launch", status="failed", reason=start_err, now_fn=deps.now)
            step_out, pre_wait = _run_session_body(store, run_id, sess, plan, snap, state, overall_deadline, deps)
            auth_fn = deps.security_agent_fn or (lambda: cu_steps.security_agent_active(sess))
            return _after_steps(
                store, data_dir, run_id, tr, plan, snap, step_out, version_wanted=version_wanted,
                launched_by_bosun=launched_by_bosun, overall_deadline=overall_deadline,
                deps=deps, wait_state=pre_wait, check_auth=auth_fn,
            )
    except cu_helper.HelperDeclined as exc:
        return _discard_and_finalize(store, tr, run_id, plan, snap, step="confirm_dialog", status="cancelled",
                                     reason=str(exc) or "Cancelled by user", now_fn=deps.now)
    except cu_helper.HelperError as exc:
        if not state["mutated"]:
            return _discard_and_finalize(store, tr, run_id, plan, snap, step="helper", status="failed", reason=str(exc), now_fn=deps.now)
        step_out = cu_steps.StepOutcome(
            False, "failed", str(state["last_step"]), True,
            f"Bosun Helper session ended during {state['last_step']}: {exc}",
            helper_died=True, acted=bool(state.get("acted")),
        )
    return _after_steps(
        store, data_dir, run_id, tr, plan, snap, step_out, version_wanted=version_wanted,
        launched_by_bosun=launched_by_bosun, overall_deadline=overall_deadline, deps=deps, wait_state=pre_wait,
    )


def _run_preflight_and_session(
    store: Store, data_dir: Path, item: Mapping[str, Any], tr: trace.Run, rid: int,
    plan: Plan | None, bundle_id: str, actor: str, deps: _RunnerDeps,
) -> RunOutcome:
    app_name, v_before, v_wanted = str(item.get("name") or ""), str(item.get("installed") or ""), str(item.get("available") or "")
    plan_name = plan.family if plan is not None else ""
    if not machine.IS_MAC or plan is None:
        why = cu_policy.MAC_ONLY_MSG if not machine.IS_MAC else f"No scripted Tier 1 plan for {app_name or bundle_id}."
        return _finalize(store, tr, rid, plan_name=plan_name if not machine.IS_MAC else "", step="before_check",
                         version_before=v_before, version_after=v_before, status="failed", restored=False, reason=why, now_fn=deps.now)
    cu_recovery.reconcile_pending_verifications(
        store, kept_root=guard.kept_root_for(data_dir), bundle_id=bundle_id, now=deps.now(),
        run_cmd=deps.run_cmd, read_app_fn=deps.read_app, home=deps.home, pause=deps.pause, force_settle=True,
    )
    with trace.span("inapp", "before_check", plan=plan.family, bundle_id=bundle_id) as sp:
        snap, err = guard.before(str(item.get("location") or ""), kept_root=guard.kept_root_for(data_dir),
                                 app_name=app_name, run=deps.run_cmd, read=deps.read_app, home=deps.home)
        if err or snap is None:
            sp.fail(err or "pre-update check failed")
            return _finalize(store, tr, rid, plan_name=plan.family, step="before_check", version_before=v_before,
                             version_after=v_before, status="failed", restored=False, reason=err or "Pre-update check failed.", now_fn=deps.now)
        sp.set(version=snap.version, team=snap.team, kept=snap.kept_copy is not None)
        cu_store.update_run(store, rid, version_before=snap.version, plan=plan.family)
    return _execute_in_session(store, data_dir, rid, tr, plan, snap, version_wanted=v_wanted, actor=actor, deps=deps)


def run_tier1(
    store: Store, data_dir: Path, item: Mapping[str, Any], *,
    actor: str = "user", trace_id: str | None = None, run_id: int | None = None, lock_held: bool = False,
    open_session_fn: OpenSessionFn | None = None, run_cmd: Callable[..., proc.Result] | None = None,
    read_app_fn: Callable[[Path], App | None] | None = None, launch_bg_fn: LaunchFn | None = None,
    staged_fn: cu_steps.StagedFn | None = None, relaunch_fn: cu_steps.RelaunchFn | None = None,
    security_agent_fn: SecurityAgentFn | None = None,
    pause: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
    now_fn: Callable[[], float] = time.time, home: Path | None = None, restart_wait_s: float | None = None,
    staged_stable_s: float | None = None, no_update_wait_s: float | None = None,
) -> RunOutcome:
    """Execute a Tier 1 scripted in-app update with single-run lock, before/after guard, and tracing."""
    deps = _RunnerDeps(
        open_session_fn or cu_helper.open_session, run_cmd or proc.run, read_app_fn or read_app,
        launch_bg_fn or _default_launch_bg, pause, clock, now_fn, home, restart_wait_s,
        staged_fn or _default_staged, relaunch_fn or _default_relaunch, security_agent_fn,
        config.BUNDLE_STABLE_S if staged_stable_s is None else staged_stable_s,
        config.CHROMIUM_NO_UPDATE_WAIT_S if no_update_wait_s is None else no_update_wait_s,
    )
    item_key, app_name = str(item.get("key") or ""), str(item.get("name") or "")
    v_before, v_wanted = str(item.get("installed") or ""), str(item.get("available") or "")
    bundle_id, is_sparkle = cu_store.resolve_item_bundle(item)
    plan = plan_for(bundle_id, is_sparkle=is_sparkle, kind=str(item.get("kind") or ""))
    if not lock_held and not try_acquire({"item_key": item_key, "bundle_id": bundle_id, "app_name": app_name, "step": "starting"}):
        raise RuntimeError("Another in-app update is already running")
    try:
        with trace.run("in_app_update", subject=item_key or bundle_id, actor=actor, trace_id=trace_id) as tr:
            rid = run_id if run_id is not None else cu_store.create_run(
                store, trace_id=tr.trace_id, item_key=item_key, bundle_id=bundle_id, app_name=app_name,
                tier=1, plan=plan.family if plan is not None else "", version_before=v_before,
                version_wanted=v_wanted, actor=actor, step="before_check", now=deps.now(),
            )
            return _run_preflight_and_session(store, data_dir, item, tr, rid, plan, bundle_id, actor, deps)
    finally:
        release_lock()


__all__ = [
    "CHROMIUM_PLAN", "DEFAULT_NOT_OFFERED_PHRASES", "DOCKER_PLAN", "FIREFOX_PLAN", "SPARKLE_PLAN", "SPOTIFY_PLAN",
    "SQUIRREL_PLAN", "ZOOM_PLAN", "MatchResult", "Plan", "RunOutcome", "Step", "active_state", "detect_not_offered",
    "is_busy", "match_step", "normalize_label", "plan_for", "release_lock", "run_tier1", "sparkle_localized_strings",
    "try_acquire",
]
