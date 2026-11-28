"""Tier 1 scripted in-app updates: plans, pure AX matcher, single-run lock, and Sparkle/Squirrel runner."""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import machine, proc, registry, trace
from .collectors.mac import App, app_is_newer, read_app
from .computer_use import guard, helper as cu_helper, policy as cu_policy, staging as cu_staging, store as cu_store
from .computer_use.plans import (
    DEFAULT_NOT_OFFERED_PHRASES, SPARKLE_PLAN, SQUIRREL_PLAN, MatchResult, Plan, Step,
    detect_not_offered, match_step, normalize_label, plan_for, sparkle_localized_map, sparkle_localized_strings,
)
from .computer_use.tree import AxTree, prune_tree
from .store import Store

log = logging.getLogger(__name__)

POLL_SLEEP_S = 1.0
LAUNCH_WAIT_S = 15.0
RESTART_WAIT_S = 20.0

_RUN_LOCK = threading.Lock()
_ACTIVE: dict[str, Any] | None = None

OpenSessionFn = Callable[..., Any]
LaunchFn = Callable[[Path], None]


@dataclass(frozen=True)
class RunOutcome:
    """Result of one Tier 1 scripted in-app update run."""

    ok: bool
    status: str  # ok | not_offered | cancelled | stopped | failed | restored
    run_id: int
    trace_id: str
    plan: str
    step: str
    version_before: str
    version_after: str
    restored: bool
    reason: str


@dataclass(frozen=True)
class _StepOutcome:
    ok: bool
    status: str  # ok | not_offered | stopped | failed
    step: str
    mutated: bool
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
    restart_wait_s: float = RESTART_WAIT_S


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


def _default_launch_bg(bundle_path: Path) -> None:
    subprocess.Popen(
        ["/usr/bin/open", "-g", "-a", str(bundle_path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )


def _session_running(sess: Any) -> bool:
    try:
        reply = sess.call("state")
    except cu_helper.HelperError:
        return False
    return bool(reply.get("ok") and reply.get("running"))


def _ensure_running(sess: Any, bundle_path: Path, deps: _RunnerDeps) -> tuple[bool, bool, str]:
    """Return `(ok, launched_by_bosun, err)`. Launches in background if the app is not currently running."""
    if _session_running(sess):
        return True, False, ""
    try:
        deps.launch_bg(bundle_path)
    except OSError as exc:
        return False, False, f"Could not launch {bundle_path.stem}: {exc}"
    end = deps.clock() + LAUNCH_WAIT_S
    while deps.clock() < end:
        if _session_running(sess):
            return True, True, ""
        deps.pause(min(0.5, max(0.05, end - deps.clock())))
    return (_session_running(sess), True, "" if _session_running(sess) else f"{bundle_path.stem} did not start in time.")


def _later_step_ready(ax: AxTree, plan: Plan, idx: int, localized: dict[str, tuple[str, ...]]) -> bool:
    for later in plan.steps[idx + 1 :]:
        res = match_step(ax, later, extra_titles=localized.get(later.name, ()), not_offered_phrases=plan.not_offered_phrases)
        if res.outcome == "matched":
            return True
    return False


def _try_direct_menu(
    sess: Any, app_name: str, step: Step, extra: tuple[str, ...], activated: list[bool],
) -> tuple[bool, bool, str]:
    """Fallback when helper `tree` omits `menu_bar`: activate once, then poll menu titles without re-activating."""
    for title in (t for t in (*step.titles, *extra) if t.strip()):
        do_activate, activated[0] = not activated[0], True
        reply = sess.call("menu", params={"titles": [app_name, title], "activate": do_activate})
        if reply.get("ok") is True:
            return True, False, ""
        if reply.get("error") not in ("menu_item_not_found", "menu_not_found"):
            return False, True, str(reply.get("message") or reply.get("error") or "menu action failed")
    return False, False, f"Menu item not found at step {step.name}."


def _execute_matched_action(sess: Any, step: Step, m: MatchResult, app_name: str) -> str:
    if step.action == "menu":
        titles = list(m.menu_titles) if m.menu_titles else [app_name, m.node.title if m.node else step.titles[0]]
        reply = sess.call("menu", params={"titles": titles})
    else:
        assert m.node is not None
        reply = sess.call("press", params={"root": m.node.root, "path": list(m.node.path), "role": m.node.role, "title": m.node.title})
    return "" if reply.get("ok") is True else str(reply.get("message") or reply.get("error") or f"helper rejected {step.action}")


def _eval_tree(
    sess: Any, plan: Plan, idx: int, ax: AxTree, *,
    snap: guard.BeforeSnapshot, localized: dict[str, tuple[str, ...]], mutated: bool, activated: list[bool],
) -> _StepOutcome | None:
    """Evaluate one pruned tree for `plan.steps[idx]`. Returns `_StepOutcome` if decided, or None to keep polling."""
    step = plan.steps[idx]
    extra = localized.get(step.name, ())
    if step.optional and _later_step_ready(ax, plan, idx, localized):
        return _StepOutcome(True, "ok", step.name, mutated, "")
    install_steps = tuple((s, localized.get(s.name, ())) for s in plan.steps if s.mutates)
    m = match_step(ax, step, extra_titles=extra, not_offered_phrases=plan.not_offered_phrases, install_steps=install_steps)
    if m.outcome == "password":
        return _StepOutcome(False, "stopped", step.name, mutated, f"{snap.app_name} is asking for your password: finish in {snap.app_name}.")
    if m.outcome == "not_offered" and not mutated:
        return _StepOutcome(False, "not_offered", step.name, mutated, f"{snap.app_name} is up to date ({m.reason}).")
    if m.outcome == "modal_blocked":
        return _StepOutcome(False, "stopped", step.name, mutated, f"{snap.app_name} has a window open that needs you; close it and try again.")
    if m.outcome == "matched":
        err = _execute_matched_action(sess, step, m, snap.app_name)
        return _StepOutcome(False, "failed", step.name, mutated, f"Step {step.name} failed: {err}") if err else _StepOutcome(True, "ok", step.name, mutated or step.mutates, "")
    if m.outcome == "missing" and step.action == "menu" and not ax.menu_bar:
        clicked, fatal, err = _try_direct_menu(sess, snap.app_name, step, extra, activated)
        if clicked:
            return _StepOutcome(True, "ok", step.name, mutated or step.mutates, "")
        if fatal or (idx == 0 and not mutated):
            return _StepOutcome(False, "failed", step.name, mutated, err)
    elif idx == 0 and not mutated:
        return _StepOutcome(False, "failed", step.name, mutated, f"Step {step.name} failed: {m.reason}")
    return None


def _run_one_step(
    sess: Any, plan: Plan, idx: int, *,
    snap: guard.BeforeSnapshot, localized: dict[str, tuple[str, ...]],
    overall_deadline: float, mutated: bool, activated: list[bool], deps: _RunnerDeps,
) -> _StepOutcome:
    step = plan.steps[idx]
    step_deadline = min(overall_deadline, deps.clock() + step.timeout_s)
    while True:
        raw = sess.call("tree")
        if raw.get("ok") is False:
            if raw.get("error") == "app_not_running" and mutated:
                return _StepOutcome(True, "ok", step.name, mutated, "")
            err = str(raw.get("message") or raw.get("error") or "could not read app UI")
            return _StepOutcome(False, "failed", step.name, mutated, f"Step {step.name} failed: {err}")
        decided = _eval_tree(sess, plan, idx, prune_tree(raw, app_version=snap.version), snap=snap, localized=localized, mutated=mutated, activated=activated)
        if decided is not None:
            return decided
        if deps.clock() >= step_deadline:
            return _StepOutcome(False, "failed", step.name, mutated, f"Timed out at step {step.name}.")
        deps.pause(min(POLL_SLEEP_S, max(0.05, step_deadline - deps.clock())))


def _run_plan_steps(
    store: Store, run_id: int, sess: Any, plan: Plan, snap: guard.BeforeSnapshot, deps: _RunnerDeps,
) -> _StepOutcome:
    step_keys = {s.name: s.sparkle_keys for s in plan.steps if plan.family == "sparkle" and s.sparkle_keys}
    localized = sparkle_localized_map(snap.bundle_path, step_keys) if step_keys else {}
    deadline, mutated, last_step, activated = deps.clock() + plan.timeout_s, False, plan.steps[0].name, [False]
    for idx, step in enumerate(plan.steps):
        last_step = step.name
        cu_store.update_run(store, run_id, step=step.name)
        _update_active(step=step.name)
        with trace.span("inapp", step.name, plan=plan.family, bundle_id=snap.bundle_id) as sp:
            out = _run_one_step(sess, plan, idx, snap=snap, localized=localized, overall_deadline=deadline, mutated=mutated, activated=activated, deps=deps)
            mutated = out.mutated
            sp.set(outcome=out.status, mutated=mutated)
            if not out.ok:
                if out.status == "failed":
                    sp.fail(out.reason)
                return out
    return _StepOutcome(True, "ok", last_step, mutated, "")


def _wait_for_version_change(snap: guard.BeforeSnapshot, deps: _RunnerDeps) -> None:
    end = deps.clock() + deps.restart_wait_s
    while True:
        cur = deps.read_app(snap.bundle_path)
        if cur is not None and app_is_newer(cur.version, snap.version, snap.build):
            return
        if deps.clock() >= end:
            return
        deps.pause(min(POLL_SLEEP_S, max(0.05, end - deps.clock())))


def _finalize(
    store: Store, tr: trace.Run, run_id: int, *,
    plan_name: str, step: str, version_before: str, version_after: str,
    status: str, restored: bool, reason: str, now_fn: Callable[[], float],
) -> RunOutcome:
    clean_reason = cu_store.sanitize_reason(reason)
    cu_store.finish_run(store, run_id, status=status, step=step, version_after=version_after,
                        reason=clean_reason, restored=restored, now=now_fn())
    tr.note(clean_reason) if status in ("ok", "not_offered") else (tr.cancel(clean_reason) if status == "cancelled" else tr.fail(clean_reason))
    return RunOutcome(ok=status == "ok", status=status, run_id=run_id, trace_id=tr.trace_id, plan=plan_name,
                      step=step, version_before=version_before, version_after=version_after, restored=restored, reason=clean_reason)


def _after_steps(
    store: Store, data_dir: Path, run_id: int, tr: trace.Run, plan: Plan, snap: guard.BeforeSnapshot,
    sess: Any, step_out: _StepOutcome, *, version_wanted: str, launched_by_bosun: bool, deps: _RunnerDeps,
) -> RunOutcome:
    if step_out.status in ("not_offered", "stopped"):
        if step_out.status == "not_offered" and version_wanted:
            cu_store.record_verdict(store, snap.bundle_id, snap.version, version_wanted, "not_offered", now=deps.now())
        if launched_by_bosun and step_out.status == "not_offered":
            sess.call("quit")
        cu_staging.discard_copy(snap.kept_copy)
        return _finalize(
            store, tr, run_id, plan_name=plan.family, step=step_out.step, version_before=snap.version,
            version_after=snap.version, status=step_out.status, restored=False, reason=step_out.reason, now_fn=deps.now,
        )
    cu_store.update_run(store, run_id, step="after_check")
    _update_active(step="after_check")
    if step_out.ok:
        _wait_for_version_change(snap, deps)
    with trace.span("inapp", "after_check", plan=plan.family, bundle_id=snap.bundle_id) as sp:
        res = guard.after(
            snap, store=store, kept_root=guard.kept_root_for(data_dir), ok=step_out.ok, mutated=step_out.mutated,
            failure_reason=step_out.reason, quit_fn=lambda: sess.call("quit"), is_running_fn=lambda: _session_running(sess),
            launch_fn=deps.launch_bg, run=deps.run_cmd, read=deps.read_app, pause=deps.pause, clock=deps.clock,
        )
        sp.set(status=res.status, restored=res.restored, version_after=res.version_after)
    if res.status == "not_offered" and version_wanted:
        cu_store.record_verdict(store, snap.bundle_id, snap.version, version_wanted, "not_offered", now=deps.now())
    if launched_by_bosun and res.ok:
        sess.call("quit")
    return _finalize(
        store, tr, run_id, plan_name=plan.family, step=step_out.step if not step_out.ok else "after_check",
        version_before=snap.version, version_after=res.version_after, status=res.status,
        restored=res.restored, reason=res.reason, now_fn=deps.now,
    )


def _reason_for_actor(actor: str) -> str:
    if registry.is_agent(actor):
        return "agent_in_app_update"
    if actor == registry.ASSISTANT:
        return "assistant_in_app_update"
    return "offer_in_app_update" if registry.is_automation(actor) else "in_app_update"


def _execute_in_session(
    store: Store, data_dir: Path, run_id: int, tr: trace.Run, plan: Plan, snap: guard.BeforeSnapshot,
    *, version_wanted: str, actor: str, deps: _RunnerDeps,
) -> RunOutcome:
    reason_code = _reason_for_actor(actor)
    try:
        with deps.open_session(
            data_dir, bundle_id=snap.bundle_id, bundle_path=snap.bundle_path,
            reason=reason_code, timeout=min(plan.timeout_s, cu_helper.MAX_SESSION_DEADLINE_S),
        ) as sess:
            ok_start, launched_by_bosun, start_err = _ensure_running(sess, snap.bundle_path, deps)
            if not ok_start:
                cu_staging.discard_copy(snap.kept_copy)
                return _finalize(
                    store, tr, run_id, plan_name=plan.family, step="launch", version_before=snap.version,
                    version_after=snap.version, status="failed", restored=False, reason=start_err, now_fn=deps.now,
                )
            step_out = _run_plan_steps(store, run_id, sess, plan, snap, deps)
            return _after_steps(
                store, data_dir, run_id, tr, plan, snap, sess, step_out,
                version_wanted=version_wanted, launched_by_bosun=launched_by_bosun, deps=deps,
            )
    except cu_helper.HelperDeclined as exc:
        cu_staging.discard_copy(snap.kept_copy)
        return _finalize(
            store, tr, run_id, plan_name=plan.family, step="confirm_dialog", version_before=snap.version,
            version_after=snap.version, status="cancelled", restored=False,
            reason=str(exc) or "Cancelled by user", now_fn=deps.now,
        )
    except cu_helper.HelperError as exc:
        cu_staging.discard_copy(snap.kept_copy)
        return _finalize(
            store, tr, run_id, plan_name=plan.family, step="helper", version_before=snap.version,
            version_after=snap.version, status="failed", restored=False, reason=str(exc), now_fn=deps.now,
        )


def run_tier1(
    store: Store, data_dir: Path, item: Mapping[str, Any], *,
    actor: str = "user", trace_id: str | None = None, run_id: int | None = None, lock_held: bool = False,
    open_session_fn: OpenSessionFn | None = None, run_cmd: Callable[..., proc.Result] | None = None,
    read_app_fn: Callable[[Path], App | None] | None = None, launch_bg_fn: LaunchFn | None = None,
    pause: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
    now_fn: Callable[[], float] = time.time, home: Path | None = None, restart_wait_s: float = RESTART_WAIT_S,
) -> RunOutcome:
    """Execute a Tier 1 scripted in-app update with single-run lock, before/after guard, and tracing."""
    deps = _RunnerDeps(open_session_fn or cu_helper.open_session, run_cmd or proc.run, read_app_fn or read_app,
                       launch_bg_fn or _default_launch_bg, pause, clock, now_fn, home, restart_wait_s)
    item_key, app_name = str(item.get("key") or ""), str(item.get("name") or "")
    v_before, v_wanted = str(item.get("installed") or ""), str(item.get("available") or "")
    bundle_id, is_sparkle = cu_store.resolve_item_bundle(item)
    plan = plan_for(bundle_id, is_sparkle=is_sparkle, kind=str(item.get("kind") or ""))
    plan_name = plan.family if plan is not None else ""
    if not lock_held and not try_acquire({"item_key": item_key, "bundle_id": bundle_id, "app_name": app_name, "step": "starting"}):
        raise RuntimeError("Another in-app update is already running")
    try:
        with trace.run("in_app_update", subject=item_key or bundle_id, actor=actor, trace_id=trace_id) as tr:
            rid = run_id if run_id is not None else cu_store.create_run(
                store, trace_id=tr.trace_id, item_key=item_key, bundle_id=bundle_id, app_name=app_name,
                tier=1, plan=plan_name, version_before=v_before, version_wanted=v_wanted,
                actor=actor, step="before_check", now=deps.now(),
            )
            if not machine.IS_MAC:
                return _finalize(store, tr, rid, plan_name=plan_name, step="before_check", version_before=v_before,
                                 version_after=v_before, status="failed", restored=False, reason=cu_policy.MAC_ONLY_MSG, now_fn=deps.now)
            if plan is None:
                return _finalize(store, tr, rid, plan_name="", step="before_check", version_before=v_before,
                                 version_after=v_before, status="failed", restored=False,
                                 reason=f"No scripted Tier 1 plan for {app_name or bundle_id}.", now_fn=deps.now)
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
    finally:
        release_lock()


__all__ = [
    "DEFAULT_NOT_OFFERED_PHRASES", "SPARKLE_PLAN", "SQUIRREL_PLAN", "MatchResult", "Plan", "RunOutcome", "Step",
    "active_state", "detect_not_offered", "is_busy", "match_step", "normalize_label", "plan_for",
    "release_lock", "run_tier1", "sparkle_localized_strings", "try_acquire",
]
