"""Plan step execution loop and direct-menu fallback for Tier 1 in-app updates."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import inspect
from pathlib import Path
from typing import Any

from .. import config, relaunch, trace
from ..store import Store
from . import guard, helper as cu_helper, policy as cu_policy, store as cu_store
from .plans import MatchResult, Plan, Step, detect_not_offered, match_step, sparkle_localized_map
from .tree import AxTree, prune_tree

POLL_SLEEP_S = 1.0
StagedFn = Callable[[str, Path], str | None]
RelaunchFn = Callable[..., tuple[bool, str]]
VerifyBundleFn = Callable[[guard.BeforeSnapshot], str]


@dataclass(frozen=True)
class StepOutcome:
    """Outcome of executing a Tier 1 plan's UI steps inside a confirmed helper session."""

    ok: bool
    status: str  # ok | not_offered | no_update_staged | stopped | failed
    step: str
    mutated: bool
    reason: str
    helper_died: bool = False
    acted: bool = False
    needs_password: bool = False


def security_agent_active(sess: Any) -> bool:
    """Ask the active helper session's `state` verb whether an OS auth prompt is on screen.

    Intentionally system-wide fail-safe: macOS auth prompts are owned by system processes
    (SecurityAgent/authorizationhost/LocalAuthentication/coreautha), not the target app's PID.
    """
    try:
        reply = sess.call("state")
    except cu_helper.HelperError:
        return False
    return isinstance(reply, dict) and reply.get("ok") is True and bool(reply.get("security_agent_active"))


def _password_stop(snap: guard.BeforeSnapshot, mutated: bool, acted: bool, step: str = "needs_password") -> StepOutcome:
    tail = "finish this update yourself." if mutated else f"finish in {snap.app_name}."
    return StepOutcome(
        False, "stopped", step, mutated,
        f"{snap.app_name} is asking for your password; {tail}",
        acted=acted, needs_password=True,
    )


def _later_step_ready(ax: AxTree, plan: Plan, idx: int, localized: dict[str, tuple[str, ...]]) -> bool:
    for later in plan.steps[idx + 1 :]:
        res = match_step(
            ax, later, extra_titles=localized.get(later.name, ()),
            not_offered_phrases=plan.not_offered_phrases, allow_not_offered=False,
        )
        if res.outcome == "matched":
            return True
    return False


def _menu_root_candidates(app_name: str, step: Step) -> tuple[str, ...]:
    out: list[str] = []
    for root in (app_name, *step.menu_roots):
        if root and root not in out:
            out.append(root)
    return tuple(out)


def _try_direct_menu(
    sess: Any, app_name: str, step: Step, extra: tuple[str, ...], activated: list[bool],
) -> tuple[bool, bool, str]:
    """Fallback when helper `tree` omits menu roots: activate once, then poll menu titles without re-activating."""
    use_extras = step.section == "menu_extras"
    roots = _menu_root_candidates(app_name, step)
    for title in (t for t in (*step.titles, *extra) if t.strip()):
        for root in roots:
            do_activate = (not use_extras) and (not activated[0])
            if not use_extras:
                activated[0] = True
            params: dict[str, Any] = {"titles": [root, title], "activate": do_activate}
            if use_extras:
                params["extras"] = True
            reply = sess.call("menu", params=params)
            if reply.get("ok") is True:
                return True, False, ""
            if reply.get("error") not in ("menu_item_not_found", "menu_not_found"):
                return False, True, str(reply.get("message") or reply.get("error") or "menu action failed")
    return False, False, f"Menu item not found at step {step.name}."


def _execute_matched_action(sess: Any, step: Step, m: MatchResult, app_name: str) -> str:
    if step.action == "menu":
        titles = list(m.menu_titles) if m.menu_titles else [app_name, m.node.title if m.node else step.titles[0]]
        params: dict[str, Any] = {"titles": titles}
        if step.section == "menu_extras":
            params["extras"] = True
        reply = sess.call("menu", params=params)
    else:
        assert m.node is not None
        reply = sess.call("press", params={"root": m.node.root, "path": list(m.node.path), "role": m.node.role, "title": m.node.title})
    return "" if reply.get("ok") is True else str(reply.get("message") or reply.get("error") or f"helper rejected {step.action}")


def _eval_tree(
    sess: Any, plan: Plan, idx: int, ax: AxTree, *,
    snap: guard.BeforeSnapshot, localized: dict[str, tuple[str, ...]], state: dict[str, Any],
) -> StepOutcome | None:
    """Evaluate one pruned tree for `plan.steps[idx]`. Returns `StepOutcome` if decided, or None to keep polling."""
    step, mutated, acted = plan.steps[idx], bool(state["mutated"]), bool(state.get("acted"))
    extra = localized.get(step.name, ())
    if step.optional and _later_step_ready(ax, plan, idx, localized):
        return StepOutcome(True, "ok", step.name, mutated, "", acted=acted)
    install_steps = tuple((s, localized.get(s.name, ())) for s in plan.steps if s.mutates)
    plan_windows = tuple(w for s in plan.steps for w in s.window_titles)
    m = match_step(
        ax, step, extra_titles=extra, not_offered_phrases=plan.not_offered_phrases,
        install_steps=install_steps, allow_not_offered=acted, plan_window_titles=plan_windows,
    )
    if m.outcome == "password":
        return _password_stop(snap, mutated, acted, step=step.name)
    if m.outcome == "not_offered" and not mutated and acted:
        return StepOutcome(False, "not_offered", step.name, mutated, f"{snap.app_name} is up to date ({m.reason}).", acted=True)
    if m.outcome == "modal_blocked":
        return StepOutcome(False, "stopped", step.name, mutated, f"{snap.app_name} has a window open that needs you; close it and try again.", acted=acted)
    if m.outcome == "matched":
        if step.mutates:
            state["mutated"] = True
        err = _execute_matched_action(sess, step, m, snap.app_name)
        if not err:
            state["acted"] = True
            return StepOutcome(True, "ok", step.name, bool(state["mutated"]), "", acted=True)
        return StepOutcome(False, "failed", step.name, bool(state["mutated"]), f"Step {step.name} failed: {err}", acted=bool(state.get("acted")))
    return _eval_missing(sess, idx, step, ax, m, extra, snap=snap, state=state)


def _eval_missing(
    sess: Any, idx: int, step: Step, ax: AxTree, m: MatchResult, extra: tuple[str, ...], *,
    snap: guard.BeforeSnapshot, state: dict[str, Any],
) -> StepOutcome | None:
    mutated, acted = bool(state["mutated"]), bool(state.get("acted"))
    menu_empty = (not ax.menu_extras) if step.section == "menu_extras" else (not ax.menu_bar)
    if m.outcome == "missing" and step.action == "menu" and menu_empty:
        if step.mutates:
            state["mutated"] = True
        clicked, fatal, err = _try_direct_menu(sess, snap.app_name, step, extra, state["activated"])
        if clicked:
            state["acted"] = True
            return StepOutcome(True, "ok", step.name, bool(state["mutated"]), "", acted=True)
        if not mutated and step.mutates and not fatal:
            state["mutated"] = False
        if fatal or (idx == 0 and not mutated):
            return StepOutcome(False, "failed", step.name, bool(state["mutated"]), err, acted=acted)
    elif idx == 0 and not mutated:
        return StepOutcome(False, "failed", step.name, mutated, f"Step {step.name} failed: {m.reason}", acted=acted)
    return None


def _run_one_step(
    sess: Any, plan: Plan, idx: int, *,
    snap: guard.BeforeSnapshot, localized: dict[str, tuple[str, ...]],
    overall_deadline: float, state: dict[str, Any],
    pause: Callable[[float], None], clock: Callable[[], float],
) -> StepOutcome:
    step = plan.steps[idx]
    step_deadline = min(overall_deadline, clock() + step.timeout_s)
    while True:
        raw = sess.call("tree")
        if raw.get("ok") is False:
            if raw.get("error") == "app_not_running":
                if security_agent_active(sess):
                    return _password_stop(snap, bool(state["mutated"]), bool(state.get("acted")))
                if state["mutated"]:
                    return StepOutcome(True, "ok", step.name, True, "", acted=bool(state.get("acted")))
            err = str(raw.get("message") or raw.get("error") or "could not read app UI")
            return StepOutcome(False, "failed", step.name, bool(state["mutated"]), f"Step {step.name} failed: {err}", acted=bool(state.get("acted")))
        decided = _eval_tree(sess, plan, idx, prune_tree(raw, app_version=snap.version), snap=snap, localized=localized, state=state)
        if decided is not None:
            return decided
        if clock() >= step_deadline:
            return StepOutcome(False, "failed", step.name, bool(state["mutated"]), f"Timed out at step {step.name}.", acted=bool(state.get("acted")))
        pause(min(POLL_SLEEP_S, max(0.05, step_deadline - clock())))


def _check_post_press_password(sess: Any, snap: guard.BeforeSnapshot, *, acted: bool = True) -> StepOutcome | None:
    """Check both `tree` and `state` after a mutating press to detect a password or SecurityAgent prompt."""
    try:
        raw = sess.call("tree")
    except cu_helper.HelperError:
        raw = None
    if isinstance(raw, dict) and raw.get("ok") is not False:
        ax = prune_tree(raw, app_version=snap.version)
        if ax.has_password_field or ax.security_agent_active:
            return _password_stop(snap, True, acted)
    if security_agent_active(sess):
        return _password_stop(snap, True, acted)
    return None


def _poll_chromium_staged(
    sess: Any, plan: Plan, snap: guard.BeforeSnapshot, app_id: str, *,
    overall_deadline: float, staged_fn: StagedFn,
    pause: Callable[[float], None], clock: Callable[[], float],
    staged_stable_s: float = config.BUNDLE_STABLE_S,
    no_update_wait_s: float = config.CHROMIUM_NO_UPDATE_WAIT_S,
) -> tuple[str | None, StepOutcome | None]:
    """Poll tree (password/up-to-date) and `relaunch.staged()` until stable for `staged_stable_s` or bounded wait."""
    started = clock()
    no_update_deadline = min(overall_deadline, started + no_update_wait_s)
    last_staged: str | None = None
    staged_since: float | None = None
    while True:
        raw = sess.call("tree")
        if raw.get("ok") is False:
            if raw.get("error") == "app_not_running" and security_agent_active(sess):
                return None, _password_stop(snap, False, True)
            err = str(raw.get("message") or raw.get("error") or "could not read app UI")
            return None, StepOutcome(False, "failed", "wait_staged", False, f"Step wait_staged failed: {err}", acted=True)
        ax = prune_tree(raw, app_version=snap.version)
        if ax.has_password_field or ax.security_agent_active:
            return None, _password_stop(snap, False, True, step="wait_staged")
        up_to_date = detect_not_offered(ax, plan.not_offered_phrases)
        if up_to_date:
            return None, StepOutcome(False, "not_offered", "wait_staged", False, f"{snap.app_name} is up to date ({up_to_date}).", acted=True)
        staged_ver = staged_fn(app_id, snap.bundle_path)
        now = clock()
        if staged_ver:
            if staged_ver != last_staged:
                last_staged, staged_since = staged_ver, now
            if staged_stable_s <= 0.0 or (staged_since is not None and now - staged_since >= staged_stable_s):
                return staged_ver, None
        else:
            last_staged, staged_since = None, None
            if no_update_wait_s > 0.0 and now >= no_update_deadline:
                return None, StepOutcome(
                    False, "no_update_staged", "wait_staged", False,
                    f"{snap.app_name} has no update ready yet (none staged within {int(no_update_wait_s)}s); check back later.",
                    acted=True,
                )
        if now >= overall_deadline:
            return None, StepOutcome(False, "failed", "wait_staged", False, f"Timed out waiting for {snap.app_name} to download its update.", acted=True)
        pause(min(POLL_SLEEP_S, max(0.05, overall_deadline - now)))


def _call_relaunch(
    relaunch_fn: RelaunchFn, app_id: str, bundle_path: Path, verify_fn: relaunch.VerifyFn,
) -> tuple[bool, str]:
    params = inspect.signature(relaunch_fn).parameters.values()
    accepts_verify = any(p.name == "verify_fn" or p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    if accepts_verify:
        return relaunch_fn(app_id, bundle_path, verify_fn=verify_fn)
    return relaunch_fn(app_id, bundle_path)


def _relaunch_with_verify(
    plan: Plan, snap: guard.BeforeSnapshot, state: dict[str, Any],
    app_id: str, relaunch_fn: RelaunchFn, verify_cb: VerifyBundleFn,
) -> StepOutcome:
    pre_launch_failed = [False]

    def _pre_launch_verify(_path: Path) -> str:
        err = verify_cb(snap)
        if err:
            pre_launch_failed[0] = True
        return err

    with trace.span("inapp", "relaunch", plan=plan.family, bundle_id=snap.bundle_id) as sp:
        ok_rel, msg_rel = _call_relaunch(relaunch_fn, app_id, snap.bundle_path, _pre_launch_verify)
        sp.set(ok=ok_rel)
        if not ok_rel and pre_launch_failed[0]:
            state["last_step"] = "verify_staged"
            return StepOutcome(False, "failed", "verify_staged", True, msg_rel, acted=True)
        return StepOutcome(ok_rel, "ok" if ok_rel else "stopped", "relaunch", True, msg_rel, acted=True)


def _run_chromium_relaunch(
    store: Store, run_id: int, sess: Any, plan: Plan, snap: guard.BeforeSnapshot,
    state: dict[str, Any], *, overall_deadline: float, on_step: Callable[[str], None],
    staged_fn: StagedFn | None, relaunch_fn: RelaunchFn | None, verify_bundle_fn: VerifyBundleFn | None,
    pause: Callable[[float], None], clock: Callable[[], float],
    staged_stable_s: float = config.BUNDLE_STABLE_S, no_update_wait_s: float = config.CHROMIUM_NO_UPDATE_WAIT_S,
) -> StepOutcome:
    """Wait for Chromium's update to stage stably, verify signer/Gatekeeper/bundle ID, then relaunch."""
    app_id = cu_policy.chromium_relaunch_id(snap.bundle_id)
    if not app_id or staged_fn is None or relaunch_fn is None:
        return StepOutcome(False, "failed", "wait_staged", False, f"No relaunch handler for {snap.app_name}.", acted=bool(state.get("acted")))
    state["last_step"] = "wait_staged"
    cu_store.update_run(store, run_id, step="wait_staged")
    on_step("wait_staged")
    with trace.span("inapp", "wait_staged", plan=plan.family, bundle_id=snap.bundle_id) as sp:
        staged_ver, stop_out = _poll_chromium_staged(
            sess, plan, snap, app_id, overall_deadline=overall_deadline, staged_fn=staged_fn,
            pause=pause, clock=clock, staged_stable_s=staged_stable_s, no_update_wait_s=no_update_wait_s,
        )
        if stop_out is not None:
            sp.fail(stop_out.reason) if stop_out.status == "failed" else sp.set(outcome=stop_out.status)
            return stop_out
        sp.set(outcome="staged", staged_version=staged_ver or "")
    verify_cb = verify_bundle_fn or (lambda s: guard.verify_bundle(s, pause=pause))
    verify_err = verify_cb(snap)
    if verify_err:
        state["last_step"], state["mutated"] = "verify_staged", True
        return StepOutcome(False, "failed", "verify_staged", True, verify_err, acted=True)
    state["last_step"], state["mutated"] = "relaunch", True
    cu_store.update_run(store, run_id, step="relaunch")
    on_step("relaunch")
    return _relaunch_with_verify(plan, snap, state, app_id, relaunch_fn, verify_cb)


def run_plan_steps(
    store: Store, run_id: int, sess: Any, plan: Plan, snap: guard.BeforeSnapshot,
    state: dict[str, Any], *,
    overall_deadline: float,
    on_step: Callable[[str], None],
    pause: Callable[[float], None],
    clock: Callable[[], float],
    staged_fn: StagedFn | None = None,
    relaunch_fn: RelaunchFn | None = None,
    verify_bundle_fn: VerifyBundleFn | None = None,
    staged_stable_s: float = config.BUNDLE_STABLE_S,
    no_update_wait_s: float = config.CHROMIUM_NO_UPDATE_WAIT_S,
) -> StepOutcome:
    """Execute all steps in `plan` inside an active confirmed helper session."""
    state.setdefault("acted", False)
    step_keys = {s.name: s.sparkle_keys for s in plan.steps if plan.localized_titles and s.sparkle_keys}
    localized = sparkle_localized_map(snap.bundle_path, step_keys) if step_keys else {}
    for idx, step in enumerate(plan.steps):
        state["last_step"] = step.name
        cu_store.update_run(store, run_id, step=step.name)
        on_step(step.name)
        with trace.span("inapp", step.name, plan=plan.family, bundle_id=snap.bundle_id) as sp:
            out = _run_one_step(
                sess, plan, idx, snap=snap, localized=localized,
                overall_deadline=overall_deadline, state=state, pause=pause, clock=clock,
            )
            sp.set(outcome=out.status, mutated=out.mutated)
            if not out.ok:
                if out.status == "failed":
                    sp.fail(out.reason)
                return out
    if plan.post_action == "chromium_relaunch":
        return _run_chromium_relaunch(
            store, run_id, sess, plan, snap, state,
            overall_deadline=overall_deadline, on_step=on_step,
            staged_fn=staged_fn, relaunch_fn=relaunch_fn, verify_bundle_fn=verify_bundle_fn,
            pause=pause, clock=clock, staged_stable_s=staged_stable_s, no_update_wait_s=no_update_wait_s,
        )
    if state["mutated"]:
        pw_stop = _check_post_press_password(sess, snap, acted=bool(state.get("acted")))
        if pw_stop is not None:
            return pw_stop
    return StepOutcome(True, "ok", str(state["last_step"]), bool(state["mutated"]), "", acted=bool(state.get("acted")))
