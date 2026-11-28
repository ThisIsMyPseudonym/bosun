"""Plan step execution loop and direct-menu fallback for Tier 1 in-app updates."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .. import trace
from ..store import Store
from . import guard, helper as cu_helper, store as cu_store
from .plans import MatchResult, Plan, Step, match_step, sparkle_localized_map
from .tree import AxTree, prune_tree

POLL_SLEEP_S = 1.0


@dataclass(frozen=True)
class StepOutcome:
    """Outcome of executing a Tier 1 plan's UI steps inside a confirmed helper session."""

    ok: bool
    status: str  # ok | not_offered | stopped | failed
    step: str
    mutated: bool
    reason: str
    helper_died: bool = False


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
    snap: guard.BeforeSnapshot, localized: dict[str, tuple[str, ...]], state: dict[str, Any],
) -> StepOutcome | None:
    """Evaluate one pruned tree for `plan.steps[idx]`. Returns `StepOutcome` if decided, or None to keep polling."""
    step, mutated = plan.steps[idx], bool(state["mutated"])
    extra = localized.get(step.name, ())
    if step.optional and _later_step_ready(ax, plan, idx, localized):
        return StepOutcome(True, "ok", step.name, mutated, "")
    install_steps = tuple((s, localized.get(s.name, ())) for s in plan.steps if s.mutates)
    m = match_step(ax, step, extra_titles=extra, not_offered_phrases=plan.not_offered_phrases, install_steps=install_steps)
    if m.outcome == "password":
        return StepOutcome(False, "stopped", step.name, mutated, f"{snap.app_name} is asking for your password; finish in {snap.app_name}.")
    if m.outcome == "not_offered" and not mutated:
        return StepOutcome(False, "not_offered", step.name, mutated, f"{snap.app_name} is up to date ({m.reason}).")
    if m.outcome == "modal_blocked":
        return StepOutcome(False, "stopped", step.name, mutated, f"{snap.app_name} has a window open that needs you; close it and try again.")
    if m.outcome == "matched":
        if step.mutates:
            state["mutated"] = True
        err = _execute_matched_action(sess, step, m, snap.app_name)
        return StepOutcome(False, "failed", step.name, bool(state["mutated"]), f"Step {step.name} failed: {err}") if err else StepOutcome(True, "ok", step.name, bool(state["mutated"]), "")
    if m.outcome == "missing" and step.action == "menu" and not ax.menu_bar:
        if step.mutates:
            state["mutated"] = True
        clicked, fatal, err = _try_direct_menu(sess, snap.app_name, step, extra, state["activated"])
        if clicked:
            return StepOutcome(True, "ok", step.name, bool(state["mutated"]), "")
        if not mutated and step.mutates and not fatal:
            state["mutated"] = False
        if fatal or (idx == 0 and not mutated):
            return StepOutcome(False, "failed", step.name, bool(state["mutated"]), err)
    elif idx == 0 and not mutated:
        return StepOutcome(False, "failed", step.name, mutated, f"Step {step.name} failed: {m.reason}")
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
            if raw.get("error") == "app_not_running" and state["mutated"]:
                return StepOutcome(True, "ok", step.name, True, "")
            err = str(raw.get("message") or raw.get("error") or "could not read app UI")
            return StepOutcome(False, "failed", step.name, bool(state["mutated"]), f"Step {step.name} failed: {err}")
        decided = _eval_tree(sess, plan, idx, prune_tree(raw, app_version=snap.version), snap=snap, localized=localized, state=state)
        if decided is not None:
            return decided
        if clock() >= step_deadline:
            return StepOutcome(False, "failed", step.name, bool(state["mutated"]), f"Timed out at step {step.name}.")
        pause(min(POLL_SLEEP_S, max(0.05, step_deadline - clock())))


def _check_post_press_password(sess: Any, snap: guard.BeforeSnapshot) -> StepOutcome | None:
    """Read the tree once more after the final mutating press to detect a password prompt before closing."""
    try:
        raw = sess.call("tree")
    except cu_helper.HelperError:
        return None
    if not isinstance(raw, dict) or raw.get("ok") is False:
        return None
    ax = prune_tree(raw, app_version=snap.version)
    if ax.has_password_field or ax.security_agent_active:
        return StepOutcome(
            False, "stopped", "post_press", True,
            f"{snap.app_name} is asking for your password; finish this update yourself.",
        )
    return None


def run_plan_steps(
    store: Store, run_id: int, sess: Any, plan: Plan, snap: guard.BeforeSnapshot,
    state: dict[str, Any], *,
    overall_deadline: float,
    on_step: Callable[[str], None],
    pause: Callable[[float], None],
    clock: Callable[[], float],
) -> StepOutcome:
    """Execute all steps in `plan` inside an active confirmed helper session."""
    step_keys = {s.name: s.sparkle_keys for s in plan.steps if plan.family == "sparkle" and s.sparkle_keys}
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
    if state["mutated"]:
        pw_stop = _check_post_press_password(sess, snap)
        if pw_stop is not None:
            return pw_stop
    return StepOutcome(True, "ok", str(state["last_step"]), bool(state["mutated"]), "")
