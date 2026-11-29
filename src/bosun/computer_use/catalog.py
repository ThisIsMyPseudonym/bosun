"""Frozen data definitions and import-time validation for Tier 1 scripted in-app update plans."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, get_args

from . import policy

ActionKind = Literal["menu", "press"]
SectionKind = Literal["menu_bar", "windows", "sheets", "menu_extras", ""]
PostActionKind = Literal["", "chromium_relaunch"]

VALID_ACTIONS: frozenset[str] = frozenset(get_args(ActionKind))
VALID_SECTIONS: frozenset[str] = frozenset(get_args(SectionKind))
VALID_POST_ACTIONS: frozenset[str] = frozenset(get_args(PostActionKind))

DEFAULT_NOT_OFFERED_PHRASES: tuple[str, ...] = (
    "you're up to date",
    "you are up to date",
    "already up to date",
    "is up to date",
    "newest version available",
    "latest version",
    "no updates available",
    "no update available",
    "up-to-date",
)


@dataclass(frozen=True)
class Step:
    """One bounded scripted UI step matched strictly by role, title, or identifier against a pruned tree."""

    name: str
    action: ActionKind
    role: str
    titles: tuple[str, ...]
    identifiers: tuple[str, ...] = ()
    section: SectionKind = "windows"
    timeout_s: float = 30.0
    optional: bool = False
    mutates: bool = False
    sparkle_keys: tuple[str, ...] = ()
    menu_roots: tuple[str, ...] = ()
    window_titles: tuple[str, ...] = ()


@dataclass(frozen=True)
class Plan:
    """A fixed Tier 1 update sequence for one app family."""

    family: str
    steps: tuple[Step, ...]
    timeout_s: float = 600.0
    not_offered_phrases: tuple[str, ...] = DEFAULT_NOT_OFFERED_PHRASES
    post_action: PostActionKind = ""
    localized_titles: bool = False


SPARKLE_PLAN = Plan(
    family="sparkle",
    timeout_s=600.0,
    localized_titles=True,
    steps=(
        Step(
            name="open_check",
            action="menu",
            role="AXMenuItem",
            titles=("Check for Updates…", "Check for Updates...", "Check for Updates"),
            section="menu_bar",
            timeout_s=30.0,
            sparkle_keys=("Check for Updates…", "Check for Updates..."),
            menu_roots=("Help",),
        ),
        Step(
            name="install_update",
            action="press",
            role="AXButton",
            titles=("Install Update", "Download and Install", "Update"),
            identifiers=("install-update",),
            section="windows",
            timeout_s=60.0,
            optional=True,
            mutates=True,
            sparkle_keys=("Install Update",),
        ),
        Step(
            name="install_and_relaunch",
            action="press",
            role="AXButton",
            titles=("Install and Relaunch", "Restart and Install", "Relaunch"),
            identifiers=("install-relaunch",),
            section="windows",
            timeout_s=540.0,
            mutates=True,
            sparkle_keys=("Install and Relaunch",),
        ),
    ),
)

SQUIRREL_PLAN = Plan(
    family="squirrel",
    timeout_s=600.0,
    steps=(
        Step(
            name="open_check",
            action="menu",
            role="AXMenuItem",
            titles=("Check for Updates…", "Check for Updates...", "Check for Updates"),
            section="menu_bar",
            timeout_s=30.0,
            optional=True,
            menu_roots=("Code",),
        ),
        Step(
            name="restart_to_update",
            action="menu",
            role="AXMenuItem",
            titles=(
                "Restart to Update",
                "Restart to Update…",
                "Restart to Update...",
                "Restart to Install Update",
                "Install Update",
            ),
            section="menu_bar",
            timeout_s=570.0,
            mutates=True,
            menu_roots=("Code",),
        ),
    ),
)

CHROMIUM_PLAN = Plan(
    family="chromium",
    timeout_s=600.0,
    post_action="chromium_relaunch",
    steps=(
        Step(
            name="open_about",
            action="menu",
            role="AXMenuItem",
            titles=("About Google Chrome", "About Brave", "About Brave Browser"),
            section="menu_bar",
            timeout_s=30.0,
            menu_roots=("Chrome", "Google Chrome", "Brave", "Brave Browser"),
        ),
    ),
)

FIREFOX_PLAN = Plan(
    family="firefox",
    timeout_s=600.0,
    steps=(
        Step(
            name="open_about",
            action="menu",
            role="AXMenuItem",
            titles=("About Firefox", "About Mozilla Firefox"),
            section="menu_bar",
            timeout_s=30.0,
            menu_roots=("Firefox",),
        ),
        Step(
            name="restart_to_update",
            action="press",
            role="AXButton",
            titles=("Restart to Update Firefox", "Restart to update Firefox", "Restart to Update"),
            identifiers=("restart-update",),
            section="windows",
            timeout_s=570.0,
            mutates=True,
        ),
    ),
)

ZOOM_PLAN = Plan(
    family="zoom",
    timeout_s=600.0,
    steps=(
        Step(
            name="open_check",
            action="menu",
            role="AXMenuItem",
            titles=("Check for Updates…", "Check for Updates...", "Check for Updates"),
            section="menu_bar",
            timeout_s=30.0,
            menu_roots=("zoom.us", "Zoom Workplace", "Zoom"),
        ),
        Step(
            name="click_update",
            action="press",
            role="AXButton",
            titles=("Update", "Install", "Update and Restart"),
            identifiers=("zoom-update",),
            section="windows",
            timeout_s=570.0,
            mutates=True,
            window_titles=("Update Available", "Software Update", "Zoom Update", "Zoom Workplace Update", "Check for Updates"),
        ),
    ),
)

DOCKER_PLAN = Plan(
    family="docker",
    timeout_s=600.0,
    steps=(
        Step(
            name="open_check",
            action="menu",
            role="AXMenuItem",
            titles=("Check for Updates", "Check for Updates…", "Check for Updates..."),
            section="menu_extras",
            timeout_s=30.0,
            menu_roots=("Docker Desktop", "Docker"),
        ),
        Step(
            name="download_update",
            action="press",
            role="AXButton",
            titles=("Download update", "Download Update"),
            identifiers=("download-update",),
            section="windows",
            timeout_s=60.0,
            optional=True,
            window_titles=("Software Update", "Docker Desktop Update", "Check for Updates"),
        ),
        Step(
            name="update_and_restart",
            action="press",
            role="AXButton",
            titles=("Update and restart", "Update and Restart", "Restart and update", "Install and restart"),
            identifiers=("update-restart",),
            section="windows",
            timeout_s=510.0,
            mutates=True,
            window_titles=("Software Update", "Docker Desktop Update", "Check for Updates"),
        ),
    ),
)

SPOTIFY_PLAN = Plan(
    family="spotify",
    timeout_s=600.0,
    steps=(
        Step(
            name="open_about",
            action="menu",
            role="AXMenuItem",
            titles=("About Spotify",),
            section="menu_bar",
            timeout_s=30.0,
            menu_roots=("Spotify",),
        ),
        Step(
            name="restart_spotify",
            action="press",
            role="AXButton",
            titles=("Restart Spotify", "Restart to Update", "Restart and Update"),
            section="windows",
            timeout_s=510.0,
            mutates=True,
            window_titles=("About Spotify", "Software Update"),
        ),
    ),
)

ALL_PLANS: tuple[Plan, ...] = (
    SPARKLE_PLAN,
    SQUIRREL_PLAN,
    CHROMIUM_PLAN,
    FIREFOX_PLAN,
    ZOOM_PLAN,
    DOCKER_PLAN,
    SPOTIFY_PLAN,
)


def validate_step(step: Step, *, plan_family: str, plan_timeout_s: float) -> None:
    """Validate one Tier 1 step definition, raising ValueError on malformed entries."""
    if not step.name.strip():
        raise ValueError(f"plan {plan_family!r} has a step with empty name")
    if step.action not in VALID_ACTIONS:
        raise ValueError(f"step {step.name!r} has invalid action {step.action!r}")
    if not step.role.strip():
        raise ValueError(f"step {step.name!r} has empty role")
    if not step.titles or any(not isinstance(t, str) or not t.strip() for t in step.titles):
        raise ValueError(f"step {step.name!r} must define non-empty titles")
    if step.section not in VALID_SECTIONS:
        raise ValueError(f"step {step.name!r} has invalid section {step.section!r}")
    if step.timeout_s <= 0 or step.timeout_s > plan_timeout_s:
        raise ValueError(f"step {step.name!r} has invalid timeout_s {step.timeout_s}")
    if step.action == "menu" and (
        not step.menu_roots or any(not isinstance(r, str) or not r.strip() for r in step.menu_roots)
    ):
        raise ValueError(f"menu step {step.name!r} in plan {plan_family!r} must specify non-empty menu_roots")
    if any(not isinstance(w, str) or not w.strip() for w in step.window_titles):
        raise ValueError(f"step {step.name!r} has empty window_titles entry")


def validate_plan(plan: Plan) -> None:
    """Validate one Tier 1 plan definition, raising ValueError on malformed entries."""
    if not plan.family.strip():
        raise ValueError("plan family must be non-empty")
    if plan.post_action not in VALID_POST_ACTIONS:
        raise ValueError(f"plan {plan.family!r} has unknown post_action {plan.post_action!r}")
    if plan.timeout_s <= 0:
        raise ValueError(f"plan {plan.family!r} must have positive timeout_s")
    if not plan.steps:
        raise ValueError(f"plan {plan.family!r} must have at least one step")
    seen_names: set[str] = set()
    is_chromium_plan = plan.family == "chromium" or plan.post_action == "chromium_relaunch"
    for step in plan.steps:
        if step.name in seen_names:
            raise ValueError(f"plan {plan.family!r} has duplicate step name {step.name!r}")
        seen_names.add(step.name)
        if is_chromium_plan and step.action == "press":
            raise ValueError(f"chromium plan {plan.family!r} must not contain press step {step.name!r}")
        validate_step(step, plan_family=plan.family, plan_timeout_s=plan.timeout_s)


def validate_catalog(plans: tuple[Plan, ...]) -> None:
    """Validate a tuple of Tier 1 plans at import time."""
    seen_families: set[str] = set()
    for plan in plans:
        validate_plan(plan)
        if plan.family in seen_families:
            raise ValueError(f"duplicate plan family {plan.family!r}")
        seen_families.add(plan.family)


validate_catalog(ALL_PLANS)


def plan_for(bundle_id: str, *, is_sparkle: bool = False, kind: str = "") -> Plan | None:
    """Return the Tier 1 scripted update plan for `bundle_id`, or None when unsupported or excluded."""
    bid = bundle_id.strip()
    if not bid:
        return None
    if policy.is_apple_bundle(bid) or policy.is_mau_app(bid):
        return None
    if policy.is_chromium(bid):
        return CHROMIUM_PLAN
    if policy.is_firefox(bid):
        return FIREFOX_PLAN
    if policy.is_browser(bid, kind):
        return None
    if policy.is_zoom(bid):
        return ZOOM_PLAN
    if policy.is_docker(bid):
        return DOCKER_PLAN
    if policy.is_spotify(bid):
        return SPOTIFY_PLAN
    if policy.is_squirrel(bid):
        return SQUIRREL_PLAN
    if is_sparkle:
        return SPARKLE_PLAN
    return None
