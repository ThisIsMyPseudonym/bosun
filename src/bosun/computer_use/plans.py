"""Pure data-driven Tier 1 update plans and Accessibility tree matching for Sparkle and Squirrel apps."""

from __future__ import annotations

import plistlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from . import policy
from .tree import AxNode, AxTree

MAX_STRINGS_BYTES = 2 * 1024 * 1024
MAX_NOT_OFFERED_CHARS = 100
_STRINGS_PAIR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"\s*=\s*"((?:[^"\\]|\\.)*)"\s*;')
_SPACE_RE = re.compile(r"\s+")
_SKIP_NOT_OFFERED_ROLES: frozenset[str] = frozenset({"AXScrollArea", "AXWebArea", "AXTextArea", "AXTextField"})
_TITLE_NOT_OFFERED_ROLES: frozenset[str] = frozenset({"AXWindow", "AXSheet", "AXDialog"})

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
    action: Literal["menu", "press"]
    role: str
    titles: tuple[str, ...]
    identifiers: tuple[str, ...] = ()
    section: Literal["menu_bar", "windows", "sheets", "menu_extras", ""] = "windows"
    timeout_s: float = 30.0
    optional: bool = False
    mutates: bool = False
    sparkle_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class Plan:
    """A fixed Tier 1 update sequence for one app family."""

    family: str
    steps: tuple[Step, ...]
    timeout_s: float = 600.0
    not_offered_phrases: tuple[str, ...] = DEFAULT_NOT_OFFERED_PHRASES


@dataclass(frozen=True)
class MatchResult:
    """Deterministic classification of one pruned AX tree against a planned step."""

    outcome: Literal["matched", "not_offered", "password", "modal_blocked", "disabled", "missing"]
    node: AxNode | None = None
    menu_titles: tuple[str, ...] = ()
    reason: str = ""


SPARKLE_PLAN = Plan(
    family="sparkle",
    timeout_s=600.0,
    steps=(
        Step(
            name="open_check",
            action="menu",
            role="AXMenuItem",
            titles=("Check for Updates…", "Check for Updates...", "Check for Updates"),
            section="menu_bar",
            timeout_s=30.0,
            sparkle_keys=("Check for Updates…", "Check for Updates..."),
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
        ),
    ),
)


def plan_for(bundle_id: str, *, is_sparkle: bool = False, kind: str = "") -> Plan | None:
    """Return the Phase 3 Tier 1 plan for `bundle_id`, or None when unsupported or excluded."""
    bid = bundle_id.strip()
    if not bid:
        return None
    if policy.is_apple_bundle(bid) or policy.is_mau_app(bid) or policy.is_browser(bid, kind):
        return None
    if policy.is_squirrel(bid):
        return SQUIRREL_PLAN
    if is_sparkle:
        return SPARKLE_PLAN
    return None


def normalize_label(text: str) -> str:
    """Normalize punctuation, ellipses, smart quotes, whitespace, and case for deterministic title matching."""
    cleaned = (
        text.replace("\u2026", "...")
        .replace("\u2019", "'")
        .replace("\u2018", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
    )
    cleaned = _SPACE_RE.sub(" ", cleaned).strip().lower()
    return cleaned.rstrip(".").strip()


def _parse_strings_file(path: Path) -> dict[str, str]:
    """Read a macOS `.strings` file (binary/XML plist or UTF-8/UTF-16 text) safely."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_STRINGS_BYTES:
            return {}
        raw = path.read_bytes()
    except OSError:
        return {}
    if raw.startswith((b"bplist", b"<?xml")):
        try:
            loaded = plistlib.loads(raw)
        except Exception:
            return {}
        if isinstance(loaded, dict):
            return {str(k): str(v) for k, v in loaded.items() if isinstance(k, str) and isinstance(v, str)}
        return {}
    text = ""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                text = raw.decode("utf-16")
            except UnicodeDecodeError:
                return {}
        else:
            return {}
    if not text:
        return {}
    out: dict[str, str] = {}
    for m in _STRINGS_PAIR_RE.finditer(text):
        key = m.group(1).replace('\\"', '"').replace("\\n", "\n")
        val = m.group(2).replace('\\"', '"').replace("\\n", "\n")
        out[key] = val
    return out


def _candidate_strings_paths(bundle: Path) -> list[Path]:
    paths: list[Path] = []
    fw = bundle / "Contents" / "Frameworks" / "Sparkle.framework"
    if fw.is_dir():
        paths.extend(sorted(fw.rglob("*.lproj/Sparkle.strings"))[:40])
    res = bundle / "Contents" / "Resources"
    if res.is_dir():
        paths.extend(sorted(res.glob("*.lproj/Sparkle.strings"))[:40])
        paths.extend(sorted(res.glob("*.lproj/Localizable.strings"))[:40])
    return paths


def sparkle_localized_map(
    bundle_path: Path | str | None,
    step_keys: Mapping[str, tuple[str, ...]],
) -> dict[str, tuple[str, ...]]:
    """Read and parse a bundle's Sparkle `.strings` files once per run for all step key sets."""
    out: dict[str, tuple[str, ...]] = {name: () for name in step_keys}
    if not bundle_path or not any(step_keys.values()):
        return out
    bundle = Path(bundle_path)
    if not bundle.is_dir():
        return out
    tables = [_parse_strings_file(path) for path in _candidate_strings_paths(bundle)]
    for name, keys in step_keys.items():
        if not keys:
            continue
        wanted_raw = set(keys)
        wanted_norm = {normalize_label(k) for k in keys}
        found: list[str] = []
        seen: set[str] = set()
        for table in tables:
            for k, v in table.items():
                if v.strip() and (k in wanted_raw or normalize_label(k) in wanted_norm) and v not in seen:
                    seen.add(v)
                    found.append(v)
        out[name] = tuple(found)
    return out


def sparkle_localized_strings(bundle_path: Path | str | None, keys: tuple[str, ...]) -> tuple[str, ...]:
    """Read localized Sparkle UI strings matching `keys` from an app bundle's `.lproj` files."""
    if not bundle_path or not keys:
        return ()
    return sparkle_localized_map(bundle_path, {"_": keys}).get("_", ())


def _collect_not_offered_texts(node: AxNode, out: list[str]) -> None:
    if node.role in _SKIP_NOT_OFFERED_ROLES:
        return
    if node.role in _TITLE_NOT_OFFERED_ROLES and node.title and len(node.title) <= MAX_NOT_OFFERED_CHARS:
        out.append(node.title)
    elif node.role == "AXStaticText":
        if node.title and len(node.title) <= MAX_NOT_OFFERED_CHARS:
            out.append(node.title)
        if node.value and len(node.value) <= MAX_NOT_OFFERED_CHARS:
            out.append(node.value)
    for child in node.children:
        _collect_not_offered_texts(child, out)


def _tree_texts(tree: AxTree) -> tuple[str, ...]:
    out: list[str] = []
    for section in (tree.windows, tree.sheets):
        for root in section:
            _collect_not_offered_texts(root, out)
    return tuple(out)


def detect_not_offered(tree: AxTree, phrases: tuple[str, ...] = DEFAULT_NOT_OFFERED_PHRASES) -> str:
    """Return the matched 'up to date' phrase from short static text or dialog titles, else empty string."""
    norm_phrases = tuple(normalize_label(p) for p in phrases if p.strip())
    for text in _tree_texts(tree):
        norm = normalize_label(text)
        for phrase in norm_phrases:
            if phrase and phrase in norm:
                return text
    return ""


def _roots_for_section(tree: AxTree, section: str) -> tuple[AxNode, ...]:
    if section == "menu_bar":
        return tree.menu_bar
    if section == "menu_extras":
        return tree.menu_extras
    if section == "sheets":
        return tree.sheets
    if section == "windows":
        return (*tree.windows, *tree.sheets)
    return (*tree.menu_bar, *tree.windows, *tree.sheets, *tree.menu_extras)


def _walk_with_parents(node: AxNode, parents: tuple[AxNode, ...]) -> list[tuple[AxNode, tuple[AxNode, ...]]]:
    out: list[tuple[AxNode, tuple[AxNode, ...]]] = [(node, parents)]
    next_parents = (*parents, node)
    for child in node.children:
        out.extend(_walk_with_parents(child, next_parents))
    return out


def _menu_path(node: AxNode, parents: tuple[AxNode, ...]) -> tuple[str, ...]:
    titles = [p.title for p in parents if p.title and p.role in ("AXMenuBarItem", "AXMenuItem")]
    if node.title:
        titles.append(node.title)
    return tuple(titles)


def _node_matches(node: AxNode, step: Step, allowed_titles: set[str]) -> bool:
    if node.role != step.role:
        return False
    if step.identifiers and node.identifier and node.identifier in step.identifiers:
        return True
    return bool(node.title) and normalize_label(node.title) in allowed_titles


def _find_step_node(
    tree: AxTree, step: Step, extra_titles: tuple[str, ...] = (),
) -> tuple[MatchResult | None, tuple[AxNode, tuple[AxNode, ...]] | None]:
    allowed_titles = {normalize_label(t) for t in (*step.titles, *extra_titles) if t.strip()}
    disabled_hit: tuple[AxNode, tuple[AxNode, ...]] | None = None
    for root in _roots_for_section(tree, step.section):
        for node, parents in _walk_with_parents(root, ()):
            if not _node_matches(node, step, allowed_titles):
                continue
            if node.enabled:
                menu_titles = _menu_path(node, parents) if step.action == "menu" else ()
                return MatchResult("matched", node=node, menu_titles=menu_titles), None
            if disabled_hit is None:
                disabled_hit = (node, parents)
    return None, disabled_hit


def match_step(
    tree: AxTree,
    step: Step,
    *,
    extra_titles: tuple[str, ...] = (),
    not_offered_phrases: tuple[str, ...] = DEFAULT_NOT_OFFERED_PHRASES,
    install_steps: tuple[tuple[Step, tuple[str, ...]], ...] = (),
) -> MatchResult:
    """Match a pruned `AxTree` against one planned `Step` with password, install-first, and up-to-date checks."""
    if tree.has_password_field or tree.security_agent_active:
        return MatchResult("password", reason="Asking for your password: finish the update in the app.")
    matched, disabled_hit = _find_step_node(tree, step, extra_titles)
    if matched is not None:
        return matched
    has_install = any(_find_step_node(tree, st, ex)[0] is not None for st, ex in install_steps)
    if not has_install:
        up_to_date = detect_not_offered(tree, not_offered_phrases)
        if up_to_date:
            return MatchResult("not_offered", reason=up_to_date)
    if disabled_hit is not None:
        node, parents = disabled_hit
        menu_titles = _menu_path(node, parents) if step.action == "menu" else ()
        if tree.has_modal:
            return MatchResult(
                "modal_blocked", node=node, menu_titles=menu_titles,
                reason="A dialog or sheet is open and blocking the updater menu; close it and try again.",
            )
        return MatchResult(
            "disabled", node=node, menu_titles=menu_titles,
            reason=f"Expected element {node.title!r} is disabled at step {step.name}.",
        )
    if step.section == "menu_bar" and tree.has_modal and not tree.menu_bar:
        return MatchResult("modal_blocked", reason="A dialog or sheet is open that needs you; close it and try again.")
    return MatchResult("missing", reason=f"Expected {step.role} not found at step {step.name}.")
