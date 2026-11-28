"""Pure Accessibility-tree normalizer, pruner, short-ID assigner, and redactor.

Turns a raw `Bosun Helper` tree payload into a compact, deterministic, redacted `AxTree` suitable for
Tier 1 plan matching, Tier 2 tool replies, and recorded test fixtures. Never keeps values or children
of text-field, text-area, web-area, or secure-text-field nodes, drops free-text values longer than a
short cap, strips control/bidi/combining characters, and passes all text through `redact.text`.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .. import redact

# Roles whose values and descendants must never be kept (mirrors Bosun Helper Policy.swift).
REDACTED_VALUE_ROLES: frozenset[str] = frozenset({
    "AXTextField",
    "AXTextArea",
    "AXWebArea",
    "AXSecureTextField",
    "AXComboBox",
})
# Subroles treated as redacted regardless of parent role (mirrors Bosun Helper Policy.swift).
REDACTED_SUBROLES: frozenset[str] = frozenset({
    "AXSecureTextField",
    "AXSearchField",
    "AXEditableText",
    "AXTextField",
    "AXTextArea",
    "AXComboBox",
})
MODAL_ROLES: frozenset[str] = frozenset({"AXSheet", "AXDialog"})
SECTIONS: tuple[str, ...] = ("menu_bar", "windows", "sheets", "menu_extras")

MAX_TITLE_CHARS = 120
MAX_IDENTIFIER_CHARS = 80
MAX_VALUE_CHARS = 160  # strictly < helper's 200-char cap so long truncated free text is dropped
MAX_ROLE_CHARS = 64
MAX_NODES = 400
MAX_DEPTH = 12
MAX_ACTIONS = 8

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[@-~]")
_SPACE_RE = re.compile(r" +")
_DROP_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Mn", "Mc", "Me"})
_SPACE_CATEGORIES: frozenset[str] = frozenset({"Zs", "Zl", "Zp"})
_WHITESPACE_CHARS: frozenset[str] = frozenset({"\t", "\n", "\x0b", "\x0c", "\r"})


def _clean_text(raw: Any, *, max_chars: int, drop_over_cap: bool = False) -> str:
    """Strip ANSI, control, bidi, and combining marks; collapse whitespace; redact secrets; enforce cap."""
    if not isinstance(raw, str) or not raw:
        return ""
    text = unicodedata.normalize("NFC", _ANSI_RE.sub("", raw))
    out: list[str] = []
    for ch in text:
        if ch in _WHITESPACE_CHARS:
            out.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in _SPACE_CATEGORIES:
            out.append(" ")
        elif cat not in _DROP_CATEGORIES:
            out.append(ch)
    collapsed = _SPACE_RE.sub(" ", "".join(out)).strip()
    if not collapsed:
        return ""
    redacted = redact.text(collapsed)
    if len(redacted) > max_chars:
        if drop_over_cap:
            return ""
        return f"{redacted[:max_chars - 1]}…" if max_chars > 1 else redacted[:max_chars]
    return redacted


def _clean_actions(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        return ()
    seen: list[str] = []
    for item in raw:
        action = _clean_text(item, max_chars=MAX_ROLE_CHARS)
        if action and action not in seen:
            seen.append(action)
            if len(seen) >= MAX_ACTIONS:
                break
    return tuple(seen)


def _clean_path(raw: Any, fallback: tuple[int, ...]) -> tuple[int, ...]:
    if not isinstance(raw, (list, tuple)):
        return fallback
    pts = tuple(int(p) for p in raw if isinstance(p, int) and not isinstance(p, bool) and p >= 0)
    return pts if pts else fallback


def _is_password_node(role: str, subrole: str) -> bool:
    return role == "AXSecureTextField" or subrole == "AXSecureTextField"


def is_redacted_role(role: str, subrole: str) -> bool:
    """True when the role or subrole is sensitive or editable and its content must never be kept."""
    return role in REDACTED_VALUE_ROLES or subrole in REDACTED_SUBROLES or "editable" in subrole.lower()


def _is_modal_node(role: str, subrole: str) -> bool:
    return role in MODAL_ROLES or subrole in MODAL_ROLES


@dataclass(frozen=True)
class AxNode:
    """One pruned, redacted Accessibility element with an ephemeral snapshot ID."""

    id: str
    role: str
    subrole: str = ""
    title: str = ""
    identifier: str = ""
    value: str = ""
    enabled: bool = True
    actions: tuple[str, ...] = ()
    root: str = ""
    path: tuple[int, ...] = ()
    children: tuple[AxNode, ...] = ()

    def flat(self) -> tuple[AxNode, ...]:
        out: list[AxNode] = [self]
        for child in self.children:
            out.extend(child.flat())
        return tuple(out)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "role": self.role,
            "subrole": self.subrole,
            "title": self.title,
            "identifier": self.identifier,
            "value": self.value,
            "enabled": self.enabled,
            "actions": list(self.actions),
            "root": self.root,
            "path": list(self.path),
            "children": [c.to_dict() for c in self.children],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AxNode:
        if not isinstance(data, Mapping):
            raise ValueError("AxNode data must be a mapping")
        raw_children = data.get("children")
        children = (
            tuple(cls.from_dict(c) for c in raw_children)
            if isinstance(raw_children, (list, tuple))
            else ()
        )
        raw_actions = data.get("actions")
        actions = tuple(str(a) for a in raw_actions) if isinstance(raw_actions, (list, tuple)) else ()
        raw_path = data.get("path")
        path = (
            tuple(int(p) for p in raw_path if isinstance(p, int) and not isinstance(p, bool))
            if isinstance(raw_path, (list, tuple))
            else ()
        )
        return cls(
            id=str(data.get("id") or ""),
            role=str(data.get("role") or ""),
            subrole=str(data.get("subrole") or ""),
            title=str(data.get("title") or ""),
            identifier=str(data.get("identifier") or ""),
            value=str(data.get("value") or ""),
            enabled=bool(data.get("enabled", True)),
            actions=actions,
            root=str(data.get("root") or ""),
            path=path,
            children=children,
        )


@dataclass(frozen=True)
class AxTree:
    """One pruned, redacted Accessibility snapshot for a single macOS app."""

    bundle_id: str
    app_version: str = ""
    menu_bar: tuple[AxNode, ...] = ()
    windows: tuple[AxNode, ...] = ()
    sheets: tuple[AxNode, ...] = ()
    menu_extras: tuple[AxNode, ...] = ()
    has_password_field: bool = False
    has_modal: bool = False
    security_agent_active: bool = False
    truncated: bool = False

    def flat(self) -> tuple[AxNode, ...]:
        out: list[AxNode] = []
        for section in (self.menu_bar, self.windows, self.sheets, self.menu_extras):
            for node in section:
                out.extend(node.flat())
        return tuple(out)

    def find_by_id(self, eid: str) -> AxNode | None:
        for node in self.flat():
            if node.id == eid:
                return node
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "app_version": self.app_version,
            "menu_bar": [n.to_dict() for n in self.menu_bar],
            "windows": [n.to_dict() for n in self.windows],
            "sheets": [n.to_dict() for n in self.sheets],
            "menu_extras": [n.to_dict() for n in self.menu_extras],
            "has_password_field": self.has_password_field,
            "has_modal": self.has_modal,
            "security_agent_active": self.security_agent_active,
            "truncated": self.truncated,
        }

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AxTree:
        if not isinstance(data, Mapping):
            raise ValueError("AxTree data must be a mapping")

        def _nodes(key: str) -> tuple[AxNode, ...]:
            raw = data.get(key)
            if not isinstance(raw, (list, tuple)):
                return ()
            return tuple(AxNode.from_dict(item) for item in raw)

        return cls(
            bundle_id=str(data.get("bundle_id") or ""),
            app_version=str(data.get("app_version") or ""),
            menu_bar=_nodes("menu_bar"),
            windows=_nodes("windows"),
            sheets=_nodes("sheets"),
            menu_extras=_nodes("menu_extras"),
            has_password_field=bool(data.get("has_password_field", False)),
            has_modal=bool(data.get("has_modal", False)),
            security_agent_active=bool(data.get("security_agent_active", False)),
            truncated=bool(data.get("truncated", False)),
        )


@dataclass
class _PruneState:
    max_nodes: int
    max_depth: int
    max_title_chars: int
    max_value_chars: int
    count: int = 0
    has_password_field: bool = False
    has_modal: bool = False
    truncated: bool = False


def _prune_node(
    raw: Mapping[str, Any],
    *,
    root: str,
    depth: int,
    fallback_path: tuple[int, ...],
    state: _PruneState,
) -> AxNode | None:
    if state.count >= state.max_nodes:
        state.truncated = True
        return None
    state.count += 1
    eid = f"e{state.count}"

    role = _clean_text(raw.get("role"), max_chars=MAX_ROLE_CHARS)
    subrole = _clean_text(raw.get("subrole"), max_chars=MAX_ROLE_CHARS)
    title = _clean_text(raw.get("title"), max_chars=state.max_title_chars)
    identifier = _clean_text(raw.get("identifier"), max_chars=MAX_IDENTIFIER_CHARS)
    raw_enabled = raw.get("enabled")
    enabled = raw_enabled if isinstance(raw_enabled, bool) else True
    actions = _clean_actions(raw.get("actions"))
    path = _clean_path(raw.get("path"), fallback_path)

    if _is_password_node(role, subrole):
        state.has_password_field = True
    if _is_modal_node(role, subrole):
        state.has_modal = True

    if is_redacted_role(role, subrole):
        return AxNode(
            id=eid, role=role, subrole=subrole, title=title, identifier=identifier,
            value="", enabled=enabled, actions=actions, root=root, path=path, children=(),
        )

    value = _clean_text(raw.get("value"), max_chars=state.max_value_chars, drop_over_cap=True)
    children = _prune_children(raw.get("children"), root=root, depth=depth, parent_path=path, state=state)
    return AxNode(
        id=eid, role=role, subrole=subrole, title=title, identifier=identifier,
        value=value, enabled=enabled, actions=actions, root=root, path=path, children=children,
    )


def _prune_children(
    raw_children: Any,
    *,
    root: str,
    depth: int,
    parent_path: tuple[int, ...],
    state: _PruneState,
) -> tuple[AxNode, ...]:
    if not isinstance(raw_children, (list, tuple)) or not raw_children:
        return ()
    if depth >= state.max_depth:
        state.truncated = True
        return ()
    kept: list[AxNode] = []
    for idx, child in enumerate(raw_children):
        if not isinstance(child, Mapping):
            continue
        node = _prune_node(child, root=root, depth=depth + 1, fallback_path=(*parent_path, idx), state=state)
        if node is None:
            break
        kept.append(node)
    return tuple(kept)


def _prune_section(raw_items: Any, *, root: str, state: _PruneState) -> tuple[AxNode, ...]:
    if not isinstance(raw_items, Iterable) or isinstance(raw_items, (str, bytes, Mapping)):
        return ()
    kept: list[AxNode] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, Mapping):
            continue
        node = _prune_node(item, root=root, depth=0, fallback_path=(idx,), state=state)
        if node is None:
            break
        kept.append(node)
    return tuple(kept)


def prune_tree(
    raw: Mapping[str, Any],
    *,
    max_nodes: int = MAX_NODES,
    max_depth: int = MAX_DEPTH,
    max_title_chars: int = MAX_TITLE_CHARS,
    max_value_chars: int = MAX_VALUE_CHARS,
    app_version: str = "",
) -> AxTree:
    """Normalize and prune a raw helper tree payload into a bounded, redacted `AxTree`."""
    state = _PruneState(
        max_nodes=max(1, max_nodes),
        max_depth=max(0, max_depth),
        max_title_chars=max(1, max_title_chars),
        max_value_chars=max(1, max_value_chars),
        truncated=bool(raw.get("truncated", False)),
    )
    menu_bar = _prune_section(raw.get("menu_bar"), root="menu_bar", state=state)
    windows = _prune_section(raw.get("windows"), root="windows", state=state)
    sheets = _prune_section(raw.get("sheets"), root="sheets", state=state)
    menu_extras = _prune_section(raw.get("menu_extras"), root="menu_extras", state=state)
    has_modal = state.has_modal or bool(sheets)
    bundle_id = _clean_text(raw.get("bundle_id"), max_chars=MAX_TITLE_CHARS)
    version = _clean_text(app_version or raw.get("app_version") or "", max_chars=MAX_IDENTIFIER_CHARS)
    return AxTree(
        bundle_id=bundle_id,
        app_version=version,
        menu_bar=menu_bar,
        windows=windows,
        sheets=sheets,
        menu_extras=menu_extras,
        has_password_field=state.has_password_field,
        has_modal=has_modal,
        security_agent_active=bool(raw.get("security_agent_active", False)),
        truncated=state.truncated,
    )
