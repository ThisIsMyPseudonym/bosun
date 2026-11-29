"""Developer-only Accessibility tree fixture recorder (`bosun dev record-ax`).

Owner-run, local CLI tool that reads a target macOS app's Accessibility tree strictly through
Bosun Helper's confirmed session protocol (`reason="record_tree"`), prunes and redacts the result,
scrubs paths/emails/usernames, and writes a text JSON fixture. Never reachable from the dashboard
API, external agents, or the assistant.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

from .. import machine, redact
from ..collectors.mac import App, scan_apps
from . import helper, policy, tree

DEFAULT_OUT_ROOT = Path("tests") / "fixtures" / "ax"

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_STATE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_HOME_PATH_RE = re.compile(
    r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+|(?<![A-Za-z0-9._-])~/[^\s\"']+)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

MAX_FIXTURE_TEXT_CHARS = 64

# Single easy-to-extend allowlist of short updater/control phrases kept verbatim in recorded fixtures.
# Matched case-insensitively against the full normalized string (ignoring trailing ".", "!", "…", ":", "?").
UPDATER_TEXT_ALLOWLIST: frozenset[str] = frozenset({
    "check for updates",
    "check for update",
    "install update",
    "install updates",
    "install now",
    "install and relaunch",
    "install and restart",
    "download update",
    "download and install",
    "update",
    "update now",
    "update and restart",
    "update and relaunch",
    "relaunch",
    "relaunch now",
    "relaunch to update",
    "restart",
    "restart now",
    "restart to update",
    "remind me later",
    "skip this version",
    "skip this update",
    "not now",
    "later",
    "cancel",
    "close",
    "ok",
    "done",
    "continue",
    "next",
    "back",
    "retry",
    "quit",
    "yes",
    "no",
    "automatically download and install updates",
    "automatically install updates",
    "software update",
    "update available",
    "a new version is available",
    "an update is available",
    "update is available",
    "new version available",
    "ready to install",
    "update ready",
    "update downloaded and ready to install",
    "downloading update",
    "installing update",
    "checking for updates",
    "you're up to date",
    "you are up to date",
    "up to date",
    "no updates available",
    "password",
    "administrator password",
})

_WINDOW_ROLES: frozenset[str] = frozenset({"AXWindow", "AXSheet", "AXDialog"})
_CONTROL_ROLES: frozenset[str] = frozenset({
    "AXButton",
    "AXCheckBox",
    "AXRadioButton",
    "AXMenuItem",
    "AXMenuBarItem",
    "AXPopUpButton",
    "AXMenuButton",
    "AXLink",
    "AXTab",
    "AXDisclosureTriangle",
    "AXToggle",
})
_ROLE_TITLE_PLACEHOLDERS: dict[str, str] = {
    "AXWindow": "[window title]",
    "AXSheet": "[sheet title]",
    "AXDialog": "[dialog title]",
    "AXMenuItem": "[menu item]",
    "AXMenuBarItem": "[menu item]",
}
_VERSION_TEXT_RE = re.compile(r"^(?:version\s+)?v?\d{1,4}(?:\.\d{1,5}){1,3}(?:[-+][a-z0-9.]{1,16})?$")
_AVAILABLE_TEXT_RE = re.compile(
    r"^(?:(?:a\s+new\s+version|an?\s+update|(?:version|update)\s+v?\d{1,4}(?:\.\d{1,5}){1,3}|"
    r"v?\d{1,4}(?:\.\d{1,5}){1,3})\s+)?is\s+(?:now\s+)?available$"
)
_DISALLOWED_FIXTURE_MARKERS: tuple[str, ...] = ("/", "\\", "~", "@", "[home]", "[email]", "[user]", "[redacted]")


class RecordError(RuntimeError):
    """Raised when `bosun dev record-ax` cannot validate or record the requested target."""


def find_installed_app(bundle_id: str) -> App | None:
    """Locate an installed `.app` bundle matching `bundle_id` in `/Applications` or `~/Applications`."""
    if not machine.IS_MAC:
        return None
    want = bundle_id.strip()
    if not want:
        return None
    apps = scan_apps()
    for app in apps:
        if app.bundle_id == want:
            return app
    low = want.lower()
    for app in apps:
        if app.bundle_id.lower() == low:
            return app
    return None


def _current_usernames() -> tuple[str, ...]:
    names: list[str] = []
    for raw in (os.environ.get("USER", ""), os.environ.get("USERNAME", ""), Path.home().name):
        clean = raw.strip()
        if len(clean) >= 2 and clean not in names:
            names.append(clean)
    return tuple(names)


def scrub_text(text: str) -> str:
    """Scrub home paths, email addresses, current OS username, and secrets from a fixture string."""
    if not text:
        return ""
    home_str = str(Path.home())
    if len(home_str) > 4 and home_str in text:
        text = text.replace(home_str, "[home]")
    text = _HOME_PATH_RE.sub("[home]", text)
    text = _EMAIL_RE.sub("[email]", text)
    for user in _current_usernames():
        text = re.sub(rf"\b{re.escape(user)}\b", "[user]", text, flags=re.I)
    return redact.text(text)


def scrub_fixture_data(obj: Any) -> Any:
    """Recursively scrub paths, emails, usernames, and secrets across a serialized fixture object."""
    redacted = redact.value(obj)
    if isinstance(redacted, str):
        return scrub_text(redacted)
    if isinstance(redacted, dict):
        return {k: scrub_fixture_data(v) for k, v in redacted.items()}
    if isinstance(redacted, list):
        return [scrub_fixture_data(v) for v in redacted]
    return redacted


def _is_allowed_fixture_text(text: str) -> bool:
    """True only when `text` is short, free of path/PII markers, and matches updater vocabulary or versions."""
    if not text or len(text) > MAX_FIXTURE_TEXT_CHARS:
        return False
    low = text.lower()
    if any(marker in low for marker in _DISALLOWED_FIXTURE_MARKERS):
        return False
    norm = " ".join(low.split()).rstrip(".!…:?").strip()
    if not norm:
        return False
    return (
        norm in UPDATER_TEXT_ALLOWLIST
        or bool(_VERSION_TEXT_RE.fullmatch(norm))
        or bool(_AVAILABLE_TEXT_RE.fullmatch(norm))
    )


def _scrub_node_text(raw: str, *, allow_updater: bool, placeholder: str) -> str:
    if not raw:
        return ""
    scrubbed = scrub_text(raw)
    if allow_updater and scrubbed == raw and _is_allowed_fixture_text(scrubbed):
        return scrubbed
    return placeholder


def _scrub_node_identifier(raw: str) -> str:
    if not raw:
        return ""
    scrubbed = scrub_text(raw)
    if scrubbed != raw:
        return ""
    norm = re.sub(r"[-_]+", " ", scrubbed).strip()
    return scrubbed if _is_allowed_fixture_text(norm) else ""


def scrub_fixture_node(node: Mapping[str, Any]) -> dict[str, Any]:
    """Apply the recorder-only fixture scrub pass to a single pruned AX node dict."""
    role = str(node.get("role") or "")
    subrole = str(node.get("subrole") or "")
    is_window = role in _WINDOW_ROLES or subrole in _WINDOW_ROLES
    is_redacted = tree.is_redacted_role(role, subrole)
    allow_control_text = (role in _CONTROL_ROLES or role == "AXStaticText") and not is_window
    title_placeholder = _ROLE_TITLE_PLACEHOLDERS.get(role, "[window title]" if is_window else "[text]")

    raw_title = str(node.get("title") or "")
    raw_value = str(node.get("value") or "")
    raw_identifier = str(node.get("identifier") or "")
    raw_children = node.get("children")

    title = _scrub_node_text(raw_title, allow_updater=(allow_control_text or is_redacted) and not is_window,
                             placeholder=title_placeholder)
    value = "" if is_redacted else _scrub_node_text(raw_value, allow_updater=allow_control_text, placeholder="[text]")
    identifier = "" if is_redacted else _scrub_node_identifier(raw_identifier)
    children = (
        [scrub_fixture_node(c) for c in raw_children if isinstance(c, Mapping)]
        if isinstance(raw_children, (list, tuple)) and not is_redacted
        else []
    )
    return {
        **dict(node),
        "title": title,
        "identifier": identifier,
        "value": value,
        "children": children,
    }


def scrub_fixture_tree(data: Mapping[str, Any]) -> dict[str, Any]:
    """Recorder-only scrub pass: replace window titles and free text with role placeholders; keep updater controls."""
    out = dict(data)
    out["bundle_id"] = scrub_text(str(data.get("bundle_id") or ""))
    out["app_version"] = scrub_text(str(data.get("app_version") or ""))
    for section in tree.SECTIONS:
        raw_items = data.get(section)
        out[section] = (
            [scrub_fixture_node(item) for item in raw_items if isinstance(item, Mapping)]
            if isinstance(raw_items, (list, tuple))
            else []
        )
    return out


def _validate_inputs(bundle_id: str, state: str) -> tuple[str, str]:
    clean_id = bundle_id.strip()
    if not clean_id or not _SAFE_SEGMENT_RE.fullmatch(clean_id):
        raise RecordError(f"invalid bundle_id: {bundle_id!r}")
    if policy.is_apple_bundle(clean_id):
        raise RecordError(f"refusing to record Apple platform app: {clean_id!r}")
    if policy.is_browser(clean_id):
        raise RecordError(f"refusing to record browser: {clean_id!r}")
    clean_state = state.strip()
    if clean_state and not _SAFE_STATE_RE.fullmatch(clean_state):
        raise RecordError(f"invalid state label: {state!r}")
    return clean_id, clean_state


def _safe_version_segment(version: str) -> str:
    raw = version.strip()
    if not raw:
        return "unknown"
    if _SAFE_SEGMENT_RE.fullmatch(raw):
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:6]
    slug = re.sub(r"[^A-Za-z0-9]+", "-", raw).strip("-")[:100].rstrip("-")
    return f"{slug}-{digest}" if slug else f"ver-{digest}"


def _fixture_dest(out_root: Path, bundle_id: str, version: str, state: str) -> Path:
    ver = _safe_version_segment(version)
    filename = f"{ver}_{state}.json" if state else f"{ver}.json"
    return out_root / bundle_id / filename


def _confirm_write(dest: Path, rendered: str, *, out: TextIO, inp: TextIO, yes: bool) -> None:
    print(rendered, file=out, end="")
    if yes:
        return
    if not inp.isatty():
        raise RecordError("Refusing to write fixture without an interactive terminal (TTY); pass --yes to confirm.")
    print(f"Write this scrubbed fixture to {dest}? [y/N]: ", file=out, end="", flush=True)
    answer = inp.readline()
    if answer.strip().lower() not in ("y", "yes"):
        raise RecordError("Aborted: fixture not written.")


def _fetch_raw_tree(
    data_dir: Path,
    app: App,
    *,
    helper_app: Path | None,
    run: helper.RunFn | None,
    stream: TextIO,
) -> dict[str, Any]:
    print(
        f"Will read Accessibility tree for {app.name} ({app.bundle_id}, {app.version or 'unknown'}) at {app.path}.",
        file=stream,
    )
    print("Bosun Helper will ask for your Allow click in a macOS dialog.", file=stream)
    with helper.open_session(
        data_dir,
        bundle_id=app.bundle_id,
        bundle_path=app.path,
        reason="record_tree",
        helper_app=helper_app,
        run=run,
    ) as sess:
        reply = sess.call("tree")
    if reply.get("ok") is not True:
        detail = str(reply.get("message") or reply.get("error") or "tree read failed")
        raise RecordError(f"Could not read Accessibility tree for {app.bundle_id}: {detail}")
    return reply


def record_ax(
    data_dir: Path,
    bundle_id: str,
    *,
    out_root: Path = DEFAULT_OUT_ROOT,
    state: str = "",
    helper_app: Path | None = None,
    run: helper.RunFn | None = None,
    out: TextIO | None = None,
    inp: TextIO | None = None,
    yes: bool = False,
    replace: bool = False,
) -> Path:
    """Read, prune, fixture-scrub, confirm, and save an app's Accessibility tree via a `record_tree` session."""
    if not machine.IS_MAC:
        raise helper.HelperUnavailable(policy.MAC_ONLY_MSG)
    clean_id, clean_state = _validate_inputs(bundle_id, state)
    app = find_installed_app(clean_id)
    if app is None:
        raise RecordError(f"App not found in /Applications or ~/Applications: {clean_id}")

    stream = sys.stdout if out is None else out
    in_stream = sys.stdin if inp is None else inp
    dest = _fixture_dest(out_root, app.bundle_id, app.version, clean_state)
    if dest.exists() and not replace:
        raise RecordError(f"Fixture already exists: {dest} (pass --replace to overwrite)")
    if not yes and not in_stream.isatty():
        raise RecordError("Refusing to write fixture without an interactive terminal (TTY); pass --yes to confirm.")

    reply = _fetch_raw_tree(data_dir, app, helper_app=helper_app, run=run, stream=stream)
    pruned = tree.prune_tree(reply, app_version=app.version)
    cleaned = scrub_fixture_tree(pruned.to_dict())
    rendered = json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n"
    _confirm_write(dest, rendered, out=stream, inp=in_stream, yes=yes)
    if dest.exists() and not replace:
        raise RecordError(f"Fixture already exists: {dest} (pass --replace to overwrite)")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(rendered, encoding="utf-8")
    return dest
