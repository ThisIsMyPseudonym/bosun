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
from pathlib import Path
from typing import Any, TextIO

from .. import machine, proc, redact
from ..collectors.mac import App, scan_apps
from . import helper, policy, tree

DEFAULT_OUT_ROOT = Path("tests") / "fixtures" / "ax"

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_STATE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_HOME_PATH_RE = re.compile(
    r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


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


def record_ax(
    data_dir: Path,
    bundle_id: str,
    *,
    out_root: Path = DEFAULT_OUT_ROOT,
    state: str = "",
    helper_app: Path | None = None,
    run: helper.RunFn = proc.run,
    out: TextIO | None = None,
) -> Path:
    """Read, prune, redact, and save an app's Accessibility tree via a confirmed `record_tree` session."""
    if not machine.IS_MAC:
        raise helper.HelperUnavailable(policy.MAC_ONLY_MSG)
    clean_id, clean_state = _validate_inputs(bundle_id, state)
    app = find_installed_app(clean_id)
    if app is None:
        raise RecordError(f"App not found in /Applications or ~/Applications: {clean_id}")

    stream = sys.stdout if out is None else out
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

    pruned = tree.prune_tree(reply, app_version=app.version)
    cleaned = scrub_fixture_data(pruned.to_dict())
    dest = _fixture_dest(out_root, app.bundle_id, app.version, clean_state)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return dest
