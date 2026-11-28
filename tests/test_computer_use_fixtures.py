"""Hygiene, redaction, and schema tests for recorded Accessibility tree fixtures under `tests/fixtures/ax/`."""

from __future__ import annotations

import json
import os
import re
import unicodedata
from pathlib import Path
from typing import Any

from bosun import redact
from bosun.computer_use.tree import AxTree, is_redacted_role, prune_tree

AX_DIR = Path(__file__).parent / "fixtures" / "ax"
IMAGE_SUFFIXES: frozenset[str] = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".tiff", ".bmp", ".icns", ".pdf"})
REQUIRED_FAMILIES: frozenset[str] = frozenset({"sparkle", "squirrel", "chromium", "firefox", "zoom", "docker", "spotify"})

_HOME_PATH_RE = re.compile(
    r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+|(?<![A-Za-z0-9._-])~/[^\s\"']+)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)\s*|\d{3}[- ])\d{3,4}(?:[- ]\d{4})?(?!\d)"
)
_CODE_DIGITS_RE = re.compile(
    r"(?<![\d.])\d{5,}(?![\d.])|\b(?:code|otp|pin|passcode|verification)\b[^.\n]{0,20}\b\d{4,8}\b",
    re.I,
)
_MAIL_MSG_RE = re.compile(
    r"\b(?:inbox|mail|email|gmail|outlook|messages?|messaging|chat|dm|thread|subject|drafts?|reply|salary|offer)\b|"
    r"(?<![A-Za-z])(?:re|fwd|fw):",
    re.I,
)
_PERSON_NAME_RE = re.compile(r"\b[A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,20}\b")
_MAILBOX_HANDLE_RE = re.compile(
    r"\b(?:inbox|mail|chat|dm|messages?)\b[^\n]{0,20}[-—–:]\s*[A-Za-z][A-Za-z0-9._-]{1,20}\b",
    re.I,
)
_FORBIDDEN_CATS: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})


def _walk_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    if isinstance(obj, str):
        return [(path, obj)]
    if isinstance(obj, dict):
        out: list[tuple[str, str]] = []
        for k, v in obj.items():
            out.extend(_walk_strings(v, f"{path}.{k}" if path else str(k)))
        return out
    if isinstance(obj, list):
        out = []
        for idx, v in enumerate(obj):
            out.extend(_walk_strings(v, f"{path}[{idx}]"))
        return out
    return []


def _check_strings(rel_path: str, data: Any) -> list[str]:
    errs: list[str] = []
    home_str = str(Path.home())
    user_names = {
        clean for raw in (os.environ.get("USER", ""), os.environ.get("USERNAME", ""), Path.home().name)
        if len(clean := raw.strip()) >= 2
    }
    for field_path, text in _walk_strings(data):
        if home_str and len(home_str) > 4 and home_str in text:
            errs.append(f"{rel_path}:{field_path}: contains real home path")
        if _HOME_PATH_RE.search(text):
            errs.append(f"{rel_path}:{field_path}: contains user home path")
        if _EMAIL_RE.search(text):
            errs.append(f"{rel_path}:{field_path}: contains email pattern")
        if _PHONE_RE.search(text):
            errs.append(f"{rel_path}:{field_path}: contains phone-number-like digits")
        if _CODE_DIGITS_RE.search(text):
            errs.append(f"{rel_path}:{field_path}: contains code-like digit run")
        if (_MAIL_MSG_RE.search(text) and _PERSON_NAME_RE.search(text)) or _MAILBOX_HANDLE_RE.search(text):
            errs.append(f"{rel_path}:{field_path}: contains personal name next to mail or messaging words")
        if "iVBORw0KGgo" in text:
            errs.append(f"{rel_path}:{field_path}: contains base64 PNG screenshot data")
        for uname in user_names:
            if re.search(rf"\b{re.escape(uname)}\b", text, re.I):
                errs.append(f"{rel_path}:{field_path}: contains current machine username")
        if any(unicodedata.category(ch) in _FORBIDDEN_CATS for ch in text):
            errs.append(f"{rel_path}:{field_path}: contains control or bidi/format character")
    return errs


def _check_redacted_roles(rel_path: str, tree: AxTree) -> list[str]:
    errs: list[str] = []
    for node in tree.flat():
        if is_redacted_role(node.role, node.subrole):
            if node.identifier:
                errs.append(f"{rel_path}:{node.id}: non-empty identifier on sensitive role {node.role}")
            if node.value:
                errs.append(f"{rel_path}:{node.id}: non-empty value on sensitive role {node.role}")
            if node.children:
                errs.append(f"{rel_path}:{node.id}: non-empty children on sensitive role {node.role}")
    return errs


def ax_fixture_hygiene_errors(directory: Path = AX_DIR) -> list[str]:
    """Return every screenshot, redaction, PII, sensitive-role, or schema violation under `directory`."""
    errs: list[str] = []
    if not directory.is_dir():
        return [f"{directory}: fixture directory does not exist"]
    for p in sorted(directory.rglob("*")):
        if p.is_file() and p.suffix.lower() in IMAGE_SUFFIXES:
            errs.append(f"{p.relative_to(directory)}: forbidden screenshot or binary image file")
    files = sorted(directory.rglob("*.json"))
    if not files:
        errs.append(f"{directory}: no AX fixture JSON files found")
        return errs
    for path in files:
        rel = str(path.relative_to(directory))
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errs.append(f"{rel}: invalid JSON: {exc}")
            continue
        if redact.value(data) != data:
            errs.append(f"{rel}: failed redaction guard (redact.value(data) != data)")
        errs.extend(_check_strings(rel, data))
        try:
            parsed = AxTree.from_dict(data)
        except (ValueError, TypeError) as exc:
            errs.append(f"{rel}: failed AxTree.from_dict: {exc}")
            continue
        if not parsed.bundle_id:
            errs.append(f"{rel}: missing bundle_id")
        if not parsed.app_version:
            errs.append(f"{rel}: missing app_version")
        errs.extend(_check_redacted_roles(rel, parsed))
        if prune_tree(data, app_version=parsed.app_version) != parsed:
            errs.append(f"{rel}: fixture is not canonical under prune_tree()")
    return errs


def test_ax_fixture_hygiene_rejects_paths_usernames_tokens_emails_screenshots_and_sensitive_values(tmp_path: Path):
    good = tmp_path / "good" / "sparkle"
    good.mkdir(parents=True)
    good_tree = prune_tree(
        {
            "bundle_id": "com.example.sparkleapp",
            "windows": [{"role": "AXWindow", "title": "SparkleApp", "children": []}],
        },
        app_version="2.0.0",
    )
    (good / "before.json").write_text(good_tree.to_json(indent=2) + "\n", encoding="utf-8")
    assert ax_fixture_hygiene_errors(tmp_path / "good") == []

    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "screenshot.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (bad / "leaks.json").write_text(
        json.dumps({
            "bundle_id": "com.example.bad",
            "app_version": "1.0.0",
            "menu_bar": [],
            "windows": [
                {
                    "id": "e1",
                    "role": "AXWindow",
                    "subrole": "",
                    "title": "/Users/alice/app ghp_" + "A" * 30 + " alice@example.org \u202e",
                    "identifier": "",
                    "value": "iVBORw0KGgoAAAANSUhEUg==",
                    "enabled": True,
                    "actions": [],
                    "root": "windows",
                    "path": [0],
                    "children": [
                        {
                            "id": "e2",
                            "role": "AXSecureTextField",
                            "subrole": "",
                            "title": "Password",
                            "identifier": "leaked-pw-id",
                            "value": "leaked-pw",
                            "enabled": True,
                            "actions": [],
                            "root": "windows",
                            "path": [0, 0],
                            "children": [],
                        }
                    ],
                }
            ],
            "sheets": [],
            "menu_extras": [],
            "has_password_field": True,
            "has_modal": False,
            "security_agent_active": False,
            "truncated": False,
        }),
        encoding="utf-8",
    )
    joined = "\n".join(ax_fixture_hygiene_errors(bad)).lower()
    assert "screenshot" in joined
    assert "redaction" in joined
    assert "home path" in joined
    assert "email" in joined
    assert "base64 png" in joined
    assert "control or bidi" in joined
    assert "sensitive role" in joined
    assert "identifier on sensitive role" in joined


def test_ax_fixture_hygiene_rejects_short_usernames_down_to_two_chars(tmp_path: Path, monkeypatch):
    d = tmp_path / "shortuser"
    d.mkdir()
    tree_li = prune_tree(
        {"bundle_id": "com.example.app", "windows": [{"role": "AXWindow", "title": "Notes for Li", "children": []}]},
        app_version="1.0.0",
    )
    (d / "li.json").write_text(tree_li.to_json(indent=2) + "\n", encoding="utf-8")
    monkeypatch.setenv("USER", "li")
    monkeypatch.delenv("USERNAME", raising=False)
    errs = ax_fixture_hygiene_errors(d)
    assert any("current machine username" in e for e in errs), errs

    # Word boundary respected: "glib" does not trigger for username "li"
    d_ok = tmp_path / "shortuser_ok"
    d_ok.mkdir()
    tree_glib = prune_tree(
        {"bundle_id": "com.example.app", "windows": [{"role": "AXWindow", "title": "glib", "children": []}]},
        app_version="1.0.0",
    )
    (d_ok / "glib.json").write_text(tree_glib.to_json(indent=2) + "\n", encoding="utf-8")
    assert ax_fixture_hygiene_errors(d_ok) == []


def test_ax_fixture_hygiene_rejects_phones_codes_tilde_paths_and_mail_names(tmp_path: Path):
    samples = [
        ("mail_name", "Re: salary offer for Jane Smith - Mail", "personal name"),
        ("otp_code", "Hi, your code is 482913.", "code"),
        ("phone_num", "Call me at 555-0100", "phone"),
        ("inbox_user", "Inbox (3) - bob", "personal name"),
        ("tilde_path", "~/Documents/taxes-2025.pdf", "home path"),
    ]
    for tag, text, expect_word in samples:
        d = tmp_path / tag
        d.mkdir()
        t = prune_tree(
            {
                "bundle_id": "com.example.app",
                "windows": [{"role": "AXWindow", "title": "App", "children": [{"role": "AXStaticText", "value": text}]}],
            },
            app_version="1.0.0",
        )
        (d / "sample.json").write_text(t.to_json(indent=2) + "\n", encoding="utf-8")
        errs = "\n".join(ax_fixture_hygiene_errors(d)).lower()
        assert expect_word in errs, f"{tag}: expected {expect_word!r} in {errs!r}"


def test_all_ax_fixtures_pass_hygiene_and_cover_every_updater_family_and_state():
    errs = ax_fixture_hygiene_errors(AX_DIR)
    assert errs == [], "\n".join(errs)

    files = sorted(AX_DIR.rglob("*.json"))
    assert len(files) >= 15

    families = {p.parent.name for p in files}
    assert REQUIRED_FAMILIES <= families, f"missing families: {REQUIRED_FAMILIES - families}"

    parsed = [AxTree.from_dict(json.loads(p.read_text(encoding="utf-8"))) for p in files]
    assert any(t.has_modal for t in parsed), "expected at least one modal-open fixture"
    assert any(t.has_password_field for t in parsed), "expected at least one password-prompt fixture"
    assert any(t.security_agent_active for t in parsed), "expected at least one SecurityAgent fixture"
    assert any(t.menu_extras for t in parsed), "expected at least one menu-bar-extra fixture (Docker)"
