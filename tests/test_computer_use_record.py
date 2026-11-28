"""Tests for the owner-run `bosun dev record-ax` Accessibility tree fixture recorder."""

from __future__ import annotations

import json
import os
import plistlib
import socket
from pathlib import Path

import pytest

from bosun import machine, mcp_server, proc, registry
from bosun.cli import main
from bosun.collectors.mac import App
from bosun.computer_use import helper, protocol


def _fake_session_helper(sock_path: str, responder) -> list[dict]:
    reqs: list[dict] = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        s.settimeout(5.0)
        key = protocol.read_frame(s, max_bytes=protocol.MAX_KEY_FRAME_BYTES).decode("utf-8")
        while True:
            try:
                raw_req = protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES)
            except (protocol.ProtocolError, OSError):
                break
            req = json.loads(raw_req.decode("utf-8"))
            assert protocol.verify_request(key, req) is True
            reqs.append(req)
            payload = responder(req)
            reply = protocol.sign_reply(key, req["nonce"], payload)
            protocol.write_frame(s, reply.to_bytes(), max_bytes=protocol.MAX_REPLY_BYTES)
            if req["verb"] == "end" or (req["verb"] == "begin" and payload.get("ok") is not True):
                break
    return reqs


def _make_helper_and_app(tmp_path: Path, monkeypatch, name: str = "Slack.app", bid: str = "com.tinyspeck.slackmacgap") -> tuple[Path, Path]:
    helper_app = tmp_path / "Bosun.app" / "Contents" / "Helpers" / "Bosun Helper.app"
    (helper_app / "Contents" / "MacOS").mkdir(parents=True)
    (helper_app / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")
    apps_dir = tmp_path / "Applications"
    target = apps_dir / name
    (target / "Contents").mkdir(parents=True)
    (target / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": bid, "CFBundleShortVersionString": "4.40.0"})
    )
    monkeypatch.setattr("bosun.appguard.roots", lambda home=None: (apps_dir,))
    monkeypatch.setattr("bosun.computer_use.helper.helper_app_path", lambda: helper_app)
    monkeypatch.setattr("bosun.launcher.helper_up_to_date", lambda *a, **kw: True)
    return helper_app, target


def test_dev_record_ax_uses_record_tree_session_prints_target_and_writes_redacted_fixture(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(machine, "IS_MAC", True)
    _helper_app, target = _make_helper_and_app(tmp_path, monkeypatch)
    fake_app = App(str(target), "Slack", "4.40.0", "com.tinyspeck.slackmacgap", False)
    monkeypatch.setattr("bosun.computer_use.record.find_installed_app", lambda bid: fake_app)

    seen_reqs: list[dict] = []

    def fake_run(argv, timeout=300, **kw):
        def handle(r: dict) -> dict:
            if r["verb"] == "begin":
                return {"ok": True, "confirmed": True, "app_name": "Slack", "pids": [42]}
            if r["verb"] == "tree":
                return {
                    "ok": True,
                    "bundle_id": "com.tinyspeck.slackmacgap",
                    "windows": [
                        {
                            "role": "AXWindow",
                            "title": "Slack — /Users/alice/secret alice@corp.example ghp_" + "Z" * 25,
                            "children": [
                                {"role": "AXSecureTextField", "title": "Password", "value": "hunter2"},
                                {"role": "AXStaticText", "title": "", "value": "x" * 300},
                                {"role": "AXButton", "title": "Check for Updates…", "actions": ["AXPress"]},
                            ],
                        }
                    ],
                    "sheets": [],
                }
            if r["verb"] == "end":
                return {"ok": True, "ended": True}
            return {"ok": False, "error": "unexpected"}

        seen_reqs.extend(_fake_session_helper(argv[argv.index("--sock") + 1], handle))
        return proc.Result(tuple(argv), 0, "", "")

    monkeypatch.setattr(proc, "run", fake_run)
    out_root = tmp_path / "ax"
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(out_root), "--state", "before", "--yes"])
    assert rc == 0

    captured = capsys.readouterr()
    assert "Slack" in captured.out and "com.tinyspeck.slackmacgap" in captured.out
    assert "Allow" in captured.out
    # Prints the pruned, scrubbed tree in full before writing
    assert '"bundle_id": "com.tinyspeck.slackmacgap"' in captured.out
    assert "[window title]" in captured.out
    assert "Check for Updates…" in captured.out

    # Must go through begin(reason=record_tree) -> tree -> end session protocol
    assert [r["verb"] for r in seen_reqs] == ["begin", "tree", "end"]
    assert seen_reqs[0]["params"] == {"reason": "record_tree"}

    dest = out_root / "com.tinyspeck.slackmacgap" / "4.40.0_before.json"
    assert dest.is_file()
    raw = dest.read_text(encoding="utf-8")
    for leak in ("/Users/alice", "alice@corp.example", "ghp_", "hunter2", "x" * 200):
        assert leak not in raw
    parsed = json.loads(raw)
    assert parsed["bundle_id"] == "com.tinyspeck.slackmacgap"
    assert parsed["app_version"] == "4.40.0"
    assert parsed["has_password_field"] is True


def test_dev_record_ax_refuses_browsers_apple_apps_declined_dialog_and_off_mac(tmp_path, monkeypatch, capsys):
    # Off macOS -> clean error
    monkeypatch.setattr(machine, "IS_MAC", False)
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(tmp_path)])
    assert rc == 1
    assert "macOS" in capsys.readouterr().err

    monkeypatch.setattr(machine, "IS_MAC", True)
    # Refuses browsers and Apple apps without launching helper
    monkeypatch.setattr(
        helper, "open_session", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not launch helper"))
    )
    for blocked in ("com.google.Chrome", "org.mozilla.firefox", "com.apple.Safari", "com.apple.Finder"):
        rc = main(["dev", "record-ax", blocked, "--out", str(tmp_path)])
        assert rc == 1
        err = capsys.readouterr().err.lower()
        assert "browser" in err or "apple" in err

    # Path traversal in bundle_id or state label refused
    assert main(["dev", "record-ax", "../evil", "--out", str(tmp_path)]) == 1
    capsys.readouterr()
    assert main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(tmp_path), "--state", "../bad"]) == 1
    capsys.readouterr()

    # Unknown / not installed app -> clean error
    monkeypatch.setattr("bosun.computer_use.record.find_installed_app", lambda bid: None)
    assert main(["dev", "record-ax", "com.example.missing", "--out", str(tmp_path)]) == 1
    assert "not found" in capsys.readouterr().err.lower()


def test_dev_record_ax_propagates_user_decline_without_writing_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(machine, "IS_MAC", True)
    _helper_app, target = _make_helper_and_app(tmp_path, monkeypatch)
    fake_app = App(str(target), "Slack", "4.40.0", "com.tinyspeck.slackmacgap", False)
    monkeypatch.setattr("bosun.computer_use.record.find_installed_app", lambda bid: fake_app)

    def fake_run(argv, timeout=300, **kw):
        def handle(r: dict) -> dict:
            return {"ok": False, "error": "declined", "reason": "cancelled", "message": "Cancelled by user"}

        _fake_session_helper(argv[argv.index("--sock") + 1], handle)
        return proc.Result(tuple(argv), 0, "", "")

    monkeypatch.setattr(proc, "run", fake_run)
    out_root = tmp_path / "ax"
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(out_root), "--yes"])
    assert rc == 1
    assert "cancelled" in capsys.readouterr().err.lower()
    assert not out_root.exists()


def test_dev_record_ax_scrubs_current_username_and_is_not_exposed_in_api_or_mcp(tmp_path, monkeypatch):
    from bosun.computer_use import record

    monkeypatch.setenv("USER", "realperson")
    scrubbed = record.scrub_fixture_data({
        "title": "Notes for realperson at /Users/realperson/Docs and C:\\Users\\bob\\file",
        "email": "user@domain.example",
    })
    dumped = json.dumps(scrubbed)
    assert "realperson" not in dumped
    assert "/Users/" not in dumped
    assert "C:\\\\Users\\\\" not in dumped
    assert "user@domain.example" not in dumped

    # Developer tool only: never an action in registry or MCP
    assert all("record" not in name for name in registry.SPECS)
    assert all("record" not in route for route in registry.EXEMPT_ROUTES)
    assert not any("record" in str(x) for x in dir(mcp_server))

    # Does not create bosun.db in data_dir
    data_dir = Path(os.environ["BOSUN_DATA_DIR"])
    assert not (data_dir / "record-ax-test.db").exists()


def test_scrub_text_scrubs_short_usernames_down_to_two_chars_on_word_boundaries(monkeypatch):
    from bosun.computer_use import record

    monkeypatch.setenv("USER", "li")
    monkeypatch.delenv("USERNAME", raising=False)
    res = record.scrub_text("Hello Li and LI, glib stays intact")
    assert "[user]" in res
    assert " Li " not in res and " LI," not in res
    assert "glib" in res

    monkeypatch.setenv("USER", "bob")
    res_bob = record.scrub_text("Inbox (3) - Bob and bob, bobcat stays")
    assert "Bob" not in res_bob and " bob," not in res_bob
    assert "bobcat" in res_bob

    # Single-character username is not scrubbed
    monkeypatch.setenv("USER", "x")
    assert record.scrub_text("press x now") == "press x now"


def test_fixture_dest_sanitizes_unsafe_versions_with_short_hash_without_collisions(tmp_path):
    import re

    from bosun.computer_use import record

    assert record._fixture_dest(tmp_path, "com.example.app", "4.40.0", "before") == (
        tmp_path / "com.example.app" / "4.40.0_before.json"
    )
    assert record._fixture_dest(tmp_path, "com.example.app", "", "") == (
        tmp_path / "com.example.app" / "unknown.json"
    )

    p1 = record._fixture_dest(tmp_path, "com.example.app", "1.0 (beta)", "")
    p2 = record._fixture_dest(tmp_path, "com.example.app", "1.0/beta", "")
    p3 = record._fixture_dest(tmp_path, "com.example.app", "1.0 beta", "")
    p4 = record._fixture_dest(tmp_path, "com.example.app", "../evil", "offered")
    p5 = record._fixture_dest(tmp_path, "com.example.app", "???", "")
    p6 = record._fixture_dest(tmp_path, "com.example.app", "!!!", "")
    p7 = record._fixture_dest(tmp_path, "com.example.app", "v" * 200, "")

    for p in (p1, p2, p3, p4, p5, p6, p7):
        assert p.parent == tmp_path / "com.example.app"
        assert not p.stem.startswith("unknown")
        stem_ver = p.stem.removesuffix("_offered")
        assert record._SAFE_SEGMENT_RE.fullmatch(stem_ver), stem_ver

    assert re.fullmatch(r"1-0-beta-[0-9a-f]{6}", p1.stem), p1.stem
    assert re.fullmatch(r"1-0-beta-[0-9a-f]{6}", p2.stem), p2.stem
    assert re.fullmatch(r"1-0-beta-[0-9a-f]{6}", p3.stem), p3.stem
    assert len({p1.name, p2.name, p3.name}) == 3
    assert p5.name != p6.name
    # Deterministic for same version input
    assert p1 == record._fixture_dest(tmp_path, "com.example.app", "1.0 (beta)", "")


def test_find_installed_app_and_tree_error_handling(tmp_path, monkeypatch):
    from bosun.computer_use import record

    monkeypatch.setattr(machine, "IS_MAC", False)
    assert record.find_installed_app("com.tinyspeck.slackmacgap") is None

    monkeypatch.setattr(machine, "IS_MAC", True)
    assert record.find_installed_app("   ") is None
    slack = App("/Applications/Slack.app", "Slack", "4.40.0", "com.tinyspeck.slackmacgap", False)
    monkeypatch.setattr("bosun.computer_use.record.scan_apps", lambda: [slack])
    assert record.find_installed_app("com.tinyspeck.slackmacgap") == slack
    assert record.find_installed_app("COM.TINYSPECK.SLACKMACGAP") == slack
    assert record.find_installed_app("com.example.other") is None

    # Helper returns ok=False on tree (e.g., app_not_running) -> RecordError
    _helper_app, target = _make_helper_and_app(tmp_path, monkeypatch)
    fake_app = App(str(target), "Slack", "4.40.0", "com.tinyspeck.slackmacgap", False)
    monkeypatch.setattr("bosun.computer_use.record.find_installed_app", lambda bid: fake_app)

    def fake_run(argv, timeout=300, **kw):
        def handle(r: dict) -> dict:
            if r["verb"] == "begin":
                return {"ok": True, "confirmed": True, "app_name": "Slack", "pids": []}
            if r["verb"] == "tree":
                return {"ok": False, "error": "app_not_running"}
            return {"ok": True, "ended": True}

        _fake_session_helper(argv[argv.index("--sock") + 1], handle)
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(record.RecordError, match="app_not_running"):
        record.record_ax(tmp_path, "com.tinyspeck.slackmacgap", out_root=tmp_path / "out", run=fake_run, yes=True)


def test_dev_record_ax_requires_tty_or_yes_confirms_interactively_and_refuses_overwrite_without_replace(
    tmp_path, monkeypatch, capsys
):
    import io

    from bosun.computer_use import record

    monkeypatch.setattr(machine, "IS_MAC", True)
    _helper_app, target = _make_helper_and_app(tmp_path, monkeypatch)
    fake_app = App(str(target), "Slack", "4.40.0", "com.tinyspeck.slackmacgap", False)
    monkeypatch.setattr("bosun.computer_use.record.find_installed_app", lambda bid: fake_app)

    def fake_run(argv, timeout=300, **kw):
        def handle(r: dict) -> dict:
            if r["verb"] == "begin":
                return {"ok": True, "confirmed": True, "app_name": "Slack", "pids": [42]}
            if r["verb"] == "tree":
                return {
                    "ok": True,
                    "bundle_id": "com.tinyspeck.slackmacgap",
                    "windows": [
                        {
                            "role": "AXWindow",
                            "title": "Re: salary offer for Jane Smith - Mail",
                            "children": [
                                {"role": "AXButton", "title": "Install Update", "actions": ["AXPress"]},
                            ],
                        }
                    ],
                    "sheets": [],
                }
            return {"ok": True, "ended": True}

        _fake_session_helper(argv[argv.index("--sock") + 1], handle)
        return proc.Result(tuple(argv), 0, "", "")

    monkeypatch.setattr(proc, "run", fake_run)
    out_root = tmp_path / "ax"

    # 1. Non-TTY stdin without --yes -> refuses and writes nothing
    class _NonTTY(io.StringIO):
        def isatty(self) -> bool:
            return False

    monkeypatch.setattr("sys.stdin", _NonTTY(""))
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(out_root)])
    assert rc == 1
    assert "tty" in capsys.readouterr().err.lower()
    assert not out_root.exists()

    # 2. Interactive TTY answering 'n' -> prints full scrubbed tree, refuses, writes nothing
    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr("sys.stdin", _FakeTTY("n\n"))
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(out_root)])
    assert rc == 1
    cap = capsys.readouterr()
    assert "[window title]" in cap.out and "Install Update" in cap.out
    assert "Jane Smith" not in cap.out
    assert "aborted" in cap.err.lower()
    assert not out_root.exists()

    # 3. Interactive TTY answering 'y' -> prints full scrubbed tree and writes fixture
    monkeypatch.setattr("sys.stdin", _FakeTTY("y\n"))
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(out_root)])
    assert rc == 0
    cap = capsys.readouterr()
    assert "[window title]" in cap.out and "Install Update" in cap.out
    dest = out_root / "com.tinyspeck.slackmacgap" / "4.40.0.json"
    assert dest.is_file()
    original_content = dest.read_text(encoding="utf-8")

    # 4. Refuses to overwrite existing fixture without --replace
    dest.write_text('{"sentinel": true}\n', encoding="utf-8")
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(out_root), "--yes"])
    assert rc == 1
    assert "replace" in capsys.readouterr().err.lower()
    assert dest.read_text(encoding="utf-8") == '{"sentinel": true}\n'

    # 5. Overwrites existing fixture when --replace is passed
    rc = main(["dev", "record-ax", "com.tinyspeck.slackmacgap", "--out", str(out_root), "--yes", "--replace"])
    assert rc == 0
    capsys.readouterr()
    assert dest.read_text(encoding="utf-8") == original_content
    assert isinstance(record.UPDATER_TEXT_ALLOWLIST, frozenset)


def test_fixture_scrub_strips_user_content_keeps_updater_controls_and_leaves_live_pruner_intact(
    tmp_path, monkeypatch
):
    import importlib.util

    from bosun.computer_use import record, tree

    fix_spec = importlib.util.spec_from_file_location(
        "bosun_ax_fixtures_mod", Path(__file__).parent / "test_computer_use_fixtures.py"
    )
    assert fix_spec is not None and fix_spec.loader is not None
    fix_mod = importlib.util.module_from_spec(fix_spec)
    fix_spec.loader.exec_module(fix_mod)
    ax_fixture_hygiene_errors = fix_mod.ax_fixture_hygiene_errors

    monkeypatch.setattr(machine, "IS_MAC", True)
    _helper_app, target = _make_helper_and_app(tmp_path, monkeypatch)
    fake_app = App(str(target), "Slack", "4.40.0", "com.tinyspeck.slackmacgap", False)
    monkeypatch.setattr("bosun.computer_use.record.find_installed_app", lambda bid: fake_app)

    raw_reply = {
        "ok": True,
        "bundle_id": "com.tinyspeck.slackmacgap",
        "menu_bar": [
            {
                "role": "AXMenuBarItem",
                "title": "Mail",
                "children": [
                    {"role": "AXMenuItem", "title": "Check for Updates…", "actions": ["AXPress"]},
                    {"role": "AXMenuItem", "title": "Inbox (3) - bob", "actions": ["AXPress"]},
                ],
            }
        ],
        "windows": [
            {
                "role": "AXWindow",
                "title": "Re: salary offer for Jane Smith - Mail",
                "identifier": "mail-jane-smith-482913",
                "children": [
                    {"role": "AXStaticText", "value": "Hi, your code is 482913. Call me at 555-0100"},
                    {"role": "AXStaticText", "value": "~/Documents/taxes-2025.pdf"},
                    {"role": "AXStaticText", "value": "Jane Smith is available"},
                    {"role": "AXStaticText", "value": "2.1.0"},
                    {"role": "AXStaticText", "value": "Version 2.1.0 is available"},
                    {"role": "AXButton", "title": "Install Update", "identifier": "install-update", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "Install and Relaunch", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "Remind Me Later", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "Skip This Version", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "Restart", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "Update Now", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "Later", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "Cancel", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "OK", "actions": ["AXPress"]},
                    {"role": "AXButton", "title": "~/Documents/taxes-2025.pdf", "actions": ["AXPress"]},
                    {"role": "AXCheckBox", "title": "Automatically install updates", "actions": ["AXPress"]},
                    {"role": "AXCheckBox", "title": "Forward Jane Smith mail", "actions": ["AXPress"]},
                ],
            }
        ],
        "sheets": [],
    }

    # Live pruner MUST keep window titles and short text (fixture scrub is recorder-only)
    live_json = tree.prune_tree(raw_reply, app_version="4.40.0").to_json()
    assert "Re: salary offer for Jane Smith - Mail" in live_json
    assert "Hi, your code is 482913. Call me at 555-0100" in live_json

    def fake_run(argv, timeout=300, **kw):
        def handle(r: dict) -> dict:
            if r["verb"] == "begin":
                return {"ok": True, "confirmed": True, "app_name": "Slack", "pids": [42]}
            if r["verb"] == "tree":
                return raw_reply
            return {"ok": True, "ended": True}

        _fake_session_helper(argv[argv.index("--sock") + 1], handle)
        return proc.Result(tuple(argv), 0, "", "")

    out_root = tmp_path / "ax"
    dest = record.record_ax(
        tmp_path,
        "com.tinyspeck.slackmacgap",
        out_root=out_root,
        run=fake_run,
        yes=True,
    )
    written = dest.read_text(encoding="utf-8")

    # None of the reviewer's user-content examples may survive into the written fixture
    for forbidden in (
        "Re: salary offer for Jane Smith - Mail",
        "salary offer",
        "Jane Smith",
        "482913",
        "555-0100",
        "Inbox (3) - bob",
        "bob",
        "~/Documents/taxes-2025.pdf",
        "taxes-2025.pdf",
        "mail-jane-smith",
    ):
        assert forbidden not in written, f"leaked {forbidden!r} into fixture"

    # Allowlisted updater vocabulary, version strings, and role placeholders are kept
    for kept in (
        "[window title]",
        "[text]",
        "Check for Updates…",
        "Install Update",
        "Install and Relaunch",
        "Remind Me Later",
        "Skip This Version",
        "Restart",
        "Update Now",
        "Later",
        "Cancel",
        "OK",
        "2.1.0",
        "Version 2.1.0 is available",
        "Automatically install updates",
    ):
        assert kept in written, f"expected {kept!r} in fixture"

    # The written fixture must pass the full hygiene suite cleanly
    assert ax_fixture_hygiene_errors(out_root) == []
