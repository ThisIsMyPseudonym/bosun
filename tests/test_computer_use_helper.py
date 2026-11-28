"""Tests for the Bosun Helper session-based Unix-socket IPC client, waiting UI state, and trace cancellation."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
from pathlib import Path

import pytest

from bosun import machine, proc, trace
from bosun.computer_use import helper, protocol


def _fake_helper_exchange(sock_path: str, responder) -> tuple[str, dict]:
    """Act as a fake one-shot helper (e.g., `trusted`) reading key + single MAC'd request and replying."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        launch_key = protocol.read_frame(s, max_bytes=protocol.MAX_KEY_FRAME_BYTES).decode("utf-8")
        assert len(launch_key) >= protocol.MIN_KEY_LEN
        raw_req = protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES)
        req = json.loads(raw_req.decode("utf-8"))
        assert protocol.verify_request(launch_key, req) is True
        reply_payload = responder(req)
        reply = protocol.sign_reply(launch_key, req["nonce"], reply_payload)
        protocol.write_frame(s, reply.to_bytes(), max_bytes=protocol.MAX_REPLY_BYTES)
    return launch_key, req


def _fake_session_helper(sock_path: str, responder) -> tuple[str, list[dict]]:
    """Act as a fake session-capable BosunHelper serving frames until `end`, decline, or EOF."""
    reqs: list[dict] = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        s.settimeout(5.0)
        launch_key = protocol.read_frame(s, max_bytes=protocol.MAX_KEY_FRAME_BYTES).decode("utf-8")
        assert len(launch_key) >= protocol.MIN_KEY_LEN
        while True:
            try:
                raw_req = protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES)
            except (protocol.ProtocolError, OSError):
                break
            req = json.loads(raw_req.decode("utf-8"))
            assert protocol.verify_request(launch_key, req) is True
            reqs.append(req)
            reply_payload = responder(req)
            reply = protocol.sign_reply(launch_key, req["nonce"], reply_payload)
            protocol.write_frame(s, reply.to_bytes(), max_bytes=protocol.MAX_REPLY_BYTES)
            if req["verb"] == "end":
                break
            if req["verb"] == "begin" and reply_payload.get("ok") is not True:
                break
    return launch_key, reqs


def _make_fake_app_and_target(tmp_path: Path, monkeypatch) -> tuple[Path, Path]:
    app_bundle = tmp_path / "Bosun.app" / "Contents" / "Helpers" / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")
    target = tmp_path / "Applications" / "Slack.app"
    target.mkdir(parents=True)
    monkeypatch.setattr("bosun.appguard.roots", lambda home=None: (tmp_path / "Applications",))
    return app_bundle, target


def test_helper_client_uses_private_socket_dir_session_protocol_and_skips_off_mac(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", False)
    with pytest.raises(helper.HelperUnavailable, match="macOS"):
        helper.call(tmp_path, "trusted")

    monkeypatch.setattr(machine, "IS_MAC", True)
    assert not hasattr(protocol, "HELPER_KEY_ENV")
    assert not hasattr(protocol, "HELPER_KEY_FD_ENV")
    app_bundle, target = _make_fake_app_and_target(tmp_path, monkeypatch)

    seen_reqs: list[list[dict]] = []
    seen_dirs: list[Path] = []
    seen_keys: list[str] = []

    def fake_run(argv, timeout=30, env=None, **kw):
        assert "--stdout" not in argv and "--request" not in argv and "--env" not in argv
        assert env is None or not any("HELPER_KEY" in k for k in env)
        sock_path = Path(argv[argv.index("--sock") + 1])
        assert stat.S_IMODE(os.lstat(sock_path.parent).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(sock_path).st_mode) == 0o600
        assert [p.name for p in sock_path.parent.iterdir()] == [sock_path.name]
        seen_dirs.append(sock_path.parent)

        def handle(r: dict) -> dict:
            if r["verb"] == "begin":
                return {"ok": True, "confirmed": True, "app_name": "Slack", "pids": [42]}
            if r["verb"] == "end":
                return {"ok": True, "ended": True}
            return {"ok": True, "windows": []}

        key, reqs = _fake_session_helper(str(sock_path), handle)
        assert key not in " ".join(argv)
        assert env is None or all(key not in str(v) for v in env.values())
        seen_keys.append(key)
        seen_reqs.append(reqs)
        return proc.Result(tuple(argv), 0, "", "")

    res = helper.call(
        tmp_path,
        "state",
        bundle_id="com.tinyspeck.slackmacgap",
        bundle_path=target,
        helper_app=app_bundle,
        run=fake_run,
    )
    assert res == {"ok": True, "windows": []}
    assert [r["verb"] for r in seen_reqs[0]] == ["begin", "state", "end"]
    assert seen_reqs[0][0]["params"] == {"reason": "in_app_update"}
    assert not seen_dirs[0].exists()


def test_open_session_runs_many_steps_under_one_confirmation_and_retries_ax_timeouts_in_session(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle, target = _make_fake_app_and_target(tmp_path, monkeypatch)

    launches = 0
    all_reqs: list[dict] = []
    tree_attempts = 0

    def fake_run(argv, timeout=300, env=None, **kw):
        nonlocal launches, tree_attempts
        launches += 1

        def handle(r: dict) -> dict:
            nonlocal tree_attempts
            all_reqs.append(r)
            if r["verb"] == "begin":
                return {"ok": True, "confirmed": True, "app_name": "Slack", "pids": [101]}
            if r["verb"] == "state":
                return {"ok": True, "running": True, "pids": [101], "windows": []}
            if r["verb"] == "tree":
                tree_attempts += 1
                if tree_attempts < 3:
                    return {"ok": False, "error": "timeout"}
                return {"ok": True, "windows": [{"role": "AXWindow"}]}
            if r["verb"] == "press":
                return {"ok": True}
            if r["verb"] == "end":
                return {"ok": True, "ended": True}
            return {"ok": False, "error": "unsupported_verb"}

        _fake_session_helper(argv[argv.index("--sock") + 1], handle)
        return proc.Result(tuple(argv), 0, "", "")

    with helper.open_session(
        tmp_path,
        bundle_id="com.tinyspeck.slackmacgap",
        bundle_path=target,
        reason="in_app_update",
        helper_app=app_bundle,
        run=fake_run,
    ) as sess:
        assert sess.app_name == "Slack"
        assert sess.pids == (101,)
        assert helper.ui_state() is not None and helper.ui_state()["state"] == "running"
        st = sess.call("state")
        tr = sess.call("tree", retries=3)
        pr = sess.call("press", params={"root": "windows", "path": [0], "role": "AXButton", "title": "Update"})
        assert st["ok"] is True and tr["ok"] is True and pr["ok"] is True
        # Cannot issue begin, end, or trusted as a step inside an open session
        with pytest.raises(ValueError, match="session verb"):
            sess.call("begin")
        with pytest.raises(ValueError, match="session verb"):
            sess.call("trusted")

    assert helper.MAX_SESSION_DEADLINE_S == 300.0
    assert launches == 1  # single helper launch and single confirmation for all steps + retries
    assert [r["verb"] for r in all_reqs] == ["begin", "state", "tree", "tree", "tree", "press", "end"]
    assert helper.ui_state() is None


def test_concurrent_sessions_key_ui_state_by_session_id_without_overwriting(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle, slack_target = _make_fake_app_and_target(tmp_path, monkeypatch)
    zoom_target = tmp_path / "Applications" / "zoom.us.app"
    zoom_target.mkdir(parents=True)

    def make_run(app_name: str):
        def _run(argv, timeout=300, env=None, **kw):
            def handle(r: dict) -> dict:
                if r["verb"] == "begin":
                    return {"ok": True, "confirmed": True, "app_name": app_name, "pids": []}
                if r["verb"] == "end":
                    return {"ok": True, "ended": True}
                return {"ok": True}

            _fake_session_helper(argv[argv.index("--sock") + 1], handle)
            return proc.Result(tuple(argv), 0, "", "")

        return _run

    s1 = helper.open_session(
        tmp_path, bundle_id="com.tinyspeck.slackmacgap", bundle_path=slack_target,
        helper_app=app_bundle, run=make_run("Slack"),
    )
    s2 = helper.open_session(
        tmp_path, bundle_id="us.zoom.xos", bundle_path=zoom_target,
        helper_app=app_bundle, run=make_run("Zoom"),
    )
    with s1:
        assert s1.session_id
        with s2:
            assert s2.session_id and s2.session_id != s1.session_id
            states = helper.ui_states()
            assert set(states) == {s1.session_id, s2.session_id}
            assert states[s1.session_id]["bundle_id"] == "com.tinyspeck.slackmacgap"
            assert states[s1.session_id]["app_name"] == "Slack"
            assert states[s2.session_id]["bundle_id"] == "us.zoom.xos"
            assert states[s2.session_id]["app_name"] == "Zoom"
            assert helper.ui_state(s1.session_id)["app_name"] == "Slack"
            assert helper.ui_state(s2.session_id)["app_name"] == "Zoom"
            # Closing s1 first must NOT erase s2's UI state
            s1.close(graceful=True)
            assert helper.ui_state(s1.session_id) is None
            assert helper.ui_state(s2.session_id)["app_name"] == "Zoom"
            assert helper.ui_state()["bundle_id"] == "us.zoom.xos"
            assert set(helper.ui_states()) == {s2.session_id}
    assert helper.ui_state() is None
    assert helper.ui_states() == {}


def test_dialog_waiting_state_in_ui_and_trace_and_declined_cancels_without_retry(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from conftest import signed_in
    from bosun import server
    from bosun.config import load_settings
    from bosun.store import Store

    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle, target = _make_fake_app_and_target(tmp_path, monkeypatch)

    st = Store(tmp_path / "bosun.db")
    trace.configure(tmp_path / "bosun.db", process="test")
    app = server.create_app(load_settings(), st, "t" * 32)
    user = TestClient(app, base_url="http://127.0.0.1:8787", cookies=signed_in())

    dialog_entered = threading.Event()
    release_dialog = threading.Event()
    launches = 0

    def declining_run(argv, timeout=300, env=None, **kw):
        nonlocal launches
        launches += 1

        def handle(r: dict) -> dict:
            if r["verb"] == "begin":
                dialog_entered.set()
                release_dialog.wait(timeout=5.0)
                return {"ok": False, "error": "declined", "reason": "cancelled", "message": "Cancelled by user"}
            return {"ok": False, "error": "unexpected"}

        _fake_session_helper(argv[argv.index("--sock") + 1], handle)
        return proc.Result(tuple(argv), 0, "", "")

    caught: list[BaseException] = []
    trace_ids: list[str] = []

    def run_worker() -> None:
        try:
            with trace.run("in_app_update", subject="com.tinyspeck.slackmacgap", actor="user") as r:
                trace_ids.append(r.trace_id)
                helper.call(
                    tmp_path,
                    "state",
                    bundle_id="com.tinyspeck.slackmacgap",
                    bundle_path=target,
                    helper_app=app_bundle,
                    run=declining_run,
                    retries=3,
                )
        except BaseException as exc:
            caught.append(exc)

    try:
        t = threading.Thread(target=run_worker, daemon=True)
        t.start()
        assert dialog_entered.wait(timeout=5.0)

        # While waiting on the dialog, /api/state exposes the exact waiting message
        ui = user.get("/api/state").json()["computer_use"]
        assert ui is not None
        assert ui["state"] == "waiting_dialog"
        assert ui["message"] == "waiting for your OK in the Bosun Helper dialog"
        assert ui["bundle_id"] == "com.tinyspeck.slackmacgap"

        release_dialog.set()
        t.join(timeout=5.0)

        assert launches == 1  # NO retry loop on decline
        assert len(caught) == 1 and isinstance(caught[0], helper.HelperDeclined)
        assert caught[0].cancelled_by_user is True
        assert caught[0].reason == "cancelled"
        assert user.get("/api/state").json()["computer_use"] is None

        # Trace run is marked cancelled (NOT failed) and records the waiting-dialog message in its spans
        tr = st.trace(trace_ids[0])
        assert tr is not None
        assert tr["run"]["status"] == "cancelled"
        assert tr["run"]["error"] == ""
        spans = tr["spans"]
        attrs_blob = " ".join(json.dumps(s["attrs"]) for s in spans)
        assert "waiting for your OK in the Bosun Helper dialog" in attrs_blob
        confirm_spans = [s for s in spans if s["name"] == "confirm_dialog"]
        assert len(confirm_spans) == 1 and confirm_spans[0]["status"] == "cancelled"

        # Rate-limited `begin` raises HelperRateLimited with zero retries
        rl_launches = 0

        def rate_limited_run(argv, timeout=300, env=None, **kw):
            nonlocal rl_launches
            rl_launches += 1
            _fake_session_helper(
                argv[argv.index("--sock") + 1],
                lambda r: {"ok": False, "error": "rate_limited", "message": "Wait a few seconds"},
            )
            return proc.Result(tuple(argv), 0, "", "")

        with pytest.raises(helper.HelperRateLimited, match="Wait"):
            helper.call(
                tmp_path,
                "state",
                bundle_id="com.tinyspeck.slackmacgap",
                bundle_path=target,
                helper_app=app_bundle,
                run=rate_limited_run,
                retries=3,
            )
        assert rl_launches == 1

        # Busy `begin` raises HelperBusy with zero retries
        busy_launches = 0

        def busy_run(argv, timeout=300, env=None, **kw):
            nonlocal busy_launches
            busy_launches += 1
            _fake_session_helper(
                argv[argv.index("--sock") + 1],
                lambda r: {"ok": False, "error": "busy", "message": "Another dialog is open"},
            )
            return proc.Result(tuple(argv), 0, "", "")

        with pytest.raises(helper.HelperBusy, match="Another dialog"):
            helper.call(
                tmp_path,
                "state",
                bundle_id="com.tinyspeck.slackmacgap",
                bundle_path=target,
                helper_app=app_bundle,
                run=busy_run,
                retries=3,
            )
        assert busy_launches == 1

        # Timeout decline also cancels without retry
        def timeout_decline_run(argv, timeout=300, env=None, **kw):
            _fake_session_helper(
                argv[argv.index("--sock") + 1],
                lambda r: {"ok": False, "error": "declined", "reason": "timeout", "message": "Timed out"},
            )
            return proc.Result(tuple(argv), 0, "", "")

        with pytest.raises(helper.HelperDeclined) as exc_info:
            helper.call(
                tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
                bundle_path=target, helper_app=app_bundle, run=timeout_decline_run, retries=3,
            )
        assert exc_info.value.reason == "timeout" and exc_info.value.cancelled_by_user is True
    finally:
        trace.configure(None)


def test_session_error_paths_no_connection_target_refused_and_closed_call(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle, target = _make_fake_app_and_target(tmp_path, monkeypatch)

    # Helper exits without connecting (rc 124 -> HelperTimeout, rc 1 -> HelperError, exc -> HelperError)
    with pytest.raises(helper.HelperTimeout):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap", bundle_path=target,
            helper_app=app_bundle, run=lambda argv, **kw: proc.Result(tuple(argv), 124, "", "timed out"),
        )
    with pytest.raises(helper.HelperError, match="did not answer"):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap", bundle_path=target,
            helper_app=app_bundle, run=lambda argv, **kw: proc.Result(tuple(argv), 1, "", "boom"),
        )
    with pytest.raises(helper.HelperError, match="launch failed"):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap", bundle_path=target,
            helper_app=app_bundle, run=lambda argv, **kw: (_ for _ in ()).throw(RuntimeError("spawn err")),
        )

    # Helper returns target_refused on begin -> HelperError
    def refused_begin(argv, timeout=300, env=None, **kw):
        _fake_session_helper(
            argv[argv.index("--sock") + 1],
            lambda r: {"ok": False, "error": "target_refused", "message": "policy blocked"},
        )
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperError, match="policy blocked"):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap", bundle_path=target,
            helper_app=app_bundle, run=refused_begin,
        )

    # Session closed -> subsequent sess.call raises HelperError; abrupt close during `end` is handled cleanly
    def abrupt_end_run(argv, timeout=300, env=None, **kw):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(argv[argv.index("--sock") + 1])
            key = protocol.read_frame(s, max_bytes=protocol.MAX_KEY_FRAME_BYTES).decode("utf-8")
            req = json.loads(protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES).decode("utf-8"))
            reply = protocol.sign_reply(key, req["nonce"], {"ok": True, "confirmed": True, "app_name": "Slack"})
            protocol.write_frame(s, reply.to_bytes(), max_bytes=protocol.MAX_REPLY_BYTES)
            # Read `end` and close immediately without replying
            protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES)
        return proc.Result(tuple(argv), 0, "", "")

    sess = helper.open_session(
        tmp_path, bundle_id="com.tinyspeck.slackmacgap", bundle_path=target,
        helper_app=app_bundle, run=abrupt_end_run,
    )
    with sess:
        assert sess.app_name == "Slack"
    with pytest.raises(helper.HelperError, match="not open"):
        sess.call("state")


def test_helper_client_handles_exhausted_timeouts_screen_locked_and_untrusted(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle, target = _make_fake_app_and_target(tmp_path, monkeypatch)

    def make_session_run(step_reply: dict):
        calls = {"launches": 0, "steps": 0}

        def _run(argv, timeout=300, env=None, **kw):
            calls["launches"] += 1

            def handle(r: dict) -> dict:
                if r["verb"] == "begin":
                    return {"ok": True, "confirmed": True, "app_name": "Slack", "pids": []}
                if r["verb"] == "end":
                    return {"ok": True, "ended": True}
                calls["steps"] += 1
                return step_reply

            _fake_session_helper(argv[argv.index("--sock") + 1], handle)
            return proc.Result(tuple(argv), 0, "", "")

        return _run, calls

    # Exhausted AX timeouts retry inside the same session then raise HelperTimeout
    to_run, to_calls = make_session_run({"ok": False, "error": "timeout"})
    with pytest.raises(helper.HelperTimeout):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
            bundle_path=target, helper_app=app_bundle, run=to_run, retries=2,
        )
    assert to_calls == {"launches": 1, "steps": 2}

    # Screen locked raises ScreenLockedError without retrying
    lk_run, lk_calls = make_session_run({"ok": False, "error": "screen_locked"})
    with pytest.raises(helper.ScreenLockedError):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
            bundle_path=target, helper_app=app_bundle, run=lk_run, retries=3,
        )
    assert lk_calls == {"launches": 1, "steps": 1}

    # Untrusted raises HelperUntrusted without retrying
    ut_run, ut_calls = make_session_run({"ok": False, "error": "untrusted"})
    with pytest.raises(helper.HelperUntrusted):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
            bundle_path=target, helper_app=app_bundle, run=ut_run, retries=3,
        )
    assert ut_calls == {"launches": 1, "steps": 1}


def test_helper_client_rejects_bad_reply_mac_bad_peer_uid_and_invalid_targets(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle, _ = _make_fake_app_and_target(tmp_path, monkeypatch)

    with pytest.raises(helper.HelperUnavailable):
        helper.call(tmp_path, "trusted", helper_app=tmp_path / "Missing.app")

    with pytest.raises(helper.HelperError, match="bundle"):
        helper.call(tmp_path, "state", bundle_id="com.example.App",
                    bundle_path=tmp_path / "Evil.app", helper_app=app_bundle)

    chrome = tmp_path / "Applications" / "Google Chrome.app"
    chrome.mkdir(parents=True)
    vivaldi = tmp_path / "Applications" / "Vivaldi.app"
    vivaldi.mkdir(parents=True)
    apple_app = tmp_path / "Applications" / "TextEdit.app"
    apple_app.mkdir(parents=True)
    never_run = lambda *a, **kw: (_ for _ in ()).throw(AssertionError("helper must not run for refused target"))
    with pytest.raises(helper.HelperError, match="browser"):
        helper.call(tmp_path, "state", bundle_id="com.google.Chrome", reason="record_tree",
                    bundle_path=chrome, helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="browser"):
        helper.call(tmp_path, "state", bundle_id="com.google.Chrome", reason="ai_in_app_update",
                    bundle_path=chrome, helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="browser"):
        helper.call(tmp_path, "state", bundle_id="com.vivaldi.Vivaldi", reason="in_app_update",
                    bundle_path=vivaldi, helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="Apple"):
        helper.call(tmp_path, "state", bundle_id="com.apple.TextEdit",
                    bundle_path=apple_app, helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="bundle"):
        helper.call(tmp_path, "state", bundle_id="com.example.App",
                    bundle_path="/System/Applications/Calculator.app", helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="bundle"):
        helper.call(tmp_path, "state", bundle_id="com.example.App",
                    bundle_path="/Library/Apple/Something.app", helper_app=app_bundle, run=never_run)
    with pytest.raises(ValueError, match="reason"):
        helper.call(tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
                    bundle_path=tmp_path / "Applications" / "Slack.app", reason="free text",
                    helper_app=app_bundle, run=never_run)
    with pytest.raises(ValueError, match="open_session"):
        helper.call(tmp_path, "begin", bundle_id="com.tinyspeck.slackmacgap",
                    bundle_path=tmp_path / "Applications" / "Slack.app", helper_app=app_bundle, run=never_run)

    # Forged reply MAC on `trusted` -> HelperAuthError
    def forged_reply(argv, timeout=30, env=None, **kw):
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(sock_path)
            protocol.read_frame(s, max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            raw = protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES)
            req = json.loads(raw.decode("utf-8"))
            bad = protocol.sign_reply("z" * 64, req["nonce"], {"ok": True, "trusted": True})
            protocol.write_frame(s, bad.to_bytes(), max_bytes=protocol.MAX_REPLY_BYTES)
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="MAC"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=forged_reply)

    # Peer UID mismatch -> HelperAuthError before sending key
    def peer_connect(argv, timeout=30, env=None, **kw):
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(sock_path)
            assert s.recv(64) == b""
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="peer"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=peer_connect, verify_peer=lambda _c: False)

    with pytest.raises(ValueError, match="read-only"):
        helper.call(tmp_path, "trusted", params={"prompt": True}, helper_app=app_bundle, run=never_run)

    with pytest.raises(ValueError, match="unsupported"):
        helper.call(tmp_path, "shell", helper_app=app_bundle)
    with pytest.raises(helper.HelperError, match="bundle_id"):
        helper.call(tmp_path, "state", bundle_id="", bundle_path=tmp_path / "Slack.app", helper_app=app_bundle)

    # Signed auth_failed -> HelperAuthError
    def auth_failed_run(argv, timeout=30, env=None, **kw):
        _fake_helper_exchange(
            argv[argv.index("--sock") + 1],
            lambda _r: {"ok": False, "error": "auth_failed", "message": "bad mac"},
        )
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="bad mac"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=auth_failed_run)

    # Malformed non-JSON reply -> HelperAuthError
    def garbage_reply(argv, timeout=30, env=None, **kw):
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(sock_path)
            protocol.read_frame(s, max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES)
            protocol.write_frame(s, b"{not-json", max_bytes=protocol.MAX_REPLY_BYTES)
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="invalid helper reply"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=garbage_reply)

    with pytest.raises(helper.HelperTimeout):
        helper.call(
            tmp_path, "trusted", helper_app=app_bundle,
            run=lambda argv, **kw: proc.Result(tuple(argv), 124, "", "timed out"),
        )
    with pytest.raises(helper.HelperError, match="did not answer"):
        helper.call(
            tmp_path, "trusted", helper_app=app_bundle,
            run=lambda argv, **kw: proc.Result(tuple(argv), 1, "", "launch failed"),
        )


def test_private_dir_and_socket_dir_fallback(tmp_path, monkeypatch):
    assert helper._private_dir(str(tmp_path / "nonexistent")) is False
    world = tmp_path / "world"
    world.mkdir()
    os.chmod(world, 0o755)
    assert helper._private_dir(str(world)) is False
    priv = tmp_path / "priv"
    priv.mkdir(mode=0o700)
    os.chmod(priv, 0o700)
    assert helper._private_dir(str(priv)) is True
    link = tmp_path / "link"
    link.symlink_to(priv)
    assert helper._private_dir(str(link)) is False

    monkeypatch.setenv("XDG_RUNTIME_DIR", "")
    monkeypatch.setattr("tempfile.gettempdir", lambda: "/" + "a" * 80)
    base = helper._base_socket_dir()
    assert base == f"/tmp/bosun-{os.getuid()}"
    assert helper._private_dir(base) is True

    monkeypatch.setattr(helper, "_private_dir", lambda _p: False)
    with pytest.raises(helper.HelperError, match="private 0700"):
        helper._base_socket_dir()

    monkeypatch.undo()
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")

    def silent_peer(argv, timeout=30, env=None, **kw):
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(sock_path)
            protocol.read_frame(s, max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            protocol.read_frame(s, max_bytes=protocol.MAX_REQUEST_BYTES)
            time.sleep(0.7)
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperTimeout, match="timed out"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=silent_peer, timeout=0.1, retries=1)


def test_helper_client_passes_capped_deadline_and_cleans_up_stalled_helper_process(tmp_path, monkeypatch):
    import subprocess
    import sys

    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")

    seen_argv: list[list[str]] = []
    spawned: list[subprocess.Popen] = []

    script = (
        "import socket, struct, sys, time\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(sys.argv[1])\n"
        "def rf():\n"
        "    h = s.recv(4)\n"
        "    (n,) = struct.unpack('>I', h)\n"
        "    b = b''\n"
        "    while len(b) < n: b += s.recv(n - len(b))\n"
        "    return b\n"
        "rf(); rf()\n"
        "time.sleep(30)\n"
    )

    def spawn_hanging_peer(argv, timeout=30, env=None, **kw):
        seen_argv.append(list(argv))
        sock_path = argv[argv.index("--sock") + 1]
        child = subprocess.Popen(
            [sys.executable, "-c", script, sock_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        spawned.append(child)
        try:
            child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return proc.Result(tuple(argv), 124, "", "timed out")
        return proc.Result(tuple(argv), 0, "", "")

    try:
        with pytest.raises(helper.HelperTimeout):
            helper.call(tmp_path, "trusted", helper_app=app_bundle, run=spawn_hanging_peer, timeout=0.35, retries=1)
        assert "--deadline" in seen_argv[0]
        dl = float(seen_argv[0][seen_argv[0].index("--deadline") + 1])
        assert 0.1 <= dl <= 20.0
        child = spawned[0]
        child.wait(timeout=2.0)
        assert child.poll() is not None
        assert proc.pid_alive(child.pid) is False
    finally:
        for child in spawned:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2.0)


def test_helper_socket_accepts_only_one_peer_checks_pid_and_never_serves_second_connection(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")

    second_served = False

    def rogue_pid_then_second(argv, timeout=30, env=None, **kw):
        nonlocal second_served
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as rogue:
            rogue.connect(sock_path)
            assert rogue.recv(64) == b""
        time.sleep(0.05)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as second:
                second.settimeout(0.2)
                second.connect(sock_path)
                if second.recv(64):
                    second_served = True
        except OSError:
            pass
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="PID"):
        helper.call(
            tmp_path,
            "trusted",
            helper_app=app_bundle,
            run=rogue_pid_then_second,
            expected_pid=os.getpid() + 99999,
        )
    assert second_served is False

    second_served = False

    def rogue_mac_then_legit(argv, timeout=30, env=None, **kw):
        nonlocal second_served
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as rogue:
            rogue.connect(sock_path)
            protocol.read_frame(rogue, max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            raw = protocol.read_frame(rogue, max_bytes=protocol.MAX_REQUEST_BYTES)
            req = json.loads(raw.decode("utf-8"))
            bad = protocol.sign_reply("z" * 64, req["nonce"], {"ok": True, "trusted": True})
            protocol.write_frame(rogue, bad.to_bytes(), max_bytes=protocol.MAX_REPLY_BYTES)
        time.sleep(0.05)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as legit:
                legit.settimeout(0.2)
                legit.connect(sock_path)
                if legit.recv(64):
                    second_served = True
        except OSError:
            pass
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="MAC"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=rogue_mac_then_legit, retries=3)
    assert second_served is False

    def matching_pid_run(argv, timeout=30, env=None, **kw):
        _fake_helper_exchange(argv[argv.index("--sock") + 1], lambda _r: {"ok": True, "trusted": True})
        return proc.Result(tuple(argv), 0, "", "")

    res = helper.call(
        tmp_path, "trusted", helper_app=app_bundle, run=matching_pid_run, expected_pid=os.getpid(),
    )
    assert res == {"ok": True, "trusted": True}


def test_helper_trust_is_owner_only_panel_and_refused_in_demo_or_off_mac(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from conftest import SESSION_KEY, signed_in
    from bosun import auth, demo, server
    from bosun.config import load_settings
    from bosun.store import Store

    token = "t" * 32
    headers = {"x-bosun-token": token}
    st = Store(tmp_path / "bosun.db")
    app = server.create_app(load_settings(), st, token)
    user = TestClient(app, base_url="http://127.0.0.1:8787", cookies=signed_in())
    agent = TestClient(app, base_url="http://127.0.0.1:8787")

    r = agent.post("/api/computer-use/trust", json={"prompt": True}, auth=auth.AgentAuth(SESSION_KEY))
    assert r.status_code == 403

    monkeypatch.setattr(machine, "IS_MAC", False)
    assert user.post("/api/computer-use/trust", json={"prompt": False}, headers=headers).status_code == 404

    monkeypatch.setattr(machine, "IS_MAC", True)
    seen_calls: list[tuple] = []
    monkeypatch.setattr(
        "bosun.computer_use.helper.call",
        lambda data_dir, verb, **kw: seen_calls.append((verb, kw)) or {"ok": True, "trusted": True},
    )
    r = user.post("/api/computer-use/trust", json={"prompt": False, "open_settings": True}, headers=headers)
    assert r.status_code == 200 and r.json() == {"trusted": True, "opened_settings": False}
    assert seen_calls == [("trusted", {"params": {"prompt": False}})]

    opened_urls: list[list[str]] = []
    seen_prompt_calls: list[tuple] = []
    monkeypatch.setattr(
        "bosun.computer_use.helper.call",
        lambda data_dir, verb, **kw: seen_prompt_calls.append((verb, kw)) or {"ok": True, "trusted": False},
    )
    with monkeypatch.context() as mp:
        mp.setattr(server.subprocess, "Popen", lambda argv, **kw: opened_urls.append(list(argv)))
        r = user.post("/api/computer-use/trust", json={"prompt": True, "open_settings": True}, headers=headers)
    assert r.status_code == 200 and r.json() == {"trusted": False, "opened_settings": True}
    assert seen_prompt_calls == [("trusted", {"params": {"prompt": False}})]
    assert opened_urls == [
        ["/usr/bin/open", "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"]
    ]

    monkeypatch.setattr(
        "bosun.computer_use.helper.call",
        lambda *a, **kw: (_ for _ in ()).throw(helper.HelperUnavailable("not installed")),
    )
    assert user.post("/api/computer-use/trust", json={"prompt": False}, headers=headers).status_code == 404

    monkeypatch.setattr(
        "bosun.computer_use.helper.call",
        lambda *a, **kw: (_ for _ in ()).throw(helper.HelperTimeout("timed out")),
    )
    assert user.post("/api/computer-use/trust", json={"prompt": False}, headers=headers).status_code == 502

    s = load_settings()
    s = type(s)(**{**s.__dict__, "demo": True, "self_update": False, "data_dir": tmp_path})
    dst = Store(tmp_path / "demo.db")
    demo.seed(dst)
    dc = TestClient(server.create_app(s, dst, token), base_url=f"http://127.0.0.1:{s.port}", cookies=signed_in(s.port))
    assert dc.post("/api/computer-use/trust", json={"prompt": False}, headers=headers).status_code == 403
