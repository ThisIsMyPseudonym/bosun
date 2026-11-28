"""Tests for the Bosun Helper Unix-socket IPC client."""

from __future__ import annotations

import json
import os
import socket
import stat
from pathlib import Path

import pytest

from bosun import machine, proc
from bosun.computer_use import helper, protocol


def _fake_helper_exchange(sock_path: str, responder) -> tuple[str, dict]:
    """Act as a fake BosunHelper connecting to `--sock`, reading the key handshake frame + MAC'd request, and replying."""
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


def test_helper_client_uses_private_socket_dir_macs_both_ways_and_skips_off_mac(tmp_path, monkeypatch):
    # Clean error on non-macOS without invoking subprocesses
    monkeypatch.setattr(machine, "IS_MAC", False)
    with pytest.raises(helper.HelperUnavailable, match="macOS"):
        helper.call(tmp_path, "trusted")

    # On macOS, uses a 0700 private socket dir, delivers the per-launch key only as the first socket frame
    # (never in argv, env, or disk), sends MAC'd request and verifies MAC'd reply, and cleans up on exit
    monkeypatch.setattr(machine, "IS_MAC", True)
    assert not hasattr(protocol, "HELPER_KEY_ENV")
    assert not hasattr(protocol, "HELPER_KEY_FD_ENV")
    app_bundle = tmp_path / "Bosun.app" / "Contents" / "Helpers" / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")
    target = tmp_path / "Applications" / "Slack.app"
    target.mkdir(parents=True)
    monkeypatch.setattr("bosun.appguard.roots", lambda home=None: (tmp_path / "Applications",))

    seen_reqs: list[dict] = []
    seen_dirs: list[Path] = []
    seen_keys: list[str] = []

    def fake_run(argv, timeout=30, env=None, **kw):
        assert "--stdout" not in argv and "--request" not in argv and "--env" not in argv
        assert env is None or not any("HELPER_KEY" in k for k in env)
        sock_path = Path(argv[argv.index("--sock") + 1])
        assert stat.S_IMODE(os.lstat(sock_path.parent).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(sock_path).st_mode) == 0o600
        # Zero files written inside the socket dir other than the socket itself
        assert [p.name for p in sock_path.parent.iterdir()] == [sock_path.name]
        seen_dirs.append(sock_path.parent)
        key, req = _fake_helper_exchange(str(sock_path), lambda r: {"ok": True, "trusted": True})
        assert key not in " ".join(argv)
        assert env is None or all(key not in str(v) for v in env.values())
        seen_keys.append(key)
        seen_reqs.append(req)
        return proc.Result(tuple(argv), 0, "", "")

    res = helper.call(
        tmp_path,
        "state",
        bundle_id="com.tinyspeck.slackmacgap",
        bundle_path=target,
        helper_app=app_bundle,
        run=fake_run,
    )
    assert res == {"ok": True, "trusted": True}
    assert seen_reqs[0]["verb"] == "state" and seen_reqs[0]["mac"]
    assert not seen_dirs[0].exists()  # private socket dir and socket removed on exit


def test_helper_client_retries_ax_timeouts_and_handles_screen_locked_and_untrusted(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")
    target = tmp_path / "Applications" / "Slack.app"
    target.mkdir(parents=True)
    monkeypatch.setattr("bosun.appguard.roots", lambda home=None: (tmp_path / "Applications",))

    # Retries twice on AX timeout, succeeds on 3rd try with fresh per-launch keys
    attempts = 0
    keys: list[str] = []

    def flaky_run(argv, timeout=30, env=None, **kw):
        nonlocal attempts
        attempts += 1
        assert env is None
        sock_path = argv[argv.index("--sock") + 1]
        reply = {"ok": False, "error": "timeout"} if attempts < 3 else {"ok": True, "windows": []}
        key, _ = _fake_helper_exchange(sock_path, lambda r: reply)
        keys.append(key)
        return proc.Result(tuple(argv), 0, "", "")

    res = helper.call(
        tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
        bundle_path=target, helper_app=app_bundle, run=flaky_run, retries=3,
    )
    assert res == {"ok": True, "windows": []}
    assert attempts == 3 and len(set(keys)) == 3  # fresh key per launch

    # Exhausted timeouts raise HelperTimeout
    def always_timeout(argv, timeout=30, env=None, **kw):
        _fake_helper_exchange(argv[argv.index("--sock") + 1], lambda r: {"ok": False, "error": "timeout"})
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperTimeout):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
            bundle_path=target, helper_app=app_bundle, run=always_timeout, retries=2,
        )

    # Screen locked raises ScreenLockedError without retrying
    locked_calls = 0

    def locked_run(argv, timeout=30, env=None, **kw):
        nonlocal locked_calls
        locked_calls += 1
        _fake_helper_exchange(argv[argv.index("--sock") + 1], lambda r: {"ok": False, "error": "screen_locked"})
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.ScreenLockedError):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
            bundle_path=target, helper_app=app_bundle, run=locked_run, retries=3,
        )
    assert locked_calls == 1

    # Untrusted raises HelperUntrusted without retrying
    def untrusted_run(argv, timeout=30, env=None, **kw):
        _fake_helper_exchange(argv[argv.index("--sock") + 1], lambda r: {"ok": False, "error": "untrusted"})
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperUntrusted):
        helper.call(
            tmp_path, "state", bundle_id="com.tinyspeck.slackmacgap",
            bundle_path=target, helper_app=app_bundle, run=untrusted_run,
        )


def test_helper_client_rejects_bad_reply_mac_bad_peer_uid_and_invalid_targets(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")

    # Missing helper app -> HelperUnavailable
    with pytest.raises(helper.HelperUnavailable):
        helper.call(tmp_path, "trusted", helper_app=tmp_path / "Missing.app")

    # Non-Applications target path -> refused
    with pytest.raises(helper.HelperError, match="bundle"):
        helper.call(tmp_path, "state", bundle_id="com.example.App",
                    bundle_path=tmp_path / "Evil.app", helper_app=app_bundle)

    # Browser bundle id, com.apple.* id, /System and /Library/Apple paths -> refused before run()
    monkeypatch.setattr("bosun.appguard.roots", lambda home=None: (tmp_path / "Applications",))
    chrome = tmp_path / "Applications" / "Google Chrome.app"
    chrome.mkdir(parents=True)
    apple_app = tmp_path / "Applications" / "TextEdit.app"
    apple_app.mkdir(parents=True)
    never_run = lambda *a, **kw: (_ for _ in ()).throw(AssertionError("helper must not run for refused target"))
    with pytest.raises(helper.HelperError, match="browser"):
        helper.call(tmp_path, "state", bundle_id="com.google.Chrome",
                    bundle_path=chrome, helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="Apple"):
        helper.call(tmp_path, "state", bundle_id="com.apple.TextEdit",
                    bundle_path=apple_app, helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="bundle"):
        helper.call(tmp_path, "state", bundle_id="com.example.App",
                    bundle_path="/System/Applications/Calculator.app", helper_app=app_bundle, run=never_run)
    with pytest.raises(helper.HelperError, match="bundle"):
        helper.call(tmp_path, "state", bundle_id="com.example.App",
                    bundle_path="/Library/Apple/Something.app", helper_app=app_bundle, run=never_run)

    # Forged reply MAC -> HelperAuthError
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

    # Peer UID mismatch -> HelperAuthError before sending key or request
    def peer_connect(argv, timeout=30, env=None, **kw):
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(sock_path)
            assert s.recv(64) == b""  # server closes immediately without sending the key
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="peer"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=peer_connect, verify_peer=lambda _c: False)

    # Unsupported verb and missing bundle_id for non-trusted verb
    with pytest.raises(ValueError, match="unsupported"):
        helper.call(tmp_path, "shell", helper_app=app_bundle)
    with pytest.raises(helper.HelperError, match="bundle_id"):
        helper.call(tmp_path, "state", bundle_id="", bundle_path=tmp_path / "Slack.app", helper_app=app_bundle)

    # Helper returns signed auth_failed -> HelperAuthError
    def auth_failed_run(argv, timeout=30, env=None, **kw):
        _fake_helper_exchange(
            argv[argv.index("--sock") + 1],
            lambda _r: {"ok": False, "error": "auth_failed", "message": "bad mac"},
        )
        return proc.Result(tuple(argv), 0, "", "")

    with pytest.raises(helper.HelperAuthError, match="bad mac"):
        helper.call(tmp_path, "trusted", helper_app=app_bundle, run=auth_failed_run)

    # Malformed non-JSON reply frame -> HelperAuthError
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

    # Subprocess exits without connecting (rc 124 -> HelperTimeout, rc 1 -> HelperError)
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
    # Symlink to a 0700 dir is still rejected
    link = tmp_path / "link"
    link.symlink_to(priv)
    assert helper._private_dir(str(link)) is False

    # Fallback to /tmp/bosun-<uid> when TMPDIR is too long
    monkeypatch.setenv("XDG_RUNTIME_DIR", "")
    monkeypatch.setattr("tempfile.gettempdir", lambda: "/" + "a" * 80)
    base = helper._base_socket_dir()
    assert base == f"/tmp/bosun-{os.getuid()}"
    assert helper._private_dir(base) is True

    # Non-private fallback directory is refused
    monkeypatch.setattr(helper, "_private_dir", lambda _p: False)
    with pytest.raises(helper.HelperError, match="private 0700"):
        helper._base_socket_dir()

    # Helper that connects, reads request, and hangs without replying raises HelperTimeout
    monkeypatch.undo()
    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")

    def silent_peer(argv, timeout=30, env=None, **kw):
        import time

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

    # Detached child process mimics LaunchServices (not a child of `open`) that connects and hangs forever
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
        # Simulate `open -W` timing out after `timeout`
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
        # Helper process must actually be gone after timeout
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
    import time

    monkeypatch.setattr(machine, "IS_MAC", True)
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")

    # 1. Wrong peer PID when expected_pid is known -> closes socket without sending key and rejects 2nd peer
    second_served = False

    def rogue_pid_then_second(argv, timeout=30, env=None, **kw):
        nonlocal second_served
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as rogue:
            rogue.connect(sock_path)
            assert rogue.recv(64) == b""  # closed immediately without leaking launch key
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

    # 2. Rogue first peer fails reply MAC -> closes listening socket and never serves a second legitimate peer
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

    # 3. Matching expected_pid succeeds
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

    # Agents cannot prompt Accessibility
    r = agent.post("/api/computer-use/trust", json={"prompt": True}, auth=auth.AgentAuth(SESSION_KEY))
    assert r.status_code == 403

    # Off macOS: clean 404
    monkeypatch.setattr(machine, "IS_MAC", False)
    assert user.post("/api/computer-use/trust", json={"prompt": False}, headers=headers).status_code == 404

    # On macOS with mocked helper: returns trusted state, opens settings only when untrusted + open_settings=True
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
    monkeypatch.setattr(
        "bosun.computer_use.helper.call",
        lambda data_dir, verb, **kw: {"ok": True, "trusted": False},
    )
    with monkeypatch.context() as mp:
        mp.setattr(server.subprocess, "Popen", lambda argv, **kw: opened_urls.append(list(argv)))
        r = user.post("/api/computer-use/trust", json={"prompt": True, "open_settings": True}, headers=headers)
    assert r.status_code == 200 and r.json() == {"trusted": False, "opened_settings": True}
    assert opened_urls == [
        ["/usr/bin/open", "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"]
    ]

    # HelperUnavailable -> 404, HelperError -> 502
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

    # Demo mode refuses
    s = load_settings()
    s = type(s)(**{**s.__dict__, "demo": True, "self_update": False, "data_dir": tmp_path})
    dst = Store(tmp_path / "demo.db")
    demo.seed(dst)
    dc = TestClient(server.create_app(s, dst, token), base_url=f"http://127.0.0.1:{s.port}", cookies=signed_in(s.port))
    assert dc.post("/api/computer-use/trust", json={"prompt": False}, headers=headers).status_code == 403
