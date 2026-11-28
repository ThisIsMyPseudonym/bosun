"""Tests for native BosunHelper.swift source invariants, compilation, and safe IPC rejection."""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import subprocess
import threading
from pathlib import Path

import pytest

from bosun import launcher, machine, proc
from bosun.computer_use import policy, protocol


def _swift_files() -> tuple[Path, ...]:
    return launcher.helper_sources()


def _all_swift_source() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in _swift_files())


def test_helper_swift_source_enforces_mac_bundle_path_timeout_and_peer_creds():
    src = _all_swift_source()
    for required in (
        "AXIsProcessTrustedWithOptions",
        "AXUIElementSetMessagingTimeout",
        "AXManualAccessibility",
        "AXSecureTextField",
        "AXTextField",
        "AXTextArea",
        "AXWebArea",
        "AXUIElementGetPid",
        "CGEvent",
        "postToPid",
        "HMAC",
        "SHA256",
        "AF_UNIX",
        "getpeereid",
        "CGSessionCopyCurrentDictionary",
        "CGSSessionScreenIsLocked",
        "kCGSessionOnConsoleKey",
        "NSRunningApplication",
        "SecurityAgent",
    ):
        assert required in src, f"missing {required} in BosunHelper Swift sources"
    assert "BOSUN_HELPER_KEY" not in src
    assert "forceTerminate" not in src
    assert "--stdout" not in src
    assert "as!" not in src, "Swift helper must use checked casts instead of forced casts (as!)"
    assert "AXUIElementGetTypeID" in src
    assert "AXValueGetTypeID" in src


def test_swift_and_python_allowed_verbs_are_identical():
    src = _all_swift_source()
    m = re.search(r"allowedVerbs\s*:\s*Set<String>\s*=\s*\[([^\]]+)\]", src)
    assert m is not None, "allowedVerbs not found in Swift source"
    swift_verbs = set(re.findall(r'"([^"]+)"', m.group(1)))
    assert swift_verbs == set(protocol.ALLOWED_VERBS)
    assert "screenshot" not in swift_verbs


def test_swift_and_python_browser_denylists_are_identical():
    src = _all_swift_source()
    m = re.search(r"browserBundleIds\s*:\s*Set<String>\s*=\s*\[([^\]]+)\]", src, re.DOTALL)
    assert m is not None, "browserBundleIds not found in Swift source"
    swift_browsers = {b.lower() for b in re.findall(r'"([^"]+)"', m.group(1))}
    python_browsers = {b.lower() for b in policy.BROWSER_BUNDLE_IDS}
    assert swift_browsers == python_browsers


def _run_compiled_exchange(
    binary: Path,
    sock_path: Path,
    send_fn,
    *,
    env: dict[str, str],
    pass_fds: tuple[int, ...] = (),
) -> tuple[int, bytes | None]:
    """Host a 0700 Unix socket, run the compiled helper binary, and return `(returncode, raw_reply_frame)`."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    reply_slot: list[bytes | None] = [None]
    stop = threading.Event()
    try:
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(1)
        srv.settimeout(0.05)

        def worker() -> None:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return
                with conn:
                    conn.settimeout(5.0)
                    assert protocol.check_peer_uid(conn) is True
                    send_fn(conn)
                    try:
                        reply_slot[0] = protocol.read_frame(conn, max_bytes=protocol.MAX_REPLY_BYTES)
                    except (protocol.ProtocolError, OSError):
                        reply_slot[0] = None
                return

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        cp = subprocess.run(
            [str(binary), "--sock", str(sock_path)],
            env=env,
            pass_fds=pass_fds,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            check=False,
        )
        stop.set()
        t.join(timeout=2.0)
        return cp.returncode, reply_slot[0]
    finally:
        stop.set()
        srv.close()
        sock_path.unlink(missing_ok=True)


def test_helper_swift_compiles_and_rejects_unauthenticated_or_malformed_ipc_on_mac(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    out = tmp_path / "BosunHelper"
    r = proc.run(
        [
            "xcrun",
            launcher.swiftc(),
            "-swift-version",
            "5",
            "-O",
            "-o",
            str(out),
            *(str(p) for p in _swift_files()),
            "-framework",
            "Cocoa",
            "-framework",
            "ApplicationServices",
            "-framework",
            "CryptoKit",
        ],
        timeout=300,
    )
    assert r.ok, r.stderr
    assert out.is_file()

    # Use a short 0700 socket dir so sun_path stays well under 104 bytes
    sock_dir = Path("/tmp") / f"bosun-swift-test-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    try:
        key = protocol.new_launch_key()
        base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}

        # 1. Non-0700 parent directory -> refused without connecting
        bad_dir = Path("/tmp") / f"bosun-swift-world-{os.getpid()}"
        bad_dir.mkdir(exist_ok=True)
        os.chmod(bad_dir, 0o755)
        try:
            rc, _ = _run_compiled_exchange(
                out,
                bad_dir / "world.sock",
                lambda conn: protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES),
                env=base_env,
            )
            assert rc != 0
        finally:
            (bad_dir / "world.sock").unlink(missing_ok=True)
            bad_dir.rmdir()

        # 2. Short key frame -> rejected immediately
        rc, _ = _run_compiled_exchange(
            out,
            sock_dir / "shortkey.sock",
            lambda conn: protocol.write_frame(conn, b"too-short", max_bytes=protocol.MAX_KEY_FRAME_BYTES),
            env=base_env,
        )
        assert rc != 0

        # 3. Bad MAC -> rejected with signed auth_failed reply and non-zero exit (no key in env)
        bad_req = protocol.sign_request("w" * 64, verb="state", bundle_id="com.example.App",
                                        bundle_path="/Applications/Example.app")

        def send_key_and(frame_bytes: bytes):
            def _send(conn: socket.socket) -> None:
                protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
                protocol.write_frame(conn, frame_bytes, max_bytes=protocol.MAX_REQUEST_BYTES)
            return _send

        rc, raw = _run_compiled_exchange(
            out,
            sock_dir / "badmac.sock",
            send_key_and(bad_req.to_bytes()),
            env=base_env,
        )
        assert rc != 0
        assert raw is not None
        parsed = json.loads(raw.decode("utf-8"))
        assert protocol.verify_reply(key, bad_req.nonce, parsed) is True
        assert parsed["payload"]["ok"] is False and parsed["payload"]["error"] == "auth_failed"

        # 4. Unknown verb (even with valid HMAC computed with the launch key) -> rejected (no AX called)
        bad_verb_req = {
            "verb": "shell",
            "bundle_id": "",
            "bundle_path": "",
            "params": {},
            "ts": bad_req.ts,
            "nonce": "n" * 16,
            "mac": protocol._hmac_hex(
                key,
                protocol._request_mac_message(bad_req.ts, "n" * 16, "shell", "", "", "{}"),
            ),
        }
        rc, raw = _run_compiled_exchange(
            out,
            sock_dir / "badverb.sock",
            send_key_and(protocol.canonical_json(bad_verb_req).encode("utf-8")),
            env=base_env,
        )
        assert rc != 0
        assert raw is not None
        parsed = json.loads(raw.decode("utf-8"))
        assert protocol.verify_reply(key, "n" * 16, parsed) is True
        assert parsed["payload"]["ok"] is False and parsed["payload"]["error"] == "auth_failed"

        # 5. Oversized frame header after key handshake -> rejected immediately
        def send_oversize(conn: socket.socket) -> None:
            protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            conn.sendall(struct.pack(">I", protocol.MAX_REQUEST_BYTES + 1))

        rc, _ = _run_compiled_exchange(
            out,
            sock_dir / "oversize.sock",
            send_oversize,
            env=base_env,
        )
        assert rc != 0

        # 6. Socket key handshake (zero key in env or argv) + valid MAC on quit -> signed reply verified!
        quit_req = protocol.sign_request(
            key,
            verb="quit",
            bundle_id="com.bosun.nonexistent.test.bundle",
            bundle_path="/Applications/NonexistentBosunTestApp.app",
        )
        rc, raw = _run_compiled_exchange(
            out,
            sock_dir / "sockkey.sock",
            send_key_and(quit_req.to_bytes()),
            env=base_env,
        )
        assert rc == 0
        assert raw is not None
        parsed = json.loads(raw.decode("utf-8"))
        assert protocol.verify_reply(key, quit_req.nonce, parsed) is True
        assert parsed["payload"] == {"ok": True, "terminated": 0}

        # 7. Target policy enforced by the compiled binary itself: browser, /System, /Library/Apple, com.apple.*
        refused_cases = [
            ("browser", "com.google.Chrome", "/Applications/Google Chrome.app"),
            ("system", "com.example.App", "/System/Applications/Calculator.app"),
            ("libapple", "com.example.App", "/Library/Apple/Something.app"),
            ("appleid", "com.apple.TextEdit", "/Applications/TextEdit.app"),
        ]
        for tag, bid, bpath in refused_cases:
            req = protocol.sign_request(key, verb="state", bundle_id=bid, bundle_path=bpath)
            rc, raw = _run_compiled_exchange(
                out,
                sock_dir / f"refuse-{tag}.sock",
                send_key_and(req.to_bytes()),
                env=base_env,
            )
            assert rc == 0
            assert raw is not None
            parsed = json.loads(raw.decode("utf-8"))
            assert protocol.verify_reply(key, req.nonce, parsed) is True
            assert parsed["payload"]["ok"] is False
            assert parsed["payload"]["error"] == "target_refused", f"{tag}: {parsed['payload']}"
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()


def test_helper_swift_enforces_deadline_and_peer_disconnect_without_real_apps(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import time

    out = tmp_path / "BosunHelperSlow"
    r = proc.run(
        [
            "xcrun",
            launcher.swiftc(),
            "-swift-version",
            "5",
            "-O",
            "-DBOSUN_TEST_SLOW_PATH",
            "-o",
            str(out),
            *(str(p) for p in _swift_files()),
            "-framework",
            "Cocoa",
            "-framework",
            "ApplicationServices",
            "-framework",
            "CryptoKit",
        ],
        timeout=300,
    )
    assert r.ok, r.stderr

    sock_dir = Path("/tmp") / f"bosun-swift-deadline-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    key = protocol.new_launch_key()
    try:
        # 1. Overall deadline kills a stalled dispatch on its own
        sock1 = sock_dir / "deadline.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock1))
        os.chmod(sock1, 0o600)
        srv.listen(1)
        srv.settimeout(5.0)
        try:
            slow_req = protocol.sign_request(
                key,
                verb="quit",
                bundle_id="com.bosun.nonexistent.test.bundle",
                bundle_path="/Applications/NonexistentBosunTestApp.app",
                params={"_test_sleep_ms": 5000},
            )
            t0 = time.monotonic()
            p = subprocess.Popen(
                [str(out), "--sock", str(sock1), "--deadline", "0.35"],
                env=base_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            conn, _ = srv.accept()
            with conn:
                protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
                protocol.write_frame(conn, slow_req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
                rc = p.wait(timeout=3.0)
            elapsed = time.monotonic() - t0
            assert rc == 124
            assert elapsed < 2.5
        finally:
            srv.close()
            sock1.unlink(missing_ok=True)

        # 2. Peer disconnect mid-request makes the helper exit promptly
        sock2 = sock_dir / "disconnect.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock2))
        os.chmod(sock2, 0o600)
        srv.listen(1)
        srv.settimeout(5.0)
        try:
            slow_req = protocol.sign_request(
                key,
                verb="quit",
                bundle_id="com.bosun.nonexistent.test.bundle",
                bundle_path="/Applications/NonexistentBosunTestApp.app",
                params={"_test_sleep_ms": 8000},
            )
            p = subprocess.Popen(
                [str(out), "--sock", str(sock2), "--deadline", "10.0"],
                env=base_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            conn, _ = srv.accept()
            protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            protocol.write_frame(conn, slow_req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
            time.sleep(0.15)
            t_close = time.monotonic()
            conn.close()
            rc = p.wait(timeout=3.0)
            assert rc == 125
            assert (time.monotonic() - t_close) < 2.0
        finally:
            srv.close()
            sock2.unlink(missing_ok=True)

        # 3. Idle peer (connects, receives key, never sends request) exits on deadline
        sock3 = sock_dir / "idle.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock3))
        os.chmod(sock3, 0o600)
        srv.listen(1)
        srv.settimeout(5.0)
        try:
            t0 = time.monotonic()
            p = subprocess.Popen(
                [str(out), "--sock", str(sock3), "--deadline", "0.35"],
                env=base_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            conn, _ = srv.accept()
            with conn:
                protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
                rc = p.wait(timeout=3.0)
            assert rc != 0
            assert (time.monotonic() - t0) < 2.5
        finally:
            srv.close()
            sock3.unlink(missing_ok=True)
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()
