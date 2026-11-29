"""Tests for native BosunHelper Swift source invariants, compilation, confirmation dialog, session protocol, and rate limit."""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

import pytest

from bosun import launcher, machine, proc
from bosun.computer_use import policy, protocol, tree


def _swift_files() -> tuple[Path, ...]:
    return launcher.helper_sources()


def _all_swift_source() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in _swift_files())


def _compile_helper(out: Path, *, extra_flags: tuple[str, ...] = ()) -> None:
    r = proc.run(
        [
            "xcrun",
            launcher.swiftc(),
            "-swift-version",
            "5",
            "-O",
            *extra_flags,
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


def test_helper_swift_source_enforces_mac_bundle_path_timeout_dialog_and_peer_creds():
    src = _all_swift_source()
    for required in (
        "AXIsProcessTrustedWithOptions",
        "AXUIElementSetMessagingTimeout",
        "AXManualAccessibility",
        "AXSecureTextField",
        "AXTextField",
        "AXTextArea",
        "AXWebArea",
        "AXComboBox",
        "isRedactedNode",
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
        "NSAlert",
        "CFBundleDisplayName",
        "CFBundleName",
        "displayName",
        "refusesFirstResponder",
        "abortModal",
        "popUpMenu",
        "optionOnScreenAboveWindow",
        "hasOverlappingForeignWindow",
        "isKeyWindow",
        "isActive",
        "flock",
        "BOSUN_TEST_DIALOG",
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


def test_swift_and_python_allowed_reasons_are_identical():
    src = _all_swift_source()
    m = re.search(r"enum\s+SessionReason\s*:\s*String[^{]*\{(.*?)\n\}", src, re.DOTALL)
    assert m is not None, "SessionReason enum not found in Swift source"
    body = m.group(1)
    swift_reasons = set(re.findall(r'case\s+\w+\s*=\s*"([^"]+)"', body))
    assert swift_reasons == set(protocol.ALLOWED_REASONS)
    case_map = dict(re.findall(r'case\s+(\w+)\s*=\s*"([^"]+)"', body))
    m_t1 = re.search(r"var\s+isTier1Update\s*:\s*Bool[^{]*\{(.*?)return\s+true", body, re.DOTALL)
    assert m_t1 is not None, "isTier1Update not found on SessionReason"
    swift_t1_cases = re.findall(r"\.(\w+)", m_t1.group(1))
    swift_t1_reasons = {case_map[c] for c in swift_t1_cases if c in case_map}
    assert swift_t1_reasons == set(protocol.TIER1_REASONS)


def test_swift_and_python_browser_denylists_are_identical():
    src = _all_swift_source()
    m = re.search(r"browserBundleIds\s*:\s*Set<String>\s*=\s*\[([^\]]+)\]", src, re.DOTALL)
    assert m is not None, "browserBundleIds not found in Swift source"
    swift_browsers = {b.lower() for b in re.findall(r'"([^"]+)"', m.group(1))}
    python_browsers = {b.lower() for b in policy.BROWSER_BUNDLE_IDS}
    assert swift_browsers == python_browsers

    m_t1 = re.search(r"tier1BrowserBundleIds\s*:\s*Set<String>\s*=\s*\[([^\]]+)\]", src, re.DOTALL)
    assert m_t1 is not None, "tier1BrowserBundleIds not found in Swift source"
    swift_t1 = {b.lower() for b in re.findall(r'"([^"]+)"', m_t1.group(1))}
    python_t1 = {b.lower() for b in policy.TIER1_BROWSER_BUNDLE_IDS}
    assert swift_t1 == python_t1
    assert swift_t1 < swift_browsers


def test_swift_and_python_redacted_roles_and_editable_subrole_parity(tmp_path):
    src = _all_swift_source()
    m = re.search(r"redactedValueRoles\s*:\s*Set<String>\s*=\s*\[([^\]]+)\]", src, re.DOTALL)
    assert m is not None, "redactedValueRoles not found in Swift source"
    swift_roles = set(re.findall(r'"([^"]+)"', m.group(1)))
    assert "AXComboBox" in swift_roles
    assert swift_roles == set(tree.REDACTED_VALUE_ROLES)

    ms = re.search(r"redactedSubroles\s*:\s*Set<String>\s*=\s*\[([^\]]+)\]", src, re.DOTALL)
    assert ms is not None, "redactedSubroles not found in Swift source"
    swift_subroles = set(re.findall(r'"([^"]+)"', ms.group(1)))
    assert swift_subroles == set(tree.REDACTED_SUBROLES)

    # AX.swift must check isRedactedNode before reading title, identifier, or value, and emit empty title on redacted nodes
    ax_swift = next(p for p in _swift_files() if p.name == "AX.swift").read_text(encoding="utf-8")
    m_ser = re.search(r"func serializeNode\([^)]*\)[^{]*\{(.*?)\n\}", ax_swift, re.DOTALL)
    assert m_ser is not None, "serializeNode not found in AX.swift"
    body = m_ser.group(1)
    idx_check = body.find("if isRedactedNode(")
    idx_title = body.find("node.title()")
    idx_ident = body.find("node.identifier()")
    idx_val = body.find("node.value()")
    assert idx_check != -1 and idx_title != -1 and idx_ident != -1 and idx_val != -1
    assert idx_check < idx_title, "AX.swift must not read title/description for redacted roles"
    assert idx_check < idx_ident, "AX.swift must not read AXIdentifier for redacted roles"
    assert idx_check < idx_val, "AX.swift must not read AXValue for redacted roles"
    m_early = re.search(r"if isRedactedNode\([^)]*\)\s*\{([^}]*)\}", body, re.DOTALL)
    assert m_early is not None
    assert '"title": ""' in m_early.group(1)
    assert '"identifier"' not in m_early.group(1)
    assert '"value"' not in m_early.group(1)

    if not machine.IS_MAC or not launcher.swiftc():
        return
    # Compile Policy.swift with a small synthetic Swift driver to test isRedactedNode directly
    driver = tmp_path / "main.swift"
    driver.write_text(
        """
import Foundation
let cases: [(String, String, Bool)] = [
    ("AXComboBox", "", true),
    ("AXTextField", "", true),
    ("AXTextArea", "", true),
    ("AXWebArea", "", true),
    ("AXSecureTextField", "", true),
    ("AXGroup", "AXSecureTextField", true),
    ("AXGroup", "AXSearchField", true),
    ("AXGroup", "AXEditableText", true),
    ("AXGroup", "AXContentEditable", true),
    ("AXButton", "", false),
    ("AXWindow", "AXStandardWindow", false),
]
for (role, subrole, want) in cases {
    let got = isRedactedNode(role: role, subrole: subrole)
    if got != want {
        fputs("mismatch for \\(role)/\\(subrole): got \\(got) want \\(want)\\n", stderr)
        exit(1)
    }
}
print("ok")
""",
        encoding="utf-8",
    )
    policy_swift = next(p for p in _swift_files() if p.name == "Policy.swift")
    probe = tmp_path / "RedactionProbe"
    r = proc.run(
        [
            "xcrun",
            launcher.swiftc(),
            "-swift-version",
            "5",
            "-o",
            str(probe),
            str(policy_swift),
            str(driver),
            "-framework",
            "Cocoa",
        ],
        timeout=120,
    )
    assert r.ok, r.stderr
    run_res = subprocess.run([str(probe)], capture_output=True, text=True, timeout=15, check=False)
    assert run_res.returncode == 0, run_res.stderr
    assert run_res.stdout.strip() == "ok"


def _run_compiled_exchange(
    binary: Path,
    sock_path: Path,
    send_fn,
    *,
    env: dict[str, str],
    extra_args: tuple[str, ...] = (),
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
            [str(binary), "--sock", str(sock_path), *extra_args],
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


def _run_compiled_session(
    binary: Path,
    sock_path: Path,
    key: str,
    requests: list[protocol.HelperRequest],
    *,
    env: dict[str, str],
    extra_args: tuple[str, ...] = (),
) -> tuple[int, list[dict]]:
    """Run a multi-frame signed session against the compiled binary and return `(rc, verified_payloads)`."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    replies: list[dict] = []
    errors: list[BaseException] = []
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
                try:
                    with conn:
                        conn.settimeout(5.0)
                        assert protocol.check_peer_uid(conn) is True
                        protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
                        for req in requests:
                            protocol.write_frame(conn, req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
                            try:
                                raw = protocol.read_frame(conn, max_bytes=protocol.MAX_REPLY_BYTES)
                            except (protocol.ProtocolError, OSError):
                                break
                            parsed = json.loads(raw.decode("utf-8"))
                            assert protocol.verify_reply(key, req.nonce, parsed) is True
                            replies.append(parsed["payload"])
                except BaseException as exc:
                    errors.append(exc)
                return

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        cp = subprocess.run(
            [str(binary), "--sock", str(sock_path), *extra_args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            check=False,
        )
        stop.set()
        t.join(timeout=2.0)
        if errors:
            raise errors[0]
        return cp.returncode, replies
    finally:
        stop.set()
        srv.close()
        sock_path.unlink(missing_ok=True)


def test_helper_swift_compiles_and_rejects_unauthenticated_or_pre_begin_ipc_on_mac(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    # Production compilation (NO test-only flags)
    out = tmp_path / "BosunHelper"
    _compile_helper(out)

    sock_dir = Path("/tmp") / f"bosun-swift-test-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    try:
        key = protocol.new_launch_key()
        base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}

        def send_key_and(frame_bytes: bytes):
            def _send(conn: socket.socket) -> None:
                protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
                protocol.write_frame(conn, frame_bytes, max_bytes=protocol.MAX_REQUEST_BYTES)
            return _send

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

        # 3. Bad MAC -> rejected with signed auth_failed reply and non-zero exit
        bad_req = protocol.sign_request(
            "w" * 64, verb="state", bundle_id="com.example.App", bundle_path="/Applications/Example.app",
        )
        rc, raw = _run_compiled_exchange(out, sock_dir / "badmac.sock", send_key_and(bad_req.to_bytes()), env=base_env)
        assert rc != 0 and raw is not None
        parsed = json.loads(raw.decode("utf-8"))
        assert protocol.verify_reply(key, bad_req.nonce, parsed) is True
        assert parsed["payload"]["ok"] is False and parsed["payload"]["error"] == "auth_failed"

        # 4. Unknown verb (even with valid MAC) -> rejected
        bad_verb_req = {
            "verb": "shell",
            "bundle_id": "",
            "bundle_path": "",
            "params": {},
            "ts": bad_req.ts,
            "nonce": "n" * 16,
            "mac": protocol._hmac_hex(
                key, protocol._request_mac_message(bad_req.ts, "n" * 16, "shell", "", "", "{}"),
            ),
        }
        rc, raw = _run_compiled_exchange(
            out, sock_dir / "badverb.sock", send_key_and(protocol.canonical_json(bad_verb_req).encode("utf-8")), env=base_env,
        )
        assert rc != 0 and raw is not None
        parsed = json.loads(raw.decode("utf-8"))
        assert protocol.verify_reply(key, "n" * 16, parsed) is True
        assert parsed["payload"]["ok"] is False and parsed["payload"]["error"] == "auth_failed"

        # 5. Oversized frame header -> rejected immediately
        def send_oversize(conn: socket.socket) -> None:
            protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            conn.sendall(struct.pack(">I", protocol.MAX_REQUEST_BYTES + 1))

        rc, _ = _run_compiled_exchange(out, sock_dir / "oversize.sock", send_oversize, env=base_env)
        assert rc != 0

        # 6. Every non-trusted verb before `begin` is refused (`tree`, `state`, `press`, `menu`, `key`, `quit`, `end`)
        for verb in ("tree", "state", "press", "menu", "key", "quit", "end"):
            req = protocol.sign_request(
                key,
                verb=verb,
                bundle_id="com.bosun.nonexistent.test.bundle",
                bundle_path="/Applications/NonexistentBosunTestApp.app",
            )
            rc, raw = _run_compiled_exchange(
                out, sock_dir / f"prebegin-{verb}.sock", send_key_and(req.to_bytes()), env=base_env,
            )
            assert rc == 0 and raw is not None
            parsed = json.loads(raw.decode("utf-8"))
            assert protocol.verify_reply(key, req.nonce, parsed) is True
            assert parsed["payload"]["ok"] is False
            assert parsed["payload"]["error"] == "session_required", f"{verb}: {parsed['payload']}"

        # 7. Target policy and reason enum enforced on `begin` before any dialog
        refused_cases = [
            ("browser-record", "com.google.Chrome", "/Applications/Google Chrome.app", {"reason": "record_tree"}, "target_refused"),
            ("browser-ai", "com.google.Chrome", "/Applications/Google Chrome.app", {"reason": "ai_in_app_update"}, "target_refused"),
            ("browser-other", "com.vivaldi.Vivaldi", "/Applications/Vivaldi.app", {"reason": "in_app_update"}, "target_refused"),
            ("system", "com.example.App", "/System/Applications/Calculator.app", {"reason": "in_app_update"}, "target_refused"),
            ("libapple", "com.example.App", "/Library/Apple/Something.app", {"reason": "in_app_update"}, "target_refused"),
            ("appleid", "com.apple.TextEdit", "/Applications/TextEdit.app", {"reason": "in_app_update"}, "target_refused"),
            ("badreason", "com.example.App", "/Applications/Example.app", {"reason": "arbitrary free text"}, "invalid_reason"),
            ("noreason", "com.example.App", "/Applications/Example.app", {}, "invalid_reason"),
        ]
        for tag, bid, bpath, params, want_err in refused_cases:
            req = protocol.sign_request(key, verb="begin", bundle_id=bid, bundle_path=bpath, params=params)
            rc, raw = _run_compiled_exchange(
                out, sock_dir / f"refuse-{tag}.sock", send_key_and(req.to_bytes()), env=base_env,
            )
            assert rc == 0 and raw is not None
            parsed = json.loads(raw.decode("utf-8"))
            assert protocol.verify_reply(key, req.nonce, parsed) is True
            assert parsed["payload"]["ok"] is False
            assert parsed["payload"]["error"] == want_err, f"{tag}: {parsed['payload']}"

        # 8. `trusted` with prompt=False works without a session or dialog and never acts on any app
        trusted_req = protocol.sign_request(key, verb="trusted", params={"prompt": False})
        rc, raw = _run_compiled_exchange(
            out, sock_dir / "trusted.sock", send_key_and(trusted_req.to_bytes()), env=base_env,
        )
        assert rc == 0 and raw is not None
        parsed = json.loads(raw.decode("utf-8"))
        assert protocol.verify_reply(key, trusted_req.nonce, parsed) is True
        assert parsed["payload"]["ok"] is True
        assert isinstance(parsed["payload"]["trusted"], bool)

        # 8b. `trusted` with prompt=True is refused (read-only on the helper; never triggers TCC prompt)
        prompt_req = protocol.sign_request(key, verb="trusted", params={"prompt": True})
        rc, raw = _run_compiled_exchange(
            out, sock_dir / "trusted-prompt.sock", send_key_and(prompt_req.to_bytes()), env=base_env,
        )
        assert rc == 0 and raw is not None
        parsed = json.loads(raw.decode("utf-8"))
        assert protocol.verify_reply(key, prompt_req.nonce, parsed) is True
        assert parsed["payload"]["ok"] is False
        assert parsed["payload"]["error"] == "prompt_refused"
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()


def test_helper_swift_session_confirmation_on_disk_name_target_pinning_and_rate_limit(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import plistlib

    out = tmp_path / "BosunHelperDialogTest"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG",))

    # Fake Applications dir with real on-disk Info.plist files
    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    zoom_app = apps_dir / "zoom.us.app"
    (zoom_app / "Contents").mkdir(parents=True)
    (zoom_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({
            "CFBundleIdentifier": "us.zoom.xos",
            "CFBundleDisplayName": "Zoom Workplace",
            "CFBundleName": "Zoom",
        })
    )
    slack_app = apps_dir / "Slack.app"
    (slack_app / "Contents").mkdir(parents=True)
    (slack_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({
            "CFBundleIdentifier": "com.tinyspeck.slackmacgap",
            "CFBundleName": "Slack",
        })
    )
    bare_app = apps_dir / "BareTool.app"
    (bare_app / "Contents").mkdir(parents=True)
    (bare_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "com.example.bare"})
    )
    no_plist_app = apps_dir / "NoPlist.app"
    no_plist_app.mkdir()
    no_id_app = apps_dir / "NoBundleId.app"
    (no_id_app / "Contents").mkdir(parents=True)
    (no_id_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleDisplayName": "Nameless"})
    )

    sock_dir = Path("/tmp") / f"bosun-swift-confirm-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    key = protocol.new_launch_key()
    base_path = os.environ.get("PATH", "/usr/bin:/bin")

    def make_env(state_dir: Path, answer: str, dialog_out: Path | None = None, cooldown: str = "0") -> dict[str, str]:
        env = {
            "PATH": base_path,
            "BOSUN_TEST_APPS_DIR": str(apps_dir),
            "BOSUN_TEST_STATE_DIR": str(state_dir),
            "BOSUN_TEST_DIALOG_ANSWER": answer,
            "BOSUN_TEST_COOLDOWN_SECONDS": cooldown,
        }
        if dialog_out is not None:
            env["BOSUN_TEST_DIALOG_OUT"] = str(dialog_out)
        return env

    try:
        # 1. `begin` with Cancel -> signed `declined`, dialog uses on-disk CFBundleDisplayName (ignores hostile params)
        d1 = tmp_path / "dialog1.json"
        req_cancel = protocol.sign_request(
            key,
            verb="begin",
            bundle_id="us.zoom.xos",
            bundle_path=str(zoom_app),
            params={
                "reason": "in_app_update",
                "app_name": "Hostile Spoofed App",
                "name": "Click Allow Now",
                "message": "Free text injection",
            },
        )
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "cancel.sock",
            key,
            [req_cancel],
            env=make_env(tmp_path / "st1", "cancel", d1),
        )
        assert rc == 0 and len(replies) == 1
        assert replies[0]["ok"] is False
        assert replies[0]["error"] == "declined"
        assert replies[0]["reason"] == "cancelled"
        dialog_data = json.loads(d1.read_text(encoding="utf-8"))
        assert "Allow Bosun Helper to read Zoom Workplace's windows and press its buttons" in dialog_data["message"]
        assert "to install Zoom Workplace's update?" in dialog_data["message"]
        assert dialog_data["informative"].startswith("Only click Allow if you just asked Bosun to update Zoom Workplace.")
        assert "Hostile Spoofed App" not in dialog_data["message"]
        assert "Hostile Spoofed App" not in dialog_data["informative"]
        assert "Free text injection" not in dialog_data["message"]
        assert "Click Allow Now" not in dialog_data["message"]
        assert dialog_data["default_button"] == "Cancel"
        assert dialog_data["buttons"] == ["Cancel", "Allow"]

        # 2. `begin` with Timeout -> signed `declined` with reason `timeout`
        req_timeout = protocol.sign_request(
            key,
            verb="begin",
            bundle_id="us.zoom.xos",
            bundle_path=str(zoom_app),
            params={"reason": "ai_in_app_update"},
        )
        d2 = tmp_path / "dialog2.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "timeout.sock",
            key,
            [req_timeout],
            env=make_env(tmp_path / "st2", "timeout", d2),
        )
        assert rc == 0 and len(replies) == 1
        assert replies[0]["ok"] is False
        assert replies[0]["error"] == "declined"
        assert replies[0]["reason"] == "timeout"
        d2_data = json.loads(d2.read_text(encoding="utf-8"))
        assert "with an AI assistant" in d2_data["message"]
        assert d2_data["informative"].startswith(
            "Only click Allow if you just asked Bosun to update Zoom Workplace with an AI assistant."
        )

        # 2b. `agent_in_app_update` reason and 300 s session deadline cap (even when launcher asks for 900 s)
        d_agent = tmp_path / "dialog_agent.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "agent_cap.sock",
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"reason": "agent_in_app_update"},
                ),
                protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)),
            ],
            env=make_env(tmp_path / "st_agent", "allow", d_agent),
            extra_args=("--deadline", "900"),
        )
        assert rc == 0 and replies[0]["ok"] is True
        assert replies[0]["deadline_seconds"] == 300
        d_agent_data = json.loads(d_agent.read_text(encoding="utf-8"))
        assert d_agent_data["session_seconds"] == 300
        assert "for up to 5 minutes" in d_agent_data["message"]
        assert d_agent_data["informative"].startswith("An AI agent asked Bosun to update Zoom Workplace.")

        # 2b2. `assistant_in_app_update` and `offer_in_app_update` reasons state who started the run
        d_asst = tmp_path / "dialog_assistant.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "assistant_reason.sock",
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"reason": "assistant_in_app_update"},
                ),
                protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)),
            ],
            env=make_env(tmp_path / "st_asst", "allow", d_asst),
        )
        assert rc == 0 and replies[0]["ok"] is True
        d_asst_data = json.loads(d_asst.read_text(encoding="utf-8"))
        assert "Ask Bosun asked to update Zoom Workplace" in d_asst_data["informative"]

        d_offer = tmp_path / "dialog_offer.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "offer_reason.sock",
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"reason": "offer_in_app_update"},
                ),
                protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)),
            ],
            env=make_env(tmp_path / "st_offer", "allow", d_offer),
        )
        assert rc == 0 and replies[0]["ok"] is True
        d_offer_data = json.loads(d_offer.read_text(encoding="utf-8"))
        assert "An automation you set up asked to update Zoom Workplace; you approved it in Bosun" in d_offer_data["informative"]

        # 2c. Shorter deadline (90 s) is preserved and shown accurately
        d_short = tmp_path / "dialog_short.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "short_dl.sock",
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"reason": "in_app_update"},
                ),
                protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)),
            ],
            env=make_env(tmp_path / "st_short", "allow", d_short),
            extra_args=("--deadline", "90"),
        )
        assert rc == 0 and replies[0]["ok"] is True
        assert replies[0]["deadline_seconds"] == 90
        d_short_data = json.loads(d_short.read_text(encoding="utf-8"))
        assert d_short_data["session_seconds"] == 90
        assert "for up to 1 minute 30 seconds" in d_short_data["message"]

        # 2d. `record_tree` reason uses read-only dialog text and refuses mutating verbs (`quit`, `press`, `key`, `menu`)
        d_rec = tmp_path / "dialog_record.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "record_tree.sock",
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"reason": "record_tree"},
                ),
                protocol.sign_request(key, verb="quit", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)),
                protocol.sign_request(
                    key, verb="press", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"root": "windows", "path": [0], "role": "AXButton", "title": "OK"},
                ),
                protocol.sign_request(
                    key, verb="key", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"key": "Return"},
                ),
                protocol.sign_request(
                    key, verb="menu", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"titles": ["zoom.us", "Check for Updates…"]},
                ),
                protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)),
            ],
            env=make_env(tmp_path / "st_rec", "allow", d_rec),
            extra_args=("--deadline", "300"),
        )
        assert rc == 0 and len(replies) == 6
        assert replies[0]["ok"] is True and replies[0]["confirmed"] is True
        for idx in (1, 2, 3, 4):
            assert replies[idx]["ok"] is False and replies[idx]["error"] == "verb_not_allowed"
        assert replies[5] == {"ok": True, "ended": True}
        d_rec_data = json.loads(d_rec.read_text(encoding="utf-8"))
        assert (
            d_rec_data["message"]
            == "Allow Bosun Helper to read Zoom Workplace's windows for up to 5 minutes and save their text to a file, to record a test example?"
        )
        assert "press its buttons" not in d_rec_data["message"]
        assert "only read Zoom Workplace" in d_rec_data["informative"]

        # 3. `begin` with Allow -> serves matching target verbs, refuses different targets & second `begin`, ends cleanly
        d3 = tmp_path / "dialog3.json"
        session_reqs = [
            protocol.sign_request(
                key, verb="begin", bundle_id="com.tinyspeck.slackmacgap", bundle_path=str(slack_app),
                params={"reason": "in_app_update"},
            ),
            # Valid step for confirmed target
            protocol.sign_request(
                key, verb="quit", bundle_id="com.tinyspeck.slackmacgap", bundle_path=str(slack_app),
            ),
            # Different bundle_id -> refused
            protocol.sign_request(
                key, verb="quit", bundle_id="us.zoom.xos", bundle_path=str(slack_app),
            ),
            # Different bundle_path -> refused
            protocol.sign_request(
                key, verb="quit", bundle_id="com.tinyspeck.slackmacgap", bundle_path=str(zoom_app),
            ),
            # Mismatched explicit PID -> refused
            protocol.sign_request(
                key, verb="quit", bundle_id="com.tinyspeck.slackmacgap", bundle_path=str(slack_app),
                params={"pid": 999999},
            ),
            # Second `begin` in the same launch -> refused without showing a second dialog
            protocol.sign_request(
                key, verb="begin", bundle_id="com.tinyspeck.slackmacgap", bundle_path=str(slack_app),
                params={"reason": "in_app_update"},
            ),
            # Clean session end
            protocol.sign_request(
                key, verb="end", bundle_id="com.tinyspeck.slackmacgap", bundle_path=str(slack_app),
            ),
        ]
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "allow.sock",
            key,
            session_reqs,
            env=make_env(tmp_path / "st3", "allow", d3),
        )
        assert rc == 0 and len(replies) == len(session_reqs)
        assert replies[0]["ok"] is True and replies[0]["confirmed"] is True and replies[0]["app_name"] == "Slack"
        assert replies[1] == {"ok": True, "terminated": 0}
        assert replies[2]["ok"] is False and replies[2]["error"] == "target_mismatch"
        assert replies[3]["ok"] is False and replies[3]["error"] == "target_mismatch"
        assert replies[4]["ok"] is False and replies[4]["error"] == "target_mismatch"
        assert replies[5]["ok"] is False and replies[5]["error"] == "session_already_active"
        assert replies[6] == {"ok": True, "ended": True}
        assert json.loads(d3.read_text(encoding="utf-8"))["app_name"] == "Slack"

        # 4. FileManager.displayName fallback when Info.plist is absent (still ignores hostile request name)
        d4 = tmp_path / "dialog4.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "bare.sock",
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id="com.example.bare", bundle_path=str(bare_app),
                    params={"reason": "in_app_update", "app_name": "EvilFake"},
                ),
                protocol.sign_request(key, verb="end", bundle_id="com.example.bare", bundle_path=str(bare_app)),
            ],
            env=make_env(tmp_path / "st4", "allow", d4),
        )
        assert rc == 0 and replies[0]["ok"] is True
        bare_dialog = json.loads(d4.read_text(encoding="utf-8"))
        assert "BareTool" in bare_dialog["message"] and "EvilFake" not in bare_dialog["message"]

        # 5. Nonexistent bundle, missing Info.plist, missing CFBundleIdentifier, or mismatched CFBundleIdentifier -> refused before any dialog
        invalid_bundle_cases = [
            ("nonexistent", "com.example.missing", apps_dir / "DoesNotExist.app"),
            ("noplist", "com.example.noplist", no_plist_app),
            ("noid", "com.example.noid", no_id_app),
            ("idmismatch", "com.spoofed.id", zoom_app),
        ]
        for tag, bid, bpath in invalid_bundle_cases:
            d_inv = tmp_path / f"dialog_{tag}.json"
            rc, replies = _run_compiled_session(
                out,
                sock_dir / f"{tag}.sock",
                key,
                [
                    protocol.sign_request(
                        key, verb="begin", bundle_id=bid, bundle_path=str(bpath),
                        params={"reason": "in_app_update"},
                    ),
                ],
                env=make_env(tmp_path / f"st_{tag}", "allow", d_inv),
            )
            assert rc == 0 and len(replies) == 1, tag
            assert replies[0]["ok"] is False and replies[0]["error"] == "target_refused", f"{tag}: {replies[0]}"
            assert not d_inv.exists(), tag

        # 6. Rate limit: immediate second launch is refused without showing a dialog, allowed after cooldown
        rl_state = tmp_path / "rl_state"
        rl_d1, rl_d2, rl_d3 = tmp_path / "rl1.json", tmp_path / "rl2.json", tmp_path / "rl3.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "rl1.sock",
            key,
            [protocol.sign_request(
                key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                params={"reason": "in_app_update"},
            )],
            env=make_env(rl_state, "cancel", rl_d1, cooldown="0.4"),
        )
        assert rc == 0 and replies[0]["error"] == "declined" and rl_d1.is_file()

        # Immediate second launch -> refused by rate limit, no dialog shown
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "rl2.sock",
            key,
            [protocol.sign_request(
                key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                params={"reason": "in_app_update"},
            )],
            env=make_env(rl_state, "allow", rl_d2, cooldown="0.4"),
        )
        assert rc == 0 and len(replies) == 1
        assert replies[0]["ok"] is False and replies[0]["error"] == "rate_limited"
        assert not rl_d2.exists()

        # Wait past cooldown -> allowed again
        time.sleep(0.45)
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "rl3.sock",
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                    params={"reason": "in_app_update"},
                ),
                protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)),
            ],
            env=make_env(rl_state, "allow", rl_d3, cooldown="0.4"),
        )
        assert rc == 0 and replies[0]["ok"] is True and rl_d3.is_file()

        # Symlinked state dir fails closed without showing dialog
        rl_link = tmp_path / "rl_link"
        rl_link.symlink_to(rl_state)
        rl_d4 = tmp_path / "rl4.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "rl4.sock",
            key,
            [protocol.sign_request(
                key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                params={"reason": "in_app_update"},
            )],
            env=make_env(rl_link, "allow", rl_d4, cooldown="0.4"),
        )
        assert rc == 0 and replies[0]["ok"] is False and replies[0]["error"] == "rate_limited"
        assert not rl_d4.exists()
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()


def test_helper_swift_refuses_busy_instances_holds_flock_and_fails_closed_on_corrupt_or_deleted_stamp(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import plistlib

    out = tmp_path / "BosunHelperBusyTest"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG",))

    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    zoom_app = apps_dir / "zoom.us.app"
    (zoom_app / "Contents").mkdir(parents=True)
    (zoom_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "us.zoom.xos", "CFBundleDisplayName": "Zoom"})
    )

    sock_dir = Path("/tmp") / f"bosun-swift-busy-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    key = protocol.new_launch_key()
    base_path = os.environ.get("PATH", "/usr/bin:/bin")

    def make_env(state_dir: Path, answer: str, dialog_out: Path | None = None, cooldown: str = "0.4", **extra: str) -> dict[str, str]:
        env = {
            "PATH": base_path,
            "BOSUN_TEST_APPS_DIR": str(apps_dir),
            "BOSUN_TEST_STATE_DIR": str(state_dir),
            "BOSUN_TEST_DIALOG_ANSWER": answer,
            "BOSUN_TEST_COOLDOWN_SECONDS": cooldown,
            **extra,
        }
        if dialog_out is not None:
            env["BOSUN_TEST_DIALOG_OUT"] = str(dialog_out)
        return env

    def begin_req() -> protocol.HelperRequest:
        return protocol.sign_request(
            key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
            params={"reason": "in_app_update"},
        )

    def end_req() -> protocol.HelperRequest:
        return protocol.sign_request(
            key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
        )

    try:
        # 1. Another running instance of com.bosun.helper -> busy, no dialog
        d_other = tmp_path / "d_other.json"
        rc, replies = _run_compiled_session(
            out, sock_dir / "other.sock", key, [begin_req()],
            env=make_env(tmp_path / "st_other", "allow", d_other, cooldown="0", BOSUN_TEST_OTHER_INSTANCE="1"),
        )
        assert rc == 0 and len(replies) == 1
        assert replies[0]["ok"] is False and replies[0]["error"] == "busy"
        assert not d_other.exists()

        # 2. First helper holds flock while dialog is open -> concurrent second helper gets `busy` immediately
        lock_state = tmp_path / "st_lock"
        d_first, d_second = tmp_path / "d_first.json", tmp_path / "d_second.json"
        first_result: list[tuple[int, list[dict]]] = []

        def run_first() -> None:
            first_result.append(
                _run_compiled_session(
                    out, sock_dir / "lock1.sock", key, [begin_req(), end_req()],
                    env=make_env(lock_state, "allow", d_first, cooldown="0", BOSUN_TEST_DIALOG_DELAY_MS="900"),
                )
            )

        t = threading.Thread(target=run_first, daemon=True)
        t.start()
        deadline_wait = time.monotonic() + 3.0
        while not d_first.exists() and time.monotonic() < deadline_wait:
            time.sleep(0.02)
        assert d_first.exists(), "first helper never entered dialog"

        rc2, replies2 = _run_compiled_session(
            out, sock_dir / "lock2.sock", key, [begin_req()],
            env=make_env(lock_state, "allow", d_second, cooldown="0"),
        )
        t.join(timeout=5.0)
        assert rc2 == 0 and len(replies2) == 1
        assert replies2[0]["ok"] is False and replies2[0]["error"] == "busy"
        assert not d_second.exists()
        assert len(first_result) == 1 and first_result[0][0] == 0 and first_result[0][1][0]["ok"] is True

        # 3. Corrupt stamp (garbage, empty, future uptime) fails closed -> rate_limited, no dialog
        corrupt_state = tmp_path / "st_corrupt"
        corrupt_state.mkdir(mode=0o700)
        stamp_file = corrupt_state / "last_dialog"
        for tag, bad_content in (
            ("garbage", "not-a-timestamp\n"),
            ("empty", ""),
            ("future", "9999999999 999999999.0\n"),
        ):
            stamp_file.write_text(bad_content, encoding="utf-8")
            os.chmod(stamp_file, 0o600)
            d_bad = tmp_path / f"d_{tag}.json"
            rc, replies = _run_compiled_session(
                out, sock_dir / f"corrupt-{tag}.sock", key, [begin_req()],
                env=make_env(corrupt_state, "allow", d_bad, cooldown="0.3"),
            )
            assert rc == 0 and replies[0]["ok"] is False and replies[0]["error"] == "rate_limited", tag
            assert not d_bad.exists(), tag

        # After cooldown elapses following the fail-closed stamp rewrite, helper recovers cleanly
        time.sleep(0.35)
        d_recover = tmp_path / "d_recover.json"
        rc, replies = _run_compiled_session(
            out, sock_dir / "recover.sock", key, [begin_req(), end_req()],
            env=make_env(corrupt_state, "allow", d_recover, cooldown="0.3"),
        )
        assert rc == 0 and replies[0]["ok"] is True and d_recover.is_file()

        # 4. Deleted stamp inside an existing state dir fails closed -> rate_limited, no dialog
        time.sleep(0.35)
        stamp_file.unlink()
        d_deleted = tmp_path / "d_deleted.json"
        rc, replies = _run_compiled_session(
            out, sock_dir / "deleted.sock", key, [begin_req()],
            env=make_env(corrupt_state, "allow", d_deleted, cooldown="0.3"),
        )
        assert rc == 0 and replies[0]["ok"] is False and replies[0]["error"] == "rate_limited"
        assert not d_deleted.exists()

        # 5. Unreadable stamp file (mode 000) fails closed -> rate_limited, no dialog
        os.chmod(stamp_file, 0o000)
        d_unreadable = tmp_path / "d_unreadable.json"
        try:
            rc, replies = _run_compiled_session(
                out, sock_dir / "unreadable.sock", key, [begin_req()],
                env=make_env(corrupt_state, "allow", d_unreadable, cooldown="0.3"),
            )
            assert rc == 0 and replies[0]["ok"] is False and replies[0]["error"] == "rate_limited"
            assert not d_unreadable.exists()
        finally:
            os.chmod(stamp_file, 0o600)
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()


def test_helper_swift_clickjacking_overlap_key_and_active_checks(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import plistlib

    out = tmp_path / "BosunHelperOverlapTest"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG",))

    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    zoom_app = apps_dir / "zoom.us.app"
    (zoom_app / "Contents").mkdir(parents=True)
    (zoom_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "us.zoom.xos", "CFBundleDisplayName": "Zoom"})
    )

    sock_dir = Path("/tmp") / f"bosun-swift-overlap-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    key = protocol.new_launch_key()
    base_path = os.environ.get("PATH", "/usr/bin:/bin")
    alert_frame = {"X": 400, "Y": 300, "Width": 420, "Height": 200}

    def run_case(tag: str, extra_env: dict[str, str], *, expect_allow: bool) -> dict:
        env = {
            "PATH": base_path,
            "BOSUN_TEST_APPS_DIR": str(apps_dir),
            "BOSUN_TEST_STATE_DIR": str(tmp_path / f"st_{tag}"),
            "BOSUN_TEST_DIALOG_ANSWER": "allow",
            "BOSUN_TEST_COOLDOWN_SECONDS": "0",
            **extra_env,
        }
        reqs = [
            protocol.sign_request(
                key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(zoom_app),
                params={"reason": "in_app_update"},
            ),
        ]
        if expect_allow:
            reqs.append(protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(zoom_app)))
        rc, replies = _run_compiled_session(out, sock_dir / f"{tag}.sock", key, reqs, env=env)
        assert rc == 0 and len(replies) == len(reqs), tag
        return replies[0]

    try:
        # 1. Overlapping on-screen foreign window -> treated as Cancel (declined)
        r = run_case(
            "overlap_foreign",
            {"BOSUN_TEST_WINDOWS_JSON": json.dumps({
                "alert_frame": alert_frame,
                "self_pid": 100,
                "windows": [
                    {"kCGWindowOwnerPID": 999, "kCGWindowIsOnscreen": True,
                     "kCGWindowBounds": {"X": 500, "Y": 350, "Width": 120, "Height": 80}},
                ],
            })},
            expect_allow=False,
        )
        assert r["ok"] is False and r["error"] == "declined" and r["reason"] == "cancelled"

        # 2. Non-overlapping foreign window -> Allowed
        r = run_case(
            "no_overlap_foreign",
            {"BOSUN_TEST_WINDOWS_JSON": json.dumps({
                "alert_frame": alert_frame,
                "self_pid": 100,
                "windows": [
                    {"kCGWindowOwnerPID": 999, "kCGWindowIsOnscreen": True,
                     "kCGWindowBounds": {"X": 0, "Y": 0, "Width": 300, "Height": 200}},
                ],
            })},
            expect_allow=True,
        )
        assert r["ok"] is True and r["confirmed"] is True

        # 3. Overlapping window belonging to self PID -> Allowed
        r = run_case(
            "overlap_self",
            {"BOSUN_TEST_WINDOWS_JSON": json.dumps({
                "alert_frame": alert_frame,
                "self_pid": 100,
                "windows": [
                    {"kCGWindowOwnerPID": 100, "kCGWindowIsOnscreen": True,
                     "kCGWindowBounds": {"X": 410, "Y": 310, "Width": 200, "Height": 100}},
                ],
            })},
            expect_allow=True,
        )
        assert r["ok"] is True and r["confirmed"] is True

        # 4. Off-screen overlapping foreign window -> Allowed
        r = run_case(
            "overlap_offscreen",
            {"BOSUN_TEST_WINDOWS_JSON": json.dumps({
                "alert_frame": alert_frame,
                "self_pid": 100,
                "windows": [
                    {"kCGWindowOwnerPID": 999, "kCGWindowIsOnscreen": False,
                     "kCGWindowBounds": {"X": 410, "Y": 310, "Width": 200, "Height": 100}},
                ],
            })},
            expect_allow=True,
        )
        assert r["ok"] is True and r["confirmed"] is True

        # 5. Foreign window with missing bounds -> fails closed (Cancel)
        r = run_case(
            "missing_bounds",
            {"BOSUN_TEST_WINDOWS_JSON": json.dumps({
                "alert_frame": alert_frame,
                "self_pid": 100,
                "windows": [{"kCGWindowOwnerPID": 999, "kCGWindowIsOnscreen": True}],
            })},
            expect_allow=False,
        )
        assert r["ok"] is False and r["error"] == "declined"

        # 6. Empty alert frame -> fails closed (Cancel)
        r = run_case(
            "empty_frame",
            {"BOSUN_TEST_WINDOWS_JSON": json.dumps({
                "alert_frame": {"X": 0, "Y": 0, "Width": 0, "Height": 0},
                "self_pid": 100,
                "windows": [],
            })},
            expect_allow=False,
        )
        assert r["ok"] is False and r["error"] == "declined"

        # 7. Alert window not key -> Cancel
        r = run_case("not_key", {"BOSUN_TEST_WINDOW_KEY": "0"}, expect_allow=False)
        assert r["ok"] is False and r["error"] == "declined"

        # 8. App not active -> Cancel
        r = run_case("not_active", {"BOSUN_TEST_APP_ACTIVE": "0"}, expect_allow=False)
        assert r["ok"] is False and r["error"] == "declined"
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()


def test_helper_swift_sanitizes_combining_marks_rtl_zero_width_and_scalar_cap(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import plistlib

    out = tmp_path / "BosunHelperNameTest"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG",))

    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()

    def make_app(dir_name: str, info: dict) -> Path:
        app = apps_dir / dir_name
        (app / "Contents").mkdir(parents=True)
        (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(info))
        return app

    zalgo_app = make_app(
        "ZalgoZoom.app",
        {"CFBundleIdentifier": "us.zoom.zalgo", "CFBundleDisplayName": "Zoom" + ("\u0301" * 100_000)},
    )
    long_app = make_app(
        "LongName.app",
        {"CFBundleIdentifier": "com.example.long", "CFBundleDisplayName": "A" * 200},
    )
    bidi_app = make_app(
        "BidiApp.app",
        {
            "CFBundleIdentifier": "com.example.bidi",
            "CFBundleDisplayName": "\u202eZoom\u200b\u200f\u2067\t\n  Pro\ufeff\u200d",
        },
    )
    empty_app = make_app(
        "\u200b.app",
        {
            "CFBundleIdentifier": "com.example.fallback",
            "CFBundleDisplayName": "\u202e\u200b\u0301\u20dd",
            "CFBundleName": "\u200f\ufeff  \t\n",
        },
    )

    sock_dir = Path("/tmp") / f"bosun-swift-names-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    key = protocol.new_launch_key()
    base_path = os.environ.get("PATH", "/usr/bin:/bin")

    def inspect_name(tag: str, bid: str, app_path: Path) -> dict:
        dialog_out = tmp_path / f"d_{tag}.json"
        env = {
            "PATH": base_path,
            "BOSUN_TEST_APPS_DIR": str(apps_dir),
            "BOSUN_TEST_STATE_DIR": str(tmp_path / f"st_{tag}"),
            "BOSUN_TEST_DIALOG_ANSWER": "cancel",
            "BOSUN_TEST_COOLDOWN_SECONDS": "0",
            "BOSUN_TEST_DIALOG_OUT": str(dialog_out),
        }
        req = protocol.sign_request(
            key, verb="begin", bundle_id=bid, bundle_path=str(app_path),
            params={"reason": "in_app_update"},
        )
        rc, replies = _run_compiled_session(out, sock_dir / f"{tag}.sock", key, [req], env=env)
        assert rc == 0 and len(replies) == 1 and replies[0]["error"] == "declined", tag
        return json.loads(dialog_out.read_text(encoding="utf-8"))

    try:
        # 1. "Zoom" + 100k U+0301 -> combining marks stripped -> "Zoom"
        d_zalgo = inspect_name("zalgo", "us.zoom.zalgo", zalgo_app)
        assert d_zalgo["app_name"] == "Zoom"
        assert "\u0301" not in d_zalgo["message"]

        # 2. 200-char name -> capped at 60 unicode scalars
        d_long = inspect_name("long", "com.example.long", long_app)
        assert d_long["app_name"] == "A" * 60
        assert len(d_long["app_name"]) == 60

        # 3. RTL overrides, bidi isolates, zero-width, BOM stripped; whitespace collapsed
        d_bidi = inspect_name("bidi", "com.example.bidi", bidi_app)
        assert d_bidi["app_name"] == "Zoom Pro"
        for ch in ("\u202e", "\u200b", "\u200f", "\u2067", "\ufeff", "\u200d"):
            assert ch not in d_bidi["message"]

        # 4. Empty after sanitizing -> falls back to bundle id
        d_empty = inspect_name("empty", "com.example.fallback", empty_app)
        assert d_empty["app_name"] == "com.example.fallback"
        assert "com.example.fallback" in d_empty["message"]
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()


def test_helper_swift_enforces_deadline_and_peer_disconnect_without_real_apps(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import plistlib

    out = tmp_path / "BosunHelperSlow"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG", "-DBOSUN_TEST_SLOW_PATH"))

    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    bid = "com.bosun.test.deadline"
    fake_app = apps_dir / "DeadlineTest.app"
    (fake_app / "Contents").mkdir(parents=True)
    (fake_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": bid, "CFBundleDisplayName": "DeadlineTest"})
    )
    bpath = str(fake_app)

    sock_dir = Path("/tmp") / f"bosun-swift-deadline-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "BOSUN_TEST_APPS_DIR": str(apps_dir),
        "BOSUN_TEST_DIALOG_ANSWER": "allow",
        "BOSUN_TEST_COOLDOWN_SECONDS": "0",
        "BOSUN_TEST_STATE_DIR": str(tmp_path / "deadline_state"),
    }
    key = protocol.new_launch_key()
    try:
        # 1. Overall deadline kills a stalled dispatch inside a confirmed session
        sock1 = sock_dir / "deadline.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock1))
        os.chmod(sock1, 0o600)
        srv.listen(1)
        srv.settimeout(5.0)
        try:
            begin_req = protocol.sign_request(key, verb="begin", bundle_id=bid, bundle_path=bpath,
                                              params={"reason": "in_app_update"})
            slow_req = protocol.sign_request(key, verb="quit", bundle_id=bid, bundle_path=bpath,
                                             params={"_test_sleep_ms": 5000})
            t0 = time.monotonic()
            p = subprocess.Popen(
                [str(out), "--sock", str(sock1), "--deadline", "0.45"],
                env=base_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            conn, _ = srv.accept()
            with conn:
                protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
                protocol.write_frame(conn, begin_req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
                begin_reply = json.loads(protocol.read_frame(conn, max_bytes=protocol.MAX_REPLY_BYTES).decode("utf-8"))
                assert begin_reply["payload"]["ok"] is True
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
            begin_req = protocol.sign_request(key, verb="begin", bundle_id=bid, bundle_path=bpath,
                                              params={"reason": "in_app_update"})
            slow_req = protocol.sign_request(key, verb="quit", bundle_id=bid, bundle_path=bpath,
                                             params={"_test_sleep_ms": 8000})
            p = subprocess.Popen(
                [str(out), "--sock", str(sock2), "--deadline", "10.0"],
                env=base_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            conn, _ = srv.accept()
            protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            protocol.write_frame(conn, begin_req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
            begin_reply = json.loads(protocol.read_frame(conn, max_bytes=protocol.MAX_REPLY_BYTES).decode("utf-8"))
            assert begin_reply["payload"]["ok"] is True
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

        # 3. Peer disconnect while confirmation dialog is waiting makes helper exit promptly
        sock3 = sock_dir / "disconnect-dialog.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock3))
        os.chmod(sock3, 0o600)
        srv.listen(1)
        srv.settimeout(5.0)
        try:
            begin_req = protocol.sign_request(key, verb="begin", bundle_id=bid, bundle_path=bpath,
                                              params={"reason": "in_app_update"})
            p = subprocess.Popen(
                [str(out), "--sock", str(sock3), "--deadline", "10.0"],
                env={**base_env, "BOSUN_TEST_DIALOG_DELAY_MS": "8000"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            conn, _ = srv.accept()
            protocol.write_frame(conn, key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            protocol.write_frame(conn, begin_req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
            time.sleep(0.15)
            t_close = time.monotonic()
            conn.close()
            rc = p.wait(timeout=3.0)
            assert rc == 125
            assert (time.monotonic() - t_close) < 2.0
        finally:
            srv.close()
            sock3.unlink(missing_ok=True)

        # 4. Idle peer (connects, receives key, never sends request) exits on deadline
        sock4 = sock_dir / "idle.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock4))
        os.chmod(sock4, 0o600)
        srv.listen(1)
        srv.settimeout(5.0)
        try:
            t0 = time.monotonic()
            p = subprocess.Popen(
                [str(out), "--sock", str(sock4), "--deadline", "0.35"],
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
            sock4.unlink(missing_ok=True)

        # 5. Slow dialog does NOT consume the session deadline (deadline starts at Allow, not at launch)
        sock5 = sock_dir / "slow-dialog.sock"
        rc, replies = _run_compiled_session(
            out,
            sock5,
            key,
            [
                protocol.sign_request(
                    key, verb="begin", bundle_id=bid, bundle_path=bpath, params={"reason": "in_app_update"},
                ),
                protocol.sign_request(key, verb="quit", bundle_id=bid, bundle_path=bpath),
                protocol.sign_request(key, verb="end", bundle_id=bid, bundle_path=bpath),
            ],
            env={**base_env, "BOSUN_TEST_DIALOG_DELAY_MS": "700"},
            extra_args=("--deadline", "0.45"),
        )
        assert rc == 0 and len(replies) == 3
        assert replies[0]["ok"] is True and replies[1]["ok"] is True and replies[2] == {"ok": True, "ended": True}
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()


def test_helper_swift_repinning_requires_all_old_pids_exited_same_exec_and_valid_policy(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import plistlib

    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    app = apps_dir / "SparkleApp.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    exec_path = app / "Contents" / "MacOS" / "SparkleApp"
    exec_path.write_bytes(b"#!/bin/sh\n")
    other_exec = app / "Contents" / "MacOS" / "OtherBin"
    other_exec.write_bytes(b"#!/bin/sh\n")
    (app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({
            "CFBundleIdentifier": "com.example.sparkleapp",
            "CFBundleDisplayName": "SparkleApp",
            "CFBundleExecutable": "SparkleApp",
        })
    )

    driver = tmp_path / "main.swift"
    driver.write_text(
        f"""
import Foundation
let bid = "com.example.sparkleapp"
let bpath = {json.dumps(str(app))}
let exe = {json.dumps(str(exec_path))}
let otherExe = {json.dumps(str(other_exec))}

let r1 = resolveRepinnedPids(
    sessionBundleId: bid, sessionBundlePath: bpath,
    currentPinnedPids: [100], pinnedExecutablePath: exe,
    pidAlive: {{ $0 == 100 }},
    candidates: [
        CandidateProcess(pid: 100, bundleId: bid, bundlePath: bpath, executablePath: exe),
        CandidateProcess(pid: 200, bundleId: bid, bundlePath: bpath, executablePath: exe),
    ]
)
assert(r1.pids == [100], "must not re-pin while old PID alive: \\(r1.pids)")

let r2 = resolveRepinnedPids(
    sessionBundleId: bid, sessionBundlePath: bpath,
    currentPinnedPids: [100], pinnedExecutablePath: exe,
    pidAlive: {{ _ in false }},
    candidates: [
        CandidateProcess(pid: 200, bundleId: bid, bundlePath: bpath, executablePath: exe),
    ]
)
assert(r2.pids == [200] && r2.executablePath == exe, "must re-pin after all old PIDs exit: \\(r2)")

let r3 = resolveRepinnedPids(
    sessionBundleId: bid, sessionBundlePath: bpath,
    currentPinnedPids: [100], pinnedExecutablePath: exe,
    pidAlive: {{ _ in false }},
    candidates: [
        CandidateProcess(pid: 300, bundleId: bid, bundlePath: bpath, executablePath: otherExe),
    ]
)
assert(r3.pids.isEmpty, "must refuse different executablePath: \\(r3.pids)")

let r4 = resolveRepinnedPids(
    sessionBundleId: bid, sessionBundlePath: bpath,
    currentPinnedPids: [100], pinnedExecutablePath: exe,
    pidAlive: {{ _ in false }},
    candidates: [
        CandidateProcess(pid: 400, bundleId: "com.evil.other", bundlePath: bpath, executablePath: exe),
    ]
)
assert(r4.pids.isEmpty, "must refuse different bundleId: \\(r4.pids)")

let badPlist = URL(fileURLWithPath: bpath).appendingPathComponent("Contents/Info.plist")
let badData = try! PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.evil.swap"], format: .xml, options: 0)
try! badData.write(to: badPlist)
let r5 = resolveRepinnedPids(
    sessionBundleId: bid, sessionBundlePath: bpath,
    currentPinnedPids: [100], pinnedExecutablePath: exe,
    pidAlive: {{ _ in false }},
    candidates: [
        CandidateProcess(pid: 500, bundleId: bid, bundlePath: bpath, executablePath: exe),
    ]
)
assert(r5.pids.isEmpty, "must refuse re-pin when policy fails: \\(r5.pids)")
print("ok")
""",
        encoding="utf-8",
    )
    policy_swift = next(p for p in _swift_files() if p.name == "Policy.swift")
    probe = tmp_path / "RepinProbe"
    r = proc.run(
        [
            "xcrun", launcher.swiftc(), "-swift-version", "5", "-DBOSUN_TEST_DIALOG",
            "-o", str(probe), str(policy_swift), str(driver), "-framework", "Cocoa",
        ],
        timeout=120,
    )
    assert r.ok, r.stderr
    run_res = subprocess.run(
        [str(probe)],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "BOSUN_TEST_APPS_DIR": str(apps_dir)},
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert run_res.returncode == 0, run_res.stderr
    assert run_res.stdout.strip() == "ok"


def test_helper_swift_browser_tier1_allowance_refusals_and_web_area_redaction(tmp_path):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")

    import plistlib

    out = tmp_path / "BosunHelperBrowserTest"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG",))

    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()

    def make_app(dir_name: str, bid: str, display: str) -> Path:
        app = apps_dir / dir_name
        (app / "Contents").mkdir(parents=True)
        (app / "Contents" / "Info.plist").write_bytes(
            plistlib.dumps({"CFBundleIdentifier": bid, "CFBundleDisplayName": display})
        )
        return app

    chrome = make_app("Google Chrome.app", "com.google.Chrome", "Google Chrome")
    brave = make_app("Brave Browser.app", "com.brave.Browser", "Brave Browser")
    firefox = make_app("Firefox.app", "org.mozilla.firefox", "Firefox")
    vivaldi = make_app("Vivaldi.app", "com.vivaldi.Vivaldi", "Vivaldi")

    sock_dir = Path("/tmp") / f"bosun-swift-browser-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sock_dir, 0o700)
    key = protocol.new_launch_key()
    base_path = os.environ.get("PATH", "/usr/bin:/bin")

    def make_env(tag: str, **extra: str) -> dict[str, str]:
        return {
            "PATH": base_path,
            "BOSUN_TEST_APPS_DIR": str(apps_dir),
            "BOSUN_TEST_STATE_DIR": str(tmp_path / f"st_{tag}"),
            "BOSUN_TEST_DIALOG_ANSWER": "allow",
            "BOSUN_TEST_COOLDOWN_SECONDS": "0",
            **extra,
        }

    try:
        # 1. Tier 1 browsers allowed for all 4 Tier 1 update reasons
        for idx, (bid, bpath, reason) in enumerate([
            ("com.google.Chrome", chrome, "in_app_update"),
            ("com.brave.Browser", brave, "agent_in_app_update"),
            ("org.mozilla.firefox", firefox, "assistant_in_app_update"),
            ("com.google.Chrome", chrome, "offer_in_app_update"),
        ]):
            rc, replies = _run_compiled_session(
                out,
                sock_dir / f"allow_{idx}.sock",
                key,
                [
                    protocol.sign_request(key, verb="begin", bundle_id=bid, bundle_path=str(bpath), params={"reason": reason}),
                    protocol.sign_request(key, verb="end", bundle_id=bid, bundle_path=str(bpath)),
                ],
                env=make_env(f"allow_{idx}"),
            )
            assert rc == 0 and len(replies) == 2
            assert replies[0]["ok"] is True and replies[0]["confirmed"] is True, (bid, reason, replies[0])
            assert replies[1] == {"ok": True, "ended": True}

        # 2. Browsers ALWAYS refused for record_tree and ai_in_app_update (no dialog shown)
        for bid, bpath in (("com.google.Chrome", chrome), ("com.brave.Browser", brave), ("org.mozilla.firefox", firefox)):
            for bad_reason in ("record_tree", "ai_in_app_update"):
                d_out = tmp_path / f"d_{bid}_{bad_reason}.json"
                rc, replies = _run_compiled_session(
                    out,
                    sock_dir / f"refuse_{bid}_{bad_reason}.sock",
                    key,
                    [protocol.sign_request(key, verb="begin", bundle_id=bid, bundle_path=str(bpath), params={"reason": bad_reason})],
                    env=make_env(f"ref_{bid}_{bad_reason}", BOSUN_TEST_DIALOG_OUT=str(d_out)),
                )
                assert rc == 0 and len(replies) == 1
                assert replies[0]["ok"] is False and replies[0]["error"] == "target_refused", (bid, bad_reason, replies[0])
                assert not d_out.exists()

        # 3. Non-Tier-1 browser (Vivaldi) refused even for in_app_update
        d_viv = tmp_path / "d_vivaldi.json"
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "refuse_vivaldi.sock",
            key,
            [protocol.sign_request(key, verb="begin", bundle_id="com.vivaldi.Vivaldi", bundle_path=str(vivaldi), params={"reason": "in_app_update"})],
            env=make_env("ref_vivaldi", BOSUN_TEST_DIALOG_OUT=str(d_viv)),
        )
        assert rc == 0 and replies[0]["ok"] is False and replies[0]["error"] == "target_refused"
        assert not d_viv.exists()

        # 4. Inside a browser Tier 1 session, AXWebArea is NEVER returned and non-About windows are stripped
        synthetic_tree = {
            "windows": [
                {
                    "role": "AXWindow", "subrole": "AXStandardWindow", "title": "Private Bank - Mozilla Firefox",
                    "enabled": True, "path": [0],
                    "children": [
                        {"role": "AXWebArea", "subrole": "", "title": "Bank Balance", "value": "secret", "enabled": True, "path": [0, 0], "children": [
                            {"role": "AXStaticText", "subrole": "", "title": "", "value": "$999,999", "enabled": True, "path": [0, 0, 0], "children": []},
                        ]},
                    ],
                },
                {
                    "role": "AXWindow", "subrole": "AXDialog", "title": "About Mozilla Firefox",
                    "enabled": True, "path": [1],
                    "children": [
                        {"role": "AXWebArea", "subrole": "", "title": "Embedded Web", "value": "never-return", "enabled": True, "path": [1, 0], "children": []},
                        {"role": "AXStaticText", "subrole": "", "title": "", "value": "133.0.0", "enabled": True, "path": [1, 1], "children": []},
                        {"role": "AXButton", "subrole": "", "title": "Restart to Update Firefox", "identifier": "restart-update", "enabled": True, "actions": ["AXPress"], "path": [1, 2], "children": []},
                    ],
                },
            ],
            "sheets": [],
        }
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "browser_tree.sock",
            key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="org.mozilla.firefox", bundle_path=str(firefox), params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="tree", bundle_id="org.mozilla.firefox", bundle_path=str(firefox)),
                protocol.sign_request(key, verb="end", bundle_id="org.mozilla.firefox", bundle_path=str(firefox)),
            ],
            env=make_env("browser_tree", BOSUN_TEST_SYNTHETIC_TREE_JSON=json.dumps(synthetic_tree)),
        )
        assert rc == 0 and len(replies) == 3
        assert replies[0]["ok"] is True
        tree_reply = replies[1]
        assert tree_reply["ok"] is True
        blob = json.dumps(tree_reply)
        assert "AXWebArea" not in blob
        assert "Private Bank" not in blob
        assert "Bank Balance" not in blob
        assert "never-return" not in blob
        assert len(tree_reply["windows"]) == 1
        assert tree_reply["windows"][0]["title"] == "About Mozilla Firefox"
        child_roles = [c["role"] for c in tree_reply["windows"][0]["children"]]
        assert "AXWebArea" not in child_roles
        assert "AXButton" in child_roles

        # 5. Browser tree enforces node cap (<= 80 nodes, truncated=True) and still never returns AXWebArea
        huge_children = [
            {"role": "AXWebArea" if i % 5 == 0 else "AXStaticText", "subrole": "", "title": f"Item {i}", "value": f"v{i}", "enabled": True, "path": [0, i], "children": []}
            for i in range(120)
        ]
        capped_tree = {
            "windows": [{
                "role": "AXWindow", "subrole": "AXStandardWindow", "title": "About Chrome - Google Chrome",
                "enabled": True, "path": [0], "children": huge_children,
            }],
            "sheets": [],
        }
        rc, replies = _run_compiled_session(
            out,
            sock_dir / "browser_cap.sock",
            key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="com.google.Chrome", bundle_path=str(chrome), params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="tree", bundle_id="com.google.Chrome", bundle_path=str(chrome), params={"max_nodes": 500}),
                protocol.sign_request(key, verb="end", bundle_id="com.google.Chrome", bundle_path=str(chrome)),
            ],
            env=make_env("browser_cap", BOSUN_TEST_SYNTHETIC_TREE_JSON=json.dumps(capped_tree)),
        )
        assert rc == 0 and len(replies) == 3
        cap_reply = replies[1]
        assert cap_reply["ok"] is True and cap_reply["truncated"] is True
        assert "AXWebArea" not in json.dumps(cap_reply)
        assert len(cap_reply["windows"][0]["children"]) <= 79
    finally:
        for p in sock_dir.iterdir():
            p.unlink(missing_ok=True)
        sock_dir.rmdir()
