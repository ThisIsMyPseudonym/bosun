"""Tests for read-only Bosun Helper and cached Accessibility reporting in doctor.py."""

from __future__ import annotations

import hashlib
import json
import plistlib
import socket

from bosun import doctor, launcher, machine, proc
from bosun.computer_use import bundle as helper_bundle, helper, protocol
from bosun.config import load_settings


class _FakeProbe(doctor.Probe):
    def __init__(self, helper_state):
        self._helper_state = helper_state

    def helper_trust(self, s):
        return self._helper_state


def test_doctor_reports_helper_installed_untrusted_unknown_rebuilt_bad_sig_and_skips_off_mac(tmp_path, monkeypatch):
    s = load_settings()
    s = type(s)(**{**s.__dict__, "data_dir": tmp_path})
    monkeypatch.setattr(machine, "IS_MAC", False)
    lines = doctor._helper_lines(_FakeProbe({"installed": False}), s)
    assert lines == []

    monkeypatch.setattr(machine, "IS_MAC", True)
    ok_lines = doctor._helper_lines(
        _FakeProbe({"installed": True, "trusted": True, "hash_changed": False, "signature_ok": True}), s
    )
    assert ok_lines[0].mark == doctor.OK and "Accessibility" in ok_lines[0].fact and "hash" in ok_lines[0].fact

    unknown_lines = doctor._helper_lines(
        _FakeProbe({"installed": True, "trusted": None, "hash_changed": False, "signature_ok": True}), s
    )
    assert unknown_lines[0].mark == doctor.OPTIONAL
    assert "unknown" in unknown_lines[0].fact.lower()

    bad_sig_lines = doctor._helper_lines(
        _FakeProbe({"installed": True, "trusted": None, "hash_changed": False, "signature_ok": False}), s
    )
    assert bad_sig_lines[0].mark == doctor.OPTIONAL
    assert "signature" in bad_sig_lines[0].fact.lower() and "install-launcher" in bad_sig_lines[0].fix

    stale_lines = doctor._helper_lines(_FakeProbe({"installed": True, "trusted": None, "hash_changed": True}), s)
    assert stale_lines[0].mark == doctor.OPTIONAL
    assert "remove Bosun Helper" in stale_lines[0].fix

    untrusted_lines = doctor._helper_lines(
        _FakeProbe({"installed": True, "trusted": False, "hash_changed": False, "signature_ok": True}), s
    )
    assert untrusted_lines[0].mark == doctor.OPTIONAL
    assert "Accessibility" in untrusted_lines[0].fact and "Privacy & Security" in untrusted_lines[0].fix

    missing_lines = doctor._helper_lines(_FakeProbe({"installed": False, "trusted": None, "hash_changed": False}), s)
    assert missing_lines[0].mark == doctor.OPTIONAL and "install-launcher" in missing_lines[0].fix


def test_real_probe_helper_trust_is_read_only_never_launches_helper_and_uses_last_run_cache(tmp_path, monkeypatch):
    s = load_settings()
    never_dir = tmp_path / "never-created"
    s = type(s)(**{**s.__dict__, "data_dir": never_dir})
    probe = doctor.Probe()

    # Doctor must NEVER launch the helper via helper.call or LaunchServices
    monkeypatch.setattr(helper, "call", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("doctor launched helper")))

    # Off macOS: returns not installed without touching disk or helper
    monkeypatch.setattr(machine, "IS_MAC", False)
    st = probe.helper_trust(s)
    assert st["installed"] is False and st["trusted"] is None
    assert not never_dir.exists()

    # On macOS when helper is not installed: never creates data_dir or calls helper
    monkeypatch.setattr(machine, "IS_MAC", True)
    st = probe.helper_trust(s)
    assert st["installed"] is False and st["trusted"] is None
    assert not never_dir.exists()

    # On macOS when installed with missing/stale markers: reports hash_changed=True without creating data_dir
    hbundle = launcher.helper_app()
    (hbundle / "Contents" / "MacOS").mkdir(parents=True)
    binary = hbundle / "Contents" / "MacOS" / "bosun-helper"
    binary.write_bytes(b"fake-bin")
    (hbundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps(launcher.HELPER_INFO))
    st = probe.helper_trust(s)
    assert st["installed"] is True and st["hash_changed"] is True and st["trusted"] is None
    assert not never_dir.exists()

    # Matching hashes + bad signature -> signature_ok=False, never launches helper
    data_dir = tmp_path / "existing-data"
    state_dir = launcher.helper_state_dir(data_dir)
    state_dir.mkdir(parents=True, mode=0o700)
    (state_dir / "helper.sha256").write_text(launcher.helper_source_hash(), encoding="utf-8")
    (state_dir / "binary.sha256").write_text(hashlib.sha256(binary.read_bytes()).hexdigest(), encoding="utf-8")
    (state_dir / "bundle.cdhash").write_text("a" * 40, encoding="utf-8")
    s_with_data = type(s)(**{**s.__dict__, "data_dir": data_dir})

    monkeypatch.setattr(helper_bundle, "verify_signature", lambda _b, _c, run=None: False)
    st = probe.helper_trust(s_with_data)
    assert st == {"installed": True, "trusted": None, "hash_changed": False, "signature_ok": False}

    # Valid hashes + valid signature + no cached trust -> trusted is None ("unknown"), never launches helper
    monkeypatch.setattr(helper_bundle, "verify_signature", lambda _b, _c, run=None: True)
    st = probe.helper_trust(s_with_data)
    assert st == {"installed": True, "trusted": None, "hash_changed": False, "signature_ok": True}

    # Cached trust from a matching cdhash -> reported directly without launching helper
    helper_bundle.record_trust_state(data_dir, True, cdhash="a" * 40)
    st = probe.helper_trust(s_with_data)
    assert st == {"installed": True, "trusted": True, "hash_changed": False, "signature_ok": True}

    helper_bundle.record_trust_state(data_dir, False, cdhash="a" * 40)
    st = probe.helper_trust(s_with_data)
    assert st == {"installed": True, "trusted": False, "hash_changed": False, "signature_ok": True}

    # Cached trust from a different (older) cdhash -> treated as unknown (None)
    helper_bundle.record_trust_state(data_dir, True, cdhash="b" * 40)
    st = probe.helper_trust(s_with_data)
    assert st == {"installed": True, "trusted": None, "hash_changed": False, "signature_ok": True}


def test_real_helper_call_records_trust_state_for_doctor(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    hbundle = launcher.helper_app()
    (hbundle / "Contents" / "MacOS").mkdir(parents=True)
    binary = hbundle / "Contents" / "MacOS" / "bosun-helper"
    binary.write_bytes(b"fake-bin")
    (hbundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps(launcher.HELPER_INFO))
    data_dir = tmp_path / "data"
    state_dir = launcher.helper_state_dir(data_dir)
    state_dir.mkdir(parents=True, mode=0o700)
    (state_dir / "helper.sha256").write_text(launcher.helper_source_hash(), encoding="utf-8")
    (state_dir / "binary.sha256").write_text(hashlib.sha256(binary.read_bytes()).hexdigest(), encoding="utf-8")
    (state_dir / "bundle.cdhash").write_text("c" * 40, encoding="utf-8")
    monkeypatch.setattr(helper_bundle, "verify_signature", lambda _b, _c, run=None: True)

    def fake_run(argv, timeout=20, **kw):
        sock_path = argv[argv.index("--sock") + 1]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(sock_path)
            key = protocol.read_frame(sock, max_bytes=protocol.MAX_KEY_FRAME_BYTES).decode("utf-8")
            req = json.loads(protocol.read_frame(sock, max_bytes=protocol.MAX_REQUEST_BYTES).decode("utf-8"))
            reply = protocol.sign_reply(key, req["nonce"], {"ok": True, "trusted": True})
            protocol.write_frame(sock, reply.to_bytes(), max_bytes=protocol.MAX_REPLY_BYTES)
        return proc.Result(tuple(argv), 0, "", "")

    res = helper.call(data_dir, "trusted", params={"prompt": False}, run=fake_run)
    assert res == {"ok": True, "trusted": True}

    s = load_settings()
    s = type(s)(**{**s.__dict__, "data_dir": data_dir})
    assert doctor.Probe().helper_trust(s) == {
        "installed": True,
        "trusted": True,
        "hash_changed": False,
        "signature_ok": True,
    }
