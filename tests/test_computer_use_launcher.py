"""Tests for the hash-gated, ad-hoc signed Bosun Helper.app build in launcher.py."""

from __future__ import annotations

import os
import plistlib
import stat
from pathlib import Path

import pytest

from bosun import launcher, machine, proc


def test_helper_rebuilds_only_when_source_hash_changes_and_skips_off_mac(tmp_path, monkeypatch):
    app = tmp_path / "Bosun.app"
    monkeypatch.setattr(launcher, "MAC_APP", app)
    monkeypatch.setattr(machine, "IS_MAC", False)
    assert launcher.ensure_helper(app) == ""  # no-op off macOS

    monkeypatch.setattr(machine, "IS_MAC", True)
    compiles: list[tuple[str, ...]] = []
    signs: list[tuple[str, ...]] = []

    def fake_run(argv, timeout=300, **kw):
        if argv[0] == "/usr/bin/codesign":
            if "--sign" in argv:
                signs.append(tuple(argv))
                return proc.Result(tuple(argv), 0, "", "")
            if "--verify" in argv:
                return proc.Result(tuple(argv), 0, "", "")
            if "-dv" in argv:
                return proc.Result(tuple(argv), 0, "", "Identifier=com.bosun.helper\nCDHash=" + ("a" * 40) + "\n")
            return proc.Result(tuple(argv), 0, "", "")
        compiles.append(tuple(argv))
        out = argv[argv.index("-o") + 1]
        with open(out, "wb") as f:
            f.write(b"fake-macho")
        return proc.Result(tuple(argv), 0, "", "")

    monkeypatch.setattr(launcher, "swiftc", lambda: "/usr/bin/swiftc")
    monkeypatch.setattr(proc, "run", fake_run)

    # First build creates Bosun Helper.app, ad-hoc signs it, and records markers outside the bundle in a 0700 dir
    data_dir = tmp_path / "data"
    assert launcher.ensure_helper(app, data_dir=data_dir) == ""
    helper_app = app / "Contents" / "Helpers" / "Bosun Helper.app"
    binary = helper_app / "Contents" / "MacOS" / "bosun-helper"
    plist_path = helper_app / "Contents" / "Info.plist"
    assert binary.is_file()
    assert plist_path.is_file()
    info = plistlib.loads(plist_path.read_bytes())
    assert info["CFBundleIdentifier"] == "com.bosun.helper"
    assert info["LSUIElement"] is True
    assert len(compiles) == 1 and len(signs) == 1
    assert "--sign" in signs[0] and "-" in signs[0] and "com.bosun.helper" in signs[0]
    # Markers must live outside the signed bundle in a 0700 state directory (never in Contents/Resources)
    assert not (helper_app / "Contents" / "Resources" / "helper.sha256").exists()
    assert not (helper_app / "Contents" / "Resources" / "binary.sha256").exists()
    state_dir = launcher.helper_state_dir(data_dir)
    assert stat.S_IMODE(os.lstat(state_dir).st_mode) == 0o700
    assert (state_dir / "helper.sha256").is_file()
    assert (state_dir / "binary.sha256").is_file()
    assert (state_dir / "bundle.cdhash").read_text(encoding="utf-8").strip() == "a" * 40

    # Second call with same source hash, binary hash, signature, and cdhash skips rebuild
    assert launcher.ensure_helper(app, data_dir=data_dir) == ""
    assert len(compiles) == 1 and len(signs) == 1

    # Deleting binary.sha256 (mandatory) triggers rebuild from repo source
    (state_dir / "binary.sha256").unlink()
    assert launcher.helper_up_to_date(app, data_dir=data_dir) is False
    assert launcher.ensure_helper(app, data_dir=data_dir) == ""
    assert len(compiles) == 2 and len(signs) == 2

    # Tampering with the binary on disk triggers a rebuild from repo source
    binary.write_bytes(b"tampered-macho")
    assert launcher.ensure_helper(app, data_dir=data_dir) == ""
    assert len(compiles) == 3 and len(signs) == 3
    assert binary.read_bytes() == b"fake-macho"

    # Changed source hash triggers rebuild
    monkeypatch.setattr(launcher, "helper_source_hash", lambda: "new-hash")
    assert launcher.ensure_helper(app, data_dir=data_dir) == ""
    assert len(compiles) == 4 and len(signs) == 4


def test_production_helper_build_forbids_test_only_swift_flags(tmp_path, monkeypatch):
    from bosun.computer_use import bundle as helper_bundle

    app = tmp_path / "Bosun.app"
    data_dir = tmp_path / "data"
    monkeypatch.setattr(launcher, "MAC_APP", app)
    monkeypatch.setattr(machine, "IS_MAC", True)
    seen_compile_argv: list[tuple[str, ...]] = []

    def fake_run(argv, timeout=300, **kw):
        if argv[0] == "/usr/bin/codesign":
            if "-dv" in argv:
                return proc.Result(tuple(argv), 0, "", "Identifier=com.bosun.helper\nCDHash=" + ("a" * 40) + "\n")
            return proc.Result(tuple(argv), 0, "", "")
        seen_compile_argv.append(tuple(argv))
        out = argv[argv.index("-o") + 1]
        with open(out, "wb") as f:
            f.write(b"fake-macho")
        return proc.Result(tuple(argv), 0, "", "")

    monkeypatch.setattr(launcher, "swiftc", lambda: "/usr/bin/swiftc")
    monkeypatch.setattr(proc, "run", fake_run)

    assert launcher.ensure_helper(app, data_dir=data_dir) == ""
    assert len(seen_compile_argv) == 1
    for flag in helper_bundle.FORBIDDEN_BUILD_FLAGS:
        assert all(flag not in arg for arg in seen_compile_argv[0])
    assert all(not arg.startswith("-DBOSUN_TEST") for arg in seen_compile_argv[0])

    # Explicit assertion rejects test-only flags if ever injected into the build argv
    for bad in ("-DBOSUN_TEST_DIALOG", "-DBOSUN_TEST_SLOW_PATH", "-DBOSUN_TEST_OTHER"):
        with pytest.raises(RuntimeError, match="test-only"):
            helper_bundle.assert_no_test_build_flags(["xcrun", "/usr/bin/swiftc", bad, "-o", "out"])


def test_helper_build_failure_reports_error_and_leaves_no_partial_binary(tmp_path, monkeypatch):
    app = tmp_path / "Bosun.app"
    monkeypatch.setattr(launcher, "MAC_APP", app)
    monkeypatch.setattr(machine, "IS_MAC", True)

    # Missing swiftc -> plain error string, does not crash
    monkeypatch.setattr(launcher, "swiftc", lambda: None)
    err = launcher.ensure_helper(app)
    assert err and "Xcode" in err

    # Compiler failure -> cleans up staging file and returns error
    monkeypatch.setattr(launcher, "swiftc", lambda: "/usr/bin/swiftc")
    monkeypatch.setattr(proc, "run", lambda argv, **kw: proc.Result(tuple(argv), 1, "", "compile error"))
    err = launcher.ensure_helper(app)
    assert "compile error" in err
    assert not (launcher.helper_app(app) / "Contents" / "MacOS" / "bosun-helper").exists()

    # Codesign failure -> removes unsigned binary and hash markers
    def fail_codesign(argv, **kw):
        if argv[0] == "/usr/bin/codesign":
            return proc.Result(tuple(argv), 1, "", "codesign failed")
        out = argv[argv.index("-o") + 1]
        with open(out, "wb") as f:
            f.write(b"fake-macho")
        return proc.Result(tuple(argv), 0, "", "")

    monkeypatch.setattr(proc, "run", fail_codesign)
    err = launcher.ensure_helper(app)
    assert "codesign failed" in err
    assert not (launcher.helper_app(app) / "Contents" / "MacOS" / "bosun-helper").exists()
    assert not (launcher.helper_app(app) / "Contents" / "Resources" / "helper.sha256").exists()


def test_helper_source_hash_is_deterministic_and_covers_all_swift_files(tmp_path, monkeypatch):
    sources = launcher.helper_sources()
    assert len(sources) >= 2
    h1 = launcher.helper_source_hash()
    h2 = launcher.helper_source_hash()
    assert len(h1) == 64 and h1 == h2

    # Mutating any single Swift source file changes the hash
    copy_dir = tmp_path / "helper_src"
    copy_dir.mkdir()
    copied = []
    for p in sources:
        dst = copy_dir / p.name
        dst.write_bytes(p.read_bytes())
        copied.append(dst)
    monkeypatch.setattr(launcher, "helper_sources", lambda: tuple(copied))
    base = launcher.helper_source_hash()
    for dst in copied:
        orig = dst.read_bytes()
        dst.write_bytes(orig + b"\n// mutated\n")
        assert launcher.helper_source_hash() != base
        dst.write_bytes(orig)


def test_helper_client_refuses_stale_or_tampered_installed_helper(tmp_path, monkeypatch):
    import pytest
    from bosun.computer_use import helper

    app = tmp_path / "Bosun.app"
    monkeypatch.setattr(launcher, "MAC_APP", app)
    monkeypatch.setattr(machine, "IS_MAC", True)
    hbundle = launcher.helper_app(app)
    (hbundle / "Contents" / "MacOS").mkdir(parents=True)
    (hbundle / "Contents" / "Resources").mkdir(parents=True)
    (hbundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"untrusted-binary")
    (hbundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps(launcher.HELPER_INFO))
    (hbundle / "Contents" / "Resources" / "helper.sha256").write_text("stale-hash", encoding="utf-8")

    with pytest.raises(helper.HelperUnavailable, match="does not match"):
        helper.call(tmp_path, "trusted", run=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("ran stale helper")))


def test_built_helper_bundle_passes_codesign_verify_strict_deep_on_mac(tmp_path, monkeypatch):
    if not machine.IS_MAC or not launcher.swiftc() or not Path("/usr/bin/codesign").exists():
        pytest.skip("swiftc and codesign on macOS not available")
    from conftest import REAL_PROC_RUN

    monkeypatch.setattr(proc, "run", REAL_PROC_RUN)

    app = tmp_path / "Bosun.app"
    data_dir = tmp_path / "data"
    monkeypatch.setattr(launcher, "MAC_APP", app)
    err = launcher.ensure_helper(app, data_dir=data_dir)
    assert err == ""

    bundle = launcher.helper_app(app)
    res_dir = bundle / "Contents" / "Resources"
    assert not list(res_dir.glob("*.sha256")) if res_dir.exists() else True
    state_dir = launcher.helper_state_dir(data_dir)
    assert stat.S_IMODE(os.lstat(state_dir).st_mode) == 0o700
    assert (state_dir / "helper.sha256").is_file()
    assert (state_dir / "binary.sha256").is_file()
    cdhash_file = state_dir / "bundle.cdhash"
    assert cdhash_file.is_file()
    saved_cdhash = cdhash_file.read_text(encoding="utf-8").strip()
    assert len(saved_cdhash) >= 40

    verify = proc.run(["/usr/bin/codesign", "--verify", "--strict", "--deep", str(bundle)], timeout=60)
    assert verify.ok, f"codesign verify failed: {verify.stderr}"
    assert launcher.helper_up_to_date(app, data_dir=data_dir) is True

    # Missing binary.sha256 fails closed
    saved_bin_hash = (state_dir / "binary.sha256").read_text(encoding="utf-8")
    (state_dir / "binary.sha256").unlink()
    assert launcher.helper_up_to_date(app, data_dir=data_dir) is False
    (state_dir / "binary.sha256").write_text(saved_bin_hash, encoding="utf-8")
    assert launcher.helper_up_to_date(app, data_dir=data_dir) is True

    # Mismatched cdhash fails closed
    cdhash_file.write_text("0" * 40, encoding="utf-8")
    assert launcher.helper_up_to_date(app, data_dir=data_dir) is False
    cdhash_file.write_text(saved_cdhash, encoding="utf-8")
    assert launcher.helper_up_to_date(app, data_dir=data_dir) is True

    # Breaking the bundle seal (extra file inside Contents/Resources) fails codesign --verify --strict
    from bosun.computer_use import helper
    (bundle / "Contents" / "Resources").mkdir(exist_ok=True)
    (bundle / "Contents" / "Resources" / "tampered.txt").write_text("oops", encoding="utf-8")
    assert launcher.helper_up_to_date(app, data_dir=data_dir) is False
    with pytest.raises(helper.HelperUnavailable, match="does not match"):
        helper.call(data_dir, "trusted", run=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("ran tampered")))
