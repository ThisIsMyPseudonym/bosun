"""Tests for `tests/fixtures/FakeUpdater.swift` compilation, modes, hash isolation, and `macos_ui` marker."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from bosun import launcher, machine, proc

ROOT = Path(__file__).resolve().parents[1]
FAKE_SWIFT = ROOT / "tests" / "fixtures" / "FakeUpdater.swift"


def test_fake_updater_app_supports_all_design_modes_is_outside_helper_hash_and_compiles(tmp_path):
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    opts = cfg["tool"]["pytest"]["ini_options"]
    assert "not macos_ui" in opts["addopts"]
    assert any(m.startswith("macos_ui:") for m in opts["markers"])

    # FakeUpdater is test-only and must never be included in Bosun Helper's source list or hash
    helper_paths = {p.resolve() for p in launcher.helper_sources()}
    assert FAKE_SWIFT.resolve() not in helper_paths

    src = FAKE_SWIFT.read_text(encoding="utf-8")
    for mode in ("sparkle", "slow-download", "modal-open", "password", "buy-pro", "prompt-injection"):
        assert mode in src, f"missing mode {mode!r} in FakeUpdater.swift"
    for required in (
        "Check for Updates…",
        "Install Update",
        "Install and Relaunch",
        "NSSecureTextField",
        "Buy Pro",
        "Sign Out",
    ):
        assert required in src, f"missing {required!r} in FakeUpdater.swift"
    assert "as!" not in src

    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")
    out = tmp_path / "FakeUpdater"
    r = proc.run(
        [
            "xcrun",
            launcher.swiftc(),
            "-swift-version",
            "5",
            "-o",
            str(out),
            str(FAKE_SWIFT),
            "-framework",
            "Cocoa",
        ],
        timeout=300,
    )
    assert r.ok, r.stderr
    assert out.is_file()


def test_macos_ui_bundle_allocation_uses_uuid_fails_if_exists_and_guards_rmtree(tmp_path: Path, monkeypatch):
    import importlib.util
    import uuid

    ui_test_path = ROOT / "tests" / "test_computer_use_macos_ui.py"
    src = ui_test_path.read_text(encoding="utf-8")
    assert "os.getpid()" not in src, "macos_ui test must use UUID, not PID"

    spec = importlib.util.spec_from_file_location("bosun_macos_ui_test_mod", ui_test_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    home = tmp_path / "home"
    p1 = mod._allocate_fake_bundle_path(home=home)
    p2 = mod._allocate_fake_bundle_path(home=home)
    assert p1 != p2
    assert p1.parent == home / "Applications"
    assert p1.name.startswith("BosunFakeUpdater-") and p1.name.endswith(".app")

    # Fails if the generated path already exists
    fixed_uuid = uuid.UUID("11111111-2222-3333-4444-555555555555")
    monkeypatch.setattr(mod.uuid, "uuid4", lambda: fixed_uuid)
    existing = home / "Applications" / f"BosunFakeUpdater-{fixed_uuid.hex}.app"
    existing.mkdir(parents=True)
    with pytest.raises((FileExistsError, AssertionError)):
        mod._allocate_fake_bundle_path(home=home)

    # Guard 1: wrong parent refuses and preserves directory
    wrong_parent = tmp_path / "Other" / "BosunFakeUpdater-abc.app"
    wrong_parent.mkdir(parents=True)
    with pytest.raises(AssertionError):
        mod._safe_rmtree_fake_bundle(wrong_parent, home=home)
    assert wrong_parent.is_dir()

    # Guard 2: wrong prefix refuses and preserves directory
    wrong_name = home / "Applications" / "RealApp.app"
    wrong_name.mkdir(parents=True)
    with pytest.raises(AssertionError):
        mod._safe_rmtree_fake_bundle(wrong_name, home=home)
    assert wrong_name.is_dir()

    # Guard 3: symlink refuses and preserves target
    real_target = tmp_path / "target_dir"
    real_target.mkdir()
    symlink_bundle = home / "Applications" / "BosunFakeUpdater-symlink.app"
    symlink_bundle.symlink_to(real_target)
    with pytest.raises(AssertionError):
        mod._safe_rmtree_fake_bundle(symlink_bundle, home=home)
    assert symlink_bundle.is_symlink() and real_target.is_dir()

    # Valid bundle inside ~/Applications with BosunFakeUpdater- prefix is removed
    (existing / "Contents").mkdir()
    mod._safe_rmtree_fake_bundle(existing, home=home)
    assert not existing.exists()
