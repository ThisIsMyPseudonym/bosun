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
