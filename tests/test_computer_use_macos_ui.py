"""Local-only opt-in macOS UI smoke test driving `FakeUpdater.swift` through real `Bosun Helper.app`.

Deselected by default in `pyproject.toml`. Runs ONLY when explicitly invoked with
`BOSUN_MACOS_UI=1 uv run pytest -m macos_ui` on a local Mac (never in CI), with an up-to-date
`Bosun Helper.app` granted Accessibility and a real user click on the helper's native Allow dialog.
"""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from bosun import launcher, machine, proc
from bosun.computer_use import bundle as helper_bundle, helper
from bosun.computer_use.tree import prune_tree

FAKE_SWIFT = Path(__file__).resolve().parent / "fixtures" / "FakeUpdater.swift"
FAKE_BUNDLE_ID = "com.bosun.test.fakeupdater"

pytestmark = pytest.mark.macos_ui


def _require_local_macos_ui() -> tuple[Path, Path]:
    if os.environ.get("CI"):
        pytest.skip("macos_ui tests never run in CI")
    if os.environ.get("BOSUN_MACOS_UI") != "1":
        pytest.skip("set BOSUN_MACOS_UI=1 to run local-only macOS UI tests")
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("macOS with swiftc is required")
    real_mac_app = Path.home() / "Applications" / "Bosun.app"
    real_data = machine.default_data_dir()
    real_helper = helper_bundle.helper_app(real_mac_app)
    if not real_helper.is_dir() or not helper_bundle.helper_up_to_date(real_mac_app, data_dir=real_data):
        pytest.skip("install an up-to-date Bosun Helper.app via `bosun install-launcher` first")
    trust = helper.call(real_data, "trusted", params={"prompt": False}, helper_app=real_helper)
    if not trust.get("trusted"):
        pytest.skip("grant Accessibility permission to Bosun Helper.app in System Settings first")
    return real_data, real_helper


def _build_fake_updater_bundle(bundle_path: Path) -> Path:
    macos_dir = bundle_path / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)
    binary = macos_dir / "FakeUpdater"
    res = proc.run(
        [
            "xcrun",
            launcher.swiftc(),
            "-swift-version",
            "5",
            "-o",
            str(binary),
            str(FAKE_SWIFT),
            "-framework",
            "Cocoa",
        ],
        timeout=300,
    )
    assert res.ok, res.stderr
    plist = {
        "CFBundleName": "FakeUpdater",
        "CFBundleDisplayName": "FakeUpdater",
        "CFBundleIdentifier": FAKE_BUNDLE_ID,
        "CFBundleExecutable": "FakeUpdater",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.0.0",
    }
    (bundle_path / "Contents" / "Info.plist").write_bytes(plistlib.dumps(plist, sort_keys=True))
    return binary


def _allocate_fake_bundle_path(*, home: Path | None = None) -> Path:
    user_apps = (home or Path.home()) / "Applications"
    user_apps.mkdir(parents=True, exist_ok=True)
    bundle_path = user_apps / f"BosunFakeUpdater-{uuid.uuid4().hex}.app"
    if bundle_path.exists() or bundle_path.is_symlink():
        raise FileExistsError(f"Refusing to overwrite existing fake updater bundle: {bundle_path}")
    return bundle_path


def _safe_rmtree_fake_bundle(bundle_path: Path, *, home: Path | None = None) -> None:
    expected_parent = ((home or Path.home()) / "Applications").resolve()
    assert bundle_path.parent.resolve() == expected_parent, f"unexpected parent: {bundle_path.parent}"
    assert bundle_path.name.startswith("BosunFakeUpdater-"), f"unexpected bundle name: {bundle_path.name}"
    assert not bundle_path.is_symlink(), f"refusing to remove symlink: {bundle_path}"
    if bundle_path.exists():
        shutil.rmtree(bundle_path)


def test_real_helper_reads_tree_and_presses_check_for_updates():
    real_data, real_helper = _require_local_macos_ui()
    bundle_path = _allocate_fake_bundle_path()
    proc_child: subprocess.Popen[bytes] | None = None
    try:
        binary = _build_fake_updater_bundle(bundle_path)
        proc_child = subprocess.Popen(
            [str(binary), "--mode", "sparkle"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.0)

        with helper.open_session(
            real_data,
            bundle_id=FAKE_BUNDLE_ID,
            bundle_path=bundle_path,
            reason="in_app_update",
            helper_app=real_helper,
        ) as sess:
            menu_res = sess.call("menu", params={"titles": ["FakeUpdater", "Check for Updates…"]})
            assert menu_res.get("ok") is True, menu_res
            time.sleep(0.5)

            raw_tree = sess.call("tree")
            assert raw_tree.get("ok") is True, raw_tree
            pruned = prune_tree(raw_tree, app_version="1.0.0")
            install_btn = next(
                (n for n in pruned.flat() if n.role == "AXButton" and n.title == "Install Update"),
                None,
            )
            assert install_btn is not None, f"expected Install Update button in {pruned.to_json()}"

            press_res = sess.call(
                "press",
                params={
                    "root": install_btn.root,
                    "path": list(install_btn.path),
                    "role": install_btn.role,
                    "title": install_btn.title,
                },
            )
            assert press_res.get("ok") is True, press_res
            time.sleep(0.3)

            after_tree = prune_tree(sess.call("tree"), app_version="1.0.0")
            assert any(n.role == "AXButton" and n.title == "Install and Relaunch" for n in after_tree.flat())
    finally:
        if proc_child is not None and proc_child.poll() is None:
            proc_child.terminate()
            try:
                proc_child.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc_child.kill()
        _safe_rmtree_fake_bundle(bundle_path)
