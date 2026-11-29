"""Swift Bosun Helper tests for Phase 4 security review findings (H3, H4, M1, M5, M7)."""

from __future__ import annotations

import json
import os
import plistlib
import re
from pathlib import Path

import pytest

from bosun import launcher, machine
from bosun.computer_use import bundle as cu_bundle, protocol
from test_computer_use_helper_swift import _compile_helper, _run_compiled_session


def _make_fake_apps(apps_dir: Path) -> dict[str, Path]:
    apps_dir.mkdir(exist_ok=True)
    specs = {
        "chrome": ("Google Chrome.app", "com.google.Chrome", "Google Chrome"),
        "brave": ("Brave Browser.app", "com.brave.Browser", "Brave Browser"),
        "firefox": ("Firefox.app", "org.mozilla.firefox", "Firefox"),
        "zoom": ("zoom.us.app", "us.zoom.xos", "Zoom Workplace"),
    }
    out: dict[str, Path] = {}
    for slug, (dir_name, bid, display) in specs.items():
        app = apps_dir / dir_name
        (app / "Contents").mkdir(parents=True)
        (app / "Contents" / "Info.plist").write_bytes(
            plistlib.dumps({"CFBundleIdentifier": bid, "CFBundleDisplayName": display})
        )
        out[slug] = app
    return out


def _env(apps_dir: Path, tmp_path: Path, tag: str, **extra: str) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "BOSUN_TEST_APPS_DIR": str(apps_dir),
        "BOSUN_TEST_STATE_DIR": str(tmp_path / f"st_{tag}"),
        "BOSUN_TEST_DIALOG_ANSWER": "allow",
        "BOSUN_TEST_COOLDOWN_SECONDS": "0",
        **extra,
    }


def _cleanup_sock_dir(sock_dir: Path) -> None:
    for p in sock_dir.iterdir():
        p.unlink(missing_ok=True)
    sock_dir.rmdir()


def test_h3_swift_security_agent_includes_local_authentication_and_touch_id():
    ax_src = (cu_bundle.HELPER_SOURCE_DIR / "AX.swift").read_text(encoding="utf-8")
    m = re.search(r"securityAgentBundleIds\s*:\s*Set<String>\s*=\s*\[([^\]]+)\]", ax_src, re.DOTALL)
    assert m is not None
    ids = set(re.findall(r'"([^"]+)"', m.group(1)))
    assert {
        "com.apple.SecurityAgent",
        "com.apple.authorizationhost",
        "com.apple.LocalAuthentication.UIAgent",
        "com.apple.coreautha",
    }.issubset(ids)


def test_m7_swift_uses_single_shared_node_serializer_not_duplicate_dict_filter():
    all_swift = "\n".join(p.read_text(encoding="utf-8") for p in cu_bundle.helper_sources())
    assert "filterBrowserNodeDict" not in all_swift
    assert "filterBrowserTreePayload" not in all_swift
    ax_src = (cu_bundle.HELPER_SOURCE_DIR / "AX.swift").read_text(encoding="utf-8")
    assert "protocol TreeNodeSource" in ax_src
    assert "struct LiveAXNode: TreeNodeSource" in ax_src
    assert "struct DictTreeNode: TreeNodeSource" in ax_src
    assert ax_src.count("serializeTreeRoots(") >= 3


@pytest.fixture(scope="module")
def compiled_helper(tmp_path_factory):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")
    out = tmp_path_factory.mktemp("swift_p4_rev") / "BosunHelperReviewTest"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG",))
    return out


def _spoofed_chrome_tree() -> dict:
    return {
        "windows": [{
            "role": "AXWindow", "subrole": "AXStandardWindow", "title": "About Chrome - Google Chrome",
            "enabled": True, "path": [0],
            "children": [
                {"role": "AXTabGroup", "title": "Tabs", "children": [
                    {"role": "AXRadioButton", "title": "Secret Bank Account - Checking", "children": []},
                ]},
                {"role": "AXToolbar", "title": "Bookmarks Toolbar", "children": [
                    {"role": "AXButton", "title": "Private Payroll Bookmark", "children": []},
                ]},
                {"role": "AXTextField", "title": "https://secret.corp/token=abc", "value": "secret-url", "children": []},
                {"role": "AXLink", "title": "Phishing Link", "children": []},
                {"role": "AXMenuButton", "title": "Profile Secret", "children": []},
                {"role": "AXWebArea", "title": "Untrusted Page", "value": "web-secret", "children": []},
                {"role": "AXGroup", "title": "Group Secret Title", "description": "Group Secret Desc", "children": [
                    {"role": "AXStaticText", "title": "", "value": "Checking for updates", "children": []},
                    {"role": "AXButton", "title": "Relaunch", "actions": ["AXPress"], "children": []},
                    {"role": "AXSecureTextField", "title": "Secret Password Label", "value": "hunter2", "children": []},
                ]},
            ],
        }],
        "sheets": [],
    }


def test_h4_swift_chrome_role_allowlist_redacts_group_and_drops_tabs_toolbar(compiled_helper, tmp_path):
    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-h4c-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    key = protocol.new_launch_key()
    try:
        rc, replies = _run_compiled_session(
            compiled_helper, sock_dir / "h4_chrome.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="com.google.Chrome", bundle_path=str(apps["chrome"]), params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="tree", bundle_id="com.google.Chrome", bundle_path=str(apps["chrome"])),
                protocol.sign_request(key, verb="end", bundle_id="com.google.Chrome", bundle_path=str(apps["chrome"])),
            ],
            env=_env(tmp_path / "Applications", tmp_path, "h4c", BOSUN_TEST_SYNTHETIC_TREE_JSON=json.dumps(_spoofed_chrome_tree())),
        )
        assert rc == 0 and replies[1]["ok"] is True
        blob = json.dumps(replies[1])
        for secret in (
            "Secret Bank Account", "Private Payroll Bookmark", "secret.corp", "secret-url",
            "Phishing Link", "Profile Secret", "Untrusted Page", "web-secret",
            "Group Secret Title", "Group Secret Desc", "Secret Password Label", "hunter2",
            "AXTabGroup", "AXRadioButton", "AXToolbar", "AXTextField", "AXLink", "AXMenuButton", "AXWebArea",
        ):
            assert secret not in blob, f"leaked {secret!r}"
        group = replies[1]["windows"][0]["children"][0]
        assert group["role"] == "AXGroup" and group["title"] == ""
        assert [c["role"] for c in group["children"]] == ["AXStaticText", "AXButton", "AXSecureTextField"]
        assert group["children"][2]["title"] == ""
    finally:
        _cleanup_sock_dir(sock_dir)


def test_h4_swift_firefox_rejects_spoofed_standard_window(compiled_helper, tmp_path):
    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-h4f-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    key = protocol.new_launch_key()
    spoofed_ff = {
        "windows": [
            {"role": "AXWindow", "subrole": "AXStandardWindow", "title": "About Mozilla Firefox", "children": []},
            {"role": "AXWindow", "subrole": "AXDialog", "title": "About Firefox — Mozilla Firefox", "children": []},
            {"role": "AXWindow", "subrole": "AXDialog", "title": "About Mozilla Firefox", "children": [
                {"role": "AXButton", "title": "Restart to Update Firefox", "children": []},
            ]},
        ],
        "sheets": [],
    }
    try:
        rc, replies = _run_compiled_session(
            compiled_helper, sock_dir / "h4_ff.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="org.mozilla.firefox", bundle_path=str(apps["firefox"]), params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="tree", bundle_id="org.mozilla.firefox", bundle_path=str(apps["firefox"])),
                protocol.sign_request(key, verb="end", bundle_id="org.mozilla.firefox", bundle_path=str(apps["firefox"])),
            ],
            env=_env(tmp_path / "Applications", tmp_path, "h4f", BOSUN_TEST_SYNTHETIC_TREE_JSON=json.dumps(spoofed_ff)),
        )
        assert rc == 0 and len(replies[1]["windows"]) == 1
        assert replies[1]["windows"][0]["subrole"] == "AXDialog"
        assert replies[1]["windows"][0]["title"] == "About Mozilla Firefox"
    finally:
        _cleanup_sock_dir(sock_dir)


def test_m1_swift_browser_session_denies_key_quit_and_non_about_menu(compiled_helper, tmp_path):
    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-m1-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    key = protocol.new_launch_key()
    chrome = str(apps["chrome"])
    try:
        rc, replies = _run_compiled_session(
            compiled_helper, sock_dir / "m1.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="com.google.Chrome", bundle_path=chrome, params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="key", bundle_id="com.google.Chrome", bundle_path=chrome, params={"key": "Return"}),
                protocol.sign_request(key, verb="quit", bundle_id="com.google.Chrome", bundle_path=chrome),
                protocol.sign_request(key, verb="menu", bundle_id="com.google.Chrome", bundle_path=chrome, params={"titles": ["File", "New Tab"]}),
                protocol.sign_request(key, verb="menu", bundle_id="com.google.Chrome", bundle_path=chrome, params={"titles": ["Chrome", "Quit Google Chrome"]}),
                protocol.sign_request(key, verb="end", bundle_id="com.google.Chrome", bundle_path=chrome),
            ],
            env=_env(tmp_path / "Applications", tmp_path, "m1"),
        )
        assert rc == 0 and len(replies) == 6 and replies[0]["ok"] is True
        for idx in (1, 2, 3, 4):
            assert replies[idx]["ok"] is False and replies[idx]["error"] == "verb_not_allowed", (idx, replies[idx])
        assert replies[5] == {"ok": True, "ended": True}
    finally:
        _cleanup_sock_dir(sock_dir)


def test_m5_swift_browser_confirmation_dialog_warns_about_quit_reopen_and_data_loss(compiled_helper, tmp_path):
    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-m5-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    key = protocol.new_launch_key()
    d_chrome, d_zoom = tmp_path / "d_chrome.json", tmp_path / "d_zoom.json"
    try:
        rc1, _ = _run_compiled_session(
            compiled_helper, sock_dir / "m5_chrome.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="com.google.Chrome", bundle_path=str(apps["chrome"]), params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="end", bundle_id="com.google.Chrome", bundle_path=str(apps["chrome"])),
            ],
            env=_env(tmp_path / "Applications", tmp_path, "m5c", BOSUN_TEST_DIALOG_OUT=str(d_chrome)),
        )
        rc2, _ = _run_compiled_session(
            compiled_helper, sock_dir / "m5_zoom.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="us.zoom.xos", bundle_path=str(apps["zoom"]), params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="end", bundle_id="us.zoom.xos", bundle_path=str(apps["zoom"])),
            ],
            env=_env(tmp_path / "Applications", tmp_path, "m5z", BOSUN_TEST_DIALOG_OUT=str(d_zoom)),
        )
        assert rc1 == 0 and rc2 == 0
        chrome_info = json.loads(d_chrome.read_text(encoding="utf-8"))["informative"].lower()
        zoom_info = json.loads(d_zoom.read_text(encoding="utf-8"))["informative"].lower()
        assert "quit and reopened" in chrome_info
        assert "unsaved downloads" in chrome_info and "private windows" in chrome_info
        assert "private windows" not in zoom_info
    finally:
        _cleanup_sock_dir(sock_dir)
