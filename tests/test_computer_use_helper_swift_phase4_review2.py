"""Round 2 security review tests for Swift Bosun Helper (N1, N2, M1 residual)."""

from __future__ import annotations

import json
import os
import plistlib
import re
from pathlib import Path

import pytest

from bosun import launcher, machine
from bosun.computer_use import bundle as cu_bundle, policy as cu_policy, protocol
from test_computer_use_helper_swift import _compile_helper, _run_compiled_session


def _make_fake_apps(apps_dir: Path) -> dict[str, Path]:
    apps_dir.mkdir(exist_ok=True)
    specs = {
        "chrome": ("Google Chrome.app", "com.google.Chrome", "Google Chrome"),
        "brave": ("Brave Browser.app", "com.brave.Browser", "Brave Browser"),
        "firefox": ("Firefox.app", "org.mozilla.firefox", "Firefox"),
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


@pytest.fixture(scope="module")
def compiled_helper(tmp_path_factory):
    if not machine.IS_MAC or not launcher.swiftc():
        pytest.skip("swiftc on macOS not available")
    out = tmp_path_factory.mktemp("swift_p4_rev2") / "BosunHelperReview2Test"
    _compile_helper(out, extra_flags=("-DBOSUN_TEST_DIALOG",))
    return out


def _spoofed_bookmarks_and_infobar_tree() -> dict:
    return {
        "windows": [{
            "role": "AXWindow", "subrole": "AXStandardWindow", "title": "About Chrome",
            "enabled": True, "path": [0],
            "children": [
                {"role": "AXGroup", "title": "Bookmarks Bar", "children": [
                    {"role": "AXButton", "title": "My Bank", "actions": ["AXPress"], "children": []},
                    {"role": "AXButton", "title": "Relaunch", "actions": ["AXPress"], "children": []},
                ]},
                {"role": "AXStaticText", "title": "Chrome Infobar", "value": "Private Corporate Banner", "children": []},
                {"role": "AXProgressIndicator", "title": "Secret Progress Title", "value": "50", "children": []},
                {"role": "AXSecureTextField", "title": "Secret Password", "value": "pw", "children": []},
            ],
        }],
        "sheets": [],
    }


def test_n1_chromium_drops_non_update_buttons_and_all_static_text(compiled_helper, tmp_path):
    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-n1-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    key = protocol.new_launch_key()
    chrome = str(apps["chrome"])
    try:
        rc, replies = _run_compiled_session(
            compiled_helper, sock_dir / "n1.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="com.google.Chrome", bundle_path=chrome, params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="tree", bundle_id="com.google.Chrome", bundle_path=chrome),
                protocol.sign_request(key, verb="end", bundle_id="com.google.Chrome", bundle_path=chrome),
            ],
            env=_env(
                tmp_path / "Applications", tmp_path, "n1",
                BOSUN_TEST_SYNTHETIC_TREE_JSON=json.dumps(_spoofed_bookmarks_and_infobar_tree()),
            ),
        )
        assert rc == 0 and replies[1]["ok"] is True
        blob = json.dumps(replies[1])
        for secret in ("My Bank", "Chrome Infobar", "Private Corporate Banner", "AXStaticText", "Bookmarks Bar", "Secret Progress Title", "Secret Password"):
            assert secret not in blob, f"leaked {secret!r}"
        assert "Relaunch" in blob
        assert "AXProgressIndicator" in blob
        assert "AXSecureTextField" in blob
    finally:
        _cleanup_sock_dir(sock_dir)


def test_n1_is_web_area_node_is_called_not_dead_code():
    ax_src = (cu_bundle.HELPER_SOURCE_DIR / "AX.swift").read_text(encoding="utf-8")
    bp_src = (cu_bundle.HELPER_SOURCE_DIR / "BrowserPolicy.swift").read_text(encoding="utf-8")
    total_calls = (ax_src + bp_src).count("isWebAreaNode(")
    assert total_calls >= 2


def test_r6_chromium_refuses_all_press_verbs_and_matches_python_parity(compiled_helper, tmp_path):
    swift_src = (cu_bundle.HELPER_SOURCE_DIR / "BrowserPolicy.swift").read_text(encoding="utf-8")
    m = re.search(r"chromiumBrowserBundleIds\s*:\s*Set<String>\s*=\s*\[(.*?)\n\]", swift_src, re.DOTALL)
    assert m is not None
    swift_chromium = {s.lower() for s in re.findall(r'"([^"]+)"', m.group(1))}
    py_chromium = {k.lower() for k in cu_policy.CHROMIUM_APPS}
    assert swift_chromium == py_chromium

    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-r6-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    tree = {
        "windows": [{
            "role": "AXWindow", "subrole": "AXStandardWindow", "title": "About Chrome", "path": [0],
            "children": [{"role": "AXGroup", "title": "", "children": [
                {"role": "AXButton", "title": "Relaunch", "actions": ["AXPress"], "children": []},
                {"role": "AXButton", "title": "Update", "actions": ["AXPress"], "children": []},
            ]}],
        }],
        "sheets": [],
    }
    try:
        for slug, bid in (("chrome", "com.google.Chrome"), ("brave", "com.brave.Browser")):
            assert cu_policy.check_browser_verb(bid, "press", {}) != ""
            key = protocol.new_launch_key()
            bp = str(apps[slug])
            rc, replies = _run_compiled_session(
                compiled_helper, sock_dir / f"r6_{slug}.sock", key,
                [
                    protocol.sign_request(key, verb="begin", bundle_id=bid, bundle_path=bp, params={"reason": "in_app_update"}),
                    protocol.sign_request(key, verb="press", bundle_id=bid, bundle_path=bp,
                                          params={"root": "windows", "path": [0, 0, 0], "role": "AXButton", "title": "Relaunch"}),
                    protocol.sign_request(key, verb="press", bundle_id=bid, bundle_path=bp,
                                          params={"root": "windows", "path": [0, 0, 1], "role": "AXButton", "title": "Update"}),
                    protocol.sign_request(key, verb="end", bundle_id=bid, bundle_path=bp),
                ],
                env=_env(tmp_path / "Applications", tmp_path, f"r6_{slug}", BOSUN_TEST_SYNTHETIC_TREE_JSON=json.dumps(tree)),
            )
            assert rc == 0 and len(replies) == 4
            assert replies[1]["ok"] is False and replies[1]["error"] == "verb_not_allowed"
            assert replies[2]["ok"] is False and replies[2]["error"] == "verb_not_allowed"
    finally:
        _cleanup_sock_dir(sock_dir)


def test_n2_firefox_press_refuses_disallowed_ancestors_and_allows_dialog_button(compiled_helper, tmp_path):
    assert cu_policy.check_browser_verb("org.mozilla.firefox", "press", {}) == ""
    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-n2-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    key = protocol.new_launch_key()
    ff = str(apps["firefox"])
    tree = {
        "windows": [{
            "role": "AXWindow", "subrole": "AXDialog", "title": "About Firefox", "path": [0],
            "children": [
                {"role": "AXWebArea", "title": "Page", "children": [
                    {"role": "AXButton", "title": "Restart to Update Firefox", "actions": ["AXPress"], "children": []},
                ]},
                {"role": "AXToolbar", "title": "Bookmarks", "children": [
                    {"role": "AXButton", "title": "Restart to Update Firefox", "actions": ["AXPress"], "children": []},
                ]},
                {"role": "AXGroup", "title": "", "children": [
                    {"role": "AXButton", "title": "Restart to Update Firefox", "actions": ["AXPress"], "children": []},
                ]},
            ],
        }],
        "sheets": [],
    }
    try:
        rc, replies = _run_compiled_session(
            compiled_helper, sock_dir / "n2.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="org.mozilla.firefox", bundle_path=ff, params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="press", bundle_id="org.mozilla.firefox", bundle_path=ff,
                                      params={"root": "windows", "path": [0, 0, 0], "role": "AXButton", "title": "Restart to Update Firefox"}),
                protocol.sign_request(key, verb="press", bundle_id="org.mozilla.firefox", bundle_path=ff,
                                      params={"root": "windows", "path": [0, 1, 0], "role": "AXButton", "title": "Restart to Update Firefox"}),
                protocol.sign_request(key, verb="press", bundle_id="org.mozilla.firefox", bundle_path=ff,
                                      params={"root": "windows", "path": [0, 2, 0], "role": "AXButton", "title": "Restart to Update Firefox"}),
                protocol.sign_request(key, verb="end", bundle_id="org.mozilla.firefox", bundle_path=ff),
            ],
            env=_env(tmp_path / "Applications", tmp_path, "n2", BOSUN_TEST_SYNTHETIC_TREE_JSON=json.dumps(tree)),
        )
        assert rc == 0 and len(replies) == 5
        assert replies[1]["ok"] is False and replies[1]["error"] == "target_refused"
        assert replies[2]["ok"] is False and replies[2]["error"] == "target_refused"
        assert replies[3]["ok"] is True
    finally:
        _cleanup_sock_dir(sock_dir)
    actions_src = (cu_bundle.HELPER_SOURCE_DIR / "AXActions.swift").read_text(encoding="utf-8")
    assert "kAXParentAttribute" in actions_src and "validateBrowserPressPolicy" in actions_src


def test_m1_residual_browser_menu_requires_exact_app_root_and_about_item(compiled_helper, tmp_path):
    # Python policy check
    assert cu_policy.is_allowed_browser_menu_path(["Chrome", "About Google Chrome"], "com.google.Chrome") is True
    assert cu_policy.is_allowed_browser_menu_path(["Google Chrome", "About Google Chrome"], "com.google.Chrome") is True
    assert cu_policy.is_allowed_browser_menu_path(["Bookmarks", "About Google Chrome"], "com.google.Chrome") is False
    assert cu_policy.is_allowed_browser_menu_path(["About Google Chrome"], "com.google.Chrome") is False
    assert cu_policy.is_allowed_browser_menu_path(["Chrome", "Sub", "About Google Chrome"], "com.google.Chrome") is False
    assert cu_policy.is_allowed_browser_menu_path(["Brave", "About Google Chrome"], "com.google.Chrome") is False
    assert cu_policy.is_allowed_browser_menu_path(["Firefox", "About Firefox"], "org.mozilla.firefox") is True
    assert cu_policy.is_allowed_browser_menu_path(["History", "About Firefox"], "org.mozilla.firefox") is False

    # Swift parity for menu roots
    swift_src = (cu_bundle.HELPER_SOURCE_DIR / "BrowserPolicy.swift").read_text(encoding="utf-8")
    m = re.search(r"tier1BrowserMenuRoots\s*:\s*\[String:\s*Set<String>\]\s*=\s*\[(.*?)\n\]", swift_src, re.DOTALL)
    assert m is not None
    swift_roots = {
        entry.group(1).lower(): {s.lower() for s in re.findall(r'"([^"]+)"', entry.group(2))}
        for entry in re.finditer(r'"([^"]+)"\s*:\s*\[([^\]]+)\]', m.group(1))
    }
    py_roots = {k.lower(): {t.lower() for t in v} for k, v in cu_policy.TIER1_BROWSER_MENU_ROOTS.items()}
    assert swift_roots == py_roots

    # Live compiled helper rejects wrong root or wrong length
    apps = _make_fake_apps(tmp_path / "Applications")
    sock_dir = Path("/tmp") / f"bosun-swift-m1r-{os.getpid()}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    key = protocol.new_launch_key()
    chrome = str(apps["chrome"])
    try:
        rc, replies = _run_compiled_session(
            compiled_helper, sock_dir / "m1r.sock", key,
            [
                protocol.sign_request(key, verb="begin", bundle_id="com.google.Chrome", bundle_path=chrome, params={"reason": "in_app_update"}),
                protocol.sign_request(key, verb="menu", bundle_id="com.google.Chrome", bundle_path=chrome, params={"titles": ["Bookmarks", "About Google Chrome"]}),
                protocol.sign_request(key, verb="menu", bundle_id="com.google.Chrome", bundle_path=chrome, params={"titles": ["About Google Chrome"]}),
                protocol.sign_request(key, verb="menu", bundle_id="com.google.Chrome", bundle_path=chrome, params={"titles": ["Chrome", "Sub", "About Google Chrome"]}),
                protocol.sign_request(key, verb="end", bundle_id="com.google.Chrome", bundle_path=chrome),
            ],
            env=_env(tmp_path / "Applications", tmp_path, "m1r"),
        )
        assert rc == 0 and len(replies) == 5
        for idx in (1, 2, 3):
            assert replies[idx]["ok"] is False and replies[idx]["error"] == "verb_not_allowed", (idx, replies[idx])
    finally:
        _cleanup_sock_dir(sock_dir)
