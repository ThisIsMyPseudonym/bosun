"""Regression tests for Phase 4 MEDIUM and LOW security review findings (M1-M6, LOW)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from bosun import appguard, config, inapp, machine, proc, relaunch
from bosun.computer_use import (
    bundle as cu_bundle,
    catalog as cu_catalog,
    guard,
    policy as cu_policy,
    session as cu_session,
    store as cu_store,
)
from bosun.computer_use.plans import (
    SPOTIFY_PLAN,
    ZOOM_PLAN,
    Plan,
    Step,
    detect_not_offered,
    match_step,
    validate_catalog,
    validate_plan,
)
from bosun.computer_use.tree import AxTree
from bosun.store import Store
from test_computer_use_phase4_plans import (
    TEAM_A,
    _FakeSession,
    _chrome_item,
    _fx,
    _make_app,
    _make_clock,
    _make_env,
)


def test_m1_browser_verb_policy_python_mirror_and_swift_parity(tmp_path):
    for bid, good_root, good_item in (
        ("com.google.Chrome", "Chrome", "About Google Chrome"),
        ("com.brave.Browser", "Brave", "About Brave Browser"),
        ("org.mozilla.firefox", "Firefox", "About Firefox"),
    ):
        assert cu_policy.check_browser_verb(bid, "key", {"key": "Return"}) != ""
        assert cu_policy.check_browser_verb(bid, "quit", {}) != ""
        assert cu_policy.check_browser_verb(bid, "menu", {"titles": ["File", "New Tab"]}) != ""
        assert cu_policy.check_browser_verb(bid, "menu", {"titles": [good_root, good_item]}) == ""
    assert cu_policy.check_browser_verb("com.tinyspeck.slackmacgap", "key", {"key": "Return"}) == ""

    sess = cu_session.HelperSession(
        data_dir=tmp_path, app=tmp_path / "H.app", bundle_id="com.google.Chrome",
        bundle_path="/Applications/Google Chrome.app", reason="in_app_update",
        call_dir=tmp_path, sock_path=tmp_path / "s", run=proc.run, timeout=10.0,
        verify_peer=lambda _s: True, expected_pid=None,
    )
    with pytest.raises(cu_session.HelperError, match="not allowed"):
        sess.call("key", params={"key": "Return"})
    with pytest.raises(cu_session.HelperError, match="not allowed"):
        sess.call("quit")
    with pytest.raises(cu_session.HelperError, match="About"):
        sess.call("menu", params={"titles": ["File", "Close Window"]})

    swift_src = (cu_bundle.HELPER_SOURCE_DIR / "BrowserPolicy.swift").read_text(encoding="utf-8")
    m = re.search(r"tier1BrowserAboutMenus\s*:\s*\[String:\s*Set<String>\]\s*=\s*\[(.*?)\n\]", swift_src, re.DOTALL)
    assert m is not None
    swift_map = {
        entry.group(1).lower(): {s.lower() for s in re.findall(r'"([^"]+)"', entry.group(2))}
        for entry in re.finditer(r'"([^"]+)"\s*:\s*\[([^\]]+)\]', m.group(1))
    }
    py_map = {k.lower(): {t.lower() for t in v} for k, v in cu_policy.TIER1_BROWSER_ABOUT_MENUS.items()}
    assert swift_map == py_map


def test_m2_detect_not_offered_ignores_content_windows_and_step0_never_records_verdict(tmp_path, monkeypatch):
    content_tree = AxTree.from_dict({
        "bundle_id": "com.spotify.client",
        "windows": [{
            "id": "e1", "role": "AXWindow", "subrole": "AXStandardWindow", "title": "Spotify",
            "children": [{"id": "e2", "role": "AXStaticText", "value": "You're up to date"}],
        }],
    })
    assert detect_not_offered(content_tree) == ""

    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    bundle = _make_app(apps_dir / "Spotify.app", bundle_id="com.spotify.client", version="1.2.50")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {1000: f"{bundle}/Contents/MacOS/Spotify"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    st = Store(tmp_path / "m2.db")
    out = inapp.run_tier1(
        st, tmp_path / "d_m2",
        {
            "key": "mac-app:com.spotify.client", "source": "mac-app", "package_id": "com.spotify.client",
            "name": "Spotify", "installed": "1.2.50", "available": "1.2.52",
            "location": str(bundle), "self_updates": True,
        },
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("spotify/1.2.50_up_to_date.json")]),
        run_cmd=run_cmd, pause=lambda _s: None,
    )
    assert out.status == "stopped" and out.step == "open_about"
    assert cu_store.is_not_offered(st, "com.spotify.client", "1.2.50", "1.2.52") is False


def test_m3_spotify_has_no_axlink_and_m4_zoom_scoped_to_update_dialog():
    assert all(step.role != "AXLink" for step in SPOTIFY_PLAN.steps)
    rogue_link_tree = AxTree.from_dict({
        "bundle_id": "com.spotify.client",
        "windows": [{
            "id": "e1", "role": "AXWindow", "subrole": "AXDialog", "title": "About Spotify",
            "children": [{"id": "e2", "role": "AXLink", "title": "Click here to download", "enabled": True}],
        }],
    })
    assert match_step(rogue_link_tree, SPOTIFY_PLAN.steps[1]).outcome == "missing"

    step_update = ZOOM_PLAN.steps[1]
    assert step_update.window_titles
    non_update_window = AxTree.from_dict({
        "bundle_id": "us.zoom.xos",
        "windows": [{
            "id": "e1", "role": "AXWindow", "subrole": "AXStandardWindow", "title": "Zoom Workplace - Meeting Chat",
            "children": [{"id": "e2", "role": "AXButton", "title": "Update", "enabled": True}],
        }],
    })
    assert match_step(non_update_window, step_update).outcome == "missing"


def test_m6_mac_staged_filters_by_bundle_path_and_requires_bundle_stable_s(tmp_path, monkeypatch):
    chrome = relaunch.APPS["chrome"]
    other_copy_ps = (
        "/Users/alice/Downloads/Google Chrome.app/Contents/Frameworks/"
        "Google Chrome Framework.framework/Versions/131.0.6778.85/Helpers/Google Chrome Helper\n"
    )
    assert relaunch.mac_staged(chrome, "131.0.6778.90", other_copy_ps) is None

    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    bundle = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {1001: f"{bundle}/Contents/MacOS/Google Chrome"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    clock, pause = _make_clock(1.0)
    relaunch_at: list[float] = []
    polls = {"n": 0}

    def flaky_staged(_app_id: str, _bp: Path) -> str | None:
        polls["n"] += 1
        return "131.0.6778.90" if polls["n"] != 2 else None

    def on_relaunch(app_id: str, _bp: Path, *, verify_fn) -> tuple[bool, str]:
        relaunch_at.append(clock())
        _make_app(bundle, bundle_id="com.google.Chrome", version="131.0.6778.90")
        return True, "Google Chrome reopened."

    out = inapp.run_tier1(
        Store(tmp_path / "m6.db"), tmp_path / "d_m6", _chrome_item(bundle),
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_cmd, staged_fn=flaky_staged, relaunch_fn=on_relaunch,
        pause=pause, clock=clock, restart_wait_s=0.0,
    )
    assert out.ok is True and len(relaunch_at) == 1
    assert relaunch_at[0] >= 2.0 + config.BUNDLE_STABLE_S


def test_low_immutable_mappings_localized_flag_and_catalog_validator():
    for mapping in (cu_policy.CHROMIUM_APPS, cu_policy.SQUIRREL_APPS, relaunch.APPS):
        with pytest.raises(TypeError):
            mapping["evil"] = "x"  # type: ignore[index]

    assert cu_catalog.SPARKLE_PLAN.localized_titles is True
    assert cu_catalog.CHROMIUM_PLAN.localized_titles is False

    good_step = Step("open", "menu", "AXMenuItem", ("Check",), section="menu_bar", menu_roots=("App",))
    validate_plan(Plan("ok_plan", (good_step,)))
    with pytest.raises(ValueError, match="menu_roots"):
        validate_plan(Plan("no_roots", (Step("open", "menu", "AXMenuItem", ("Check",), section="menu_bar"),)))
    with pytest.raises(ValueError, match="titles"):
        validate_plan(Plan("no_titles", (Step("open", "press", "AXButton", ()),)))
    with pytest.raises(ValueError, match="section"):
        validate_plan(Plan("bad_sec", (Step("open", "press", "AXButton", ("OK",), section="bogus"),)))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="post_action"):
        validate_plan(Plan("bad_post", (good_step,), post_action="bogus"))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="action"):
        validate_plan(Plan("bad_act", (Step("open", "click", "AXButton", ("OK",)),)))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duplicate"):
        validate_catalog((Plan("dup", (good_step,)), Plan("dup", (good_step,))))


def test_low_autouse_guard_blocks_real_launch_relaunch_and_launchctl():
    with pytest.raises(AssertionError, match="_default_launch_bg"):
        inapp._default_launch_bg(Path("/Applications/Fake.app"))
    with pytest.raises(AssertionError, match="launchctl"):
        proc.run(["launchctl", "managername"])
    with pytest.raises(AssertionError, match="pkill"):
        proc.run(["pkill", "-TERM", "-x", "Google Chrome"])
    with pytest.raises(AssertionError, match="pgrep"):
        proc.run(["pgrep", "-x", "Google Chrome"])
    assert guard.verify_bundle
