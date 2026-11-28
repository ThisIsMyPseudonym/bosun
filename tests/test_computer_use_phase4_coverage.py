"""Phase 4 coverage & integration tests: MENUS completeness, modals, direct menus, Chromium edge cases, and server."""

from __future__ import annotations

import threading
from typing import Any

from fastapi.testclient import TestClient

from conftest import signed_in

from bosun import appguard, appupdaters, inapp, machine, proc, relaunch
from bosun.computer_use import helper as cu_helper, policy as cu_policy, protocol as cu_proto, store as cu_store
from bosun.computer_use.plans import (
    CHROMIUM_PLAN,
    DOCKER_PLAN,
    FIREFOX_PLAN,
    SPARKLE_PLAN,
    SPOTIFY_PLAN,
    SQUIRREL_PLAN,
    ZOOM_PLAN,
    Plan,
    Step,
    match_step,
    plan_for,
)
from bosun.computer_use.tree import AxTree
from bosun.config import load_settings
from bosun.models import Item, Source
from bosun.serialize import item_to_dict
from bosun.server import create_app
from bosun.store import Store
from test_computer_use_phase4_plans import TEAM_A, _FakeSession, _fx, _make_app, _make_env

TOKEN = "t" * 32
BASE = "http://127.0.0.1:8787"
H = {"x-bosun-token": TOKEN}


def test_every_bundle_id_in_appupdaters_menus_resolves_to_a_bounded_tier1_plan():
    expected_families = {
        "com.google.Chrome": "chromium",
        "com.brave.Browser": "chromium",
        "org.mozilla.firefox": "firefox",
        "us.zoom.xos": "zoom",
        "com.docker.docker": "docker",
        "com.spotify.client": "spotify",
        "com.tinyspeck.slackmacgap": "squirrel",
        "com.hnc.Discord": "squirrel",
        "com.todesktop.230313mzl4w4u92": "squirrel",
        "com.anthropic.claudefordesktop": "squirrel",
        "com.microsoft.VSCode": "squirrel",
    }
    assert set(appupdaters.MENUS) == set(expected_families)
    for bundle_id in appupdaters.MENUS:
        plan = plan_for(bundle_id)
        assert isinstance(plan, Plan), f"missing Tier 1 plan for {bundle_id}"
        assert plan.family == expected_families[bundle_id]
        assert 1 <= len(plan.steps) <= 6
        assert 0 < plan.timeout_s <= 600.0
        assert cu_policy.app_slug(bundle_id) != ""
        for step in plan.steps:
            assert isinstance(step, Step)
            assert 0 < step.timeout_s <= plan.timeout_s

    all_plans = (SPARKLE_PLAN, SQUIRREL_PLAN, CHROMIUM_PLAN, FIREFOX_PLAN, ZOOM_PLAN, DOCKER_PLAN, SPOTIFY_PLAN)
    assert len({p.family for p in all_plans}) == 7


def test_modal_open_missing_element_and_browser_tier2_split_for_phase4_families():
    cases = [
        ("com.google.Chrome", "Chrome", "About Google Chrome", True, CHROMIUM_PLAN),
        ("com.brave.Browser", "Brave", "About Brave", True, CHROMIUM_PLAN),
        ("org.mozilla.firefox", "Firefox", "About Firefox", True, FIREFOX_PLAN),
        ("us.zoom.xos", "zoom.us", "Check for Updates…", False, ZOOM_PLAN),
        ("com.docker.docker", "Docker Desktop", "Check for Updates", False, DOCKER_PLAN),
        ("com.spotify.client", "Spotify", "About Spotify", False, SPOTIFY_PLAN),
    ]
    for bid, root_title, menu_title, is_browser, plan in cases:
        step0 = plan.steps[0]
        section_key = "menu_extras" if step0.section == "menu_extras" else "menu_bar"
        modal_tree = AxTree.from_dict({
            "bundle_id": bid,
            "app_version": "1.0.0",
            section_key: [{
                "id": "e1", "role": "AXMenuBarItem", "title": root_title, "enabled": True,
                "root": section_key, "path": [0],
                "children": [{
                    "id": "e2", "role": "AXMenuItem", "title": menu_title, "enabled": False,
                    "root": section_key, "path": [0, 0],
                }],
            }],
            "sheets": [{"id": "e3", "role": "AXSheet", "title": "Save changes?", "root": "sheets", "path": [0]}],
            "has_modal": True,
        })
        assert match_step(modal_tree, step0).outcome == "modal_blocked", bid

        missing_tree = AxTree.from_dict({"bundle_id": bid, "app_version": "1.0.0", "windows": []})
        assert match_step(missing_tree, step0).outcome == "missing", bid
        # Non-browsers are eligible for Tier 2 fallback; browsers stay excluded from Tier 2
        assert cu_policy.is_browser(bid) is is_browser, bid


def test_direct_menu_fallback_for_zoom_roots_and_docker_menu_extras(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    # 1. Zoom direct menu fallback tries app_name ("Zoom Workplace") then menu_roots ("zoom.us")
    z_bundle = _make_app(apps_dir / "zoom.us.app", bundle_id="us.zoom.xos", version="6.2.6", name="Zoom Workplace")
    exe_z = f"{z_bundle}/Contents/MacOS/zoom.us"
    live_z = {1000: exe_z}
    run_z, kill_z, _ = _make_env({"default": TEAM_A}, live_z)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_z)
    zoom_menus: list[dict[str, Any]] = []

    class _ZoomDirectMenu(_FakeSession):
        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            p = dict(params or {})
            if verb == "menu":
                zoom_menus.append(p)
                if p.get("titles") == ["zoom.us", "Check for Updates…"]:
                    return {"ok": True}
                return {"ok": False, "error": "menu_item_not_found"}
            return super().call(verb, params=params, **kw)

    out_z = inapp.run_tier1(
        Store(tmp_path / "zd.db"), tmp_path / "zdir",
        {
            "key": "mac-app:us.zoom.xos", "source": "mac-app", "package_id": "us.zoom.xos",
            "name": "Zoom Workplace", "installed": "6.2.6", "available": "6.2.10",
            "location": str(z_bundle), "self_updates": True,
        },
        open_session_fn=lambda *a, **kw: _ZoomDirectMenu([
            {"ok": True, "bundle_id": "us.zoom.xos", "windows": []},
            _fx("zoom/6.2.6_up_to_date.json"),
        ]),
        run_cmd=run_z, pause=lambda _s: None,
    )
    assert out_z.status == "not_offered"
    assert any(m.get("titles") == ["zoom.us", "Check for Updates…"] for m in zoom_menus)

    # 2. Docker direct menu fallback passes extras=True and activate=False
    d_bundle = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    exe_d = f"{d_bundle}/Contents/MacOS/Docker"
    live_d = {1001: exe_d}
    run_d, kill_d, _ = _make_env({"default": TEAM_A}, live_d)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_d)
    docker_menus: list[dict[str, Any]] = []

    class _DockerDirectExtras(_FakeSession):
        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            p = dict(params or {})
            if verb == "menu":
                docker_menus.append(p)
                if p.get("extras") is True and p.get("titles") == ["Docker Desktop", "Check for Updates"]:
                    return {"ok": True}
                return {"ok": False, "error": "menu_item_not_found"}
            return super().call(verb, params=params, **kw)

    out_d = inapp.run_tier1(
        Store(tmp_path / "dd.db"), tmp_path / "ddir",
        {
            "key": "mac-app:com.docker.docker", "source": "mac-app", "package_id": "com.docker.docker",
            "name": "Docker Desktop", "installed": "4.36.0", "available": "4.37.0",
            "location": str(d_bundle), "self_updates": True,
        },
        open_session_fn=lambda *a, **kw: _DockerDirectExtras([
            {"ok": True, "bundle_id": "com.docker.docker", "windows": []},
            _fx("docker/4.36.0_up_to_date.json"),
        ]),
        run_cmd=run_d, pause=lambda _s: None,
    )
    assert out_d.status == "not_offered"
    assert docker_menus and docker_menus[0]["extras"] is True and docker_menus[0]["activate"] is False


def test_chromium_relaunch_stuck_timeout_tree_error_and_default_helpers(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome_bundle = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe_c = f"{chrome_bundle}/Contents/MacOS/Google Chrome"
    live_c = {1000: exe_c}
    run_c, kill_c, _ = _make_env({"default": TEAM_A}, live_c)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_c)
    item_c = {
        "key": "mac-app:com.google.Chrome", "source": "mac-app", "package_id": "com.google.Chrome",
        "name": "Google Chrome", "installed": "131.0.6778.85", "available": "131.0.6778.90",
        "location": str(chrome_bundle), "self_updates": True, "kind": "browser",
    }

    # 1. Relaunch refused because a dialog/form held Chrome open -> stopped cleanly
    out_stuck = inapp.run_tier1(
        Store(tmp_path / "cs1.db"), tmp_path / "cd1", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_c,
        staged_fn=lambda *a: "131.0.6778.90",
        relaunch_fn=lambda *a: (False, "Google Chrome didn't close; close it yourself."),
        pause=lambda _s: None,
    )
    assert out_stuck.status == "stopped" and "didn't close" in out_stuck.reason

    # 2. wait_staged timeout -> failed cleanly
    t_box = [0.0]

    def clk() -> float:
        return t_box[0]

    def fast_pause(dt: float) -> None:
        t_box[0] += max(dt, 400.0)

    out_to = inapp.run_tier1(
        Store(tmp_path / "cs2.db"), tmp_path / "cd2", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_c, staged_fn=lambda *a: None, relaunch_fn=lambda *a: (True, ""),
        pause=fast_pause, clock=clk,
    )
    assert out_to.status == "failed" and out_to.step == "wait_staged" and "timed out" in out_to.reason.lower()

    # 3. wait_staged tree error -> failed cleanly
    out_err = inapp.run_tier1(
        Store(tmp_path / "cs3.db"), tmp_path / "cd3", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([
            _fx("chromium/131.0.6778.85_before.json"),
            {"ok": False, "error": "app_not_running", "message": "Chrome closed"},
        ]),
        run_cmd=run_c, staged_fn=lambda *a: None, relaunch_fn=lambda *a: (True, ""), pause=lambda _s: None,
    )
    assert out_err.status == "failed" and out_err.step == "wait_staged"

    # 4. _default_staged and _default_relaunch delegate with bundle_path override
    seen_staged: list[str] = []
    monkeypatch.setattr(relaunch, "staged", lambda app: seen_staged.append(app.mac_bundle) or "131.0.6778.90")
    assert inapp._default_staged("chrome", chrome_bundle) == "131.0.6778.90"
    assert inapp._default_staged("unknown", chrome_bundle) is None
    assert seen_staged == [str(chrome_bundle)]

    seen_launch_bundles: list[str] = []
    monkeypatch.setattr(relaunch, "_running", lambda _app: False)
    monkeypatch.setattr(relaunch, "_launch", lambda app: seen_launch_bundles.append(app.mac_bundle))
    ok_rel, msg_rel = inapp._default_relaunch("chrome", chrome_bundle)
    assert ok_rel is True and "tabs" in msg_rel and seen_launch_bundles == [str(chrome_bundle)]


def test_update_in_app_http_accepts_all_phase4_apps_and_helper_allows_tier1_browsers(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    bundles = {
        "chrome": (_make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0"), "com.google.Chrome", "Google Chrome", "browser", "chromium"),
        "brave": (_make_app(apps_dir / "Brave Browser.app", bundle_id="com.brave.Browser", version="132.0"), "com.brave.Browser", "Brave Browser", "browser", "chromium"),
        "firefox": (_make_app(apps_dir / "Firefox.app", bundle_id="org.mozilla.firefox", version="133.0"), "org.mozilla.firefox", "Firefox", "browser", "firefox"),
        "zoom": (_make_app(apps_dir / "zoom.us.app", bundle_id="us.zoom.xos", version="6.2.6"), "us.zoom.xos", "Zoom", "app", "zoom"),
        "docker": (_make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0"), "com.docker.docker", "Docker Desktop", "app", "docker"),
        "spotify": (_make_app(apps_dir / "Spotify.app", bundle_id="com.spotify.client", version="1.2.50"), "com.spotify.client", "Spotify", "app", "spotify"),
    }
    st = Store(tmp_path / "bosun.db")
    items = [
        Item(Source.MAC_APP, bid, name, "1.0", "2.0", location=str(path), self_updates=True, kind=kind)
        for path, bid, name, kind, _ in bundles.values()
    ]
    st.save_snapshot([item_to_dict(i) for i in items], [])

    app = create_app(load_settings(), st, TOKEN)
    user = TestClient(app, base_url=BASE, cookies=signed_in())
    done = threading.Event()

    def fake_run(store, data_dir, item, *, actor="user", trace_id=None, run_id=None, lock_held=False, **kw):
        if run_id is not None:
            cu_store.finish_run(store, run_id, status="stopped", step="open_about", reason="stub")
        inapp.release_lock()
        done.set()
        return inapp.RunOutcome(False, "stopped", run_id or 1, trace_id or "t" * 32, "stub", "open_about", "1.0", "1.0", False, "stub")

    monkeypatch.setattr(inapp, "run_tier1", fake_run)

    for _slug, (_path, bid, _name, _kind, want_plan) in bundles.items():
        done.clear()
        r = user.post("/api/in-app/update", json={"key": f"mac-app:{bid}"}, headers=H)
        assert r.status_code == 202, (bid, r.text)
        assert r.json()["plan"] == want_plan
        assert done.wait(timeout=3.0)

    # Python helper client allows Tier 1 browsers for Tier 1 reasons and refuses record_tree / ai_in_app_update
    for bid in ("com.google.Chrome", "com.brave.Browser", "org.mozilla.firefox"):
        for r_ok in cu_proto.TIER1_REASONS:
            assert cu_policy.browser_allowed_for_reason(bid, r_ok) is True
        for r_bad in ("record_tree", "ai_in_app_update"):
            assert cu_policy.browser_allowed_for_reason(bid, r_bad) is False
    # Verify _validate_target accepts Chrome for in_app_update
    app_bundle = tmp_path / "Bosun Helper.app"
    (app_bundle / "Contents" / "MacOS").mkdir(parents=True)
    (app_bundle / "Contents" / "MacOS" / "bosun-helper").write_bytes(b"fake")
    clean_id, clean_path = cu_helper._validate_target("begin", "com.google.Chrome", bundles["chrome"][0], reason="in_app_update")
    assert clean_id == "com.google.Chrome" and clean_path == str(bundles["chrome"][0].resolve())
    assert proc.Result(("ok",), 0, "", "").ok
