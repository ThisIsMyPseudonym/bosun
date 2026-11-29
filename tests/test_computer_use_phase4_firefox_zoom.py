"""Phase 4 tests: Tier 1 Firefox and Zoom plan flows."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bosun import appguard, inapp, machine
from bosun.collectors.mac import read_app
from bosun.computer_use import store as cu_store
from bosun.computer_use.plans import FIREFOX_PLAN, ZOOM_PLAN, match_step, plan_for
from bosun.store import Store
from test_computer_use_phase4_plans import TEAM_A, TEAM_B, _FakeSession, _fx, _load, _make_app, _make_env


def _ff_item(bundle: Path) -> dict[str, Any]:
    return {
        "key": "mac-app:org.mozilla.firefox", "source": "mac-app", "package_id": "org.mozilla.firefox",
        "name": "Firefox", "installed": "133.0.0", "available": "134.0.0",
        "location": str(bundle), "self_updates": True, "kind": "browser",
    }


def _zoom_item(bundle: Path) -> dict[str, Any]:
    return {
        "key": "mac-app:us.zoom.xos", "source": "mac-app", "package_id": "us.zoom.xos",
        "name": "Zoom", "installed": "6.2.6", "available": "6.2.10",
        "location": str(bundle), "self_updates": True,
    }


def test_firefox_plan_selection_and_matching():
    assert plan_for("org.mozilla.firefox", kind="browser") == FIREFOX_PLAN
    step_about, step_restart = FIREFOX_PLAN.steps
    assert match_step(_load("firefox/133.0.0_before.json"), step_about).outcome == "matched"
    assert match_step(_load("firefox/133.0.0_ready.json"), step_restart).outcome == "matched"
    assert match_step(_load("firefox/133.0.0_up_to_date.json"), step_restart).outcome == "not_offered"


def test_firefox_happy_path_new_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    ff_bundle = _make_app(apps_dir / "Firefox.app", bundle_id="org.mozilla.firefox", version="133.0.0")
    exe = f"{ff_bundle}/Contents/MacOS/firefox"
    live1: dict[int, str] = {1000: exe}
    run1, kill1, _ = _make_env({"default": TEAM_A}, live1)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)

    def on_ff_ok(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Restart to Update Firefox":
            _make_app(ff_bundle, bundle_id="org.mozilla.firefox", version="134.0.0")
            live1.pop(1000, None)
            live1[2000] = exe

    out_ok = inapp.run_tier1(
        Store(tmp_path / "ff1.db"), tmp_path / "ffd1", _ff_item(ff_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("firefox/133.0.0_before.json"), _fx("firefox/133.0.0_ready.json")], on_action=on_ff_ok,
        ),
        run_cmd=run1, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_ok.ok is True and out_ok.status == "ok" and out_ok.plan == "firefox" and out_ok.version_after == "134.0.0"


def test_firefox_up_to_date_unexpected_and_password_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    ff_bundle = _make_app(apps_dir / "Firefox.app", bundle_id="org.mozilla.firefox", version="133.0.0")
    run1, kill1, _ = _make_env({"default": TEAM_A}, {1000: f"{ff_bundle}/Contents/MacOS/firefox"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)
    item = _ff_item(ff_bundle)

    st_utd = Store(tmp_path / "ff_utd.db")
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "ffd_utd", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("firefox/133.0.0_before.json"), _fx("firefox/133.0.0_up_to_date.json")]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_utd.status == "not_offered"
    assert cu_store.is_not_offered(st_utd, "org.mozilla.firefox", "133.0.0", "134.0.0") is True

    out_unexp = inapp.run_tier1(
        Store(tmp_path / "ff_unexp.db"), tmp_path / "ffd_unexp", item,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "org.mozilla.firefox", "menu_bar": [{"id": "e1", "role": "AXMenuBarItem", "title": "Firefox", "children": []}], "windows": []},
        ]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_about"

    pw_tree = {
        "ok": True, "bundle_id": "org.mozilla.firefox",
        "windows": [{
            "role": "AXWindow", "subrole": "AXDialog", "title": "About Mozilla Firefox", "path": [0],
            "children": [{"role": "AXSecureTextField", "title": "Administrator Password", "path": [0, 0]}],
        }],
    }
    out_pw = inapp.run_tier1(
        Store(tmp_path / "ff_pw.db"), tmp_path / "ffd_pw", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("firefox/133.0.0_before.json"), pw_tree]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()


def test_firefox_different_signer_rolls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    ff_bundle = _make_app(apps_dir / "Firefox.app", bundle_id="org.mozilla.firefox", version="133.0.0")
    exe = f"{ff_bundle}/Contents/MacOS/firefox"
    teams_bad, live_bad = {str(ff_bundle): TEAM_A, "default": TEAM_A}, {1010: exe}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)

    def on_ff_bad(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Restart to Update Firefox":
            _make_app(ff_bundle, bundle_id="org.mozilla.firefox", version="134.0.0")
            teams_bad[str(ff_bundle)] = TEAM_B
            live_bad.pop(1010, None)
            live_bad[3030] = exe

    out_bad = inapp.run_tier1(
        Store(tmp_path / "ff_bad.db"), tmp_path / "ffd_bad", _ff_item(ff_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("firefox/133.0.0_before.json"), _fx("firefox/133.0.0_ready.json")], on_action=on_ff_bad,
        ),
        run_cmd=run_bad, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "133.0.0"
    assert 3030 in killed_bad and 3030 not in live_bad
    assert read_app(ff_bundle) is not None and read_app(ff_bundle).version == "133.0.0"


def test_zoom_plan_selection_and_matching():
    assert plan_for("us.zoom.xos") == ZOOM_PLAN
    step_check, step_update = ZOOM_PLAN.steps
    m_before = match_step(_load("zoom/6.2.6_before.json"), step_check)
    assert m_before.outcome == "matched" and m_before.menu_titles == ("zoom.us", "Check for Updates…")
    assert match_step(_load("zoom/6.2.6_offered.json"), step_update).outcome == "matched"
    assert match_step(_load("zoom/6.2.6_password_prompt.json"), step_update).outcome == "password"
    assert match_step(_load("zoom/6.2.6_up_to_date.json"), step_update).outcome == "not_offered"


def test_zoom_happy_path_new_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    z_bundle = _make_app(apps_dir / "zoom.us.app", bundle_id="us.zoom.xos", version="6.2.6", name="Zoom")
    exe = f"{z_bundle}/Contents/MacOS/zoom.us"
    live1: dict[int, str] = {1000: exe}
    run1, kill1, _ = _make_env({"default": TEAM_A}, live1)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)

    def on_zoom_ok(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Update":
            _make_app(z_bundle, bundle_id="us.zoom.xos", version="6.2.10", name="Zoom")
            live1.pop(1000, None)
            live1[2000] = exe

    out_ok = inapp.run_tier1(
        Store(tmp_path / "z1.db"), tmp_path / "zd1", _zoom_item(z_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_offered.json"), {"ok": True, "bundle_id": "us.zoom.xos", "windows": []}],
            on_action=on_zoom_ok,
        ),
        run_cmd=run1, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_ok.ok is True and out_ok.status == "ok" and out_ok.plan == "zoom" and out_ok.version_after == "6.2.10"


def test_zoom_password_up_to_date_and_unexpected(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    z_bundle = _make_app(apps_dir / "zoom.us.app", bundle_id="us.zoom.xos", version="6.2.6", name="Zoom")
    run1, kill1, _ = _make_env({"default": TEAM_A}, {1000: f"{z_bundle}/Contents/MacOS/zoom.us"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)
    item, sess_pw = _zoom_item(z_bundle), []

    def open_pw(*a, **kw):
        s = _FakeSession([_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_offered.json"), _fx("zoom/6.2.6_password_prompt.json")])
        sess_pw.append(s)
        return s

    out_pw = inapp.run_tier1(Store(tmp_path / "z_pw.db"), tmp_path / "zd_pw", item, open_session_fn=open_pw, run_cmd=run1, pause=lambda _s: None)
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()
    assert all(v != "key" for v, _ in sess_pw[0].calls)

    st_utd = Store(tmp_path / "z_utd.db")
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "zd_utd", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_up_to_date.json")]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_utd.status == "not_offered"
    assert cu_store.is_not_offered(st_utd, "us.zoom.xos", "6.2.6", "6.2.10") is True

    out_unexp = inapp.run_tier1(
        Store(tmp_path / "z_unexp.db"), tmp_path / "zd_unexp", item,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "us.zoom.xos", "menu_bar": [{"id": "e1", "role": "AXMenuBarItem", "title": "zoom.us", "children": []}], "windows": []},
        ]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_check"


def test_zoom_different_signer_rolls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    z_bundle = _make_app(apps_dir / "zoom.us.app", bundle_id="us.zoom.xos", version="6.2.6", name="Zoom")
    exe = f"{z_bundle}/Contents/MacOS/zoom.us"
    teams_bad, live_bad = {str(z_bundle): TEAM_A, "default": TEAM_A}, {1020: exe}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)

    def on_zoom_bad(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Update":
            _make_app(z_bundle, bundle_id="us.zoom.xos", version="6.2.10", name="Zoom")
            teams_bad[str(z_bundle)] = TEAM_B
            live_bad.pop(1020, None)
            live_bad[3040] = exe

    out_bad = inapp.run_tier1(
        Store(tmp_path / "z_bad.db"), tmp_path / "zd_bad", _zoom_item(z_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_offered.json"), {"ok": True, "bundle_id": "us.zoom.xos", "windows": []}],
            on_action=on_zoom_bad,
        ),
        run_cmd=run_bad, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "6.2.6"
    assert 3040 in killed_bad and 3040 not in live_bad
    assert read_app(z_bundle) is not None and read_app(z_bundle).version == "6.2.6"
