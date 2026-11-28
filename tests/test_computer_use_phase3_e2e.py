"""Phase 3 end-to-end integration tests: Tier 1 Sparkle/Squirrel, rollback, verdicts, offers, permissions, and demo."""

from __future__ import annotations

import json
import plistlib
import shutil
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from conftest import SESSION_KEY, signed_in

from bosun import appguard, appupdaters, auth, demo, goback, inapp, machine, proc, trace
from bosun.automations import presets, store as astore
from bosun.collectors.mac import read_app
from bosun.computer_use import helper as cu_helper, store as cu_store
from bosun.config import load_settings
from bosun.models import Item, Source
from bosun.serialize import item_to_dict
from bosun.server import create_app
from bosun.store import Store

AX_DIR = Path(__file__).parent / "fixtures" / "ax"
TEAM_A = "ABCDE12345"
TEAM_B = "ZZZZZ99999"
TOKEN = "t" * 32
BASE = "http://127.0.0.1:8787"
H = {"x-bosun-token": TOKEN}
AGENT = auth.AgentAuth(SESSION_KEY)


def _fx(rel: str) -> dict[str, Any]:
    return {"ok": True, **json.loads((AX_DIR / rel).read_text(encoding="utf-8"))}


def _make_app(path: Path, *, bundle_id: str, version: str, feed: str = "") -> Path:
    contents = path / "Contents"
    contents.mkdir(parents=True, exist_ok=True)
    plist: dict[str, Any] = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "CFBundleName": path.stem,
    }
    if feed:
        plist["SUFeedURL"] = feed
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    return path


def _fake_codesign(teams: dict[str, str], *, running: list[Path] | None = None):
    import os

    uid = os.getuid() if hasattr(os, "getuid") else 501

    def _run(argv, timeout=60, **kw):
        cmd = argv[0]
        if cmd == goback.PS:
            paths = list(running) if running is not None else []
            if "pid=" in argv[-1]:
                lines = [f"{1000 + i} {uid} {p}/Contents/MacOS/{p.stem}" for i, p in enumerate(paths)]
            else:
                lines = [f"{p}/Contents/MacOS/{p.stem}" for p in paths]
            return proc.Result(tuple(argv), 0, "\n".join(lines) + ("\n" if lines else ""), "")
        if cmd == appguard.CP:
            shutil.copytree(argv[-2], argv[-1])
            return proc.Result(tuple(argv), 0, "", "")
        if cmd == appguard.CODESIGN and "-dv" in argv:
            team = teams.get(argv[-1]) or teams.get("default", TEAM_A)
            return proc.Result(tuple(argv), 0, "", f"TeamIdentifier={team}\nAuthority=Developer ID ({team})\n")
        if cmd == appguard.CODESIGN and "--verify" in argv:
            team = teams.get(argv[-1]) or teams.get("default", TEAM_A)
            req = next((a for a in argv if a.startswith("-R=")), "")
            ok = (f'"{team}"' in req) if req else True
            return proc.Result(tuple(argv), 0 if ok else 3, "", "" if ok else "mismatch")
        if cmd == appguard.SPCTL:
            return proc.Result(tuple(argv), 0, "", "")
        return proc.Result(tuple(argv), 0, "", "")

    return _run


class _ScriptedSession:
    def __init__(
        self,
        trees: list[dict[str, Any]],
        *,
        running: bool = True,
        refuse_quit: bool = False,
        decline: bool = False,
        on_action=None,
        reason: str = "in_app_update",
    ) -> None:
        self._trees = list(trees)
        self.running = running
        self.refuse_quit = refuse_quit
        self.decline = decline
        self.on_action = on_action
        self.reason = reason
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __enter__(self) -> _ScriptedSession:
        if self.decline:
            raise cu_helper.HelperDeclined("Cancelled by user")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
        p = dict(params or {})
        self.calls.append((verb, p))
        if verb == "state":
            return {"ok": True, "running": self.running, "pids": [4242] if self.running else []}
        if verb == "tree":
            return self._trees.pop(0) if len(self._trees) > 1 else self._trees[0]
        if verb in ("menu", "press"):
            if self.on_action:
                self.on_action(verb, p)
            return {"ok": True}
        if verb == "quit":
            if not self.refuse_quit:
                self.running = False
            return {"ok": True, "terminated": 0 if self.refuse_quit else 1}
        return {"ok": True}


def test_e2e_sparkle_and_squirrel_success_and_run_trace_view(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    sparkle_bundle = _make_app(
        apps_dir / "SparkleApp.app", bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/cast.xml",
    )
    slack_bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    st = Store(tmp_path / "bosun.db")
    trace.configure(st.path, "serve")
    try:
        # 1. Sparkle success
        def on_sparkle(verb, params):
            if verb == "press" and params.get("title") == "Install and Relaunch":
                _make_app(sparkle_bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/cast.xml")

        sparkle_item = {
            "key": "mac-app:com.example.sparkleapp", "source": "mac-app", "package_id": "com.example.sparkleapp",
            "name": "SparkleApp", "installed": "2.0.0", "available": "2.1.0", "location": str(sparkle_bundle),
            "self_updates": True, "updater_name": "the app's own update feed",
        }
        res1 = inapp.run_tier1(
            st, tmp_path, sparkle_item,
            open_session_fn=lambda *a, **kw: _ScriptedSession(
                [_fx("sparkle/2.0.0_before.json"), _fx("sparkle/2.0.0_offered.json"), _fx("sparkle/2.0.0_ready.json")],
                on_action=on_sparkle,
            ),
            run_cmd=_fake_codesign({"default": TEAM_A}, running=[sparkle_bundle]), pause=lambda _s: None, restart_wait_s=0.0,
        )
        assert res1.ok is True and res1.status == "ok" and res1.version_after == "2.1.0" and res1.restored is False

        # 2. Squirrel success (Slack: Check for Updates… -> poll -> Restart to Update)
        def on_slack(verb, params):
            if verb == "menu" and "Restart to Update" in (params.get("titles") or []):
                _make_app(slack_bundle, bundle_id="com.tinyspeck.slackmacgap", version="4.41.0")

        slack_item = {
            "key": "mac-app:com.tinyspeck.slackmacgap", "source": "mac-app", "package_id": "com.tinyspeck.slackmacgap",
            "name": "Slack", "installed": "4.40.0", "available": "4.41.0", "location": str(slack_bundle), "self_updates": True,
        }
        res2 = inapp.run_tier1(
            st, tmp_path, slack_item,
            open_session_fn=lambda *a, **kw: _ScriptedSession(
                [_fx("squirrel/4.40.0_before.json"), _fx("squirrel/4.40.0_before.json"), _fx("squirrel/4.40.0_ready.json")],
                on_action=on_slack,
            ),
            run_cmd=_fake_codesign({"default": TEAM_A}, running=[slack_bundle]), pause=lambda _s: None, restart_wait_s=0.0,
        )
        assert res2.ok is True and res2.status == "ok" and res2.version_after == "4.41.0"

        # /api/runs/{trace_id} exposes in_app_run details for the Runs page
        app = create_app(load_settings(), st, TOKEN)
        user = TestClient(app, base_url=BASE, cookies=signed_in())
        tr = user.get(f"/api/runs/{res2.trace_id}")
        assert tr.status_code == 200
        run_info = tr.json()["in_app_run"]
        assert run_info["plan"] == "squirrel" and run_info["status"] == "ok" and run_info["restored"] == 0
    finally:
        trace.configure(None)


def test_e2e_rollback_on_signer_mismatch_crash_on_start_and_wont_quit_guidance(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(
        apps_dir / "SparkleApp.app", bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/cast.xml",
    )
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    item = {
        "key": "mac-app:com.example.sparkleapp", "source": "mac-app", "package_id": "com.example.sparkleapp",
        "name": "SparkleApp", "installed": "2.0.0", "available": "2.1.0", "location": str(bundle),
        "self_updates": True, "updater_name": "the app's own update feed",
    }

    # 1. Signer mismatch rollback -> quits by bundle path, restores Team A copy, records in goback
    teams = {str(bundle): TEAM_A, "default": TEAM_A}
    live1 = [bundle]
    killed1: list[int] = []
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", lambda pid, _sig: (killed1.append(pid), live1.clear()))

    def swap_bad_signer(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/cast.xml")
            teams[str(bundle)] = TEAM_B

    sessions: list[_ScriptedSession] = []

    def open_bad(*a, **kw):
        s = _ScriptedSession(
            [_fx("sparkle/2.0.0_before.json"), _fx("sparkle/2.0.0_offered.json"), _fx("sparkle/2.0.0_ready.json")],
            on_action=swap_bad_signer,
        )
        sessions.append(s)
        return s

    out_sig = inapp.run_tier1(
        st, tmp_path, item, open_session_fn=open_bad, run_cmd=_fake_codesign(teams, running=live1),
        pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_sig.status == "restored" and out_sig.restored is True and out_sig.version_after == "2.0.0"
    assert len(killed1) >= 1
    assert read_app(bundle).version == "2.0.0"
    assert goback.put_back(st).get(str(bundle)) == "2.0.0"

    # 2. Crash on start rollback -> updated app exits and won't stay running -> restored
    teams[str(bundle)] = TEAM_A
    live2 = [bundle]

    def swap_crashing(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/cast.xml")
            live2.clear()
            sessions[-1].running = False

    def open_crash(*a, **kw):
        s = _ScriptedSession(
            [_fx("sparkle/2.0.0_before.json"), _fx("sparkle/2.0.0_offered.json"), _fx("sparkle/2.0.0_ready.json")],
            on_action=swap_crashing,
        )
        sessions.append(s)
        return s

    def _fake_clock():
        now_box = [100.0]

        def clock() -> float:
            return now_box[0]

        def pause(dt: float) -> None:
            now_box[0] += max(dt, 1.0)

        return clock, pause

    clk1, pause1 = _fake_clock()
    out_crash = inapp.run_tier1(
        st, tmp_path, item, open_session_fn=open_crash, run_cmd=_fake_codesign(teams, running=live2),
        launch_bg_fn=lambda _p: None,  # crashes immediately, running stays empty
        pause=pause1, clock=clk1, restart_wait_s=0.0,
    )
    assert out_crash.status == "restored" and out_crash.restored is True
    assert read_app(bundle).version == "2.0.0"

    # 3. Won't quit -> refuses to overwrite running bundle, gives Go back guidance
    live3 = [bundle]
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", lambda _pid, _sig: None)  # refuses to terminate

    def open_wont_quit(*a, **kw):
        return _ScriptedSession(
            [_fx("sparkle/2.0.0_before.json"), _fx("sparkle/2.0.0_offered.json"), _fx("sparkle/2.0.0_ready.json")],
            refuse_quit=True,
            on_action=swap_bad_signer,
        )

    clk2, pause2 = _fake_clock()
    out_wq = inapp.run_tier1(
        st, tmp_path, item, open_session_fn=open_wont_quit, run_cmd=_fake_codesign(teams, running=live3),
        pause=pause2, clock=clk2, restart_wait_s=0.0,
    )
    assert out_wq.status == "failed" and out_wq.restored is False
    assert "go back" in out_wq.reason.lower()
    assert read_app(bundle).version == "2.1.0"


def test_e2e_unexpected_tree_not_offered_modal_password_offer_cancel_and_demo(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    slack_bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    now = time.time() - 20.0
    slack = Item(Source.MAC_APP, "com.tinyspeck.slackmacgap", "Slack", "4.40.0", "4.41.0",
                 location=str(slack_bundle), self_updates=True)
    st.save_snapshot([item_to_dict(slack)], [])

    # Unexpected tree on step 1 -> fails cleanly without modifying app and names the step
    unexpected = {"ok": True, "bundle_id": "com.tinyspeck.slackmacgap", "menu_bar": [
        {"id": "e1", "role": "AXMenuBarItem", "title": "Slack", "enabled": True, "children": []}
    ], "windows": []}
    out_unexp = inapp.run_tier1(
        st, tmp_path, item_to_dict(slack),
        open_session_fn=lambda *a, **kw: _ScriptedSession([unexpected]),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[slack_bundle]), pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.restored is False and out_unexp.step == "open_check"
    assert read_app(slack_bundle).version == "4.40.0"

    # not_offered verdict feeds Asker and hides from in_app_reader for 4.41.0
    out_no = inapp.run_tier1(
        st, tmp_path, item_to_dict(slack),
        open_session_fn=lambda *a, **kw: _ScriptedSession([_fx("squirrel/4.40.0_before.json"), _fx("squirrel/4.40.0_up_to_date.json")]),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[slack_bundle]), pause=lambda _s: None,
    )
    assert out_no.status == "not_offered"
    assert appupdaters.Asker(store=st).ask("com.tinyspeck.slackmacgap", str(slack_bundle), "4.40.0").state == appupdaters.NOT_OFFERED
    assert cu_store.in_app_reader(st, now=now + 30.0) == ()

    # Newer catalog version 4.42.0 is NOT hidden by 4.41.0's not_offered verdict -> creates offer!
    slack2 = Item(Source.MAC_APP, "com.tinyspeck.slackmacgap", "Slack", "4.40.0", "4.42.0",
                  location=str(slack_bundle), self_updates=True)
    st.save_snapshot([item_to_dict(slack2)], [])
    app = create_app(load_settings(), st, TOKEN)
    user = TestClient(app, base_url=BASE, cookies=signed_in())
    presets.seed(st, now=now)
    preset_row = astore.get_by_preset(st, "offer_in_app_updates")
    assert preset_row is not None
    assert user.post(f"/api/automations/{preset_row['id']}/enabled", json={"enabled": True}, headers=H).status_code == 200
    assert app.state.automator.tick(now=now + 40.0).offered == 1
    fid = astore.list_firings(st, automation_id=preset_row["id"], status="offered")[0]["id"]

    # Approving offer STILL goes through helper's native dialog; declining it ends as cancelled!
    monkeypatch.setattr(cu_helper, "open_session", lambda *a, **kw: _ScriptedSession([], decline=True))
    monkeypatch.setattr(proc, "run", _fake_codesign({"default": TEAM_A}))
    r_app = user.post(f"/api/automations/firings/{fid}/decide", json={"approve": True}, headers=H)
    assert r_app.status_code == 200 and r_app.json()["approval_id"]
    run_id = r_app.json()["result"]["run_id"]
    # Wait briefly for background thread to record cancelled status
    for _ in range(50):
        row = cu_store.get_run(st, run_id)
        if row and row["status"] != "running":
            break
        time.sleep(0.02)
    row = cu_store.get_run(st, run_id)
    assert row is not None and row["status"] == "cancelled"

    # Demo mode refuses /api/in-app/update
    s_demo = load_settings()
    s_demo = type(s_demo)(**{**s_demo.__dict__, "demo": True, "self_update": False, "data_dir": tmp_path})
    dst = Store(tmp_path / "demo.db")
    demo.seed(dst)
    dc = TestClient(create_app(s_demo, dst, TOKEN), base_url=f"http://127.0.0.1:{s_demo.port}", cookies=signed_in(s_demo.port))
    assert dc.post("/api/in-app/update", json={"key": slack2.key}, headers=H).status_code == 403


def test_e2e_non_mac_skip_direct_menu_fallback_and_already_ready_step_skip(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    slack_bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    item = {
        "key": "mac-app:com.tinyspeck.slackmacgap", "source": "mac-app", "package_id": "com.tinyspeck.slackmacgap",
        "name": "Slack", "installed": "4.40.0", "available": "4.41.0", "location": str(slack_bundle), "self_updates": True,
    }

    # Off macOS -> clean failure without calling helper
    monkeypatch.setattr(machine, "IS_MAC", False)
    out_off = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("helper called off macOS")),
    )
    assert out_off.ok is False and "macOS" in out_off.reason

    # On macOS, when "Restart to Update" is ALREADY in menu_bar, optional open_check is skipped straight to restart
    monkeypatch.setattr(machine, "IS_MAC", True)
    clicked_menus: list[list[str]] = []

    def on_ready_click(verb, params):
        if verb == "menu":
            clicked_menus.append(list(params.get("titles") or []))
            _make_app(slack_bundle, bundle_id="com.tinyspeck.slackmacgap", version="4.41.0")

    out_skip = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _ScriptedSession([_fx("squirrel/4.40.0_ready.json")], on_action=on_ready_click),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[slack_bundle]), pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_skip.ok is True and clicked_menus == [["Slack", "Restart to Update"]]

    # Direct-menu fallback when real helper tree returns empty menu_bar
    _make_app(slack_bundle, bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    direct_clicks: list[list[str]] = []

    def on_direct(verb, params):
        if verb == "menu":
            titles = list(params.get("titles") or [])
            direct_clicks.append(titles)
            if "Restart to Update" in titles:
                _make_app(slack_bundle, bundle_id="com.tinyspeck.slackmacgap", version="4.41.0")

    empty_menu_tree = {"ok": True, "bundle_id": "com.tinyspeck.slackmacgap", "menu_bar": [], "windows": []}
    out_direct = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _ScriptedSession([empty_menu_tree], on_action=on_direct),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[slack_bundle]), pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_direct.ok is True
    assert direct_clicks == [["Slack", "Check for Updates…"], ["Slack", "Restart to Update"]]

