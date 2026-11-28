"""Phase 4 tests: Tier 1 plans and runner flows for Chromium, Firefox, Zoom, Docker Desktop, and Spotify."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
from pathlib import Path
from typing import Any

from bosun import appguard, goback, inapp, machine, proc
from bosun.collectors.mac import read_app
from bosun.computer_use import store as cu_store
from bosun.computer_use.plans import CHROMIUM_PLAN, FIREFOX_PLAN, ZOOM_PLAN, match_step, plan_for
from bosun.computer_use.tree import AxTree
from bosun.store import Store

AX_DIR = Path(__file__).parent / "fixtures" / "ax"
TEAM_A = "ABCDE12345"
TEAM_B = "ZZZZZ99999"


def _fx(rel: str) -> dict[str, Any]:
    return {"ok": True, **json.loads((AX_DIR / rel).read_text(encoding="utf-8"))}


def _load(rel: str) -> AxTree:
    return AxTree.from_dict(json.loads((AX_DIR / rel).read_text(encoding="utf-8")))


def _make_app(path: Path, *, bundle_id: str, version: str, name: str | None = None) -> Path:
    contents = path / "Contents"
    contents.mkdir(parents=True, exist_ok=True)
    plist = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "CFBundleName": name or path.stem,
    }
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    return path


def _make_env(teams: dict[str, str], live_pids: dict[int, str], *, refuse_term: bool = False):
    uid = os.getuid() if hasattr(os, "getuid") else 501
    killed: list[int] = []

    def run_cmd(argv, timeout=60, **kw):
        cmd = argv[0]
        if cmd == goback.PS:
            fmt = argv[-1]
            if "pid=" in fmt:
                lines = [f"{pid} {uid} {path}" for pid, path in live_pids.items()]
            else:
                lines = list(live_pids.values())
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

    def fake_kill(pid: int, sig: int) -> None:
        killed.append(pid)
        if not refuse_term:
            live_pids.pop(pid, None)

    return run_cmd, fake_kill, killed


class _FakeSession:
    def __init__(self, trees: list[dict[str, Any]], *, on_action=None, reason: str = "in_app_update") -> None:
        self._trees = list(trees)
        self.on_action = on_action
        self.reason = reason
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.entered = False
        self.exited = False

    def __enter__(self) -> _FakeSession:
        self.entered = True
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.exited = True

    def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
        p = dict(params or {})
        self.calls.append((verb, p))
        if verb == "tree":
            return self._trees.pop(0) if len(self._trees) > 1 else self._trees[0]
        if verb in ("menu", "press"):
            if self.on_action:
                self.on_action(verb, p)
            return {"ok": True}
        if verb == "quit":
            return {"ok": True, "terminated": 1}
        return {"ok": True}


def test_chromium_plan_selection_and_matching():
    assert plan_for("com.google.Chrome", kind="browser") == CHROMIUM_PLAN
    assert plan_for("com.brave.Browser", kind="browser") == CHROMIUM_PLAN
    assert plan_for("com.vivaldi.Vivaldi", kind="browser") is None
    assert plan_for("com.apple.Safari", kind="browser") is None
    assert CHROMIUM_PLAN.post_action == "chromium_relaunch"

    m_before = match_step(_load("chromium/131.0.6778.85_before.json"), CHROMIUM_PLAN.steps[0])
    assert m_before.outcome == "matched"
    assert m_before.menu_titles == ("Chrome", "About Google Chrome")

    m_utd = match_step(_load("chromium/131.0.6778.85_up_to_date.json"), CHROMIUM_PLAN.steps[0])
    assert m_utd.outcome == "not_offered"


def test_chromium_chrome_and_brave_happy_path_relaunch_new_pid_and_edge_cases(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    # 1. Chrome happy path: About Google Chrome -> poll staged() -> relaunch() with new PID -> ok
    chrome_bundle = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe_c = f"{chrome_bundle}/Contents/MacOS/Google Chrome"
    live_c: dict[int, str] = {1001: exe_c}
    run_c, kill_c, _ = _make_env({"default": TEAM_A}, live_c)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_c)
    st1 = Store(tmp_path / "c1.db")
    item_c = {
        "key": "mac-app:com.google.Chrome", "source": "mac-app", "package_id": "com.google.Chrome",
        "name": "Google Chrome", "installed": "131.0.6778.85", "available": "131.0.6778.90",
        "location": str(chrome_bundle), "self_updates": True, "kind": "browser",
    }

    polls = {"n": 0}
    relaunched: list[str] = []

    def staged_c(app_id: str, bundle_path: Path) -> str | None:
        assert app_id == "chrome" and bundle_path == chrome_bundle
        polls["n"] += 1
        return "131.0.6778.90" if polls["n"] >= 2 else None

    def relaunch_c(app_id: str, bundle_path: Path) -> tuple[bool, str]:
        relaunched.append(app_id)
        _make_app(chrome_bundle, bundle_id="com.google.Chrome", version="131.0.6778.90")
        live_c.pop(1001, None)
        live_c[2002] = exe_c
        return True, "Google Chrome restarted with your tabs."

    sessions: list[_FakeSession] = []

    def open_c(data_dir, *, bundle_id, bundle_path, reason="in_app_update", **kw):
        s = _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")], reason=reason)
        sessions.append(s)
        return s

    out = inapp.run_tier1(
        st1, tmp_path / "d1", item_c,
        open_session_fn=open_c, run_cmd=run_c, staged_fn=staged_c, relaunch_fn=relaunch_c,
        pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out.ok is True and out.status == "ok" and out.version_after == "131.0.6778.90"
    assert out.plan == "chromium" and relaunched == ["chrome"]
    assert sessions[0].calls[1] == ("menu", {"titles": ["Chrome", "About Google Chrome"]})
    assert all(v != "press" for v, _ in sessions[0].calls)  # uses relaunch.relaunch(), never AX press on Relaunch

    # 2. Brave happy path
    brave_bundle = _make_app(apps_dir / "Brave Browser.app", bundle_id="com.brave.Browser", version="132.1.74.48")
    exe_b = f"{brave_bundle}/Contents/MacOS/Brave Browser"
    live_b: dict[int, str] = {1101: exe_b}
    run_b, kill_b, _ = _make_env({"default": TEAM_A}, live_b)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_b)
    brave_before = {
        "ok": True, "bundle_id": "com.brave.Browser", "app_version": "132.1.74.48",
        "menu_bar": [{
            "id": "e1", "role": "AXMenuBarItem", "title": "Brave", "enabled": True, "root": "menu_bar", "path": [0],
            "children": [{"id": "e2", "role": "AXMenuItem", "title": "About Brave", "enabled": True, "root": "menu_bar", "path": [0, 0]}],
        }],
        "windows": [],
    }
    brave_relaunched: list[str] = []

    def relaunch_b(app_id: str, bundle_path: Path) -> tuple[bool, str]:
        brave_relaunched.append(app_id)
        _make_app(brave_bundle, bundle_id="com.brave.Browser", version="132.1.74.50")
        live_b.pop(1101, None)
        live_b[2202] = exe_b
        return True, "Brave Browser restarted with your tabs."

    out_b = inapp.run_tier1(
        Store(tmp_path / "b1.db"), tmp_path / "db1",
        {
            "key": "mac-app:com.brave.Browser", "source": "mac-app", "package_id": "com.brave.Browser",
            "name": "Brave Browser", "installed": "132.1.74.48", "available": "132.1.74.50",
            "location": str(brave_bundle), "self_updates": True, "kind": "browser",
        },
        open_session_fn=lambda *a, **kw: _FakeSession([brave_before, {"ok": True, "bundle_id": "com.brave.Browser", "windows": []}]),
        run_cmd=run_b,
        staged_fn=lambda app_id, _bp: "132.1.74.50" if app_id == "brave" else None,
        relaunch_fn=relaunch_b,
        pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_b.ok is True and out_b.status == "ok" and out_b.version_after == "132.1.74.50"
    assert brave_relaunched == ["brave"]

    # 3. Up to date -> not_offered, records verdict, never relaunches
    _make_app(chrome_bundle, bundle_id="com.google.Chrome", version="131.0.6778.85")
    st_utd = Store(tmp_path / "c_utd.db")
    relaunched_utd: list[str] = []
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "d_utd", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_up_to_date.json")]),
        run_cmd=run_c,
        staged_fn=lambda *a: None,
        relaunch_fn=lambda app_id, _bp: relaunched_utd.append(app_id) or (True, ""),
        pause=lambda _s: None,
    )
    assert out_utd.status == "not_offered" and relaunched_utd == []
    assert cu_store.is_not_offered(st_utd, "com.google.Chrome", "131.0.6778.85", "131.0.6778.90") is True

    # 4. Unexpected tree -> fails cleanly at open_about
    out_unexp = inapp.run_tier1(
        Store(tmp_path / "c_unexp.db"), tmp_path / "d_unexp", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "com.google.Chrome", "menu_bar": [{"id": "e1", "role": "AXMenuBarItem", "title": "Chrome", "children": []}], "windows": []},
        ]),
        run_cmd=run_c, staged_fn=lambda *a: None, relaunch_fn=lambda *a: (True, ""), pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_about"

    # 5. Password prompt -> stops immediately, never types, never relaunches
    pw_tree = {"ok": True, "bundle_id": "com.google.Chrome", "windows": [], "security_agent_active": True}
    out_pw = inapp.run_tier1(
        Store(tmp_path / "c_pw.db"), tmp_path / "d_pw", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), pw_tree]),
        run_cmd=run_c, staged_fn=lambda *a: None, relaunch_fn=lambda *a: (True, ""), pause=lambda _s: None,
    )
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()

    # 6. Different signer after relaunch -> quits new PID and rolls back to kept copy
    _make_app(chrome_bundle, bundle_id="com.google.Chrome", version="131.0.6778.85")
    teams_bad = {str(chrome_bundle): TEAM_A, "default": TEAM_A}
    live_bad: dict[int, str] = {1005: exe_c}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)

    def relaunch_bad(app_id: str, bundle_path: Path) -> tuple[bool, str]:
        _make_app(chrome_bundle, bundle_id="com.google.Chrome", version="131.0.6778.90")
        teams_bad[str(chrome_bundle)] = TEAM_B
        live_bad.pop(1005, None)
        live_bad[3003] = exe_c
        return True, "Google Chrome restarted with your tabs."

    out_bad = inapp.run_tier1(
        Store(tmp_path / "c_bad.db"), tmp_path / "d_bad", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_bad, staged_fn=lambda *a: "131.0.6778.90", relaunch_fn=relaunch_bad,
        pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "131.0.6778.85"
    assert 3003 in killed_bad and 3003 not in live_bad
    assert read_app(chrome_bundle) is not None and read_app(chrome_bundle).version == "131.0.6778.85"


def test_firefox_plan_matching_happy_path_new_pid_rollback_password_and_up_to_date(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    assert plan_for("org.mozilla.firefox", kind="browser") == FIREFOX_PLAN
    step_about, step_restart = FIREFOX_PLAN.steps
    assert match_step(_load("firefox/133.0.0_before.json"), step_about).outcome == "matched"
    assert match_step(_load("firefox/133.0.0_ready.json"), step_restart).outcome == "matched"
    assert match_step(_load("firefox/133.0.0_up_to_date.json"), step_restart).outcome == "not_offered"

    ff_bundle = _make_app(apps_dir / "Firefox.app", bundle_id="org.mozilla.firefox", version="133.0.0")
    exe = f"{ff_bundle}/Contents/MacOS/firefox"
    item = {
        "key": "mac-app:org.mozilla.firefox", "source": "mac-app", "package_id": "org.mozilla.firefox",
        "name": "Firefox", "installed": "133.0.0", "available": "134.0.0",
        "location": str(ff_bundle), "self_updates": True, "kind": "browser",
    }

    # 1. Happy path + relaunch with new PID (1000 -> 2000)
    live1: dict[int, str] = {1000: exe}
    run1, kill1, _ = _make_env({"default": TEAM_A}, live1)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)

    def on_ff_ok(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Restart to Update Firefox":
            _make_app(ff_bundle, bundle_id="org.mozilla.firefox", version="134.0.0")
            live1.pop(1000, None)
            live1[2000] = exe

    out_ok = inapp.run_tier1(
        Store(tmp_path / "ff1.db"), tmp_path / "ffd1", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("firefox/133.0.0_before.json"), _fx("firefox/133.0.0_ready.json")],
            on_action=on_ff_ok,
        ),
        run_cmd=run1, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_ok.ok is True and out_ok.status == "ok" and out_ok.plan == "firefox" and out_ok.version_after == "134.0.0"

    # 2. Up to date -> not_offered + verdict
    _make_app(ff_bundle, bundle_id="org.mozilla.firefox", version="133.0.0")
    st_utd = Store(tmp_path / "ff_utd.db")
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "ffd_utd", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("firefox/133.0.0_before.json"), _fx("firefox/133.0.0_up_to_date.json")]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_utd.status == "not_offered"
    assert cu_store.is_not_offered(st_utd, "org.mozilla.firefox", "133.0.0", "134.0.0") is True

    # 3. Unexpected tree -> fails cleanly at open_about
    out_unexp = inapp.run_tier1(
        Store(tmp_path / "ff_unexp.db"), tmp_path / "ffd_unexp", item,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "org.mozilla.firefox", "menu_bar": [{"id": "e1", "role": "AXMenuBarItem", "title": "Firefox", "children": []}], "windows": []},
        ]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_about"

    # 4. Password prompt -> stops immediately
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

    # 5. Different signer after restart -> quits new PID and rolls back
    teams_bad = {str(ff_bundle): TEAM_A, "default": TEAM_A}
    live_bad: dict[int, str] = {1010: exe}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)

    def on_ff_bad(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Restart to Update Firefox":
            _make_app(ff_bundle, bundle_id="org.mozilla.firefox", version="134.0.0")
            teams_bad[str(ff_bundle)] = TEAM_B
            live_bad.pop(1010, None)
            live_bad[3030] = exe

    out_bad = inapp.run_tier1(
        Store(tmp_path / "ff_bad.db"), tmp_path / "ffd_bad", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("firefox/133.0.0_before.json"), _fx("firefox/133.0.0_ready.json")],
            on_action=on_ff_bad,
        ),
        run_cmd=run_bad, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "133.0.0"
    assert 3030 in killed_bad and 3030 not in live_bad
    assert read_app(ff_bundle) is not None and read_app(ff_bundle).version == "133.0.0"


def test_zoom_plan_matching_happy_path_new_pid_password_prompt_rollback_and_up_to_date(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    assert plan_for("us.zoom.xos") == ZOOM_PLAN
    step_check, step_update = ZOOM_PLAN.steps
    m_before = match_step(_load("zoom/6.2.6_before.json"), step_check)
    assert m_before.outcome == "matched" and m_before.menu_titles == ("zoom.us", "Check for Updates…")
    assert match_step(_load("zoom/6.2.6_offered.json"), step_update).outcome == "matched"
    assert match_step(_load("zoom/6.2.6_password_prompt.json"), step_update).outcome == "password"
    assert match_step(_load("zoom/6.2.6_up_to_date.json"), step_update).outcome == "not_offered"

    z_bundle = _make_app(apps_dir / "zoom.us.app", bundle_id="us.zoom.xos", version="6.2.6", name="Zoom")
    exe = f"{z_bundle}/Contents/MacOS/zoom.us"
    item = {
        "key": "mac-app:us.zoom.xos", "source": "mac-app", "package_id": "us.zoom.xos",
        "name": "Zoom", "installed": "6.2.6", "available": "6.2.10",
        "location": str(z_bundle), "self_updates": True,
    }

    # 1. Happy path + self-restart with new PID (1000 -> 2000)
    live1: dict[int, str] = {1000: exe}
    run1, kill1, _ = _make_env({"default": TEAM_A}, live1)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)

    def on_zoom_ok(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Update":
            _make_app(z_bundle, bundle_id="us.zoom.xos", version="6.2.10", name="Zoom")
            live1.pop(1000, None)
            live1[2000] = exe

    out_ok = inapp.run_tier1(
        Store(tmp_path / "z1.db"), tmp_path / "zd1", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_offered.json"), {"ok": True, "bundle_id": "us.zoom.xos", "windows": []}],
            on_action=on_zoom_ok,
        ),
        run_cmd=run1, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_ok.ok is True and out_ok.status == "ok" and out_ok.plan == "zoom" and out_ok.version_after == "6.2.10"

    # 2. Password prompt right after pressing Update -> stops immediately, never types
    _make_app(z_bundle, bundle_id="us.zoom.xos", version="6.2.6", name="Zoom")
    sess_pw: list[_FakeSession] = []

    def open_pw(*a, **kw):
        s = _FakeSession([_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_offered.json"), _fx("zoom/6.2.6_password_prompt.json")])
        sess_pw.append(s)
        return s

    out_pw = inapp.run_tier1(
        Store(tmp_path / "z_pw.db"), tmp_path / "zd_pw", item,
        open_session_fn=open_pw, run_cmd=run1, pause=lambda _s: None,
    )
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()
    assert all(v != "key" for v, _ in sess_pw[0].calls)

    # 3. Up to date -> not_offered + verdict
    st_utd = Store(tmp_path / "z_utd.db")
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "zd_utd", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_up_to_date.json")]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_utd.status == "not_offered"
    assert cu_store.is_not_offered(st_utd, "us.zoom.xos", "6.2.6", "6.2.10") is True

    # 4. Unexpected tree -> fails cleanly
    out_unexp = inapp.run_tier1(
        Store(tmp_path / "z_unexp.db"), tmp_path / "zd_unexp", item,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "us.zoom.xos", "menu_bar": [{"id": "e1", "role": "AXMenuBarItem", "title": "zoom.us", "children": []}], "windows": []},
        ]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_check"

    # 5. Different signer -> quits new PID and rolls back
    teams_bad = {str(z_bundle): TEAM_A, "default": TEAM_A}
    live_bad: dict[int, str] = {1020: exe}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)

    def on_zoom_bad(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Update":
            _make_app(z_bundle, bundle_id="us.zoom.xos", version="6.2.10", name="Zoom")
            teams_bad[str(z_bundle)] = TEAM_B
            live_bad.pop(1020, None)
            live_bad[3040] = exe

    out_bad = inapp.run_tier1(
        Store(tmp_path / "z_bad.db"), tmp_path / "zd_bad", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("zoom/6.2.6_before.json"), _fx("zoom/6.2.6_offered.json"), {"ok": True, "bundle_id": "us.zoom.xos", "windows": []}],
            on_action=on_zoom_bad,
        ),
        run_cmd=run_bad, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "6.2.6"
    assert 3040 in killed_bad and 3040 not in live_bad
    assert read_app(z_bundle) is not None and read_app(z_bundle).version == "6.2.6"
