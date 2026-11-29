"""Phase 4 tests: shared helpers and Tier 1 Chromium (Chrome/Brave) plan flows."""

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
from bosun.computer_use.plans import CHROMIUM_PLAN, match_step, plan_for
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


def _make_clock(step_s: float = 1.0):
    t = [0.0]

    def clock() -> float:
        return t[0]

    def pause(dt: float) -> None:
        t[0] += max(dt, step_s)

    return clock, pause


def _make_env(teams: dict[str, str], live_pids: dict[int, str], *, refuse_term: bool = False):
    uid = os.getuid() if hasattr(os, "getuid") else 501
    killed: list[int] = []

    def run_cmd(argv, timeout=60, **kw):
        cmd = argv[0]
        if cmd == goback.PS:
            lines = [f"{pid} {uid} {path}" for pid, path in live_pids.items()] if "pid=" in argv[-1] else list(live_pids.values())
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


def _chrome_item(bundle: Path) -> dict[str, Any]:
    return {
        "key": "mac-app:com.google.Chrome", "source": "mac-app", "package_id": "com.google.Chrome",
        "name": "Google Chrome", "installed": "131.0.6778.85", "available": "131.0.6778.90",
        "location": str(bundle), "self_updates": True, "kind": "browser",
    }


def test_chromium_plan_selection_and_matching():
    assert plan_for("com.google.Chrome", kind="browser") == CHROMIUM_PLAN
    assert plan_for("com.brave.Browser", kind="browser") == CHROMIUM_PLAN
    assert plan_for("com.vivaldi.Vivaldi", kind="browser") is None
    assert plan_for("com.apple.Safari", kind="browser") is None
    assert CHROMIUM_PLAN.post_action == "chromium_relaunch"
    m_before = match_step(_load("chromium/131.0.6778.85_before.json"), CHROMIUM_PLAN.steps[0])
    assert m_before.outcome == "matched"
    assert m_before.menu_titles == ("Chrome", "About Google Chrome")


def test_chromium_chrome_happy_path_relaunch_new_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome_bundle = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe_c = f"{chrome_bundle}/Contents/MacOS/Google Chrome"
    live_c: dict[int, str] = {1001: exe_c}
    run_c, kill_c, _ = _make_env({"default": TEAM_A}, live_c)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_c)
    polls, relaunched, sessions = {"n": 0}, [], []
    clock, pause = _make_clock(1.0)

    def staged_c(app_id: str, bundle_path: Path) -> str | None:
        assert app_id == "chrome" and bundle_path == chrome_bundle
        polls["n"] += 1
        return "131.0.6778.90" if polls["n"] >= 2 else None

    def relaunch_c(app_id: str, bundle_path: Path, *, verify_fn) -> tuple[bool, str]:
        relaunched.append(app_id)
        _make_app(chrome_bundle, bundle_id="com.google.Chrome", version="131.0.6778.90")
        live_c.pop(1001, None)
        live_c[2002] = exe_c
        return True, "Google Chrome reopened."

    def open_c(data_dir, *, bundle_id, bundle_path, reason="in_app_update", **kw):
        s = _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")], reason=reason)
        sessions.append(s)
        return s

    out = inapp.run_tier1(
        Store(tmp_path / "c1.db"), tmp_path / "d1", _chrome_item(chrome_bundle),
        open_session_fn=open_c, run_cmd=run_c, staged_fn=staged_c, relaunch_fn=relaunch_c,
        pause=pause, clock=clock, restart_wait_s=0.0,
    )
    assert out.ok is True and out.status == "ok" and out.version_after == "131.0.6778.90"
    assert out.plan == "chromium" and relaunched == ["chrome"]
    assert sessions[0].calls[1] == ("menu", {"titles": ["Chrome", "About Google Chrome"]})
    assert all(v != "press" for v, _ in sessions[0].calls)


def test_chromium_brave_happy_path_relaunch_new_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    brave_bundle = _make_app(apps_dir / "Brave Browser.app", bundle_id="com.brave.Browser", version="132.1.74.48")
    exe_b = f"{brave_bundle}/Contents/MacOS/Brave Browser"
    live_b: dict[int, str] = {1101: exe_b}
    run_b, kill_b, _ = _make_env({"default": TEAM_A}, live_b)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_b)
    clock, pause = _make_clock(1.0)
    brave_before = {
        "ok": True, "bundle_id": "com.brave.Browser", "app_version": "132.1.74.48",
        "menu_bar": [{
            "id": "e1", "role": "AXMenuBarItem", "title": "Brave", "enabled": True, "root": "menu_bar", "path": [0],
            "children": [{"id": "e2", "role": "AXMenuItem", "title": "About Brave", "enabled": True, "root": "menu_bar", "path": [0, 0]}],
        }],
        "windows": [],
    }
    brave_relaunched: list[str] = []

    def relaunch_b(app_id: str, bundle_path: Path, *, verify_fn) -> tuple[bool, str]:
        brave_relaunched.append(app_id)
        _make_app(brave_bundle, bundle_id="com.brave.Browser", version="132.1.74.50")
        live_b.pop(1101, None)
        live_b[2202] = exe_b
        return True, "Brave Browser reopened."

    out_b = inapp.run_tier1(
        Store(tmp_path / "b1.db"), tmp_path / "db1",
        {
            "key": "mac-app:com.brave.Browser", "source": "mac-app", "package_id": "com.brave.Browser",
            "name": "Brave Browser", "installed": "132.1.74.48", "available": "132.1.74.50",
            "location": str(brave_bundle), "self_updates": True, "kind": "browser",
        },
        open_session_fn=lambda *a, **kw: _FakeSession([brave_before, {"ok": True, "bundle_id": "com.brave.Browser", "windows": []}]),
        run_cmd=run_b, staged_fn=lambda app_id, _bp: "132.1.74.50" if app_id == "brave" else None,
        relaunch_fn=relaunch_b, pause=pause, clock=clock, restart_wait_s=0.0,
    )
    assert out_b.ok is True and out_b.status == "ok" and out_b.version_after == "132.1.74.50"
    assert brave_relaunched == ["brave"]


def test_chromium_up_to_date_unexpected_tree_and_password_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome_bundle = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    run_c, kill_c, _ = _make_env({"default": TEAM_A}, {1001: f"{chrome_bundle}/Contents/MacOS/Google Chrome"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_c)
    item_c = _chrome_item(chrome_bundle)
    clock, pause = _make_clock(30.0)

    # 1. No update staged within bounded 90s window -> no_update_staged (no 24h verdict), never relaunches
    st_utd, relaunched_utd = Store(tmp_path / "c_utd.db"), []
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "d_utd", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_up_to_date.json")]),
        run_cmd=run_c, staged_fn=lambda *a: None,
        relaunch_fn=lambda app_id, _bp, *, verify_fn: relaunched_utd.append(app_id) or (True, ""),
        pause=pause, clock=clock,
    )
    assert out_utd.status == "no_update_staged" and relaunched_utd == []
    assert cu_store.is_not_offered(st_utd, "com.google.Chrome", "131.0.6778.85", "131.0.6778.90") is False

    # 2. Unexpected tree -> fails cleanly at open_about
    out_unexp = inapp.run_tier1(
        Store(tmp_path / "c_unexp.db"), tmp_path / "d_unexp", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "com.google.Chrome", "menu_bar": [{"id": "e1", "role": "AXMenuBarItem", "title": "Chrome", "children": []}], "windows": []},
        ]),
        run_cmd=run_c, staged_fn=lambda *a: None, relaunch_fn=lambda *a, **kw: (True, ""), pause=pause, clock=clock,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_about"

    # 3. Password prompt -> stops immediately, never relaunches
    pw_tree = {"ok": True, "bundle_id": "com.google.Chrome", "windows": [], "security_agent_active": True}
    out_pw = inapp.run_tier1(
        Store(tmp_path / "c_pw.db"), tmp_path / "d_pw", item_c,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), pw_tree]),
        run_cmd=run_c, staged_fn=lambda *a: None, relaunch_fn=lambda *a, **kw: (True, ""), pause=pause, clock=clock,
    )
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()


def test_chromium_different_signer_after_relaunch_rolls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome_bundle = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe_c = f"{chrome_bundle}/Contents/MacOS/Google Chrome"
    teams_bad = {str(chrome_bundle): TEAM_A, "default": TEAM_A}
    live_bad: dict[int, str] = {1005: exe_c}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)
    clock, pause = _make_clock(1.0)

    def relaunch_bad(app_id: str, bundle_path: Path, *, verify_fn) -> tuple[bool, str]:
        _make_app(chrome_bundle, bundle_id="com.google.Chrome", version="131.0.6778.90")
        teams_bad[str(chrome_bundle)] = TEAM_B
        live_bad.pop(1005, None)
        live_bad[3003] = exe_c
        return True, "Google Chrome reopened."

    out_bad = inapp.run_tier1(
        Store(tmp_path / "c_bad.db"), tmp_path / "d_bad", _chrome_item(chrome_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_bad, staged_fn=lambda *a: "131.0.6778.90", relaunch_fn=relaunch_bad,
        pause=pause, clock=clock, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "131.0.6778.85"
    assert 3003 in killed_bad and 3003 not in live_bad
    assert read_app(chrome_bundle) is not None and read_app(chrome_bundle).version == "131.0.6778.85"
