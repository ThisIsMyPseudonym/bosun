"""Regression tests for Phase 4 HIGH security review findings (H1-H4)."""

from __future__ import annotations

import os
import signal
from pathlib import Path
from typing import Any

from bosun import appguard, config, goback, inapp, machine, proc, relaunch
from bosun.collectors.mac import read_app
from bosun.computer_use import store as cu_store
from bosun.store import Store
from test_computer_use_phase4_plans import (
    TEAM_A,
    TEAM_B,
    _FakeSession,
    _chrome_item,
    _fx,
    _make_app,
    _make_clock,
    _make_env,
)


def test_h1_relaunch_with_bundle_path_only_quits_target_bundle_pids(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    target = tmp_path / "Applications" / "Google Chrome.app"
    other = tmp_path / "Other" / "Google Chrome.app"
    uid = os.getuid() if hasattr(os, "getuid") else 501
    live = {
        4101: f"{target}/Contents/MacOS/Google Chrome",
        4102: f"{other}/Contents/MacOS/Google Chrome",
    }
    seen_cmds: list[list[str]] = []
    killed: list[tuple[int, int]] = []
    launched: list[str] = []

    def fake_run(argv, timeout=15, **kw):
        seen_cmds.append(list(argv))
        assert argv[0] not in ("pgrep", "pkill")
        if argv[0] == goback.PS:
            out = "\n".join(f"{pid} {uid} {exe}" for pid, exe in live.items()) + "\n"
            return proc.Result(tuple(argv), 0, out, "")
        return proc.Result(tuple(argv), 0, "", "")

    def fake_kill(pid: int, sig: int) -> None:
        killed.append((pid, sig))
        live.pop(pid, None)

    clock, pause = _make_clock(0.2)
    ok, msg = relaunch.relaunch(
        "chrome", bundle_path=target, run=fake_run, kill_fn=fake_kill,
        launch_fn=lambda app: launched.append(app.mac_bundle), pause=pause, clock=clock,
    )
    assert ok is True and "reopened" in msg
    assert killed == [(4101, signal.SIGTERM)]
    assert 4102 in live  # other copy with same process name was NEVER touched
    assert launched == [str(target)]
    assert all(cmd[0] not in ("pgrep", "pkill") for cmd in seen_cmds)


def test_h2_chromium_verifies_signer_and_bundle_id_before_relaunch(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe, item = f"{chrome}/Contents/MacOS/Google Chrome", _chrome_item(chrome)
    teams, live = {str(chrome): TEAM_A, "default": TEAM_A}, {1001: exe}
    run_cmd, kill_fn, _ = _make_env(teams, live)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    relaunched: list[str] = []
    clock, pause = _make_clock(1.0)

    def stage_tampered(app_id: str, bp: Path) -> str | None:
        _make_app(chrome, bundle_id="com.google.Chrome", version="131.0.6778.90")
        teams[str(chrome)] = TEAM_B
        return "131.0.6778.90"

    out = inapp.run_tier1(
        Store(tmp_path / "h2a.db"), tmp_path / "d_h2a", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_cmd, staged_fn=stage_tampered,
        relaunch_fn=lambda app_id, bp, *, verify_fn: relaunched.append(app_id) or (True, ""),
        pause=pause, clock=clock, restart_wait_s=0.0,
    )
    assert relaunched == [] and out.status == "restored" and out.restored is True
    assert read_app(chrome) is not None and read_app(chrome).version == "131.0.6778.85"

    teams[str(chrome)] = TEAM_A
    live[1002] = exe
    out_id = inapp.run_tier1(
        Store(tmp_path / "h2b.db"), tmp_path / "d_h2b", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_cmd,
        staged_fn=lambda *a: _make_app(chrome, bundle_id="com.evil.impostor", version="131.0.6778.90") and "131.0.6778.90",
        relaunch_fn=lambda app_id, bp, *, verify_fn: relaunched.append(app_id) or (True, ""),
        pause=pause, clock=clock, restart_wait_s=0.0,
    )
    assert relaunched == [] and out_id.status == "restored" and out_id.restored is True
    assert read_app(chrome) is not None and read_app(chrome).bundle_id == "com.google.Chrome"


def test_h2_mutated_stopped_keeps_good_newer_and_rolls_back_bad(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    item = _chrome_item(chrome)
    teams, live = {str(chrome): TEAM_A, "default": TEAM_A}, {1010: f"{chrome}/Contents/MacOS/Google Chrome"}
    run_cmd, kill_fn, _ = _make_env(teams, live)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    clock, pause = _make_clock(1.0)

    def relaunch_good_stopped(app_id: str, bp: Path, *, verify_fn) -> tuple[bool, str]:
        _make_app(chrome, bundle_id="com.google.Chrome", version="131.0.6778.90")
        return False, "Google Chrome didn't close; close it yourself."

    out_good = inapp.run_tier1(
        Store(tmp_path / "h2g.db"), tmp_path / "d_h2g", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_cmd, staged_fn=lambda *a: "131.0.6778.90", relaunch_fn=relaunch_good_stopped,
        pause=pause, clock=clock,
    )
    assert out_good.status == "stopped" and out_good.restored is False and out_good.version_after == "131.0.6778.90"
    assert read_app(chrome) is not None and read_app(chrome).version == "131.0.6778.90"

    _make_app(chrome, bundle_id="com.google.Chrome", version="131.0.6778.85")

    def relaunch_bad_stopped(app_id: str, bp: Path, *, verify_fn) -> tuple[bool, str]:
        _make_app(chrome, bundle_id="com.google.Chrome", version="131.0.6778.90")
        teams[str(chrome)] = TEAM_B
        return False, "Google Chrome didn't close."

    out_bad = inapp.run_tier1(
        Store(tmp_path / "h2x.db"), tmp_path / "d_h2x", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json")]),
        run_cmd=run_cmd, staged_fn=lambda *a: "131.0.6778.90", relaunch_fn=relaunch_bad_stopped,
        pause=pause, clock=clock,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "131.0.6778.85"
    assert read_app(chrome) is not None and read_app(chrome).version == "131.0.6778.85"


def test_h3_docker_delayed_security_agent_during_install_wait_stops_cleanly(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    live = {1000: f"{docker}/Contents/MacOS/Docker"}
    run_cmd, kill_fn, killed = _make_env({"default": TEAM_A}, live)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    launched: list[Path] = []
    state_polls = {"n": 0}
    clock, pause = _make_clock(1.0)

    class _DelayedAuthSession(_FakeSession):
        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            if verb == "state":
                self.calls.append((verb, dict(params or {})))
                state_polls["n"] += 1
                return {"ok": True, "running": False, "pids": [], "security_agent_active": state_polls["n"] >= 3}
            return super().call(verb, params=params, **kw)

    def on_press(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Update and restart":
            live.clear()

    out = inapp.run_tier1(
        Store(tmp_path / "h3.db"), tmp_path / "d_h3",
        {
            "key": "mac-app:com.docker.docker", "source": "mac-app", "package_id": "com.docker.docker",
            "name": "Docker Desktop", "installed": "4.36.0", "available": "4.37.0",
            "location": str(docker), "self_updates": True,
        },
        open_session_fn=lambda *a, **kw: _DelayedAuthSession(
            [_fx("docker/4.36.0_before.json"), _fx("docker/4.36.0_offered.json"),
             _fx("docker/4.36.0_ready.json"), {"ok": False, "error": "app_not_running"}],
            on_action=on_press,
        ),
        run_cmd=run_cmd, launch_bg_fn=launched.append, pause=pause, clock=clock, restart_wait_s=20.0,
    )
    assert out.status == "stopped" and out.step == "needs_password" and out.restored is False
    assert launched == [] and killed == []


def test_h3_app_not_running_while_security_agent_up_pauses_as_needs_password(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {1000: f"{docker}/Contents/MacOS/Docker"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)

    class _AuthNotRunningSession(_FakeSession):
        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            if verb == "state":
                return {"ok": True, "running": False, "pids": [], "security_agent_active": True}
            return super().call(verb, params=params, **kw)

    out = inapp.run_tier1(
        Store(tmp_path / "h3b.db"), tmp_path / "d_h3b",
        {
            "key": "mac-app:com.docker.docker", "source": "mac-app", "package_id": "com.docker.docker",
            "name": "Docker Desktop", "installed": "4.36.0", "available": "4.37.0",
            "location": str(docker), "self_updates": True,
        },
        open_session_fn=lambda *a, **kw: _AuthNotRunningSession(
            [_fx("docker/4.36.0_before.json"), {"ok": False, "error": "app_not_running"}],
        ),
        run_cmd=run_cmd, pause=lambda _s: None,
    )
    assert out.status == "stopped" and out.step == "needs_password"


def test_h4_chromium_stable_version_returns_not_offered_at_bounded_window(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {1001: f"{chrome}/Contents/MacOS/Google Chrome"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    clock, pause = _make_clock(10.0)
    relaunched: list[str] = []
    st = Store(tmp_path / "h4.db")

    out = inapp.run_tier1(
        st, tmp_path / "d_h4", _chrome_item(chrome),
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("chromium/131.0.6778.85_before.json"), {"ok": True, "bundle_id": "com.google.Chrome", "windows": []}]),
        run_cmd=run_cmd, staged_fn=lambda *a: None,
        relaunch_fn=lambda app_id, _bp, *, verify_fn: relaunched.append(app_id) or (True, ""),
        pause=pause, clock=clock,
    )
    assert out.status == "no_update_staged" and relaunched == []
    assert config.CHROMIUM_NO_UPDATE_WAIT_S <= clock() < 200.0
    assert cu_store.is_not_offered(st, "com.google.Chrome", "131.0.6778.85", "131.0.6778.90") is False
