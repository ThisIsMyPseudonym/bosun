"""Phase 4 tests: Tier 1 Docker Desktop (menu bar extra) and Spotify plans."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bosun import appguard, inapp, machine
from bosun.collectors.mac import read_app
from bosun.computer_use import store as cu_store
from bosun.computer_use.plans import DOCKER_PLAN, SPOTIFY_PLAN, match_step, plan_for
from bosun.store import Store
from test_computer_use_phase4_plans import TEAM_A, TEAM_B, _FakeSession, _fx, _load, _make_app, _make_env


def _docker_item(bundle: Path) -> dict[str, Any]:
    return {
        "key": "mac-app:com.docker.docker", "source": "mac-app", "package_id": "com.docker.docker",
        "name": "Docker Desktop", "installed": "4.36.0", "available": "4.37.0",
        "location": str(bundle), "self_updates": True,
    }


def _spotify_item(bundle: Path) -> dict[str, Any]:
    return {
        "key": "mac-app:com.spotify.client", "source": "mac-app", "package_id": "com.spotify.client",
        "name": "Spotify", "installed": "1.2.50", "available": "1.2.52",
        "location": str(bundle), "self_updates": True,
    }


def test_docker_plan_selection_and_matching():
    assert plan_for("com.docker.docker") == DOCKER_PLAN
    step_check, step_dl, step_restart = DOCKER_PLAN.steps
    m_before = match_step(_load("docker/4.36.0_before.json"), step_check)
    assert m_before.outcome == "matched" and m_before.menu_titles == ("Docker Desktop", "Check for Updates")
    assert match_step(_load("docker/4.36.0_offered.json"), step_dl).outcome == "matched"
    assert match_step(_load("docker/4.36.0_ready.json"), step_restart).outcome == "matched"
    assert match_step(_load("docker/4.36.0_up_to_date.json"), step_dl).outcome == "not_offered"
    assert match_step(_load("docker/4.36.0_password_prompt.json"), step_restart).outcome == "password"


def test_docker_happy_path_menu_extras_and_new_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    d_bundle = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    exe = f"{d_bundle}/Contents/MacOS/Docker"
    live1: dict[int, str] = {1000: exe}
    run1, kill1, _ = _make_env({"default": TEAM_A}, live1)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)
    sessions: list[_FakeSession] = []

    def on_docker_ok(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Update and restart":
            _make_app(d_bundle, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
            live1.pop(1000, None)
            live1[2000] = exe

    def open_d(*a, **kw):
        s = _FakeSession(
            [_fx("docker/4.36.0_before.json"), _fx("docker/4.36.0_offered.json"), _fx("docker/4.36.0_ready.json"),
             {"ok": True, "bundle_id": "com.docker.docker", "windows": []}],
            on_action=on_docker_ok,
        )
        sessions.append(s)
        return s

    out_ok = inapp.run_tier1(
        Store(tmp_path / "d1.db"), tmp_path / "dd1", _docker_item(d_bundle),
        open_session_fn=open_d, run_cmd=run1, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_ok.ok is True and out_ok.status == "ok" and out_ok.plan == "docker" and out_ok.version_after == "4.37.0"
    assert sessions[0].calls[1] == ("menu", {"titles": ["Docker Desktop", "Check for Updates"], "extras": True})


def test_docker_password_up_to_date_and_unexpected(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    d_bundle = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    run1, kill1, _ = _make_env({"default": TEAM_A}, {1000: f"{d_bundle}/Contents/MacOS/Docker"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)
    item, pw_sess = _docker_item(d_bundle), []

    def open_pw(*a, **kw):
        s = _FakeSession([
            _fx("docker/4.36.0_before.json"), _fx("docker/4.36.0_offered.json"),
            _fx("docker/4.36.0_ready.json"), _fx("docker/4.36.0_password_prompt.json"),
        ])
        pw_sess.append(s)
        return s

    out_pw = inapp.run_tier1(Store(tmp_path / "d_pw.db"), tmp_path / "dd_pw", item, open_session_fn=open_pw, run_cmd=run1, pause=lambda _s: None)
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()
    assert all(v != "key" for v, _ in pw_sess[0].calls)

    st_utd = Store(tmp_path / "d_utd.db")
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "dd_utd", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("docker/4.36.0_before.json"), _fx("docker/4.36.0_up_to_date.json")]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_utd.status == "not_offered"
    assert cu_store.is_not_offered(st_utd, "com.docker.docker", "4.36.0", "4.37.0") is True

    out_unexp = inapp.run_tier1(
        Store(tmp_path / "d_unexp.db"), tmp_path / "dd_unexp", item,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "com.docker.docker", "menu_extras": [{"id": "e1", "role": "AXMenuBarItem", "title": "Docker Desktop", "children": []}], "windows": []},
        ]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_check"


def test_docker_different_signer_rolls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    d_bundle = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    exe = f"{d_bundle}/Contents/MacOS/Docker"
    teams_bad, live_bad = {str(d_bundle): TEAM_A, "default": TEAM_A}, {1030: exe}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)

    def on_docker_bad(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Update and restart":
            _make_app(d_bundle, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
            teams_bad[str(d_bundle)] = TEAM_B
            live_bad.pop(1030, None)
            live_bad[3050] = exe

    out_bad = inapp.run_tier1(
        Store(tmp_path / "d_bad.db"), tmp_path / "dd_bad", _docker_item(d_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("docker/4.36.0_before.json"), _fx("docker/4.36.0_offered.json"), _fx("docker/4.36.0_ready.json"),
             {"ok": True, "bundle_id": "com.docker.docker", "windows": []}],
            on_action=on_docker_bad,
        ),
        run_cmd=run_bad, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "4.36.0"
    assert 3050 in killed_bad and 3050 not in live_bad
    assert read_app(d_bundle) is not None and read_app(d_bundle).version == "4.36.0"


def test_spotify_plan_selection_and_matching():
    assert plan_for("com.spotify.client") == SPOTIFY_PLAN
    step_about, step_restart = SPOTIFY_PLAN.steps
    assert match_step(_load("spotify/1.2.50_before.json"), step_about).outcome == "matched"
    assert match_step(_load("spotify/1.2.50_offered.json"), step_restart).outcome == "matched"
    assert match_step(_load("spotify/1.2.50_up_to_date.json"), step_restart).outcome == "not_offered"


def test_spotify_happy_path_restart_new_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    s_bundle = _make_app(apps_dir / "Spotify.app", bundle_id="com.spotify.client", version="1.2.50")
    exe = f"{s_bundle}/Contents/MacOS/Spotify"
    live1: dict[int, str] = {1000: exe}
    run1, kill1, _ = _make_env({"default": TEAM_A}, live1)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)

    def on_sp_ok(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Restart Spotify":
            _make_app(s_bundle, bundle_id="com.spotify.client", version="1.2.52")
            live1.pop(1000, None)
            live1[2000] = exe

    out_ok = inapp.run_tier1(
        Store(tmp_path / "sp1.db"), tmp_path / "spd1", _spotify_item(s_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("spotify/1.2.50_before.json"), _fx("spotify/1.2.50_offered.json"), {"ok": True, "bundle_id": "com.spotify.client", "windows": []}],
            on_action=on_sp_ok,
        ),
        run_cmd=run1, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_ok.ok is True and out_ok.status == "ok" and out_ok.plan == "spotify" and out_ok.version_after == "1.2.52"


def test_spotify_up_to_date_unexpected_and_password(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    s_bundle = _make_app(apps_dir / "Spotify.app", bundle_id="com.spotify.client", version="1.2.50")
    run1, kill1, _ = _make_env({"default": TEAM_A}, {1000: f"{s_bundle}/Contents/MacOS/Spotify"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)
    item = _spotify_item(s_bundle)

    st_utd = Store(tmp_path / "sp_utd.db")
    out_utd = inapp.run_tier1(
        st_utd, tmp_path / "spd_utd", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("spotify/1.2.50_before.json"), _fx("spotify/1.2.50_up_to_date.json")]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_utd.status == "not_offered"
    assert cu_store.is_not_offered(st_utd, "com.spotify.client", "1.2.50", "1.2.52") is True

    out_unexp = inapp.run_tier1(
        Store(tmp_path / "sp_unexp.db"), tmp_path / "spd_unexp", item,
        open_session_fn=lambda *a, **kw: _FakeSession([
            {"ok": True, "bundle_id": "com.spotify.client", "menu_bar": [{"id": "e1", "role": "AXMenuBarItem", "title": "Spotify", "children": []}], "windows": []},
        ]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_unexp.status == "failed" and out_unexp.step == "open_about"

    pw_tree = {
        "ok": True, "bundle_id": "com.spotify.client",
        "windows": [{"role": "AXWindow", "subrole": "AXDialog", "title": "About Spotify", "path": [0],
                     "children": [{"role": "AXSecureTextField", "title": "Password", "path": [0, 0]}]}],
    }
    out_pw = inapp.run_tier1(
        Store(tmp_path / "sp_pw.db"), tmp_path / "spd_pw", item,
        open_session_fn=lambda *a, **kw: _FakeSession([_fx("spotify/1.2.50_before.json"), pw_tree]),
        run_cmd=run1, pause=lambda _s: None,
    )
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()


def test_spotify_different_signer_rolls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    s_bundle = _make_app(apps_dir / "Spotify.app", bundle_id="com.spotify.client", version="1.2.50")
    exe = f"{s_bundle}/Contents/MacOS/Spotify"
    teams_bad, live_bad = {str(s_bundle): TEAM_A, "default": TEAM_A}, {1040: exe}
    run_bad, kill_bad, killed_bad = _make_env(teams_bad, live_bad)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_bad)

    def on_sp_bad(verb: str, params: dict[str, Any]) -> None:
        if verb == "press" and params.get("title") == "Restart Spotify":
            _make_app(s_bundle, bundle_id="com.spotify.client", version="1.2.52")
            teams_bad[str(s_bundle)] = TEAM_B
            live_bad.pop(1040, None)
            live_bad[3060] = exe

    out_bad = inapp.run_tier1(
        Store(tmp_path / "sp_bad.db"), tmp_path / "spd_bad", _spotify_item(s_bundle),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("spotify/1.2.50_before.json"), _fx("spotify/1.2.50_offered.json"), {"ok": True, "bundle_id": "com.spotify.client", "windows": []}],
            on_action=on_sp_bad,
        ),
        run_cmd=run_bad, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "1.2.50"
    assert 3060 in killed_bad and 3060 not in live_bad
    assert read_app(s_bundle) is not None and read_app(s_bundle).version == "1.2.50"
