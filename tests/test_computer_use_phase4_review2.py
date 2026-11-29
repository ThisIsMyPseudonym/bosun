"""Round 2 security review tests for N3 (guard launch-health auth), N4 (pending_verify), N5 (window_titles), N6 (no_update_staged), N8 (comments)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bosun import appguard, config, inapp, machine, refresh
from bosun.collectors.mac import read_app
from bosun.computer_use import (
    catalog as cu_catalog,
    guard,
    plans as cu_plans,
    recovery as cu_recovery,
    staging as cu_staging,
    steps as cu_steps,
    store as cu_store,
    wait as cu_wait,
)
from bosun.computer_use.tree import AxTree
from bosun.store import Store
from test_computer_use_phase4_plans import (
    AX_DIR,
    TEAM_A,
    TEAM_B,
    _FakeSession,
    _chrome_item,
    _fx,
    _load,
    _make_app,
    _make_clock,
    _make_env,
)


def _docker_item(bundle: Path) -> dict[str, Any]:
    return {
        "key": "mac-app:com.docker.docker", "source": "mac-app", "package_id": "com.docker.docker",
        "name": "Docker Desktop", "installed": "4.36.0", "available": "4.37.0",
        "location": str(bundle), "self_updates": True,
    }


def test_n3_guard_launch_health_returns_needs_password_without_rollback_when_auth_active(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    kept_root = tmp_path / "kept-apps"
    run_cmd, kill_fn, killed = _make_env({"default": TEAM_A}, {})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)

    snap, err = guard.before(docker, kept_root=kept_root, app_name="Docker Desktop", run=run_cmd)
    assert err == "" and snap is not None and snap.kept_copy is not None
    # Simulate bundle updated on disk, app not yet running because admin auth dialog appeared during relaunch
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    clock, pause = _make_clock(1.0)
    polls = {"n": 0}
    launched: list[Path] = []

    def check_auth() -> bool:
        polls["n"] += 1
        return polls["n"] >= 2

    res = guard.after(
        snap, store=Store(tmp_path / "n3.db"), kept_root=kept_root, ok=True, mutated=True,
        is_running_fn=lambda: False, launch_fn=launched.append, run=run_cmd,
        pause=pause, clock=clock, wait_running_s=10.0, check_auth=check_auth,
    )
    assert res.status == "needs_password" and res.restored is False and res.version_after == "4.37.0"
    assert killed == []
    assert read_app(docker) is not None and read_app(docker).version == "4.37.0"
    assert snap.kept_copy.exists()


def _setup_docker_pending(tmp_path, monkeypatch, tag: str, *, now_val: float):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / f"Applications_{tag}"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    teams = {str(docker): TEAM_A, "default": TEAM_A}
    live = {1000: f"{docker}/Contents/MacOS/Docker"}
    run_cmd, kill_fn, _ = _make_env(teams, live)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    st, data_dir = Store(tmp_path / f"{tag}.db"), tmp_path / f"data_{tag}"
    out = inapp.run_tier1(
        st, data_dir, _docker_item(docker),
        open_session_fn=lambda *a, **kw: _FakeSession(
            [_fx("docker/4.36.0_before.json"), _fx("docker/4.36.0_offered.json"),
             _fx("docker/4.36.0_ready.json"), _fx("docker/4.36.0_password_prompt.json")],
            on_action=lambda v, p: live.clear() if v == "press" and p.get("title") == "Update and restart" else None,
        ),
        run_cmd=run_cmd, pause=lambda _s: None, now_fn=lambda: now_val,
    )
    return st, guard.kept_root_for(data_dir), docker, teams, run_cmd, out


def test_n4_needs_password_after_mutation_keeps_copy_and_verifies_on_next_scan_or_run(tmp_path, monkeypatch):
    t0 = 1000.0
    st, kept_root, docker, teams, run_cmd, out = _setup_docker_pending(tmp_path, monkeypatch, "n4", now_val=t0)
    assert out.status == "stopped" and out.restored is False
    row = cu_store.get_run(st, out.run_id)
    assert row is not None and row["status"] == "pending_verify" and row["kept_slot"]
    assert cu_staging.load_staged_slot(kept_root, "com.docker.docker", row["kept_slot"]) is not None

    # Tampered update completes after user enters password: skipped during grace, then needs 2 stable observations
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    teams[str(docker)] = TEAM_B
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, bundle_id="com.docker.docker",
        now=t0 + 60.0, run_cmd=run_cmd, is_running_fn=lambda _p: False, pause=lambda _s: None,
    ) == 0
    t_obs1 = t0 + config.PENDING_VERIFY_GRACE_S + 1.0
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, bundle_id="com.docker.docker",
        now=t_obs1, run_cmd=run_cmd, is_running_fn=lambda _p: False, pause=lambda _s: None,
    ) == 0
    processed = cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, bundle_id="com.docker.docker",
        now=t_obs1 + config.BUNDLE_STABLE_S, run_cmd=run_cmd, is_running_fn=lambda _p: False, pause=lambda _s: None,
    )
    assert processed == 1
    row_after = cu_store.get_run(st, out.run_id)
    assert row_after is not None and row_after["status"] == "restored" and row_after["restored"] == 1
    assert read_app(docker) is not None and read_app(docker).version == "4.36.0"
    assert cu_staging.find_staged(kept_root, "com.docker.docker") is None


def test_n4_pending_verify_promotes_good_update_after_grace_period(tmp_path, monkeypatch):
    t0 = 5000.0
    st, kept_root, docker, _teams, run_cmd, out = _setup_docker_pending(tmp_path, monkeypatch, "n4_ok", now_val=t0)
    assert cu_store.get_run(st, out.run_id)["status"] == "pending_verify"
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    settled = cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, bundle_id="com.docker.docker",
        now=t0 + config.PENDING_VERIFY_GRACE_S + 1.0, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, pause=lambda _s: None,
    )
    assert settled == 1
    assert cu_store.get_run(st, out.run_id)["status"] == "ok"
    assert cu_staging.find_staged(kept_root, "com.docker.docker") is None


def test_n4_pending_verify_expires_after_ttl(tmp_path, monkeypatch):
    assert config.PENDING_VERIFY_TTL_S == 24 * 3600.0
    t0 = 5000.0
    st, kept_root, _docker, _teams, run_cmd, out = _setup_docker_pending(tmp_path, monkeypatch, "n4_ttl", now_val=t0)
    assert cu_staging.find_staged(kept_root, "com.docker.docker") is not None
    settled = cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, bundle_id="com.docker.docker",
        now=t0 + config.PENDING_VERIFY_TTL_S + 1.0, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, pause=lambda _s: None,
    )
    assert settled == 1
    assert cu_store.get_run(st, out.run_id)["status"] == "stopped"
    assert cu_staging.find_staged(kept_root, "com.docker.docker") is None
    assert hasattr(refresh, "_reconcile_pending_in_app")


def test_n5_docker_fixture_is_standard_window_and_detect_not_offered_respects_window_titles():
    raw_docker_utd = json.loads((AX_DIR / "docker" / "4.36.0_up_to_date.json").read_text(encoding="utf-8"))
    assert raw_docker_utd["windows"][0]["subrole"] == "AXStandardWindow"
    assert raw_docker_utd["has_modal"] is False

    # Docker, Zoom, Spotify update steps declare window_titles
    assert cu_catalog.DOCKER_PLAN.steps[1].window_titles
    assert cu_catalog.DOCKER_PLAN.steps[2].window_titles
    assert cu_catalog.ZOOM_PLAN.steps[1].window_titles
    assert cu_catalog.SPOTIFY_PLAN.steps[1].window_titles

    # Matching standard window titled "Software Update" detects up-to-date
    tree_docker = _load("docker/4.36.0_up_to_date.json")
    assert cu_plans.match_step(tree_docker, cu_catalog.DOCKER_PLAN.steps[1]).outcome == "not_offered"

    # Standard content window with arbitrary title NEVER triggers not_offered even with "You're up to date!"
    content_win = AxTree.from_dict({
        "bundle_id": "com.docker.docker",
        "windows": [{
            "id": "e1", "role": "AXWindow", "subrole": "AXStandardWindow", "title": "Docker Desktop - Containers",
            "children": [{"id": "e2", "role": "AXStaticText", "value": "You're up to date!"}],
        }],
    })
    assert cu_plans.match_step(content_win, cu_catalog.DOCKER_PLAN.steps[1]).outcome == "missing"
    assert cu_plans.detect_not_offered(content_win, window_titles=("Software Update",)) == ""


def test_n6_chromium_no_staged_timeout_returns_no_update_staged_without_verdict(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {1001: f"{chrome}/Contents/MacOS/Google Chrome"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    clock, pause = _make_clock(10.0)
    relaunched: list[str] = []
    st = Store(tmp_path / "n6.db")

    out = inapp.run_tier1(
        st, tmp_path / "d_n6", _chrome_item(chrome),
        open_session_fn=lambda *a, **kw: _FakeSession([
            _fx("chromium/131.0.6778.85_before.json"),
            {"ok": True, "bundle_id": "com.google.Chrome", "windows": []},
        ]),
        run_cmd=run_cmd, staged_fn=lambda *a: None,
        relaunch_fn=lambda app_id, _bp, *, verify_fn: relaunched.append(app_id) or (True, ""),
        pause=pause, clock=clock,
    )
    assert out.status == "no_update_staged" and relaunched == []
    assert "no update ready yet" in out.reason.lower()
    assert cu_store.is_not_offered(st, "com.google.Chrome", "131.0.6778.85", "131.0.6778.90") is False


def test_n8_security_agent_system_wide_fail_safe_documented():
    for mod in (cu_steps, cu_wait):
        src = Path(mod.__file__).read_text(encoding="utf-8").lower()
        assert "system-wide" in src and "fail-safe" in src
