"""Round 3 security review tests for R1 (slot binding/CAS/exclusion), R2 (unattended rollback guards), R7 (protected prune), R8 (bounded reconcile)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from conftest import signed_in

from bosun import appguard, config, inapp, machine, notify, proc
from bosun.collectors.mac import read_app
from bosun.computer_use import (
    reconcile_guards as rg,
    recovery as cu_recovery,
    staging as cu_staging,
    store as cu_store,
)
from bosun.config import load_settings
from bosun.models import Item, Source
from bosun.serialize import item_to_dict
from bosun.server import create_app
from bosun.store import Store
from test_computer_use_phase4_plans import TEAM_A, TEAM_B, _make_app, _make_env
from test_computer_use_phase4_review2 import _docker_item, _setup_docker_pending

TOKEN = "t" * 32
BASE = "http://127.0.0.1:8787"
H = {"x-bosun-token": TOKEN}


def _stage_pending_row(
    st: Store, kept_root: Path, bundle: Path, *,
    bundle_id: str, app_name: str, version: str, run_cmd: Any, finished_at: float,
) -> tuple[int, str]:
    copy = cu_staging.stage_before_copy(
        bundle, kept_root, bundle_id=bundle_id, app_name=app_name, version=version,
        build=version, team=TEAM_A, authority="Dev", deep_passed=False, run=run_cmd,
    )
    slot = cu_staging.slot_name(copy)
    rid = cu_store.create_run(
        st, trace_id=f"tr-{bundle_id}-{int(finished_at)}"[:32], item_key=f"mac-app:{bundle_id}",
        bundle_id=bundle_id, app_name=app_name, tier=1, plan="docker",
        version_before=version, version_wanted="9.0.0", kept_slot=slot, now=finished_at - 10.0,
    )
    cu_store.finish_run(st, rid, status="pending_verify", step="needs_password", version_after=version, now=finished_at)
    return rid, slot


def test_r1_reconcile_binds_strictly_to_kept_slot_and_never_touches_newer_slot(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    teams = {str(docker): TEAM_A, "default": TEAM_A}
    run_cmd, kill_fn, _ = _make_env(teams, {})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    st, kept_root = Store(tmp_path / "r1a.db"), tmp_path / "kept"

    rid1, slot1 = _stage_pending_row(
        st, kept_root, docker, bundle_id="com.docker.docker", app_name="Docker Desktop",
        version="4.36.0", run_cmd=run_cmd, finished_at=1000.0,
    )
    # Create a newer slot for the same bundle (e.g. from another run) with a different version
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    copy2 = cu_staging.stage_before_copy(
        docker, kept_root, bundle_id="com.docker.docker", app_name="Docker Desktop", version="4.37.0",
        build="4.37.0", team=TEAM_A, authority="Dev", deep_passed=False, run=run_cmd,
    )
    slot2 = cu_staging.slot_name(copy2)
    os.utime(copy2.parent, (2000.0, 2000.0))

    # Deleting slot1 causes row 1 to stop cleanly without touching newer slot2
    cu_staging.discard_copy(kept_root / cu_staging.STAGING_DIR / slot1 / "Docker.app")
    t_due = 1000.0 + config.PENDING_VERIFY_GRACE_S + 10.0
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, bundle_id="com.docker.docker", now=t_due,
        run_cmd=run_cmd, is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 1
    assert cu_store.get_run(st, rid1)["status"] == "stopped"
    assert cu_staging.load_staged_slot(kept_root, "com.docker.docker", slot2) is not None


def test_r1_reconcile_skips_running_bundle_and_cas_finish_prevents_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    st, kept_root = Store(tmp_path / "r1b.db"), tmp_path / "kept"

    rid_pending, slot = _stage_pending_row(
        st, kept_root, docker, bundle_id="com.docker.docker", app_name="Docker Desktop",
        version="4.36.0", run_cmd=run_cmd, finished_at=1000.0,
    )
    rid_running = cu_store.create_run(
        st, trace_id="active-run-1", item_key="mac-app:com.docker.docker",
        bundle_id="com.docker.docker", app_name="Docker Desktop", now=1700.0,
    )
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    t_due = 1000.0 + config.PENDING_VERIFY_GRACE_S + 10.0
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, bundle_id="com.docker.docker", now=t_due,
        run_cmd=run_cmd, is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 0
    assert cu_store.get_run(st, rid_pending)["status"] == "pending_verify"
    assert cu_staging.load_staged_slot(kept_root, "com.docker.docker", slot) is not None

    # Compare-and-set finish_run settles once and refuses a second settle attempt
    cu_store.finish_run(st, rid_running, status="stopped", now=1701.0)
    assert cu_store.finish_run(st, rid_pending, status="ok", reason="first", now=1702.0, expected_status="pending_verify") is True
    assert cu_store.finish_run(st, rid_pending, status="failed", reason="second", now=1703.0, expected_status="pending_verify") is False
    assert cu_store.get_run(st, rid_pending)["status"] == "ok"


def test_r1_refuses_new_run_while_pending_verify_exists(tmp_path, monkeypatch):
    t0 = time.time()
    st, _kept, docker, _teams, run_cmd, out = _setup_docker_pending(tmp_path, monkeypatch, "r1c", now_val=t0)
    assert cu_store.get_run(st, out.run_id)["status"] == "pending_verify"

    # Direct run_tier1 during grace refuses to start a second run
    called = []
    out2 = inapp.run_tier1(
        st, tmp_path / "data_r1c", _docker_item(docker),
        open_session_fn=lambda *a, **kw: called.append(1),
        run_cmd=run_cmd, pause=lambda _s: None, now_fn=lambda: t0 + 30.0,
    )
    assert out2.status == "stopped" and "waiting to verify" in out2.reason.lower()
    assert called == [] and cu_store.get_run(st, out.run_id)["status"] == "pending_verify"

    # HTTP /api/in-app/update returns 409 Conflict
    st.save_snapshot([item_to_dict(Item(Source.MAC_APP, "com.docker.docker", "Docker Desktop", "4.36.0", "4.37.0",
                                        location=str(docker), self_updates=True))], [])
    client = TestClient(create_app(load_settings(), st, TOKEN), base_url=BASE, cookies=signed_in())
    r = client.post("/api/in-app/update", json={"key": "mac-app:com.docker.docker"}, headers=H)
    assert r.status_code == 409 and "waiting to verify" in r.text.lower()


def test_r2_reconcile_skips_grace_period_and_auth_ui(tmp_path, monkeypatch):
    t0 = 3000.0
    st, kept_root, docker, teams, run_cmd, out = _setup_docker_pending(tmp_path, monkeypatch, "r2a", now_val=t0)
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    teams[str(docker)] = TEAM_B

    # Within grace period -> skip
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t0 + config.PENDING_VERIFY_GRACE_S - 1.0,
        run_cmd=run_cmd, is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 0
    # Past grace period, auth UI active -> skip
    t_due = t0 + config.PENDING_VERIFY_GRACE_S + 5.0
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t_due,
        run_cmd=run_cmd, is_running_fn=lambda _p: False, auth_active_fn=lambda: True, pause=lambda _s: None,
    ) == 0
    # Local default_auth_active detects SecurityAgent and fails closed on ps error
    sec_ps = lambda argv, **kw: proc.Result(tuple(argv), 0, "/System/.../SecurityAgent\n", "")
    err_ps = lambda argv, **kw: proc.Result(tuple(argv), 1, "", "ps failed")
    assert rg.default_auth_active(sec_ps) is True
    assert rg.default_auth_active(err_ps) is True
    assert cu_store.get_run(st, out.run_id)["status"] == "pending_verify"


def test_r2_reconcile_requires_two_stable_observations_and_notifies_on_rollback(tmp_path, monkeypatch):
    t0 = 4000.0
    st, kept_root, docker, teams, run_cmd, out = _setup_docker_pending(tmp_path, monkeypatch, "r2b", now_val=t0)
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    teams[str(docker)] = TEAM_B
    t1 = t0 + config.PENDING_VERIFY_GRACE_S + 5.0

    # Obs 1: records observation, does not roll back
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t1, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 0
    # Obs 2 with changed mtime: resets clock, does not roll back
    plist = docker / "Contents" / "Info.plist"
    os.utime(plist, (plist.stat().st_atime + 10, plist.stat().st_mtime + 10))
    t2 = t1 + config.BUNDLE_STABLE_S + 1.0
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t2, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 0
    # Obs 3 unchanged after BUNDLE_STABLE_S: rolls back and queues user notification
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t2 + config.BUNDLE_STABLE_S, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 1
    assert cu_store.get_run(st, out.run_id)["status"] == "restored"
    assert read_app(docker).version == "4.36.0"
    queued = notify._read_automation_queue(st, now=t2 + config.BUNDLE_STABLE_S)
    assert any("rolled back" in title.lower() for title, _body in queued)


def test_r2_reconcile_never_restores_when_running_or_unknown(tmp_path, monkeypatch):
    t0 = 6000.0
    st, kept_root, docker, teams, run_cmd, out = _setup_docker_pending(tmp_path, monkeypatch, "r2c", now_val=t0)
    _make_app(docker, bundle_id="com.docker.docker", version="4.37.0", name="Docker Desktop")
    teams[str(docker)] = TEAM_B
    t1 = t0 + config.PENDING_VERIFY_GRACE_S + 5.0
    t2 = t1 + config.BUNDLE_STABLE_S + 1.0

    # Establish stability
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t1, run_cmd=run_cmd,
        is_running_fn=lambda _p: None, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 0
    # Unknown running state -> fail closed, skip (neither restore nor settle)
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t2, run_cmd=run_cmd,
        is_running_fn=lambda _p: None, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 0
    assert cu_store.get_run(st, out.run_id)["status"] == "pending_verify"
    assert read_app(docker).version == "4.37.0"

    # Confirmed running -> never restore, mark failed + promote to Go back + notify
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t2 + 1.0, run_cmd=run_cmd,
        is_running_fn=lambda _p: True, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 1
    assert cu_store.get_run(st, out.run_id)["status"] == "failed"
    assert read_app(docker).version == "4.37.0"
    assert appguard.kept(kept_root, "com.docker.docker") is not None
    assert any("failed check" in title.lower() for title, _ in notify._read_automation_queue(st, now=t2 + 1.0))


def test_r7_prune_protects_pending_verify_slot_until_row_ttl_expires(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id="com.docker.docker", version="4.36.0", name="Docker Desktop")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    st, kept_root = Store(tmp_path / "r7.db"), tmp_path / "kept"

    # Slot mtime is 1000.0, row finished is 1600.0; orphan slot is also at 1000.0
    rid, slot = _stage_pending_row(
        st, kept_root, docker, bundle_id="com.docker.docker", app_name="Docker Desktop",
        version="4.36.0", run_cmd=run_cmd, finished_at=1600.0,
    )
    os.utime(kept_root / cu_staging.STAGING_DIR / slot, (1000.0, 1000.0))
    orphan = kept_root / cu_staging.STAGING_DIR / "com.example.orphan-abcdef"
    orphan.mkdir(parents=True)
    os.utime(orphan, (1000.0, 1000.0))

    # At 1000 + TTL + 10: slot mtime is past TTL, but row's finished + TTL has NOT expired yet!
    t_mid = 1000.0 + config.PENDING_VERIFY_TTL_S + 10.0
    cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t_mid, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    )
    assert not orphan.exists()
    assert cu_staging.load_staged_slot(kept_root, "com.docker.docker", slot) is not None
    assert cu_store.get_run(st, rid)["status"] == "pending_verify"

    # Once row's finished + TTL expires -> slot discarded and row closed as stopped
    t_exp = 1600.0 + config.PENDING_VERIFY_TTL_S + 1.0
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t_exp, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == 1
    assert cu_store.get_run(st, rid)["status"] == "stopped"
    assert cu_staging.load_staged_slot(kept_root, "com.docker.docker", slot) is None


def test_r8_reconcile_bounds_rows_per_refresh_and_per_row_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    st, kept_root = Store(tmp_path / "r8.db"), tmp_path / "kept"

    for i in range(5):
        bid = f"com.example.app{i}"
        b = _make_app(apps_dir / f"App{i}.app", bundle_id=bid, version="1.0", name=f"App{i}")
        _stage_pending_row(st, kept_root, b, bundle_id=bid, app_name=f"App{i}", version="1.0", run_cmd=run_cmd, finished_at=1000.0 + i)
        _make_app(b, bundle_id=bid, version="2.0", name=f"App{i}")

    t_due = 1000.0 + config.PENDING_VERIFY_GRACE_S + 100.0
    assert cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t_due, run_cmd=run_cmd,
        is_running_fn=lambda _p: False, auth_active_fn=lambda: False, pause=lambda _s: None,
    ) == config.PENDING_VERIFY_MAX_PER_REFRESH
    assert len(cu_store.pending_verifications(st)) == 5 - config.PENDING_VERIFY_MAX_PER_REFRESH

    # Per-row budget caps slow subprocess / retry and defers without rolling back
    seen_timeouts: list[float] = []
    now_clk = [0.0]

    def slow_run(argv, timeout=60, **kw):
        seen_timeouts.append(float(timeout))
        now_clk[0] += 20.0
        return proc.Result(tuple(argv), 1, "", "timed out")

    settled = cu_recovery.reconcile_pending_verifications(
        st, kept_root=kept_root, now=t_due, run_cmd=slow_run, row_budget_s=5.0,
        is_running_fn=lambda _p: False, auth_active_fn=lambda: False,
        pause=lambda _s: None, clock=lambda: now_clk[0],
    )
    assert settled == 0 and seen_timeouts and all(t <= 5.0 for t in seen_timeouts)
    assert len(cu_store.pending_verifications(st)) == 5 - config.PENDING_VERIFY_MAX_PER_REFRESH
