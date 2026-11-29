"""Round 3 follow-up: a pending_verify row must always close, rollback has its own time, and legacy rows bind safely."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bosun import appguard, config, machine
from bosun.computer_use import recovery as cu_recovery, staging as cu_staging, store as cu_store
from bosun.store import Store
from test_computer_use_phase4_plans import TEAM_A, TEAM_B, _make_app, _make_env
from test_computer_use_phase4_review3_reconcile import _stage_pending_row

BID, NAME = "com.docker.docker", "Docker Desktop"


def _docker_env(tmp_path: Path, monkeypatch, teams: dict[str, str] | None = None) -> tuple[Path, Any, Store, Path]:
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    docker = _make_app(apps_dir / "Docker.app", bundle_id=BID, version="4.36.0", name=NAME)
    run_cmd, kill_fn, _ = _make_env(teams or {"default": TEAM_A}, {})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    return docker, run_cmd, Store(tmp_path / "stuck.db"), tmp_path / "kept"


def _reconcile(st: Store, kept_root: Path, run_cmd: Any, *, now: float, **kw: Any) -> int:
    defaults: dict[str, Any] = {
        "run_cmd": run_cmd, "is_running_fn": lambda _p: False, "auth_active_fn": lambda: False,
        "pause": lambda _s: None,
    }
    return cu_recovery.reconcile_pending_verifications(st, kept_root=kept_root, now=now, **{**defaults, **kw})


def test_a_row_that_can_never_be_checked_is_closed_after_the_give_up_age(tmp_path, monkeypatch):
    docker, run_cmd, st, kept_root = _docker_env(tmp_path, monkeypatch)
    rid, slot = _stage_pending_row(
        st, kept_root, docker, bundle_id=BID, app_name=NAME, version="4.36.0", run_cmd=run_cmd, finished_at=1000.0,
    )
    restores: list[Any] = []
    monkeypatch.setattr(appguard, "restore", lambda *a, **k: restores.append(a))

    before = 1000.0 + config.PENDING_VERIFY_GIVE_UP_S - 1.0
    assert _reconcile(st, kept_root, run_cmd, now=before, auth_active_fn=lambda: True) == 0
    assert cu_store.get_run(st, rid)["status"] == "pending_verify"

    after = 1000.0 + config.PENDING_VERIFY_GIVE_UP_S + 1.0
    assert _reconcile(st, kept_root, run_cmd, now=after, auth_active_fn=lambda: True, max_rows=0) == 1
    row = cu_store.get_run(st, rid)
    assert row["status"] == "stopped"
    assert "couldn't confirm" in row["reason"]
    assert restores == []
    assert cu_staging.load_staged_slot(kept_root, BID, slot) is None


def test_a_row_whose_check_always_runs_out_of_time_is_still_closed(tmp_path, monkeypatch):
    docker, run_cmd, st, kept_root = _docker_env(tmp_path, monkeypatch)
    rid, _ = _stage_pending_row(
        st, kept_root, docker, bundle_id=BID, app_name=NAME, version="4.36.0", run_cmd=run_cmd, finished_at=1000.0,
    )
    ticks = iter(range(0, 10_000, 100))
    after = 1000.0 + config.PENDING_VERIFY_GIVE_UP_S + 1.0
    assert _reconcile(st, kept_root, run_cmd, now=after, clock=lambda: float(next(ticks)), row_budget_s=1.0) == 1
    assert cu_store.get_run(st, rid)["status"] == "stopped"


def test_rollback_uses_the_unbounded_runner_not_the_verify_budget(tmp_path, monkeypatch):
    docker, run_cmd, st, kept_root = _docker_env(tmp_path, monkeypatch)
    rid, _ = _stage_pending_row(
        st, kept_root, docker, bundle_id=BID, app_name=NAME, version="4.36.0", run_cmd=run_cmd, finished_at=1000.0,
    )
    bad_run, _, _ = _make_env({"default": TEAM_B}, {})
    seen: list[Any] = []
    monkeypatch.setattr(appguard, "restore", lambda copy, dest, run, **k: seen.append(run))
    t_due = 1000.0 + config.PENDING_VERIFY_GRACE_S + 10.0
    _reconcile(st, kept_root, bad_run, now=t_due, stable_s=0.0)
    assert seen == [bad_run]
    assert cu_store.get_run(st, rid)["status"] == "restored"


def test_a_legacy_row_without_a_slot_binds_only_when_one_slot_exists(tmp_path, monkeypatch):
    docker, run_cmd, st, kept_root = _docker_env(tmp_path, monkeypatch)
    rid, _ = _stage_pending_row(
        st, kept_root, docker, bundle_id=BID, app_name=NAME, version="4.36.0", run_cmd=run_cmd, finished_at=1000.0,
    )
    row = {**cu_store.get_run(st, rid), "kept_slot": ""}
    snap = cu_recovery._snapshot_from_kept(row, kept_root, run=run_cmd, read=cu_recovery.read_app, home=None)
    assert snap is not None and snap.version == "4.36.0"

    cu_staging.stage_before_copy(
        docker, kept_root, bundle_id=BID, app_name=NAME, version="4.36.0",
        build="4.36.0", team=TEAM_A, authority="Dev", deep_passed=False, run=run_cmd,
    )
    assert cu_recovery._snapshot_from_kept(row, kept_root, run=run_cmd, read=cu_recovery.read_app, home=None) is None


def test_the_refresh_budget_gives_one_row_enough_time_for_a_deep_check():
    assert config.PENDING_VERIFY_MAX_PER_REFRESH == 1
    assert config.PENDING_VERIFY_ROW_BUDGET_S >= 90.0
    assert config.PENDING_VERIFY_GIVE_UP_S > config.PENDING_VERIFY_TTL_S
