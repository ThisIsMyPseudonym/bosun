"""Tests for migration v16 (`in_app_updates`), query allow-list, pruning, and computer-use store."""

from __future__ import annotations

import sqlite3
import time

from bosun import datamodel, machine, migrations, query
from bosun.computer_use import store as cu_store
from bosun.models import Item, Source
from bosun.serialize import item_to_dict
from bosun.store import Store


def test_migration_v16_tables_views_query_and_no_screenshot_columns(tmp_path):
    st = Store(tmp_path / "bosun.db")
    assert migrations.latest_version() == 16
    assert migrations.current_version(st._db) == 16
    # Idempotent re-open
    assert migrations.migrate(sqlite3.connect(st.path), st.path) == []

    # Tables and view exist with zero screenshot/image columns
    with st._tx() as db:
        runs_cols = [r[1] for r in db.execute("PRAGMA table_info(in_app_runs)").fetchall()]
        verdicts_cols = [r[1] for r in db.execute("PRAGMA table_info(in_app_verdicts)").fetchall()]
        view_cols = [r[1] for r in db.execute("PRAGMA table_info(v_in_app_runs)").fetchall()]

    for forbidden in ("screenshot", "image", "png", "frame", "blob"):
        assert not any(forbidden in c.lower() for c in runs_cols), runs_cols
        assert not any(forbidden in c.lower() for c in verdicts_cols), verdicts_cols
        assert not any(forbidden in c.lower() for c in view_cols), view_cols

    expected_run_cols = {
        "id", "trace_id", "item_key", "bundle_id", "app_name", "tier", "plan",
        "version_before", "version_wanted", "version_after", "status", "step",
        "reason", "restored", "actor", "created", "finished",
    }
    assert expected_run_cols <= set(runs_cols)
    assert set(verdicts_cols) == {"bundle_id", "installed", "available", "verdict", "checked_at"}
    assert "v_in_app_runs" in query.VIEWS
    assert "in_app_runs" in query.READABLE
    assert "in_app_verdicts" in query.READABLE
    assert query.run(st.path, "SELECT * FROM v_in_app_runs")["rows"] == []
    assert query.run(st.path, "SELECT * FROM in_app_verdicts")["rows"] == []
    assert "v_in_app_runs" in datamodel.render()


def test_in_app_runs_crud_redaction_recovery_and_pruning(tmp_path):
    st = Store(tmp_path / "bosun.db")
    t0 = 1_700_000_000.0
    secret = "ghp_" + "A" * 30

    rid = cu_store.create_run(
        st,
        trace_id="a" * 32,
        item_key="mac-app:com.tinyspeck.slackmacgap",
        bundle_id="com.tinyspeck.slackmacgap",
        app_name="Slack",
        tier=1,
        plan="squirrel",
        version_before="4.40.0",
        version_wanted="4.41.0",
        actor="user",
        now=t0,
    )
    assert cu_store.active_run(st) is not None
    assert cu_store.active_run(st)["id"] == rid

    cu_store.update_run(st, rid, step="open_check", reason=f"checking {secret}")
    row = cu_store.get_run(st, rid)
    assert row is not None
    assert row["step"] == "open_check"
    assert secret not in row["reason"] and "[redacted]" in row["reason"]

    # Recover running marks interrupted
    assert cu_store.recover_running(st, now=t0 + 5.0) == 1
    assert cu_store.active_run(st) is None
    assert cu_store.get_run(st, rid)["status"] == "interrupted"

    # Finish another run cleanly and query by trace / item
    rid2 = cu_store.create_run(
        st,
        trace_id="b" * 32,
        item_key="mac-app:com.tinyspeck.slackmacgap",
        bundle_id="com.tinyspeck.slackmacgap",
        app_name="Slack",
        tier=1,
        plan="squirrel",
        version_before="4.40.0",
        version_wanted="4.41.0",
        actor="agent:claude",
        now=t0 + 10.0,
    )
    cu_store.finish_run(
        st,
        rid2,
        status="restored",
        step="after_check",
        version_after="4.40.0",
        reason=f"signer mismatch {secret}",
        restored=True,
        now=t0 + 20.0,
    )
    by_trace = cu_store.get_by_trace(st, "b" * 32)
    assert by_trace is not None
    assert by_trace["status"] == "restored" and by_trace["restored"] == 1
    assert secret not in by_trace["reason"]
    latest = cu_store.latest_for_item(st, "mac-app:com.tinyspeck.slackmacgap")
    assert latest is not None and latest["id"] == rid2

    # Create a still-running row that pruning must keep
    rid3 = cu_store.create_run(
        st,
        trace_id="c" * 32,
        item_key="mac-app:com.example.sparkleapp",
        bundle_id="com.example.sparkleapp",
        app_name="SparkleApp",
        tier=1,
        plan="sparkle",
        version_before="2.0.0",
        version_wanted="2.1.0",
        actor="user",
        now=t0,
    )
    pruned = st._prune_records(now=t0 + 400 * 86400)
    assert pruned["in_app_runs"] == 2
    assert cu_store.get_run(st, rid) is None
    assert cu_store.get_run(st, rid2) is None
    assert cu_store.get_run(st, rid3) is not None


def test_in_app_verdicts_ttl_and_version_scoping(tmp_path):
    st = Store(tmp_path / "bosun.db")
    t0 = 1_700_000_000.0

    cu_store.record_verdict(st, "com.tinyspeck.slackmacgap", "4.40.0", "4.41.0", "not_offered", now=t0)
    assert cu_store.is_not_offered(st, "com.tinyspeck.slackmacgap", "4.40.0", "4.41.0", now=t0 + 60.0) is True
    # Different available version is NOT hidden by stale not_offered
    assert cu_store.is_not_offered(st, "com.tinyspeck.slackmacgap", "4.40.0", "4.42.0", now=t0 + 60.0) is False
    # Different installed version is NOT hidden
    assert cu_store.is_not_offered(st, "com.tinyspeck.slackmacgap", "4.40.1", "4.41.0", now=t0 + 60.0) is False
    # Past 24-hour TTL expires
    assert cu_store.is_not_offered(st, "com.tinyspeck.slackmacgap", "4.40.0", "4.41.0", now=t0 + 24 * 3600 + 1) is False

    pruned = st._prune_records(now=t0 + 400 * 86400)
    assert pruned["in_app_verdicts"] == 1


def test_in_app_reader_filters_eligible_apps_and_respects_not_offered_and_mac_gate(tmp_path, monkeypatch):
    st = Store(tmp_path / "bosun.db")
    now = time.time()

    slack = Item(Source.MAC_APP, "com.tinyspeck.slackmacgap", "Slack", "4.40.0", "4.41.0",
                 location="/Applications/Slack.app", self_updates=True)
    sparkle = Item(Source.MAC_APP, "com.example.sparkleapp", "SparkleApp", "2.0.0", "2.1.0",
                   location="/Applications/SparkleApp.app", self_updates=True,
                   updater="confirmed", updater_name="the app's own update feed")
    word = Item(Source.MAC_APP, "com.microsoft.Word", "Microsoft Word", "16.80", "16.81",
                location="/Applications/Microsoft Word.app", self_updates=True)
    chrome = Item(Source.MAC_APP, "com.google.Chrome", "Google Chrome", "130.0", "131.0",
                  location="/Applications/Google Chrome.app", self_updates=True, kind="browser")
    not_self = Item(Source.MAC_APP, "com.example.manual", "Manual", "1.0", "2.0",
                    location="/Applications/Manual.app", self_updates=False)
    held_snap = Item(Source.MAC_APP, "com.hnc.Discord", "Discord", "0.0.340", "0.0.345",
                     location="/Applications/Discord.app", self_updates=True, updater="not_offered")
    st.save_snapshot([item_to_dict(i) for i in (slack, sparkle, word, chrome, not_self, held_snap)], [])

    # Off macOS -> empty
    monkeypatch.setattr(machine, "IS_MAC", False)
    assert cu_store.in_app_reader(st, now=now) == ()

    # On macOS -> Slack and SparkleApp only (no MAU, no browser, no non-self-updating, no not_offered)
    monkeypatch.setattr(machine, "IS_MAC", True)
    events = cu_store.in_app_reader(st, now=now)
    by_bid = {ev.bundle_id: ev for ev in events}
    assert set(by_bid) == {"com.tinyspeck.slackmacgap", "com.example.sparkleapp"}
    assert by_bid["com.tinyspeck.slackmacgap"].item_key == slack.key
    assert by_bid["com.tinyspeck.slackmacgap"].version == "4.41.0"

    # Recording a not_offered verdict hides Slack for 4.41.0
    cu_store.record_verdict(st, "com.tinyspeck.slackmacgap", "4.40.0", "4.41.0", "not_offered", now=now)
    events2 = cu_store.in_app_reader(st, now=now + 60.0)
    assert {ev.bundle_id for ev in events2} == {"com.example.sparkleapp"}
