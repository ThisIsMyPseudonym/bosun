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
    vivaldi = Item(Source.MAC_APP, "com.vivaldi.Vivaldi", "Vivaldi", "7.0", "7.1",
                   location="/Applications/Vivaldi.app", self_updates=True, kind="browser")
    chrome = Item(Source.MAC_APP, "com.google.Chrome", "Google Chrome", "130.0", "131.0",
                  location="/Applications/Google Chrome.app", self_updates=True, kind="browser")
    not_self = Item(Source.MAC_APP, "com.example.manual", "Manual", "1.0", "2.0",
                    location="/Applications/Manual.app", self_updates=False)
    held_snap = Item(Source.MAC_APP, "com.hnc.Discord", "Discord", "0.0.340", "0.0.345",
                     location="/Applications/Discord.app", self_updates=True, updater="not_offered")
    st.save_snapshot([item_to_dict(i) for i in (slack, sparkle, word, vivaldi, chrome, not_self, held_snap)], [])

    # Off macOS -> empty
    monkeypatch.setattr(machine, "IS_MAC", False)
    assert cu_store.in_app_reader(st, now=now) == ()

    # On macOS -> Slack, SparkleApp, and Chrome (no MAU, no unsupported browser, no non-self-updating, no not_offered)
    monkeypatch.setattr(machine, "IS_MAC", True)
    events = cu_store.in_app_reader(st, now=now)
    by_bid = {ev.bundle_id: ev for ev in events}
    assert set(by_bid) == {"com.tinyspeck.slackmacgap", "com.example.sparkleapp", "com.google.Chrome"}
    assert by_bid["com.tinyspeck.slackmacgap"].item_key == slack.key
    assert by_bid["com.tinyspeck.slackmacgap"].version == "4.41.0"
    assert by_bid["com.google.Chrome"].app == "chrome"

    # Recording a not_offered verdict hides Slack for 4.41.0
    cu_store.record_verdict(st, "com.tinyspeck.slackmacgap", "4.40.0", "4.41.0", "not_offered", now=now)
    events2 = cu_store.in_app_reader(st, now=now + 60.0)
    assert {ev.bundle_id for ev in events2} == {"com.example.sparkleapp", "com.google.Chrome"}


def test_crash_recovery_runs_after_check_on_changed_bundle_and_respects_running_state(tmp_path, monkeypatch):
    import plistlib
    import shutil
    from bosun import appguard, goback, proc
    from bosun.collectors.mac import read_app
    from bosun.computer_use import guard

    TEAM_A, TEAM_B = "ABCDE12345", "ZZZZZ99999"
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    def make_app(path: Path, version: str, bundle_id: str = "com.example.sparkleapp") -> Path:
        (path / "Contents").mkdir(parents=True, exist_ok=True)
        (path / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": bundle_id, "CFBundleShortVersionString": version,
            "CFBundleVersion": version, "CFBundleName": path.stem,
        }))
        return path

    def make_run(teams: dict[str, str]):
        def _run(argv, timeout=60, **kw):
            if argv[0] == appguard.CP:
                shutil.copytree(argv[-2], argv[-1])
                return proc.Result(tuple(argv), 0, "", "")
            if argv[0] == appguard.CODESIGN and "-dv" in argv:
                team = teams.get(argv[-1]) or teams.get("default", TEAM_A)
                return proc.Result(tuple(argv), 0, "", f"TeamIdentifier={team}\nAuthority=Dev ({team})\n")
            if argv[0] == appguard.CODESIGN and "--verify" in argv:
                team = teams.get(argv[-1]) or teams.get("default", TEAM_A)
                req = next((a for a in argv if a.startswith("-R=")), "")
                ok = (f'"{team}"' in req) if req else True
                return proc.Result(tuple(argv), 0 if ok else 3, "", "" if ok else "mismatch")
            return proc.Result(tuple(argv), 0, "", "")
        return _run

    from pathlib import Path

    # 1. Interrupted run with kept copy + changed bundle + SAME signer -> recorded ok + Go back promoted
    bundle1 = make_app(apps_dir / "GoodApp.app", "2.0.0", "com.example.good")
    st1 = Store(tmp_path / "r1.db")
    kept1 = tmp_path / "k1"
    run1 = make_run({"default": TEAM_A})
    snap1, err1 = guard.before(bundle1, kept_root=kept1, run=run1)
    assert err1 == "" and snap1 is not None
    rid1 = cu_store.create_run(
        st1, trace_id="1" * 32, item_key="mac-app:com.example.good", bundle_id="com.example.good",
        app_name="GoodApp", version_before="2.0.0", version_wanted="2.1.0", now=100.0,
    )
    make_app(bundle1, "2.1.0", "com.example.good")
    assert cu_store.recover_running(st1, now=200.0, kept_root=kept1, run_cmd=run1, pause=lambda _s: None) == 1
    row1 = cu_store.get_run(st1, rid1)
    assert row1 is not None and row1["status"] == "ok" and row1["version_after"] == "2.1.0"
    assert goback.listing(kept1)[0]["kept"] == "2.0.0"

    # 2. Interrupted run + DIFFERENT signer + NOT running -> rolled back cleanly
    bundle2 = make_app(apps_dir / "BadStopped.app", "2.0.0", "com.example.badstopped")
    st2 = Store(tmp_path / "r2.db")
    kept2 = tmp_path / "k2"
    teams2 = {str(bundle2): TEAM_A, "default": TEAM_A}
    run2 = make_run(teams2)
    snap2, err2 = guard.before(bundle2, kept_root=kept2, run=run2)
    assert err2 == "" and snap2 is not None
    rid2 = cu_store.create_run(
        st2, trace_id="2" * 32, item_key="mac-app:com.example.badstopped", bundle_id="com.example.badstopped",
        app_name="BadStopped", version_before="2.0.0", version_wanted="2.1.0", now=100.0,
    )
    make_app(bundle2, "2.1.0", "com.example.badstopped")
    teams2[str(bundle2)] = TEAM_B
    assert cu_store.recover_running(
        st2, now=200.0, kept_root=kept2, run_cmd=run2, is_running_fn=lambda _p: False, pause=lambda _s: None,
    ) == 1
    row2 = cu_store.get_run(st2, rid2)
    assert row2 is not None and row2["status"] == "restored" and row2["restored"] == 1
    assert read_app(bundle2).version == "2.0.0"
    assert goback.put_back(st2).get(str(bundle2)) == "2.0.0"

    # 3. Interrupted run + DIFFERENT signer + STILL RUNNING -> warn only, never restore under live process
    bundle3 = make_app(apps_dir / "BadRunning.app", "2.0.0", "com.example.badrunning")
    st3 = Store(tmp_path / "r3.db")
    kept3 = tmp_path / "k3"
    teams3 = {str(bundle3): TEAM_A, "default": TEAM_A}
    run3 = make_run(teams3)
    snap3, err3 = guard.before(bundle3, kept_root=kept3, run=run3)
    assert err3 == "" and snap3 is not None
    rid3 = cu_store.create_run(
        st3, trace_id="3" * 32, item_key="mac-app:com.example.badrunning", bundle_id="com.example.badrunning",
        app_name="BadRunning", version_before="2.0.0", version_wanted="2.1.0", now=100.0,
    )
    make_app(bundle3, "2.1.0", "com.example.badrunning")
    teams3[str(bundle3)] = TEAM_B
    assert cu_store.recover_running(
        st3, now=200.0, kept_root=kept3, run_cmd=run3, is_running_fn=lambda _p: True, pause=lambda _s: None,
    ) == 1
    row3 = cu_store.get_run(st3, rid3)
    assert row3 is not None and row3["status"] == "failed" and row3["restored"] == 0
    assert "2.1.0" in row3["reason"] and "go back" in row3["reason"].lower()
    assert read_app(bundle3).version == "2.1.0"  # never restored under live process
    assert goback._read(st3).get(str(bundle3)) == {"left": "2.1.0", "back": "2.0.0"}
    assert goback.listing(kept3)[0]["kept"] == "2.0.0"

    # 4. Interrupted run + UNCHANGED bundle -> marked interrupted and staged copy discarded
    bundle4 = make_app(apps_dir / "Unchanged.app", "2.0.0", "com.example.unchanged")
    st4 = Store(tmp_path / "r4.db")
    kept4 = tmp_path / "k4"
    run4 = make_run({"default": TEAM_A})
    snap4, err4 = guard.before(bundle4, kept_root=kept4, run=run4)
    assert err4 == "" and snap4 is not None and snap4.kept_copy is not None
    rid4 = cu_store.create_run(
        st4, trace_id="4" * 32, item_key="mac-app:com.example.unchanged", bundle_id="com.example.unchanged",
        app_name="Unchanged", version_before="2.0.0", version_wanted="2.1.0", now=100.0,
    )
    assert cu_store.recover_running(st4, now=200.0, kept_root=kept4, run_cmd=run4, pause=lambda _s: None) == 1
    row4 = cu_store.get_run(st4, rid4)
    assert row4 is not None and row4["status"] == "interrupted"
    assert not snap4.kept_copy.exists()

    # 5. Interrupted run with permanent appguard.kept copy + bundle ID change + missing bundle + no kept copy
    bundle5 = make_app(apps_dir / "PermApp.app", "2.0.0", "com.example.perm")
    st5 = Store(tmp_path / "r5.db")
    kept5 = tmp_path / "k5"
    run5 = make_run({"default": TEAM_A})
    appguard.keep(bundle5, kept5, "com.example.perm", "2.0.0", run5)
    rid5 = cu_store.create_run(
        st5, trace_id="5" * 32, item_key="mac-app:com.example.perm", bundle_id="com.example.perm",
        app_name="PermApp", version_before="2.0.0", version_wanted="2.1.0", now=100.0,
    )
    make_app(bundle5, "2.1.0", "com.evil.perm")
    rid6 = cu_store.create_run(
        st5, trace_id="6" * 32, item_key="mac-app:com.example.nokept", bundle_id="com.example.nokept",
        app_name="NoKept", version_before="1.0.0", version_wanted="2.0.0", now=100.0,
    )
    bundle7 = make_app(apps_dir / "GoneApp.app", "2.0.0", "com.example.gone")
    guard.before(bundle7, kept_root=kept5, run=run5)
    shutil.rmtree(bundle7)
    rid7 = cu_store.create_run(
        st5, trace_id="7" * 32, item_key="mac-app:com.example.gone", bundle_id="com.example.gone",
        app_name="GoneApp", version_before="2.0.0", version_wanted="2.1.0", now=100.0,
    )
    assert cu_store.recover_running(
        st5, now=200.0, kept_root=kept5, run_cmd=run5, is_running_fn=lambda _p: False, pause=lambda _s: None,
    ) == 3
    assert cu_store.get_run(st5, rid5)["status"] == "restored" and read_app(bundle5).bundle_id == "com.example.perm"
    assert cu_store.get_run(st5, rid6)["status"] == "interrupted"
    assert cu_store.get_run(st5, rid7)["status"] == "restored" and read_app(bundle7).version == "2.0.0"
