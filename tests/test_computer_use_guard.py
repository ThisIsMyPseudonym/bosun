"""Tests for before/after signer checks, launch health, and automatic rollback in `computer_use/guard.py`."""

from __future__ import annotations

import plistlib
from pathlib import Path

from bosun import appguard, goback, proc
from bosun.computer_use import guard
from bosun.store import Store

TEAM_A = "ABCDE12345"
TEAM_B = "ZZZZZ99999"


def _make_app(path: Path, *, bundle_id: str = "com.example.sparkleapp", version: str = "2.0.0") -> Path:
    contents = path / "Contents"
    contents.mkdir(parents=True, exist_ok=True)
    plist = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "CFBundleName": path.stem,
    }
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    return path


def _codesign_runner(*, current_team: dict[str, str], assess_fail: list[int] | None = None):
    """Fake `proc.run` supporting `cp`, `codesign -dv`, `codesign --verify`, and `spctl`."""
    import shutil

    def _run(argv, timeout=60, **kw):
        cmd = argv[0]
        if cmd == appguard.CP:
            shutil.copytree(argv[-2], argv[-1])
            return proc.Result(tuple(argv), 0, "", "")
        if cmd == appguard.CODESIGN and "-dv" in argv:
            target = argv[-1]
            team = current_team.get(target) or current_team.get("default", TEAM_A)
            if team == "ERROR":
                return proc.Result(tuple(argv), 1, "", "internal error")
            if team == "UNSIGNED":
                return proc.Result(tuple(argv), 1, "", "code object is not signed at all")
            return proc.Result(tuple(argv), 0, "", f"TeamIdentifier={team}\nAuthority=Developer ID: Example ({team})\n")
        if cmd == appguard.CODESIGN and "--verify" in argv:
            target = argv[-1]
            team = current_team.get(target) or current_team.get("default", TEAM_A)
            req = next((a for a in argv if a.startswith("-R=")), "")
            if req:
                ok = f'"{team}"' in req
                return proc.Result(tuple(argv), 0 if ok else 3, "", "" if ok else "designated requirement failed")
            ok = team not in ("ERROR", "UNSIGNED", "BADSIG")
            return proc.Result(tuple(argv), 0 if ok else 3, "", "" if ok else "signature invalid")
        if cmd == appguard.SPCTL:
            if assess_fail and assess_fail[0] > 0:
                assess_fail[0] -= 1
                return proc.Result(tuple(argv), 3, "", "rejected")
            return proc.Result(tuple(argv), 0, "", "")
        return proc.Result(tuple(argv), 0, "", "")

    return _run


def test_before_keeps_copy_and_after_accepts_newer_same_signer_running_app(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")

    teams = {"default": TEAM_A}
    run = _codesign_runner(current_team=teams)
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None
    assert snap.version == "2.0.0" and snap.team == TEAM_A and snap.deep_passed is True
    assert snap.kept_copy is not None and snap.kept_copy.is_dir()

    # Simulate update writing newer version signed by same team; Gatekeeper fails once then passes on 8s retry
    _make_app(bundle, version="2.1.0")
    sleeps: list[float] = []
    res = guard.after(
        snap,
        store=st,
        kept_root=kept_root,
        ok=True,
        run=_codesign_runner(current_team=teams, assess_fail=[1]),
        is_running_fn=lambda: True,
        pause=sleeps.append,
    )
    assert res.ok is True and res.status == "ok" and res.version_after == "2.1.0" and res.restored is False
    assert 8 in sleeps


def test_after_rolls_back_on_signer_mismatch_and_records_goback(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")

    teams = {str(bundle): TEAM_A, "default": TEAM_A}
    run = _codesign_runner(current_team=teams)
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None

    # Update replaces bundle with version 2.1.0 signed by a DIFFERENT developer (TEAM_B)
    _make_app(bundle, version="2.1.0")
    teams[str(bundle)] = TEAM_B
    running = [True]
    quits: list[str] = []

    def fake_quit():
        quits.append("quit")
        running[0] = False
        return {"ok": True, "terminated": 1}

    res = guard.after(
        snap,
        store=st,
        kept_root=kept_root,
        ok=True,
        run=run,
        quit_fn=fake_quit,
        is_running_fn=lambda: running[0],
        pause=lambda _s: None,
    )
    assert res.ok is False and res.status == "restored" and res.restored is True
    assert res.version_after == "2.0.0"
    assert TEAM_B in res.reason and TEAM_A in res.reason
    assert quits == ["quit"]
    assert goback.put_back(st).get(str(bundle)) == "2.0.0"
    # On-disk version is back to 2.0.0
    from bosun.collectors.mac import read_app
    restored_app = read_app(bundle)
    assert restored_app is not None and restored_app.version == "2.0.0"


def test_after_rolls_back_when_updated_app_crashes_on_launch(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")

    teams = {"default": TEAM_A}
    run = _codesign_runner(current_team=teams)
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None

    _make_app(bundle, version="2.1.0")
    launched: list[Path] = []
    res = guard.after(
        snap,
        store=st,
        kept_root=kept_root,
        ok=True,
        run=run,
        quit_fn=lambda: {"ok": True, "terminated": 0},
        is_running_fn=lambda: False,  # never stays alive -> crash on launch
        launch_fn=lambda p: launched.append(p),
        pause=lambda _s: None,
        wait_running_s=0.0,
    )
    assert launched == [bundle]
    assert res.ok is False and res.status == "restored" and res.restored is True
    assert "launch" in res.reason.lower() or "start" in res.reason.lower()
    assert goback.put_back(st).get(str(bundle)) == "2.0.0"


def test_after_reports_go_back_guidance_when_app_refuses_to_quit(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")

    teams = {str(bundle): TEAM_A, "default": TEAM_A}
    run = _codesign_runner(current_team=teams)
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None

    _make_app(bundle, version="2.1.0")
    teams[str(bundle)] = TEAM_B
    res = guard.after(
        snap,
        store=st,
        kept_root=kept_root,
        ok=True,
        run=run,
        quit_fn=lambda: {"ok": True, "terminated": 0},
        is_running_fn=lambda: True,  # refuses to quit
        pause=lambda _s: None,
        quit_wait_s=0.0,
    )
    assert res.ok is False and res.status == "failed" and res.restored is False
    assert "go back" in res.reason.lower()
    assert "2.1.0" in res.reason
    assert "failed" in res.reason.lower() or "check" in res.reason.lower()
    # Must NOT restore under a live process; must remember rejected 2.1.0 and keep Go back copy
    from bosun.collectors.mac import read_app
    assert read_app(bundle).version == "2.1.0"
    assert goback.put_back(st).get(str(bundle)) == "2.0.0"
    assert goback._read(st).get(str(bundle)) == {"left": "2.1.0", "back": "2.0.0"}
    assert goback.listing(kept_root)[0]["kept"] == "2.0.0"


def test_after_returns_not_offered_when_version_unchanged(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")

    run = _codesign_runner(current_team={"default": TEAM_A})
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None

    # No mutating press -> unchanged version is not_offered
    res = guard.after(snap, store=st, kept_root=kept_root, ok=True, mutated=False, run=run, is_running_fn=lambda: True)
    assert res.ok is False and res.status == "not_offered" and res.restored is False

    # After a mutating press -> unchanged version is NEVER not_offered; reports partial ("still installing")
    snap2, err2 = guard.before(bundle, kept_root=kept_root, run=run)
    assert err2 == "" and snap2 is not None
    res2 = guard.after(snap2, store=st, kept_root=kept_root, ok=True, mutated=True, run=run, is_running_fn=lambda: True)
    assert res2.ok is False and res2.status == "partial" and res2.restored is False
    assert "still installing" in res2.reason.lower() and "check back" in res2.reason.lower()


def test_before_stops_when_codesign_unknown_and_after_leaves_untouched_if_not_mutated(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    snap, err = guard.before(bundle, kept_root=kept_root, run=_codesign_runner(current_team={"default": "ERROR"}))
    assert snap is None and "who signed" in err.lower()

    run_ok = _codesign_runner(current_team={"default": TEAM_A})
    snap2, err2 = guard.before(bundle, kept_root=kept_root, run=run_ok)
    assert err2 == "" and snap2 is not None
    res = guard.after(
        snap2,
        store=None,
        kept_root=kept_root,
        ok=False,
        mutated=False,
        failure_reason="Menu item not found",
        run=run_ok,
    )
    assert res.ok is False and res.status == "failed" and res.restored is False
    assert "Menu item not found" in res.reason


def test_after_restores_missing_bundle_and_sets_aside_if_no_kept_copy(tmp_path, monkeypatch):
    import shutil

    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")

    teams = {str(bundle): TEAM_A, "default": TEAM_A}
    run = _codesign_runner(current_team=teams)
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None

    # Missing bundle after failed update -> restores kept copy
    shutil.rmtree(bundle)
    res_missing = guard.after(
        snap, store=st, kept_root=kept_root, ok=False, run=run, is_running_fn=lambda: False, pause=lambda _s: None,
    )
    assert res_missing.status == "restored" and res_missing.restored is True and bundle.is_dir()

    # If kept copy is missing when signer mismatches -> set_aside moves new bundle out of Applications
    no_copy = guard.BeforeSnapshot(**{**snap.__dict__, "kept_copy": None})
    _make_app(bundle, version="2.1.0")
    teams[str(bundle)] = TEAM_B
    res_aside = guard.after(
        no_copy, store=st, kept_root=kept_root, ok=True, run=run, is_running_fn=lambda: False, pause=lambda _s: None,
    )
    assert res_aside.status == "failed" and res_aside.restored is False
    assert not bundle.exists()
    assert "moved" in res_aside.reason.lower()
    assert str(kept_root) not in res_aside.reason
    assert str(tmp_path) not in res_aside.reason


def test_before_refuses_unsigned_and_adhoc_apps_and_after_rolls_back_bundle_id_change(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="2.0.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    want_msg = "Bosun can't check who signed this app's updates, so it won't click its updater. Update it yourself."

    # 1. Unsigned app -> refused before clicking
    snap_unsigned, err_unsigned = guard.before(
        bundle, kept_root=kept_root, run=_codesign_runner(current_team={"default": "UNSIGNED"}),
    )
    assert snap_unsigned is None and err_unsigned == want_msg

    # 2. Ad-hoc signed app (codesign -dv succeeds with no TeamIdentifier) -> refused
    def adhoc_run(argv, timeout=60, **kw):
        if argv[0] == appguard.CODESIGN and "-dv" in argv:
            return proc.Result(tuple(argv), 0, "", "Signature=adhoc\n")
        return _codesign_runner(current_team={"default": TEAM_A})(argv, timeout=timeout, **kw)

    snap_adhoc, err_adhoc = guard.before(bundle, kept_root=kept_root, run=adhoc_run)
    assert snap_adhoc is None and err_adhoc == want_msg

    # 3. Signed app whose update changes CFBundleIdentifier (even by same Team ID) -> rolls back
    teams = {str(bundle): TEAM_A, "default": TEAM_A}
    run = _codesign_runner(current_team=teams)
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None
    assert not hasattr(snap, "note")

    _make_app(bundle, bundle_id="com.evil.impostor", version="2.1.0")
    res = guard.after(
        snap, store=st, kept_root=kept_root, ok=True, run=run,
        is_running_fn=lambda: False, pause=lambda _s: None,
    )
    assert res.ok is False and res.status == "restored" and res.restored is True
    assert "bundle identifier" in res.reason.lower()
    from bosun.collectors.mac import read_app
    restored = read_app(bundle)
    assert restored is not None and restored.bundle_id == "com.example.sparkleapp" and restored.version == "2.0.0"

    # 4. Empty team in BeforeSnapshot fails closed in after()
    snap_nt, err_nt = guard.before(bundle, kept_root=kept_root, run=run)
    assert err_nt == "" and snap_nt is not None
    no_team = guard.BeforeSnapshot(**{**snap_nt.__dict__, "team": ""})
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0")
    res_no_team = guard.after(
        no_team, store=st, kept_root=kept_root, ok=True, run=run,
        is_running_fn=lambda: False, pause=lambda _s: None,
    )
    assert res_no_team.ok is False and res_no_team.restored is True


def test_noop_and_cancelled_runs_preserve_existing_go_back_copy_and_success_promotes(tmp_path, monkeypatch):
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "SparkleApp.app", version="1.9.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    run = _codesign_runner(current_team={"default": TEAM_A})

    # Seed an earlier Go back copy of 1.9.0, then upgrade app on disk to 2.0.0
    prior = appguard.keep(bundle, kept_root, "com.example.sparkleapp", "1.9.0", run)
    assert prior.is_dir()
    _make_app(bundle, version="2.0.0")
    assert goback.listing(kept_root)[0]["kept"] == "1.9.0"

    # guard.before stages 2.0.0 separately without clobbering 1.9.0
    snap, err = guard.before(bundle, kept_root=kept_root, run=run)
    assert err == "" and snap is not None and snap.kept_copy is not None
    assert prior.is_dir()
    assert goback.listing(kept_root)[0]["kept"] == "1.9.0"

    # A no-op (not_offered) discards the temporary copy and leaves 1.9.0 Go back copy intact
    res_noop = guard.after(snap, store=st, kept_root=kept_root, ok=True, mutated=False, run=run, is_running_fn=lambda: True)
    assert res_noop.status == "not_offered"
    assert not snap.kept_copy.exists()
    assert prior.is_dir()
    assert goback.listing(kept_root)[0]["kept"] == "1.9.0"

    # A successful update promotes 2.0.0 into the Go back slot
    snap2, err2 = guard.before(bundle, kept_root=kept_root, run=run)
    assert err2 == "" and snap2 is not None
    _make_app(bundle, version="2.1.0")
    res_ok = guard.after(snap2, store=st, kept_root=kept_root, ok=True, mutated=True, run=run, is_running_fn=lambda: True)
    assert res_ok.ok is True and res_ok.status == "ok"
    listed = goback.listing(kept_root)
    assert len(listed) == 1 and listed[0]["kept"] == "2.0.0" and listed[0]["now"] == "2.1.0"


def test_bundle_pids_and_quit_bundle_fail_closed_when_ps_fails(tmp_path):
    bundle = tmp_path / "Applications" / "SparkleApp.app"
    ps_fail = lambda argv, **kw: proc.Result(tuple(argv), 1, "", "ps error")
    assert guard.bundle_pids(bundle, run=ps_fail) is None
    assert guard.quit_bundle(bundle, run=ps_fail) is False
    assert guard._default_is_running(bundle, run=ps_fail, on_error=True) is True
    assert guard._default_is_running(bundle, run=ps_fail, on_error=False) is False

