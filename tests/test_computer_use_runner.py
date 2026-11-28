"""Tests for the Tier 1 Sparkle and Squirrel runner in `bosun.inapp` using fake helper sessions."""

from __future__ import annotations

import json
import plistlib
import shutil
from pathlib import Path
from typing import Any

from bosun import appguard, appupdaters, inapp, machine, proc, trace
from bosun.computer_use import helper as cu_helper, store as cu_store
from bosun.store import Store

AX_DIR = Path(__file__).parent / "fixtures" / "ax"
TEAM_A = "ABCDE12345"
TEAM_B = "ZZZZZ99999"


def _fixture(rel: str) -> dict[str, Any]:
    return {"ok": True, **json.loads((AX_DIR / rel).read_text(encoding="utf-8"))}


def _make_app(path: Path, *, bundle_id: str, version: str, feed: str = "") -> Path:
    contents = path / "Contents"
    contents.mkdir(parents=True, exist_ok=True)
    plist: dict[str, Any] = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "CFBundleName": path.stem,
    }
    if feed:
        plist["SUFeedURL"] = feed
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    return path


def _fake_codesign(teams: dict[str, str]):
    def _run(argv, timeout=60, **kw):
        cmd = argv[0]
        if cmd == appguard.CP:
            shutil.copytree(argv[-2], argv[-1])
            return proc.Result(tuple(argv), 0, "", "")
        if cmd == appguard.CODESIGN and "-dv" in argv:
            team = teams.get(argv[-1]) or teams.get("default", TEAM_A)
            return proc.Result(tuple(argv), 0, "", f"TeamIdentifier={team}\nAuthority=Dev ({team})\n")
        if cmd == appguard.CODESIGN and "--verify" in argv:
            team = teams.get(argv[-1]) or teams.get("default", TEAM_A)
            req = next((a for a in argv if a.startswith("-R=")), "")
            ok = (f'"{team}"' in req) if req else True
            return proc.Result(tuple(argv), 0 if ok else 3, "", "" if ok else "mismatch")
        if cmd == appguard.SPCTL:
            return proc.Result(tuple(argv), 0, "", "")
        return proc.Result(tuple(argv), 0, "", "")

    return _run


class _FakeSession:
    """In-memory fake HelperSession tracking all calls inside a single begin..end session."""

    def __init__(
        self,
        *,
        trees: list[dict[str, Any]],
        running: bool = True,
        on_action=None,
        decline: bool = False,
        reason: str = "in_app_update",
    ) -> None:
        self._trees = list(trees)
        self.running = running
        self.on_action = on_action
        self.decline = decline
        self.reason = reason
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.entered = False
        self.exited = False

    def __enter__(self) -> _FakeSession:
        self.entered = True
        if self.decline:
            raise cu_helper.HelperDeclined("Cancelled by user")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.exited = True

    def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
        p = dict(params or {})
        self.calls.append((verb, p))
        if verb == "state":
            return {"ok": True, "running": self.running, "pids": [1234] if self.running else []}
        if verb == "tree":
            if len(self._trees) > 1:
                return self._trees.pop(0)
            return self._trees[0]
        if verb in ("menu", "press"):
            if self.on_action:
                self.on_action(verb, p)
            return {"ok": True}
        if verb == "quit":
            self.running = False
            return {"ok": True, "terminated": 1}
        return {"ok": True}


def test_sparkle_tier1_happy_path_single_session_and_background_launch(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(
        apps_dir / "SparkleApp.app",
        bundle_id="com.example.sparkleapp",
        version="2.0.0",
        feed="https://example.com/appcast.xml",
    )
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    trace.configure(st.path, "test")

    sessions: list[_FakeSession] = []
    launched: list[Path] = []

    def on_action(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")

    def fake_open(data_dir, *, bundle_id, bundle_path, reason="in_app_update", **kw):
        sess = _FakeSession(
            trees=[
                _fixture("sparkle/2.0.0_before.json"),
                _fixture("sparkle/2.0.0_offered.json"),
                _fixture("sparkle/2.0.0_ready.json"),
            ],
            running=False,  # not running initially -> Bosun launches in background and quits at end
            on_action=on_action,
            reason=reason,
        )
        sessions.append(sess)
        return sess

    def fake_launch(path: Path):
        launched.append(path)
        sessions[-1].running = True

    try:
        out = inapp.run_tier1(
            st,
            tmp_path,
            {
                "key": "mac-app:com.example.sparkleapp",
                "source": "mac-app",
                "package_id": "com.example.sparkleapp",
                "name": "SparkleApp",
                "installed": "2.0.0",
                "available": "2.1.0",
                "location": str(bundle),
                "self_updates": True,
                "updater_name": "the app's own update feed",
            },
            actor="user",
            open_session_fn=fake_open,
            run_cmd=_fake_codesign({"default": TEAM_A}),
            launch_bg_fn=fake_launch,
            pause=lambda _s: None,
        )
    finally:
        trace.configure(None)

    assert out.ok is True and out.status == "ok" and out.version_after == "2.1.0" and out.restored is False
    assert len(sessions) == 1 and sessions[0].entered and sessions[0].exited
    assert sessions[0].reason == "in_app_update"
    assert launched == [bundle]
    verbs = [v for v, _ in sessions[0].calls]
    assert "menu" in verbs and "press" in verbs and verbs[-1] == "quit"
    # Persisted in in_app_runs and trace
    row = cu_store.get_by_trace(st, out.trace_id)
    assert row is not None and row["status"] == "ok" and row["version_after"] == "2.1.0" and row["plan"] == "sparkle"


def test_squirrel_agent_uses_agent_reason_and_records_not_offered_in_asker(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")

    seen_reasons: list[str] = []

    def fake_open(data_dir, *, bundle_id, bundle_path, reason="in_app_update", **kw):
        seen_reasons.append(reason)
        return _FakeSession(
            trees=[
                _fixture("squirrel/4.40.0_before.json"),
                _fixture("squirrel/4.40.0_up_to_date.json"),
            ],
            running=True,
            reason=reason,
        )

    out = inapp.run_tier1(
        st,
        tmp_path,
        {
            "key": "mac-app:com.tinyspeck.slackmacgap",
            "source": "mac-app",
            "package_id": "com.tinyspeck.slackmacgap",
            "name": "Slack",
            "installed": "4.40.0",
            "available": "4.41.0",
            "location": str(bundle),
            "self_updates": True,
        },
        actor="agent:claude",
        open_session_fn=fake_open,
        run_cmd=_fake_codesign({"default": TEAM_A}),
        pause=lambda _s: None,
    )
    assert out.ok is False and out.status == "not_offered" and out.restored is False
    assert seen_reasons == ["agent_in_app_update"]
    assert cu_store.is_not_offered(st, "com.tinyspeck.slackmacgap", "4.40.0", "4.41.0") is True

    # appupdaters.Asker.ask reads the recorded not_offered verdict
    asker = appupdaters.Asker(store=st)
    verdict = asker.ask("com.tinyspeck.slackmacgap", str(bundle), "4.40.0")
    assert verdict.state == appupdaters.NOT_OFFERED


def test_runner_handles_declined_dialog_password_prompt_and_modal_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(
        apps_dir / "SparkleApp.app",
        bundle_id="com.example.sparkleapp",
        version="2.0.0",
        feed="https://example.com/appcast.xml",
    )
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    item = {
        "key": "mac-app:com.example.sparkleapp",
        "source": "mac-app",
        "package_id": "com.example.sparkleapp",
        "name": "SparkleApp",
        "installed": "2.0.0",
        "available": "2.1.0",
        "location": str(bundle),
        "self_updates": True,
        "updater_name": "the app's own update feed",
    }

    # 1. Native dialog cancelled -> cancelled
    out_cancel = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _FakeSession(trees=[], decline=True),
        run_cmd=_fake_codesign({"default": TEAM_A}),
        pause=lambda _s: None,
    )
    assert out_cancel.status == "cancelled" and out_cancel.restored is False

    # 2. Password prompt -> stopped with clear guidance
    out_pw = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _FakeSession(trees=[_fixture("sparkle/2.0.0_password_prompt.json")]),
        run_cmd=_fake_codesign({"default": TEAM_A}),
        pause=lambda _s: None,
    )
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()

    # 3. Open modal blocking menu -> stopped without clicking
    out_modal = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _FakeSession(trees=[_fixture("sparkle/2.0.0_modal_open.json")]),
        run_cmd=_fake_codesign({"default": TEAM_A}),
        pause=lambda _s: None,
    )
    assert out_modal.status == "stopped" and "window" in out_modal.reason.lower()


def test_runner_maps_actor_to_helper_confirmation_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    item = {
        "key": "mac-app:com.tinyspeck.slackmacgap", "source": "mac-app", "package_id": "com.tinyspeck.slackmacgap",
        "name": "Slack", "installed": "4.40.0", "available": "4.41.0", "location": str(bundle), "self_updates": True,
    }
    cases = (
        ("user", "in_app_update"),
        ("agent:claude", "agent_in_app_update"),
        ("assistant", "assistant_in_app_update"),
        ("automation:7", "offer_in_app_update"),
    )
    for actor, want_reason in cases:
        seen: list[str] = []

        def fake_open(data_dir, *, bundle_id, bundle_path, reason="in_app_update", _seen=seen, **kw):
            _seen.append(reason)
            return _FakeSession(trees=[], decline=True, reason=reason)

        inapp.run_tier1(
            st, tmp_path, item, actor=actor, open_session_fn=fake_open,
            run_cmd=_fake_codesign({"default": TEAM_A}), pause=lambda _s: None,
        )
        assert seen == [want_reason], (actor, seen)


def test_declined_and_not_offered_runner_preserves_existing_go_back_copy(tmp_path, monkeypatch):
    from bosun import goback

    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    kept_root = tmp_path / "kept-apps"
    bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.39.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    run_cmd = _fake_codesign({"default": TEAM_A})

    prior = appguard.keep(bundle, kept_root, "com.tinyspeck.slackmacgap", "4.39.0", run_cmd)
    _make_app(bundle, bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    item = {
        "key": "mac-app:com.tinyspeck.slackmacgap", "source": "mac-app", "package_id": "com.tinyspeck.slackmacgap",
        "name": "Slack", "installed": "4.40.0", "available": "4.41.0", "location": str(bundle), "self_updates": True,
    }

    # Declined run discards staged copy and keeps 4.39.0 Go back copy
    out_cancel = inapp.run_tier1(
        st, tmp_path, item, open_session_fn=lambda *a, **kw: _FakeSession(trees=[], decline=True),
        run_cmd=run_cmd, pause=lambda _s: None,
    )
    assert out_cancel.status == "cancelled"
    assert prior.is_dir() and goback.listing(kept_root)[0]["kept"] == "4.39.0"

    # not_offered run discards staged copy and keeps 4.39.0 Go back copy
    out_no = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            trees=[_fixture("squirrel/4.40.0_before.json"), _fixture("squirrel/4.40.0_up_to_date.json")],
        ),
        run_cmd=run_cmd, pause=lambda _s: None,
    )
    assert out_no.status == "not_offered"
    assert prior.is_dir() and goback.listing(kept_root)[0]["kept"] == "4.39.0"
    staging_dir = kept_root / ".in-app-staging"
    assert not staging_dir.exists() or list(staging_dir.iterdir()) == []


def test_runner_proceeds_when_release_notes_say_latest_version_and_never_skips_after_check_once_mutated(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(
        apps_dir / "SparkleApp.app",
        bundle_id="com.example.sparkleapp",
        version="2.0.0",
        feed="https://example.com/appcast.xml",
    )
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    item = {
        "key": "mac-app:com.example.sparkleapp", "source": "mac-app", "package_id": "com.example.sparkleapp",
        "name": "SparkleApp", "installed": "2.0.0", "available": "2.1.0", "location": str(bundle),
        "self_updates": True, "updater_name": "the app's own update feed",
    }

    # 1. Release notes mention "latest version" with Install Update button present -> proceeds to install!
    offered_with_notes = {
        "ok": True,
        "bundle_id": "com.example.sparkleapp",
        "windows": [{
            "id": "e1", "role": "AXWindow", "title": "Software Update", "root": "windows", "path": [0],
            "children": [
                {"id": "e2", "role": "AXStaticText", "title": "", "value": "This is the latest version.", "root": "windows", "path": [0, 0]},
                {"id": "e3", "role": "AXButton", "title": "Install Update", "enabled": True, "actions": ["AXPress"], "root": "windows", "path": [0, 1]},
            ],
        }],
    }

    def on_action(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")

    out = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            trees=[_fixture("sparkle/2.0.0_before.json"), offered_with_notes, _fixture("sparkle/2.0.0_ready.json")],
            on_action=on_action,
        ),
        run_cmd=_fake_codesign({"default": TEAM_A}), pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out.ok is True and out.status == "ok" and out.version_after == "2.1.0"

    # 2. Once Install Update (mutating step) has run, a later "up to date" window must NOT skip guard.after!
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    teams = {str(bundle): TEAM_A, "default": TEAM_A}

    def swap_bad_on_install(verb, params):
        if verb == "press" and params.get("title") == "Install Update":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")
            teams[str(bundle)] = TEAM_B

    now_box = [100.0]

    def clk() -> float:
        return now_box[0]

    def pause(dt: float) -> None:
        now_box[0] += max(dt, 60.0)

    out_mut = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            trees=[
                _fixture("sparkle/2.0.0_before.json"),
                _fixture("sparkle/2.0.0_offered.json"),
                _fixture("sparkle/2.0.0_up_to_date.json"),
            ],
            on_action=swap_bad_on_install,
        ),
        run_cmd=_fake_codesign(teams), pause=pause, clock=clk, restart_wait_s=0.0,
    )
    assert out_mut.status == "restored" and out_mut.restored is True
    assert cu_store.is_not_offered(st, "com.example.sparkleapp", "2.0.0", "2.1.0") is False


def test_direct_menu_polling_activates_app_only_once(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    st = Store(tmp_path / "bosun.db")
    item = {
        "key": "mac-app:com.tinyspeck.slackmacgap", "source": "mac-app", "package_id": "com.tinyspeck.slackmacgap",
        "name": "Slack", "installed": "4.40.0", "available": "4.41.0", "location": str(bundle), "self_updates": True,
    }

    menu_calls: list[dict[str, Any]] = []

    class _PollingMenuSession(_FakeSession):
        def __init__(self) -> None:
            super().__init__(trees=[{"ok": True, "bundle_id": "com.tinyspeck.slackmacgap", "menu_bar": [], "windows": []}])
            self.poll_count = 0

        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            p = dict(params or {})
            self.calls.append((verb, p))
            if verb == "menu":
                menu_calls.append(p)
                titles = p.get("titles") or []
                if "Check for Updates…" in titles:
                    return {"ok": True}
                self.poll_count += 1
                if self.poll_count >= 3 and "Restart to Update" in titles:
                    _make_app(bundle, bundle_id="com.tinyspeck.slackmacgap", version="4.41.0")
                    return {"ok": True}
                return {"ok": False, "error": "menu_item_not_found"}
            return super().call(verb, params=params, **kw)

    out = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _PollingMenuSession(),
        run_cmd=_fake_codesign({"default": TEAM_A}),
        pause=lambda _s: None,
        restart_wait_s=0.0,
    )
    assert out.ok is True
    assert len(menu_calls) >= 4
    assert menu_calls[0].get("activate") is True
    assert all(c.get("activate") is False for c in menu_calls[1:]), menu_calls
