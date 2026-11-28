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


def _fake_codesign(teams: dict[str, str], *, running: list[Path] | None = None):
    import os
    from bosun import goback

    uid = os.getuid() if hasattr(os, "getuid") else 501

    def _run(argv, timeout=60, **kw):
        cmd = argv[0]
        if cmd == goback.PS:
            paths = list(running) if running is not None else []
            if "pid=" in argv[-1]:
                lines = [f"{1000 + i} {uid} {p}/Contents/MacOS/{p.stem}" for i, p in enumerate(paths)]
            else:
                lines = [f"{p}/Contents/MacOS/{p.stem}" for p in paths]
            return proc.Result(tuple(argv), 0, "\n".join(lines) + ("\n" if lines else ""), "")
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
    running_apps: list[Path] = []
    killed: list[int] = []

    def fake_kill(pid: int, sig: int) -> None:
        killed.append(pid)
        running_apps.clear()

    monkeypatch.setattr("bosun.computer_use.guard.os.kill", fake_kill)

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
        running_apps.append(path)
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
            run_cmd=_fake_codesign({"default": TEAM_A}, running=running_apps),
            launch_bg_fn=fake_launch,
            pause=lambda _s: None,
            restart_wait_s=0.0,
        )
    finally:
        trace.configure(None)

    assert out.ok is True and out.status == "ok" and out.version_after == "2.1.0" and out.restored is False
    assert len(sessions) == 1 and sessions[0].entered and sessions[0].exited
    assert sessions[0].reason == "in_app_update"
    assert launched == [bundle]
    verbs = [v for v, _ in sessions[0].calls]
    assert "menu" in verbs and "press" in verbs
    assert len(killed) == 1 and running_apps == []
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
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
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
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
        pause=lambda _s: None,
    )
    assert out_pw.status == "stopped" and "password" in out_pw.reason.lower()

    # 3. Open modal blocking menu -> stopped without clicking
    out_modal = inapp.run_tier1(
        st, tmp_path, item,
        open_session_fn=lambda *a, **kw: _FakeSession(trees=[_fixture("sparkle/2.0.0_modal_open.json")]),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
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
    run_cmd = _fake_codesign({"default": TEAM_A}, running=[bundle])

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
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]), pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out.ok is True and out.status == "ok" and out.version_after == "2.1.0"

    # 2. Once Install Update (mutating step) has run, a later "up to date" window must NOT skip guard.after!
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    teams = {str(bundle): TEAM_A, "default": TEAM_A}
    live_mut = [bundle]
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", lambda _pid, _sig: live_mut.clear())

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
        run_cmd=_fake_codesign(teams, running=live_mut), pause=pause, clock=clk, restart_wait_s=0.0,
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
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
        pause=lambda _s: None,
        restart_wait_s=0.0,
    )
    assert out.ok is True
    assert len(menu_calls) >= 4
    assert menu_calls[0].get("activate") is True
    assert all(c.get("activate") is False for c in menu_calls[1:]), menu_calls


def test_relaunch_pid_change_succeeds_for_same_signer_rolls_back_for_bad_signer_and_handles_quit_failure(
    tmp_path, monkeypatch,
):
    import os
    from bosun import goback
    from bosun.collectors.mac import read_app

    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(
        apps_dir / "SparkleApp.app",
        bundle_id="com.example.sparkleapp",
        version="2.0.0",
        feed="https://example.com/appcast.xml",
    )
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    uid = os.getuid() if hasattr(os, "getuid") else 501
    exe = f"{bundle}/Contents/MacOS/SparkleApp"

    def make_env(teams: dict[str, str], live_pids: dict[int, str], *, refuse_term: bool = False):
        killed: list[int] = []

        def run_cmd(argv, timeout=60, **kw):
            if argv[0] == goback.PS:
                fmt = argv[-1]
                if "pid=" in fmt:
                    lines = [f"{pid} {uid} {path}" for pid, path in live_pids.items()]
                else:
                    lines = list(live_pids.values())
                return proc.Result(tuple(argv), 0, "\n".join(lines) + ("\n" if lines else ""), "")
            return _fake_codesign(teams)(argv, timeout=timeout, **kw)

        def fake_kill(pid: int, sig: int) -> None:
            killed.append(pid)
            if not refuse_term:
                live_pids.pop(pid, None)

        return run_cmd, fake_kill, killed

    class _StalePidSession(_FakeSession):
        """Simulates a helper pinned to the pre-relaunch PID: once relaunched, state reports not running."""

        def __init__(self, trees, *, pinned_pid: int | None, live_pids: dict[int, str], on_action=None):
            super().__init__(trees=trees, running=pinned_pid in live_pids, on_action=on_action)
            self.pinned_pid = pinned_pid
            self.live_pids = live_pids

        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            if verb == "state":
                self.calls.append((verb, dict(params or {})))
                alive = self.pinned_pid is not None and self.pinned_pid in self.live_pids
                return {"ok": True, "running": alive, "pids": [self.pinned_pid] if alive else []}
            if verb == "quit":
                self.calls.append((verb, dict(params or {})))
                if self.pinned_pid is not None and self.pinned_pid in self.live_pids:
                    self.live_pids.pop(self.pinned_pid, None)
                    return {"ok": True, "terminated": 1}
                return {"ok": True, "terminated": 0}
            return super().call(verb, params=params, **kw)

    item = {
        "key": "mac-app:com.example.sparkleapp", "source": "mac-app", "package_id": "com.example.sparkleapp",
        "name": "SparkleApp", "installed": "2.0.0", "available": "2.1.0", "location": str(bundle),
        "self_updates": True, "updater_name": "the app's own update feed",
    }

    # 1. Same-signer relaunch changes PID 1000 -> 2000 (launched by Bosun): result is OK and PID 2000 is quit!
    st1 = Store(tmp_path / "s1.db")
    live1: dict[int, str] = {}
    run1, kill1, killed1 = make_env({"default": TEAM_A}, live1)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill1)

    def launch1(p: Path) -> None:
        live1[1000] = exe

    def on_relaunch_good(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")
            live1.pop(1000, None)
            live1[2000] = exe

    out_ok = inapp.run_tier1(
        st1, tmp_path / "d1", item,
        open_session_fn=lambda *a, **kw: _StalePidSession(
            [_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
            pinned_pid=1000, live_pids=live1, on_action=on_relaunch_good,
        ),
        run_cmd=run1, launch_bg_fn=launch1, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_ok.ok is True and out_ok.status == "ok" and out_ok.version_after == "2.1.0"
    assert 2000 in killed1 and 2000 not in live1

    # 2. Different-signer relaunch changes PID 1000 -> 3000: quits PID 3000 cleanly, then restores 2.0.0
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    st2 = Store(tmp_path / "s2.db")
    teams2 = {str(bundle): TEAM_A, "default": TEAM_A}
    live2: dict[int, str] = {1000: exe}
    run2, kill2, killed2 = make_env(teams2, live2)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill2)

    def on_relaunch_bad(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")
            teams2[str(bundle)] = TEAM_B
            live2.pop(1000, None)
            live2[3000] = exe

    out_bad = inapp.run_tier1(
        st2, tmp_path / "d2", item,
        open_session_fn=lambda *a, **kw: _StalePidSession(
            [_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
            pinned_pid=1000, live_pids=live2, on_action=on_relaunch_bad,
        ),
        run_cmd=run2, pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out_bad.status == "restored" and out_bad.restored is True and out_bad.version_after == "2.0.0"
    assert 3000 in killed2 and 3000 not in live2
    assert read_app(bundle).version == "2.0.0"

    # 3. Different-signer relaunch + quit fails (PID 4000 stays alive): NO restore under live process, warns clearly
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    st3 = Store(tmp_path / "s3.db")
    teams3 = {str(bundle): TEAM_A, "default": TEAM_A}
    live3: dict[int, str] = {1000: exe}
    run3, kill3, killed3 = make_env(teams3, live3, refuse_term=True)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill3)

    def on_relaunch_stuck(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")
            teams3[str(bundle)] = TEAM_B
            live3.pop(1000, None)
            live3[4000] = exe

    now_box = [100.0]

    def clk() -> float:
        return now_box[0]

    def pause(dt: float) -> None:
        now_box[0] += max(dt, 1.0)

    d3 = tmp_path / "d3"
    out_stuck = inapp.run_tier1(
        st3, d3, item,
        open_session_fn=lambda *a, **kw: _StalePidSession(
            [_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
            pinned_pid=1000, live_pids=live3, on_action=on_relaunch_stuck,
        ),
        run_cmd=run3, pause=pause, clock=clk, restart_wait_s=0.0,
    )
    assert out_stuck.status == "failed" and out_stuck.restored is False
    assert 4000 in killed3 and 4000 in live3
    assert read_app(bundle).version == "2.1.0"  # never restored under live process
    assert "2.1.0" in out_stuck.reason and "go back" in out_stuck.reason.lower()
    assert goback._read(st3).get(str(bundle)) == {"left": "2.1.0", "back": "2.0.0"}
    assert goback.listing(d3 / "kept-apps")[0]["kept"] == "2.0.0"


def test_helper_error_after_mutating_press_still_runs_after_check_and_rollback(tmp_path, monkeypatch):
    from bosun.collectors.mac import read_app

    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(
        apps_dir / "SparkleApp.app",
        bundle_id="com.example.sparkleapp",
        version="2.0.0",
        feed="https://example.com/appcast.xml",
    )
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    item = {
        "key": "mac-app:com.example.sparkleapp", "source": "mac-app", "package_id": "com.example.sparkleapp",
        "name": "SparkleApp", "installed": "2.0.0", "available": "2.1.0", "location": str(bundle),
        "self_updates": True, "updater_name": "the app's own update feed",
    }

    # 1. Helper dies (HelperTimeout) right after Install and Relaunch with bad signer -> rollback STILL happens
    st1 = Store(tmp_path / "h1.db")
    teams1 = {str(bundle): TEAM_A, "default": TEAM_A}
    live1 = [bundle]
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", lambda _pid, _sig: live1.clear())

    class _DieOnFinalPress(_FakeSession):
        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            if verb == "press" and (params or {}).get("title") == "Install and Relaunch":
                _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")
                teams1[str(bundle)] = TEAM_B
                raise cu_helper.HelperTimeout("session watchdog expired")
            return super().call(verb, params=params, **kw)

    out1 = inapp.run_tier1(
        st1, tmp_path / "hd1", item,
        open_session_fn=lambda *a, **kw: _DieOnFinalPress(
            trees=[_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
        ),
        run_cmd=_fake_codesign(teams1, running=live1), pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out1.status == "restored" and out1.restored is True and read_app(bundle).version == "2.0.0"

    # 2. Helper dies mid-run after Install Update (before relaunch), bundle unchanged and valid -> partial, no restore
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    st2 = Store(tmp_path / "h2.db")
    live2 = [bundle]
    killed2: list[int] = []
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", lambda pid, _sig: killed2.append(pid))

    class _DieAfterInstallUpdate(_FakeSession):
        def __init__(self, trees):
            super().__init__(trees=trees)
            self.saw_install = False

        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            if verb == "press" and (params or {}).get("title") == "Install Update":
                self.saw_install = True
                return {"ok": True}
            if verb == "tree" and self.saw_install:
                raise cu_helper.HelperTimeout("session expired during download")
            return super().call(verb, params=params, **kw)

    out2 = inapp.run_tier1(
        st2, tmp_path / "hd2", item,
        open_session_fn=lambda *a, **kw: _DieAfterInstallUpdate(
            trees=[_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json")],
        ),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=live2), pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out2.status == "partial" and out2.restored is False
    assert killed2 == []  # never killed or restored over live unchanged valid app
    assert cu_store.is_not_offered(st2, "com.example.sparkleapp", "2.0.0", "2.1.0") is False

    # 3. Helper dies right after final press with GOOD signer -> verifies and reports ok, session already closed
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    st3 = Store(tmp_path / "h3.db")
    live3 = [bundle]
    sessions3: list[_FakeSession] = []

    class _DieGoodOnFinalPress(_FakeSession):
        def call(self, verb: str, *, params=None, **kw) -> dict[str, Any]:
            if verb == "press" and (params or {}).get("title") == "Install and Relaunch":
                _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")
                raise cu_helper.HelperError("socket closed after press")
            return super().call(verb, params=params, **kw)

    def open3(*a, **kw):
        s = _DieGoodOnFinalPress(
            trees=[_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
        )
        sessions3.append(s)
        return s

    out3 = inapp.run_tier1(
        st3, tmp_path / "hd3", item, open_session_fn=open3,
        run_cmd=_fake_codesign({"default": TEAM_A}, running=live3), pause=lambda _s: None, restart_wait_s=0.0,
    )
    assert out3.ok is True and out3.status == "ok" and out3.version_after == "2.1.0"
    assert sessions3[0].exited is True


def test_slow_install_mid_swap_wait_timeout_partial_and_post_press_password_prompt(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    bundle = _make_app(
        apps_dir / "SparkleApp.app",
        bundle_id="com.example.sparkleapp",
        version="2.0.0",
        feed="https://example.com/appcast.xml",
    )
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    item = {
        "key": "mac-app:com.example.sparkleapp", "source": "mac-app", "package_id": "com.example.sparkleapp",
        "name": "SparkleApp", "installed": "2.0.0", "available": "2.1.0", "location": str(bundle),
        "self_updates": True, "updater_name": "the app's own update feed",
    }

    # 1. Slow install (>20 s) with bundle missing mid-swap (t=10..35), then v2.1.0 appears at t=35 and stays stable
    st1 = Store(tmp_path / "slow1.db")
    t_box = [0.0]
    pressed_at: list[float] = []

    def clk1() -> float:
        return t_box[0]

    def pause1(dt: float) -> None:
        t_box[0] += max(dt, 1.0)
        if pressed_at:
            elapsed = t_box[0] - pressed_at[0]
            if 10.0 <= elapsed < 35.0 and bundle.exists():
                shutil.rmtree(bundle)
            elif elapsed >= 35.0 and not bundle.exists():
                _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.1.0", feed="https://example.com/appcast.xml")

    def on_press1(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            pressed_at.append(t_box[0])

    out_slow = inapp.run_tier1(
        st1, tmp_path / "sd1", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            trees=[_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
            on_action=on_press1,
        ),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
        pause=pause1, clock=clk1,
    )
    assert out_slow.ok is True and out_slow.status == "ok" and out_slow.version_after == "2.1.0"
    assert t_box[0] - pressed_at[0] >= 38.0  # waited past 20 s, through mid-swap, plus stability window
    assert cu_store.is_not_offered(st1, "com.example.sparkleapp", "2.0.0", "2.1.0") is False

    # 2. Timeout passes while still unchanged after mutating press -> partial ("still installing, check back"), NEVER not_offered
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    st2 = Store(tmp_path / "slow2.db")
    t2 = [0.0]

    def pause2(dt: float) -> None:
        t2[0] += max(dt, 50.0)

    out_to = inapp.run_tier1(
        st2, tmp_path / "sd2", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            trees=[_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
        ),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
        pause=pause2, clock=lambda: t2[0],
    )
    assert out_to.ok is False and out_to.status == "partial" and out_to.restored is False
    assert "still installing" in out_to.reason.lower() and "check back" in out_to.reason.lower()
    assert cu_store.is_not_offered(st2, "com.example.sparkleapp", "2.0.0", "2.1.0") is False

    # 3. Timeout passes while bundle is missing mid-swap -> partial (do NOT roll back!), NEVER not_offered
    st3 = Store(tmp_path / "slow3.db")
    t3 = [0.0]

    def on_press3(verb, params):
        if verb == "press" and params.get("title") == "Install and Relaunch":
            shutil.rmtree(bundle)

    out_swap = inapp.run_tier1(
        st3, tmp_path / "sd3", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            trees=[_fixture("sparkle/2.0.0_before.json"), _fixture("sparkle/2.0.0_offered.json"), _fixture("sparkle/2.0.0_ready.json")],
            on_action=on_press3,
        ),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
        pause=lambda dt: t3.__setitem__(0, t3[0] + max(dt, 100.0)),
        clock=lambda: t3[0],
    )
    assert out_swap.ok is False and out_swap.status == "partial" and out_swap.restored is False
    assert "still installing" in out_swap.reason.lower() and "check back" in out_swap.reason.lower()
    assert cu_store.is_not_offered(st3, "com.example.sparkleapp", "2.0.0", "2.1.0") is False

    # 4. Password prompt right after the last press -> stopped with "finish this update yourself", NOT not_offered
    _make_app(bundle, bundle_id="com.example.sparkleapp", version="2.0.0", feed="https://example.com/appcast.xml")
    st4 = Store(tmp_path / "slow4.db")
    out_pw = inapp.run_tier1(
        st4, tmp_path / "sd4", item,
        open_session_fn=lambda *a, **kw: _FakeSession(
            trees=[
                _fixture("sparkle/2.0.0_before.json"),
                _fixture("sparkle/2.0.0_offered.json"),
                _fixture("sparkle/2.0.0_ready.json"),
                _fixture("sparkle/2.0.0_password_prompt.json"),
            ],
        ),
        run_cmd=_fake_codesign({"default": TEAM_A}, running=[bundle]),
        pause=lambda _s: None,
    )
    assert out_pw.status == "stopped" and "finish this update yourself" in out_pw.reason.lower()
    assert cu_store.is_not_offered(st4, "com.example.sparkleapp", "2.0.0", "2.1.0") is False
