"""Round 2 security review tests for N7 (bundle-scoped server relaunch), N9 (pre-launch verify), N10 (conftest guard), and copy."""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import signed_in

from bosun import appguard, goback, inapp, machine, notify, proc, relaunch
from bosun.collectors.mac import read_app
from bosun.computer_use import guard, verify
from bosun.config import load_settings
from bosun.models import Item, Source
from bosun.serialize import item_to_dict
from bosun.server import create_app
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

TOKEN = "t" * 32
BASE = "http://127.0.0.1:8787"
H = {"x-bosun-token": TOKEN}


def test_n7_server_relaunch_passes_resolved_bundle_path_and_refuses_unknown_on_mac(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    monkeypatch.setattr(machine, "IS_WINDOWS", False)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0")
    st = Store(tmp_path / "n7a.db")
    st.save_snapshot([
        item_to_dict(Item(Source.MAC_APP, "com.google.Chrome", "Google Chrome", "131.0", "131.1", location=str(chrome), self_updates=True))
    ], [])
    seen: list[tuple[str, Path | None]] = []
    monkeypatch.setattr(relaunch, "relaunch", lambda app_id, **kw: seen.append((app_id, kw.get("bundle_path"))) or (True, "reopened"))
    monkeypatch.setattr("bosun.server.recheck", lambda *a, **k: None)
    monkeypatch.setattr("bosun.server.time.sleep", lambda _s: None)
    monkeypatch.setattr("bosun.server.trace.thread", lambda fn, args=(), name="": fn(*args))

    client = TestClient(create_app(load_settings(), st, TOKEN), base_url=BASE, cookies=signed_in())
    r = client.post("/api/relaunch", json={"app": "chrome"}, headers=H)
    assert r.status_code == 202
    assert seen == [("chrome", chrome.resolve())]

    # When bundle path cannot be resolved on macOS, refuse rather than kill by name
    seen.clear()
    st2 = Store(tmp_path / "n7b.db")
    st2.save_snapshot([], [])
    client2 = TestClient(create_app(load_settings(), st2, TOKEN), base_url=BASE, cookies=signed_in())
    r2 = client2.post("/api/relaunch", json={"app": "brave"}, headers=H)
    assert r2.status_code == 202
    assert seen == []
    jobs = st2.jobs()
    assert jobs and jobs[0]["status"] == "failed" and "bundle" in (jobs[0]["output"] or "").lower()

    # Direct relaunch.relaunch without bundle_path on macOS also refuses rather than running pgrep/pkill
    monkeypatch.undo()
    monkeypatch.setattr(machine, "IS_MAC", True)
    monkeypatch.setattr(machine, "IS_WINDOWS", False)
    ok, msg = relaunch.relaunch("chrome")
    assert ok is False and "bundle" in msg.lower()


def test_n9_relaunch_reruns_verify_fn_immediately_before_launch_and_refuses_on_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    monkeypatch.setattr(machine, "IS_WINDOWS", False)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe = f"{chrome}/Contents/MacOS/Google Chrome"
    uid = os.getuid() if hasattr(os, "getuid") else 501
    live = {5100: exe}
    events: list[str] = []
    launched: list[str] = []

    def fake_run(argv, timeout=15, **kw):
        if argv[0] == goback.PS:
            out = "\n".join(f"{pid} {uid} {p}" for pid, p in live.items()) + ("\n" if live else "")
            return proc.Result(tuple(argv), 0, out, "")
        return proc.Result(tuple(argv), 0, "", "")

    def fake_kill(pid: int, sig: int) -> None:
        assert sig == signal.SIGTERM
        events.append("quit")
        live.pop(pid, None)

    def fail_verify(bp: Path) -> str:
        events.append(f"verify:{bp.name}")
        return "Stopped: signer changed during quit wait"

    clock, pause = _make_clock(0.2)
    ok, msg = relaunch.relaunch(
        "chrome", bundle_path=chrome, run=fake_run, kill_fn=fake_kill,
        launch_fn=lambda app: launched.append(app.mac_bundle),
        verify_fn=fail_verify, pause=pause, clock=clock,
    )
    assert ok is False and "signer changed" in msg
    assert events == ["quit", "verify:Google Chrome.app"]
    assert launched == []


def test_n9_inapp_tamper_during_quit_blocks_launch_and_rolls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    monkeypatch.setattr(machine, "IS_WINDOWS", False)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe = f"{chrome}/Contents/MacOS/Google Chrome"
    teams = {str(chrome): TEAM_A, "default": TEAM_A}
    live2 = {5200: exe}
    run_cmd, kill_fn, _ = _make_env(teams, live2)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    launched2: list[str] = []
    clock, pause = _make_clock(0.2)

    def relaunch_tamper_during_quit(app_id: str, bp: Path, *, verify_fn) -> tuple[bool, str]:
        assert verify_fn is not None
        _make_app(chrome, bundle_id="com.google.Chrome", version="131.0.6778.90")
        teams[str(chrome)] = TEAM_B
        live2.clear()
        return relaunch.relaunch(
            app_id, bundle_path=bp, run=run_cmd, kill_fn=kill_fn,
            launch_fn=lambda app: launched2.append(app.mac_bundle),
            verify_fn=verify_fn, pause=pause, clock=clock,
        )

    out = inapp.run_tier1(
        Store(tmp_path / "n9.db"), tmp_path / "d_n9", _chrome_item(chrome),
        open_session_fn=lambda *a, **kw: _FakeSession([
            _fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json"),
        ]),
        run_cmd=run_cmd, staged_fn=lambda *a: "131.0.6778.90",
        relaunch_fn=relaunch_tamper_during_quit, pause=pause, clock=clock, restart_wait_s=0.0,
    )
    assert launched2 == []
    assert out.status == "restored" and out.restored is True
    assert read_app(chrome) is not None and read_app(chrome).version == "131.0.6778.85"


def test_n10_default_proc_run_lookup_and_extended_conftest_guard(tmp_path):
    # Direct calls without injected run= MUST hit conftest's guarded proc.run (not a stale default binding)
    for argv in (
        ["open", "-a", "/Applications/Fake.app"],
        ["/bin/ps", "-axo", "pid=,uid=,comm="],
        ["osascript", "-e", "return 1"],
        ["/usr/bin/codesign", "-dv", "/Applications/Fake.app"],
        ["/usr/sbin/spctl", "--assess", "/Applications/Fake.app"],
    ):
        with pytest.raises(AssertionError, match="Tests must not invoke real"):
            proc.run(argv)

    with pytest.raises(AssertionError, match="Tests must not invoke real ps"):
        guard.bundle_pids(tmp_path / "Fake.app")

    fake_app = _make_app(tmp_path / "Fake.app", bundle_id="com.example.fake", version="1.0")
    snap = guard.BeforeSnapshot(
        bundle_path=fake_app, bundle_id="com.example.fake", app_name="Fake",
        version="1.0", build="1.0", team=TEAM_A, authority="Dev", deep_passed=False, kept_copy=None,
    )
    with pytest.raises(AssertionError, match="Tests must not invoke real codesign"):
        verify.verify_bundle(snap)


def test_copy_no_longer_promises_tabs_come_back():
    note = notify.compose([], [], ["Google Chrome"], [], 0)
    assert note is not None
    assert "your tabs come back" not in note.body.lower()
    assert "reopens" in note.body.lower()

    today_js = (Path(__file__).resolve().parents[1] / "src" / "bosun" / "static" / "today.js").read_text(encoding="utf-8")
    assert "your tabs come back" not in today_js.lower()
    assert "reopens" in today_js.lower()
    assert time.time() > 0
