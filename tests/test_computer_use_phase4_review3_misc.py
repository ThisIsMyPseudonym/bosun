"""Round 3 security review tests for R3, R4, R5, R6, R9, and Copy fixes."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from bosun import appguard, appupdaters, caskguard, goback, inapp, machine, notify, proc, takeover
from bosun.computer_use import catalog as cu_catalog, guard, policy as cu_policy, session as cu_session, steps as cu_steps, store as cu_store
from bosun.models import Item, Source
from bosun.store import Store
from test_computer_use_phase4_plans import TEAM_A, _FakeSession, _chrome_item, _fx, _make_app, _make_clock, _make_env

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "bosun"


def test_r3_no_import_time_proc_run_defaults_in_src():
    offenders: list[str] = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            defaults: list[ast.expr] = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                defaults = [node.value]
            for d in defaults:
                if isinstance(d, ast.Attribute) and d.attr == "run" and isinstance(d.value, ast.Name) and d.value.id == "proc":
                    offenders.append(f"{path.name}:{d.lineno}")
    assert offenders == []


def test_r3_deferred_proc_run_hits_conftest_guard_and_blocks_msupdate_killall(tmp_path, monkeypatch):
    for argv in (["/usr/bin/killall", "Finder"], [appupdaters.MSUPDATE, "--list"]):
        with pytest.raises(AssertionError, match="Tests must not invoke real"):
            proc.run(argv)

    apps = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps,))
    app = _make_app(apps / "Demo.app", bundle_id="com.example.demo", version="1.0")
    with pytest.raises(AssertionError, match="Tests must not invoke real codesign"):
        caskguard.UpgradeGuard("Demo", app, tmp_path / "kept").before()

    fake_msu = tmp_path / "msupdate"
    fake_msu.write_text("#!/bin/sh\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="Tests must not invoke real msupdate"):
        appupdaters.mau_offers(None, msupdate=str(fake_msu))

    item = Item(Source.MAC_APP, "com.example.demo", "Demo", "1.0", "2.0", location=str(app), takeover_cask="demo")
    with pytest.raises(AssertionError, match="Tests must not invoke real ps"):
        takeover.Guard(item, tmp_path / "kept").open_app()

    kept = tmp_path / "kept"
    kept_copy = _make_app(kept / "com.example.demo" / "0.9" / "Demo.app", bundle_id="com.example.demo", version="0.9")
    (kept_copy.parent / appguard.ORIGIN).write_text(str(app), encoding="utf-8")
    with pytest.raises(AssertionError, match="Tests must not invoke real ps"):
        goback.restore(kept, "com.example.demo")


def test_r4_relaunch_fn_requires_verify_fn_without_inspect_fallback(tmp_path, monkeypatch):
    steps_src = (SRC_ROOT / "computer_use" / "steps.py").read_text(encoding="utf-8")
    assert "inspect" not in steps_src and "_call_relaunch" not in steps_src

    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {1001: f"{chrome}/Contents/MacOS/Google Chrome"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    clock, pause = _make_clock(1.0)

    def legacy_relaunch_no_verify(app_id: str, bp: Path) -> tuple[bool, str]:
        return True, "reopened"

    with pytest.raises(TypeError, match="verify_fn"):
        inapp.run_tier1(
            Store(tmp_path / "r4.db"), tmp_path / "d_r4", _chrome_item(chrome),
            open_session_fn=lambda *a, **kw: _FakeSession([
                _fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json"),
            ]),
            run_cmd=run_cmd, staged_fn=lambda *a: "131.0.6778.90",
            relaunch_fn=legacy_relaunch_no_verify,  # type: ignore[arg-type]
            pause=pause, clock=clock,
        )


def test_r9_after_stopped_mutated_handles_needs_password_explicitly(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    run_cmd, kill_fn, _ = _make_env({"default": TEAM_A}, {1001: f"{chrome}/Contents/MacOS/Google Chrome"})
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    clock, pause = _make_clock(1.0)
    st = Store(tmp_path / "r9.db")

    monkeypatch.setattr(
        guard, "after",
        lambda *a, **kw: guard.AfterResult(
            ok=False, status="needs_password", version_after="131.0.6778.90",
            restored=False, reason="Google Chrome is asking for your administrator password.",
        ),
    )
    out = inapp.run_tier1(
        st, tmp_path / "d_r9", _chrome_item(chrome),
        open_session_fn=lambda *a, **kw: _FakeSession([
            _fx("chromium/131.0.6778.85_before.json"), _fx("chromium/131.0.6778.85_offered.json"),
        ]),
        run_cmd=run_cmd, staged_fn=lambda *a: "131.0.6778.90",
        relaunch_fn=lambda app_id, _bp, *, verify_fn: (False, "Stopped waiting for password"),
        pause=pause, clock=clock,
    )
    assert out.status == "stopped" and out.step == "needs_password" and out.restored is False
    row = cu_store.get_run(st, out.run_id)
    assert row is not None and row["status"] == "pending_verify"
    assert cu_steps.RelaunchFn is not None


def test_r6_catalog_validator_rejects_chromium_press_and_policy_refuses_press(tmp_path):
    assert all(s.action != "press" for s in cu_catalog.CHROMIUM_PLAN.steps)
    bad_plan = cu_catalog.Plan(
        family="chromium", post_action="chromium_relaunch",
        steps=(
            cu_catalog.CHROMIUM_PLAN.steps[0],
            cu_catalog.Step(name="bad_press", action="press", role="AXButton", titles=("Relaunch",)),
        ),
    )
    with pytest.raises(ValueError, match="press"):
        cu_catalog.validate_plan(bad_plan)

    for bid in ("com.google.Chrome", "com.brave.Browser"):
        assert "press" in cu_policy.check_browser_verb(bid, "press", {}).lower()
    assert cu_policy.check_browser_verb("org.mozilla.firefox", "press", {}) == ""

    sess = cu_session.HelperSession(
        data_dir=tmp_path, app=tmp_path / "H.app", bundle_id="com.google.Chrome",
        bundle_path="/Applications/Google Chrome.app", reason="in_app_update",
        call_dir=tmp_path, sock_path=tmp_path / "s", run=proc.run, timeout=10.0,
        verify_peer=lambda _s: True, expected_pid=None,
    )
    with pytest.raises(cu_session.HelperError, match="press"):
        sess.call("press", params={"root": "windows", "path": [0, 0], "role": "AXButton", "title": "Relaunch"})


def test_r5_no_update_staged_quits_bosun_launched_chrome_and_ui_status_labels(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    chrome = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome", version="131.0.6778.85")
    exe = f"{chrome}/Contents/MacOS/Google Chrome"
    live: dict[int, str] = {}
    run_cmd, kill_fn, killed = _make_env({"default": TEAM_A}, live)
    monkeypatch.setattr("bosun.computer_use.guard.os.kill", kill_fn)
    clock, pause = _make_clock(30.0)
    st = Store(tmp_path / "r5.db")

    out = inapp.run_tier1(
        st, tmp_path / "d_r5", _chrome_item(chrome),
        open_session_fn=lambda *a, **kw: _FakeSession([
            _fx("chromium/131.0.6778.85_before.json"),
            {"ok": True, "bundle_id": "com.google.Chrome", "windows": []},
        ]),
        run_cmd=run_cmd, launch_bg_fn=lambda _p: live.__setitem__(7777, exe),
        staged_fn=lambda *a: None, relaunch_fn=lambda *a, **kw: (True, ""),
        pause=pause, clock=clock,
    )
    assert out.status == "no_update_staged" and 7777 in killed and 7777 not in live
    assert cu_store.is_not_offered(st, "com.google.Chrome", "131.0.6778.85", "131.0.6778.90") is False

    for js_name in ("drawer.js", "runs.js"):
        src = (SRC_ROOT / "static" / js_name).read_text(encoding="utf-8")
        assert "No update ready yet — Bosun will check again later" in src
        assert "needs_password" in src and "pending_verify" in src


def test_copy_relaunch_does_not_promise_tabs():
    expected = "It closes and reopens. Text typed into a form that isn't saved may be lost."
    note = notify.compose([], [], ["Google Chrome"], [], 0)
    assert note is not None and expected in note.body
    assert "with your tabs" not in note.body.lower()

    for js_name in ("today.js", "app.js"):
        src = (SRC_ROOT / "static" / js_name).read_text(encoding="utf-8")
        assert expected in src, js_name
        assert "with your tabs" not in src.lower(), js_name
