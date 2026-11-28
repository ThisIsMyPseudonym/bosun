"""Tests for `update_in_app` Risk.SYSTEM action, permissions, demo refusal, and server guards."""

from __future__ import annotations

import plistlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import SESSION_KEY, signed_in

from bosun import appguard, auth, demo, inapp, machine, registry
from bosun.config import load_settings
from bosun.models import Item, Source
from bosun.registry import SPECS, ActionContext, Forbidden, KeyIn, Risk
from bosun.serialize import item_to_dict
from bosun.server import create_app
from bosun.store import Store

TOKEN = "t" * 32
BASE = "http://127.0.0.1:8787"
H = {"x-bosun-token": TOKEN}
AGENT = auth.AgentAuth(SESSION_KEY)


def _make_app(path: Path, *, bundle_id: str, version: str = "4.40.0", feed: str = "") -> Path:
    contents = path / "Contents"
    contents.mkdir(parents=True, exist_ok=True)
    plist = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "CFBundleName": path.stem,
    }
    if feed:
        plist["SUFeedURL"] = feed
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    return path


def test_update_in_app_spec_and_permission_matrix(tmp_path, monkeypatch):
    assert "update_in_app" in SPECS
    spec = SPECS["update_in_app"]
    assert spec.risk == Risk.SYSTEM
    assert spec.path == "/api/in-app/update"
    assert spec.status_code == 202
    assert "update_in_app" in registry.DEMO_REFUSED

    st = Store(tmp_path / "bosun.db")
    apps_dir = tmp_path / "Applications"
    slack_bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))
    monkeypatch.setattr(machine, "IS_MAC", True)

    slack = Item(Source.MAC_APP, "com.tinyspeck.slackmacgap", "Slack", "4.40.0", "4.41.0",
                 location=str(slack_bundle), self_updates=True)
    st.save_snapshot([item_to_dict(slack)], [])

    app = create_app(load_settings(), st, TOKEN)
    user = TestClient(app, base_url=BASE, cookies=signed_in())
    agent = TestClient(app, base_url=BASE)

    # Stub runner so no real helper or thread work touches the machine
    import threading
    from bosun.computer_use import store as cu_store

    started: list[tuple[str, str]] = []
    done = threading.Event()

    def fake_run(store, data_dir, item, *, actor="user", trace_id=None, run_id=None, lock_held=False, **kw):
        started.append((item["key"], actor))
        if run_id is not None:
            cu_store.finish_run(store, run_id, status="stopped", step="open_check", reason="stub")
        inapp.release_lock()
        done.set()
        return inapp.RunOutcome(False, "stopped", run_id or 1, trace_id or "t" * 32, "squirrel", "open_check", "4.40.0", "4.40.0", False, "stub")

    monkeypatch.setattr(inapp, "run_tier1", fake_run)

    # 1. Agent refused while agents_allow_system is OFF
    r_agent_off = agent.post("/api/in-app/update", json={"key": slack.key}, auth=AGENT)
    assert r_agent_off.status_code == 403

    # 2. Agent ALLOWED once agents_allow_system is ON
    registry.set_agent_policy(st, system=True)
    done.clear()
    r_agent_on = agent.post("/api/in-app/update", json={"key": slack.key}, auth=AGENT)
    assert r_agent_on.status_code == 202
    assert r_agent_on.json()["plan"] == "squirrel"
    assert done.wait(timeout=3.0)

    # 3. Assistant refused without spent approval; allowed once with spent approval
    actions = app.state.actions
    approvals = app.state.approvals
    with pytest.raises(Forbidden):
        actions.permit(spec, ActionContext(actor=registry.ASSISTANT), KeyIn(key=slack.key))
    asked = approvals.request("update_in_app", KeyIn(key=slack.key))
    approvals.decide(asked.id, True, by="user")
    granted = actions.permit(spec, ActionContext(actor=registry.ASSISTANT, approval=asked.id), KeyIn(key=slack.key))
    assert granted is not None and granted.id == asked.id
    # Second use of same approval is refused
    with pytest.raises(Forbidden):
        actions.permit(spec, ActionContext(actor=registry.ASSISTANT, approval=asked.id), KeyIn(key=slack.key))

    # 4. Triage is refused
    with pytest.raises(Forbidden):
        actions.permit(spec, ActionContext(actor=registry.TRIAGE), KeyIn(key=slack.key))

    # 5. User click succeeds
    done.clear()
    r_user = user.post("/api/in-app/update", json={"key": slack.key}, headers=H)
    assert r_user.status_code == 202 and r_user.json()["trace_id"]
    assert done.wait(timeout=3.0)
    assert started == [(slack.key, "agent:claude-code"), (slack.key, "user")]


def test_update_in_app_server_guards_non_mac_mau_browser_conflict_and_demo(tmp_path, monkeypatch):
    st = Store(tmp_path / "bosun.db")
    apps_dir = tmp_path / "Applications"
    slack_bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap")
    word_bundle = _make_app(apps_dir / "Microsoft Word.app", bundle_id="com.microsoft.Word")
    chrome_bundle = _make_app(apps_dir / "Google Chrome.app", bundle_id="com.google.Chrome")
    manual_bundle = _make_app(apps_dir / "Manual.app", bundle_id="com.example.manual")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    items = [
        Item(Source.MAC_APP, "com.tinyspeck.slackmacgap", "Slack", "4.40.0", "4.41.0", location=str(slack_bundle), self_updates=True),
        Item(Source.MAC_APP, "com.microsoft.Word", "Word", "16.80", "16.81", location=str(word_bundle), self_updates=True),
        Item(Source.MAC_APP, "com.google.Chrome", "Chrome", "130.0", "131.0", location=str(chrome_bundle), self_updates=True, kind="browser"),
        Item(Source.MAC_APP, "com.example.manual", "Manual", "1.0", "2.0", location=str(manual_bundle), self_updates=False),
    ]
    st.save_snapshot([item_to_dict(i) for i in items], [])
    app = create_app(load_settings(), st, TOKEN)
    user = TestClient(app, base_url=BASE, cookies=signed_in())

    # Off macOS -> 404
    monkeypatch.setattr(machine, "IS_MAC", False)
    assert user.post("/api/in-app/update", json={"key": items[0].key}, headers=H).status_code == 404

    monkeypatch.setattr(machine, "IS_MAC", True)
    # Unknown item -> 404
    assert user.post("/api/in-app/update", json={"key": "mac-app:com.nope.app"}, headers=H).status_code == 404
    # Non-self-updating -> 404
    assert user.post("/api/in-app/update", json={"key": items[3].key}, headers=H).status_code == 404
    # MAU app -> 400
    r_mau = user.post("/api/in-app/update", json={"key": items[1].key}, headers=H)
    assert r_mau.status_code == 400 and "msupdate" in r_mau.json()["detail"].lower()
    # Browser -> 400
    assert user.post("/api/in-app/update", json={"key": items[2].key}, headers=H).status_code == 400

    # Active in-app run -> 409 Conflict
    assert inapp.try_acquire({"item_key": items[0].key, "step": "open_check"}) is True
    try:
        assert user.post("/api/in-app/update", json={"key": items[0].key}, headers=H).status_code == 409
    finally:
        inapp.release_lock()

    # Demo mode -> 403
    s_demo = load_settings()
    s_demo = type(s_demo)(**{**s_demo.__dict__, "demo": True, "self_update": False, "data_dir": tmp_path})
    dst = Store(tmp_path / "demo.db")
    demo.seed(dst)
    dc = TestClient(create_app(s_demo, dst, TOKEN), base_url=f"http://127.0.0.1:{s_demo.port}", cookies=signed_in(s_demo.port))
    assert dc.post("/api/in-app/update", json={"key": items[0].key}, headers=H).status_code == 403
