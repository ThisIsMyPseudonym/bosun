"""Tests for wiring `in_app_reader` and `update_in_app` into automation offers and `offer_in_app_updates` preset."""

from __future__ import annotations

import plistlib
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from conftest import signed_in

from bosun import appguard, inapp, machine
from bosun.automations import in_app as auto_in_app, offers, presets, store as astore
from bosun.automations.schema import (
    ALLOWLIST,
    SYSTEM_ACTIONS,
    AppActionScope,
    AutomationDef,
    InAppUpdateConditions,
    InAppUpdateTrigger,
    grant_digest,
)
from bosun.computer_use import store as cu_store
from bosun.config import load_settings
from bosun.models import Item, Source
from bosun.registry import ActionContext, Forbidden, KeyIn
from bosun.serialize import item_to_dict
from bosun.server import create_app
from bosun.store import Store

TOKEN = "t" * 32
BASE = "http://127.0.0.1:8787"
H = {"x-bosun-token": TOKEN}


def _make_app(path: Path, *, bundle_id: str, version: str = "4.40.0") -> Path:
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


def test_update_in_app_in_automations_schema_ask_only_and_preset_migration(tmp_path):
    assert "update_in_app" in ALLOWLIST
    assert "update_in_app" in SYSTEM_ACTIONS

    # mode='run' is strictly rejected for update_in_app
    with pytest.raises(ValidationError):
        AutomationDef(
            name="Bad unattended in-app",
            trigger=InAppUpdateTrigger(),
            conditions=InAppUpdateConditions(),
            action="update_in_app",
            scope=AppActionScope(mode="trigger_app"),
            mode="run",
        )

    # Fresh seed creates offer_in_app_updates targeting update_in_app (disabled, ungranted, ask-only)
    st = Store(tmp_path / "bosun.db")
    presets.seed(st)
    row = astore.get_by_preset(st, "offer_in_app_updates")
    assert row is not None and row["enabled"] == 0 and row["grant_digest"] == ""
    assert astore.parse_def(row).action == "update_in_app"

    # Untouched stub row (enabled=0, grant_digest='', exact legacy definition) migrates once to update_in_app
    st2 = Store(tmp_path / "legacy.db")
    old_def = AutomationDef(
        name="Offer in-app updates",
        trigger=InAppUpdateTrigger(),
        conditions=InAppUpdateConditions(),
        action="open_app",
        scope=AppActionScope(mode="trigger_app"),
        mode="ask",
    )
    astore.save(st2, old_def, preset="offer_in_app_updates", enabled=False, grant_digest="", granted_by="", granted_at=None, now=100.0)
    presets.seed(st2, now=200.0)
    migrated = astore.get_by_preset(st2, "offer_in_app_updates")
    assert migrated is not None and astore.parse_def(migrated).action == "update_in_app"
    # Idempotent: subsequent startup seed does not rewrite the row
    presets.seed(st2, now=300.0)
    again = astore.get_by_preset(st2, "offer_in_app_updates")
    assert again is not None and again["updated"] == migrated["updated"]

    # Edited-but-disabled stub (e.g. filtered apps, custom name, or custom cooldown) is NOT overwritten
    for tag, edited_def in (
        ("apps", AutomationDef(
            name="Offer in-app updates",
            trigger=InAppUpdateTrigger(),
            conditions=InAppUpdateConditions(apps=("slack",)),
            action="open_app",
            scope=AppActionScope(mode="trigger_app"),
            mode="ask",
        )),
        ("name", AutomationDef(
            name="Only open my apps",
            trigger=InAppUpdateTrigger(),
            conditions=InAppUpdateConditions(),
            action="open_app",
            scope=AppActionScope(mode="trigger_app"),
            mode="ask",
        )),
        ("cooldown", AutomationDef(
            name="Offer in-app updates",
            trigger=InAppUpdateTrigger(),
            conditions=InAppUpdateConditions(),
            action="open_app",
            scope=AppActionScope(mode="trigger_app"),
            mode="ask",
            cooldown_s=1800,
        )),
    ):
        st_ed = Store(tmp_path / f"edited_{tag}.db")
        astore.save(
            st_ed, edited_def, preset="offer_in_app_updates",
            enabled=False, grant_digest="", granted_by="", granted_at=None, now=100.0,
        )
        presets.seed(st_ed, now=200.0)
        row_ed = astore.get_by_preset(st_ed, "offer_in_app_updates")
        assert row_ed is not None, tag
        assert astore.parse_def(row_ed) == edited_def, tag
        assert row_ed["updated"] == 100.0, tag

    # Owner-enabled or granted open_app row is NOT overwritten by seed()
    st3 = Store(tmp_path / "edited.db")
    astore.save(st3, old_def, preset="offer_in_app_updates", enabled=True, grant_digest=grant_digest(old_def), granted_by="user")
    presets.seed(st3)
    kept = astore.get_by_preset(st3, "offer_in_app_updates")
    assert kept is not None and astore.parse_def(kept).action == "open_app" and kept["enabled"] == 1


def test_real_in_app_reader_offer_approve_spends_approval_and_runs_update_in_app(tmp_path, monkeypatch):
    monkeypatch.setattr(machine, "IS_MAC", True)
    apps_dir = tmp_path / "Applications"
    slack_bundle = _make_app(apps_dir / "Slack.app", bundle_id="com.tinyspeck.slackmacgap", version="4.40.0")
    monkeypatch.setattr(appguard, "roots", lambda home=None: (apps_dir,))

    st = Store(tmp_path / "bosun.db")
    now = time.time() - 30.0
    slack = Item(Source.MAC_APP, "com.tinyspeck.slackmacgap", "Slack", "4.40.0", "4.41.0",
                 location=str(slack_bundle), self_updates=True)
    st.save_snapshot([item_to_dict(slack)], [])

    app = create_app(load_settings(), st, TOKEN)
    user = TestClient(app, base_url=BASE, cookies=signed_in())

    # Server wired the real in_app_reader (not empty_reader)
    assert app.state.automator.in_app_reader is cu_store.in_app_reader
    assert app.state.automator.in_app_reader is not auto_in_app.empty_reader

    # Enable offer_in_app_updates preset as owner
    row = astore.get_by_preset(st, "offer_in_app_updates")
    assert row is not None
    assert user.post(f"/api/automations/{row['id']}/enabled", json={"enabled": True}, headers=H).status_code == 200

    # Tick automator -> real in_app_reader discovers Slack and creates an offer
    rep = app.state.automator.tick(now=now + 5.0)
    assert rep.scanned == 1 and rep.offered == 1 and rep.ran == 0

    state_offers = user.get("/api/state").json()["automation_offers"]
    assert len(state_offers) == 1
    offer = state_offers[0]
    assert offer["action"] == "update_in_app"
    assert "Update Slack" in offer["action_label"] and "restart it" in offer["action_label"]
    fid = offer["id"]

    # Automation actor WITHOUT a spent approval is refused by Actions.permit
    with pytest.raises(Forbidden):
        app.state.actions.run(
            "update_in_app", KeyIn(key=slack.key),
            ActionContext(actor=f"automation:{row['id']}", surface="automation", firing_id=fid, now=now + 10.0),
        )

    # Approve via decide_offer -> spends one Approval -> permit -> REAL update_in_app + REAL inapp.run_tier1 with fake helper
    import json
    import os
    import shutil
    from bosun import goback, proc, server as srv_mod
    from bosun.collectors.mac import read_app
    from bosun.computer_use import helper as cu_helper

    ax_dir = Path(__file__).parent / "fixtures" / "ax"
    uid = os.getuid() if hasattr(os, "getuid") else 501
    seen_reasons: list[str] = []

    def fake_proc(argv, timeout=60, **kw):
        cmd = argv[0]
        if cmd == goback.PS:
            line = f"{1234} {uid} {slack_bundle}/Contents/MacOS/Slack" if "pid=" in argv[-1] else f"{slack_bundle}/Contents/MacOS/Slack"
            return proc.Result(tuple(argv), 0, line + "\n", "")
        if cmd == appguard.CP:
            shutil.copytree(argv[-2], argv[-1])
            return proc.Result(tuple(argv), 0, "", "")
        if cmd == appguard.CODESIGN and "-dv" in argv:
            return proc.Result(tuple(argv), 0, "", "TeamIdentifier=ABCDE12345\nAuthority=Dev (ABCDE12345)\n")
        if cmd == appguard.CODESIGN and "--verify" in argv:
            return proc.Result(tuple(argv), 0, "", "")
        if cmd == appguard.SPCTL:
            return proc.Result(tuple(argv), 0, "", "")
        return proc.Result(tuple(argv), 0, "", "")

    class _FakeOfferSession:
        def __init__(self, reason: str) -> None:
            self.reason = reason
            self._trees = [
                {"ok": True, **json.loads((ax_dir / "squirrel/4.40.0_before.json").read_text(encoding="utf-8"))},
                {"ok": True, **json.loads((ax_dir / "squirrel/4.40.0_ready.json").read_text(encoding="utf-8"))},
            ]

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            return None

        def call(self, verb: str, *, params=None, **kw):
            if verb == "tree":
                return self._trees.pop(0) if len(self._trees) > 1 else self._trees[0]
            if verb == "menu":
                if "Restart to Update" in ((params or {}).get("titles") or []):
                    _make_app(slack_bundle, bundle_id="com.tinyspeck.slackmacgap", version="4.41.0")
                return {"ok": True}
            return {"ok": True}

    def fake_open_session(data_dir, *, bundle_id, bundle_path, reason="in_app_update", **kw):
        seen_reasons.append(reason)
        return _FakeOfferSession(reason)

    monkeypatch.setattr(cu_helper, "open_session", fake_open_session)
    monkeypatch.setattr(proc, "run", fake_proc)
    monkeypatch.setattr(inapp, "BUNDLE_STABLE_S", 0.0)
    monkeypatch.setattr(srv_mod, "recheck", lambda *_a, **_kw: None)

    r_ok = user.post(f"/api/automations/firings/{fid}/decide", json={"approve": True}, headers=H)
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["status"] == "done" and body["approval_id"]
    run_id = body["result"]["run_id"]
    for _ in range(100):
        run_row = cu_store.get_run(st, run_id)
        if run_row and run_row["status"] != "running":
            break
        time.sleep(0.02)
    run_row = cu_store.get_run(st, run_id)
    assert run_row is not None and run_row["status"] == "ok" and run_row["version_after"] == "4.41.0"
    assert run_row["actor"] == f"automation:{row['id']}"
    assert seen_reasons == ["offer_in_app_update"]
    assert read_app(slack_bundle).version == "4.41.0"

    # Check action_summary directly as well
    summary = offers.action_summary("update_in_app", {"key": slack.key}, offers.offer_items(st, "update_in_app", {"key": slack.key}))
    assert "Update Slack" in summary and "restart it" in summary
