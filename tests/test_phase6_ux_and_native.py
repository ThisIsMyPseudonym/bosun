"""Phase 6 tests: native macOS companion, persistent signing, opt-in scanner policy, and demo safety."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from conftest import SESSION_KEY, signed_in

from bosun import auth, demo, launcher, machine, proc
from bosun.collectors import browser_extensions, workstation_secrets
from bosun.config import load_settings
from bosun.registry import DEMO_REFUSED, SPECS, ActionContext, Forbidden, Risk
from bosun.server import create_app
from bosun.store import Store

TOKEN = "t" * 32
BASE = "http://127.0.0.1:8787"
AGENT = auth.AgentAuth(SESSION_KEY)
USER = {"x-bosun-token": TOKEN}


def test_signing_identity_prefers_env_then_bosun_cert_then_apple_dev(monkeypatch):
    monkeypatch.setenv("BOSUN_CODESIGN_IDENTITY", "My Custom Cert")
    assert launcher.signing_identity() == ("My Custom Cert", True)
    monkeypatch.setenv("BOSUN_CODESIGN_IDENTITY", "-")
    assert launcher.signing_identity() == ("-", False)
    monkeypatch.delenv("BOSUN_CODESIGN_IDENTITY", raising=False)

    identities = (
        '  1) 1111111111111111111111111111111111111111 "Apple Development: me@example.com"\n'
        '  2) 2222222222222222222222222222222222222222 "Bosun Local Code Signing"\n'
        "     2 valid identities found\n"
    )
    monkeypatch.setattr(
        launcher.proc, "run",
        lambda argv, **kw: proc.Result(tuple(argv), 0, identities, ""),
    )
    assert launcher.signing_identity() == ("2222222222222222222222222222222222222222", True)

    only_dev = '  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "Apple Development: dev@example.com"\n'
    monkeypatch.setattr(
        launcher.proc, "run",
        lambda argv, **kw: proc.Result(tuple(argv), 0, only_dev, ""),
    )
    assert launcher.signing_identity() == ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", True)

    monkeypatch.setattr(
        launcher.proc, "run",
        lambda argv, **kw: proc.Result(tuple(argv), 0, "     0 valid identities found\n", ""),
    )
    assert launcher.signing_identity() == ("-", False)


def test_build_native_links_user_notifications_and_background_refresh_checks_hash(tmp_path, monkeypatch):
    app = tmp_path / "Bosun.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    (app / "Contents" / "Resources").mkdir(parents=True)
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        if argv[0] == "xcrun":
            out_idx = argv.index("-o") + 1
            (tmp_path / "Bosun.app" / "Contents" / "MacOS" / "bosun.build").write_bytes(b"bin")
            assert argv[out_idx].endswith("bosun.build")
        return proc.Result(tuple(argv), 0, "", "")

    monkeypatch.setattr(launcher.proc, "run", fake_run)
    monkeypatch.setattr(machine, "IS_MAC", True)
    assert launcher.build_native(app, "/usr/bin/swiftc") == ""
    assert "-framework" in calls[0] and "UserNotifications" in calls[0]
    assert not launcher.needs_mac_app_refresh(app)
    assert not launcher.refresh_mac_app_background(tmp_path, app)

    # Mutating the marker makes it stale and spawns a detached background rebuild
    (app / "Contents" / "Resources" / "source.sha256").write_text("stale-hash", encoding="utf-8")
    assert launcher.needs_mac_app_refresh(app)
    spawned = []
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda argv, **kw: spawned.append((argv, kw)))
    assert launcher.refresh_mac_app_background(tmp_path, app)
    assert len(spawned) == 1
    assert spawned[0][1]["start_new_session"] is True
    assert spawned[0][0][-2:] == [str(tmp_path), str(app)]


def test_bosun_window_swift_companion_features_and_origin_guards():
    src = launcher.MAC_SOURCE.read_text(encoding="utf-8")
    for required in (
        "import UserNotifications",
        "NSStatusBar.system.statusItem",
        "UNUserNotificationCenter.current()",
        "bosunState",
        "bosunNotify",
        "bosunSignedOut",
        "isHomeOrigin(message.frameInfo.securityOrigin)",
        "drawsBackground",
        "task.terminate()",
        "safeHash",
    ):
        assert required in src, required


def test_scanner_policy_is_user_only_and_wires_opt_in_collectors(tmp_path):
    store = Store(tmp_path / "db.sqlite")
    app = create_app(load_settings(), store, TOKEN)
    user = TestClient(app, base_url=BASE, cookies=signed_in())
    agent = TestClient(app, base_url=BASE)

    # Off by default in both API state and collector predicates
    st = user.get("/api/state").json()
    assert st["scanners"] == {"shell_history": False, "browser_extensions": False}
    assert not workstation_secrets.history_enabled(store)
    assert not browser_extensions.is_enabled(store)

    # External agents and built-in assistant cannot toggle opt-in scanners
    assert agent.post("/api/scanners/policy", json={"shell_history": True}, auth=AGENT).status_code == 403
    with pytest.raises(Forbidden):
        app.state.actions.call(
            "set_scanner_policy",
            {"browser_extensions": True},
            ActionContext(actor="assistant", surface="assistant"),
        )
    assert not workstation_secrets.history_enabled(store)
    assert not browser_extensions.is_enabled(store)

    # User at the dashboard can toggle each scanner independently
    r = user.post(
        "/api/scanners/policy",
        json={"shell_history": True, "browser_extensions": True},
        headers=USER,
    )
    assert r.status_code == 200
    assert r.json() == {"shell_history": True, "browser_extensions": True}
    assert workstation_secrets.history_enabled(store)
    assert browser_extensions.is_enabled(store)
    assert user.get("/api/state").json()["scanners"] == {"shell_history": True, "browser_extensions": True}


def test_demo_mode_refuses_every_install_system_external_and_machine_action(tmp_path):
    s = load_settings()
    s = type(s)(**{**s.__dict__, "demo": True, "self_update": False, "data_dir": tmp_path})
    store = Store(tmp_path / "db.sqlite")
    demo.seed(store)
    app = create_app(s, store, TOKEN)
    actions = app.state.actions
    ctx = ActionContext(actor="user", surface="http")

    must_refuse = {
        name for name, sp in SPECS.items()
        if sp.risk in (Risk.INSTALL, Risk.SYSTEM, Risk.EXTERNAL) or name in DEMO_REFUSED
    }
    assert must_refuse >= {"upgrade", "pin_mcp", "start_fix", "restore_app", "relaunch_app", "open_pr", "refresh"}
    for name in sorted(must_refuse):
        spec = SPECS[name]
        with pytest.raises(Forbidden, match="demo data"):
            actions.permit(spec, ctx, spec.input.model_construct())
