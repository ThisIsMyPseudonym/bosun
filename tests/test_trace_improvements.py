"""Regression tests for cross-machine trace improvements, route separation, and unified status tracking."""

from __future__ import annotations

import json
import plistlib
import shutil
import subprocess
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from conftest import signed_in

from bosun import actions, appguard, appwatch, redact, storeguard
from bosun.collectors import containers, mac
from bosun.config import load_settings
from bosun.enrich.osv import OsvClient
from bosun.models import Item, Source
from bosun.proc import Result
from bosun.serialize import item_to_dict
from bosun.server import create_app
from bosun.store import Store
from bosun.triage import rules, signature as sig_mod, store as tstore
from bosun.triage.schema import Evidence, FailureRecord, NextStep, Verdict

STATIC = Path(__file__).resolve().parent.parent / "src" / "bosun" / "static"


def _write_app(path: Path, bundle_id: str, store_copy: bool = False) -> Path:
    (path / "Contents").mkdir(parents=True)
    (path / "Contents" / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleIdentifier": bundle_id, "CFBundleName": path.stem, "CFBundleShortVersionString": "1.0"}))
    if store_copy:
        (path / "Contents" / "_MASReceipt").mkdir()
        (path / "Contents" / "_MASReceipt" / "receipt").write_bytes(b"receipt")
    return path


def test_storeguard_allows_known_app_cli_and_pkg_casks_while_still_blocking_real_mas_copies(tmp_path):
    _write_app(tmp_path / "Developer.app", "developer.apple.wwdc-Release", store_copy=True)
    catalog = [
        {
            "token": "orbstack",
            "artifacts": [
                {"uninstall": [{"quit": "dev.kdrag0n.MacVirt"}]},
                {"app": ["OrbStack.app"], "target": "/Applications/OrbStack.app"},
                {"postflight_steps": [{"steps": [{"type": "run"}]}]},
                {"uninstall_postflight_steps": [{"steps": [{"type": "remove"}]}]},
            ],
            "depends_on": {"macos": {">=": ["15"]}},
        },
        {
            "token": "android-commandlinetools",
            "artifacts": [
                {"artifact": ["cmdline-tools", {"target": "$HOMEBREW_PREFIX/share/android-commandlinetools/latest"}]},
                {"binary": ["sdkmanager"]},
            ],
            "depends_on": {},
        },
        {
            "token": "gcloud-cli",
            "artifacts": [
                {"preflight_steps": [{"steps": [{"target": {"base": "homebrew_prefix", "path": "share/google-cloud-sdk"}}]}]},
                {"installer": [{"script": {"executable": "google-cloud-sdk/install.sh"}}]},
                {"binary": ["google-cloud-sdk/bin/gcloud"]},
                {"postflight_steps": [{"steps": [{"type": "run"}]}]},
            ],
            "depends_on": {},
        },
        {
            "token": "tailscale-app",
            "artifacts": [
                {"uninstall": [{"quit": "io.tailscale.ipn.macsys", "login_item": "Tailscale", "pkgutil": "com.tailscale.ipn.macsys"}]},
                {"pkg": ["Tailscale-1.106.7-macos.pkg"]},
            ],
            "depends_on": {},
        },
        {
            "token": "zoom",
            "artifacts": [
                {"uninstall": [{"signal": ["KILL", "us.zoom.xos"], "delete": ["/Applications/zoom.us.app"]}]},
                {"pkg": ["zoomusInstallerFull.pkg"]},
                {"postflight_steps": [{"steps": [{"type": "terminate_process"}]}]},
            ],
            "depends_on": {},
        },
    ]
    for tok in ("orbstack", "android-commandlinetools", "gcloud-cli", "tailscale-app", "zoom"):
        assert storeguard.refusal([None], ["brew", "upgrade", "--cask", tok], lambda: catalog, [tmp_path]) == "", tok

    # If an actual App Store copy of Tailscale.app IS installed, storeguard MUST still refuse tailscale-app
    _write_app(tmp_path / "Tailscale.app", "io.tailscale.ipn.macos", store_copy=True)
    said = storeguard.refusal([None], ["brew", "install", "--cask", "tailscale-app"], lambda: catalog, [tmp_path])
    assert "App Store's copy of tailscale-app" in said


def test_osv_enrich_skips_docker_items_and_avoids_400(tmp_path):
    seen_queries = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        seen_queries.extend(body["queries"])
        return httpx.Response(200, json={"results": [{} for _ in body["queries"]]})

    client = OsvClient(Store(tmp_path / "db.sqlite"), httpx.Client(transport=httpx.MockTransport(handler)))
    img = Item(Source.IMAGE, "ghcr.io/x/app:1.0", "ghcr.io/x/app:1.0", "10 days ago", "rebuild / pull", ecosystem="docker")
    cont = Item(Source.CONTAINER, "node:20-alpine", "node 20", "20-alpine", "node 26", ecosystem="docker")
    npm = Item(Source.NPM_GLOBAL, "eslint", "eslint", "9.0.0", "9.1.0", ecosystem="npm")
    client.enrich([img, cont, npm])
    assert len(seen_queries) == 2
    assert all(q["package"]["ecosystem"] == "npm" for q in seen_queries)


def test_refresh_failure_signatures_do_not_collide_on_unrelated_subprocess_error(tmp_path):
    from bosun import trace

    db = tmp_path / "db.sqlite"
    store = Store(db)
    trace.configure(db)
    try:
        with trace.run("refresh", subject="everything") as r1:
            with trace.span("subprocess", "git", argv=["git", "-C", "/repo", "log", "-1"], returncode=128,
                            stderr_tail="fatal: your current branch 'main' does not have any commits yet") as sp:
                sp.status = "error"
            r1.partial("OSV.dev did not answer; vulnerability data missing")

        with trace.run("refresh", subject="everything") as r2:
            with trace.span("subprocess", "git", argv=["git", "-C", "/repo", "log", "-1"], returncode=128,
                            stderr_tail="fatal: your current branch 'main' does not have any commits yet") as sp:
                sp.status = "error"
            r2.partial("npm-global: npm outdated failed (exit -6): dyld: Library not loaded: libllhttp.9.4.dylib")
    finally:
        trace.configure(None)

    rec1 = tstore.load_failure(store, r1.trace_id)
    rec2 = tstore.load_failure(store, r2.trace_id)
    assert rec1 is not None and rec2 is not None
    assert sig_mod.signature(rec1) != sig_mod.signature(rec2)
    assert "OSV.dev" in rec1.output
    assert "libllhttp" in rec2.output


def test_triage_cache_skips_safety_downgraded_verdict_and_rules_cover_new_failures(tmp_path):
    store = Store(tmp_path / "db.sqlite")
    cut = Verdict(
        category="unknown",
        cause="Node missing library",
        confidence="low",
        evidence=[],
        next_step=NextStep(kind="none", why="Blocked unsafe content in model reply; inspect the run output."),
        needs_person=True,
        transient=False,
    )
    tstore.save_verdict(store, "job:90", "t90", "sig-abc", "model", cut)
    assert tstore.find_cached(store, "sig-abc") is None

    # Deterministic rules cover refresh timeouts, macOS brew timeouts, dyld missing dylib, docker daemon/local pull
    r_refresh_to = FailureRecord("run:1", "run", "1", "refresh", "everything", "", "partial", 100.0,
                                 "schedule", "tr1", "repos: timed out after 1800s", (), None, "repos: timed out after 1800s")
    v1 = rules.match(r_refresh_to)
    assert v1 is not None and v1.category == "busy_or_locked" and "at the PC" not in v1.cause

    r_brew_to = FailureRecord("job:2", "job", "2", "upgrade", "brew:python@3.14", "brew", "failed", 100.0,
                              "user", "tr2", "timed out after 1800s", ("brew", "upgrade", "--formula", "python@3.14"),
                              124, "timed out after 1800s")
    v2 = rules.match(r_brew_to)
    assert v2 is not None and v2.category == "busy_or_locked" and "at the PC" not in v2.cause

    r_dyld = FailureRecord("job:3", "job", "3", "upgrade", "npm-global:npm", "npm-global", "failed", 100.0,
                           "user", "tr3", "dyld[123]: Library not loaded: /opt/homebrew/opt/llhttp/lib/libllhttp.9.4.dylib",
                           ("npm", "install", "-g", "npm@12.2.3"), -6,
                           "dyld[123]: Library not loaded: /opt/homebrew/opt/llhttp/lib/libllhttp.9.4.dylib")
    v3 = rules.match(r_dyld)
    assert v3 is not None and v3.category == "dependency_conflict"

    r_docker_down = FailureRecord("job:4", "job", "4", "upgrade", "image:ghcr.io/x/y:1", "image", "failed", 100.0,
                                  "user", "tr4", "failed to connect to the docker API at unix:///orbstack/docker.sock",
                                  ("docker", "pull", "ghcr.io/x/y:1"), 1,
                                  "failed to connect to the docker API at unix:///orbstack/docker.sock")
    v4 = rules.match(r_docker_down)
    assert v4 is not None and v4.category == "tool_missing" and v4.next_step.kind == "retry"


def test_redact_preserves_1password_cli_version_across_newline():
    raw = "==> Upgrading 1password-cli\n  2.43.0 -> 2.44.0\n✔︎ Cask 1password-cli (2.44.0)"
    out = redact.text(raw)
    assert "2.43.0 -> 2.44.0" in out
    assert "supersecret1" not in redact.text("--password supersecret1")


def test_docker_local_tag_and_pinned_uptodate_handling(monkeypatch):
    monkeypatch.setattr(
        containers.proc, "run",
        lambda argv, **kw: Result(tuple(argv), 0, '["docker.io/library/gitit:local"]\t[]\n', ""),
    )
    local = containers._local_only_refs(["gitit:local", "gitit-web:local", "ghcr.io/org/app:1.0"])
    assert "gitit:local" in local and "gitit-web:local" in local
    assert "ghcr.io/org/app:1.0" not in local

    scan = json.dumps({"results": [{"packages": [{"package": {"name": "openssl"}, "vulnerabilities": [
        {"id": "CVE-1", "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.15"}]}]}]}
    ]}]}]})
    it = containers.parse_image_scan(scan, "ghcr.io/org/app:1.0", "10 days ago", up_to_date=True)
    assert it is not None and it.manual and "Already at the latest build" in it.manual


def test_pkg_cask_deduplicated_against_mac_app_items():
    zoom_app = mac.App("/Applications/zoom.us.app", "zoom.us", "7.2.2", "us.zoom.xos", False)
    zoom_cask = {
        "token": "zoom",
        "name": ["Zoom"],
        "version": "7.3.0.93366",
        "artifacts": [
            {"uninstall": [{"signal": ["KILL", "us.zoom.xos"], "delete": ["/Applications/zoom.us.app"]}]},
            {"pkg": ["zoomusInstallerFull.pkg"]},
        ],
    }
    # When zoom is already installed in Homebrew casks, app_items must not emit a duplicate mac-app:us.zoom.xos
    items = mac.app_items([zoom_app], set(), [zoom_cask], brew=True, installed={"zoom"})
    assert items == []
    # And _installed_app_for_cask finds /Applications/zoom.us.app even without an `app` stanza
    found = mac._installed_app_for_cask(zoom_cask, {zoom_app.path: zoom_app}, {"us.zoom.xos": zoom_app})
    assert found is zoom_app


def test_brew_pinned_conflict_blocks_upgrading_shared_dep_of_pinned_formula():
    msg = actions.brew_pinned_conflict(
        ["/opt/homebrew/bin/brew", "upgrade", "--formula", "eza"],
        pinned={"node": ["llhttp", "openssl@3"]},
        formula_deps={"eza": ["libgit2"], "libgit2": ["llhttp"]},
        outdated_names={"eza", "llhttp"},
    )
    assert msg is not None and "pinned node depends on llhttp" in msg
    assert actions.brew_pinned_conflict(
        ["/opt/homebrew/bin/brew", "upgrade", "--formula", "bat"],
        pinned={"node": ["llhttp"]},
        formula_deps={"bat": ["oniguruma"]},
        outdated_names={"bat", "llhttp"},
    ) is None


def test_open_app_starts_self_update_watch(tmp_path, monkeypatch):
    apps = tmp_path / "Applications"
    (apps / "Obsidian.app").mkdir(parents=True)
    obs = item_to_dict(Item(
        Source.MAC_APP, "md.obsidian", "Obsidian", "1.15.0", "1.16.2",
        location=str(apps / "Obsidian.app"), self_updates=True, manual="Open Obsidian",
    ))
    s, store = load_settings(), Store(tmp_path / "db.sqlite")
    store.save_snapshot([obs], [])
    monkeypatch.setattr("bosun.server.machine.IS_MAC", True)
    monkeypatch.setattr("bosun.server.Path.home", lambda: tmp_path)
    monkeypatch.setattr("bosun.appwatch.appguard.verified_signer", lambda p, **kw: appguard.Signer("TEAM123456"))
    token = "t" * 32
    client = TestClient(create_app(s, store, token), base_url=f"http://127.0.0.1:{s.port}", cookies=signed_in(s.port))
    monkeypatch.setattr("bosun.server.subprocess.Popen", lambda *a, **kw: None)
    r = client.post("/api/open-app", json={"key": obs["key"]}, headers={"x-bosun-token": token})
    assert r.status_code == 200
    watches = appwatch.view(store)
    assert obs["key"] in watches and watches[obs["key"]]["kind"] == "self_update"


def test_frontend_separates_updates_security_fyis_and_persists_failed_jobs():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    script = f"""
    const fs = require("fs");
    const memStore = {{}};
    function mkNode(tag) {{
      return {{
        tagName: tag.toUpperCase(), attrs: {{}}, style: {{}}, children: [], listeners: {{}},
        _text: "", className: "",
        get textContent() {{ return this._text || this.children.map((c) => typeof c === "string" ? c : c.textContent).join(""); }},
        set textContent(v) {{ this._text = String(v); this.children = []; }},
        setAttribute(k, v) {{ this.attrs[k] = String(v); }},
        getAttribute(k) {{ return this.attrs[k] ?? null; }},
        addEventListener(ev, fn) {{ (this.listeners[ev] = this.listeners[ev] || []).push(fn); }},
        append(...kids) {{ for (const k of kids) this.children.push(k); }},
      }};
    }}
    globalThis.window = globalThis;
    globalThis.sessionStorage = {{
      getItem: (k) => memStore[k] ?? null,
      setItem: (k, v) => {{ memStore[k] = String(v); }},
    }};
    globalThis.location = {{ hash: "#/pc" }};
    globalThis.document = {{
      querySelector: () => ({{ content: "tok" }}),
      createElement: (tag) => mkNode(tag),
      createElementNS: (_ns, tag) => mkNode(tag),
    }};
    eval(fs.readFileSync({json.dumps(str(STATIC / "ui.js"))}, "utf8"));
    eval(fs.readFileSync({json.dumps(str(STATIC / "rows.js"))}, "utf8"));
    eval(fs.readFileSync({json.dumps(str(STATIC / "today.js"))}, "utf8"));

    const S = {{ snapTs: 2000, allItems: [], jobs: [], watches: {{}}, prefs: {{}}, autopilot: {{ on: false, queued: [], waiting: [] }} }};
    const blender = {{ key: "mac-app:blender", source: "mac-app", name: "Blender", installed: "5.2.3", available: "5.3.1", lane: "batch", risk: 0, manual: "Download" }};
    const sip = {{ key: "posture:sip-disabled", source: "posture", name: "SIP is disabled", installed: "disabled", available: "enabled", lane: "now", risk: 9, manual: "Enable SIP" }};
    const sshFyi = {{ key: "posture:ssh", source: "posture", name: "Remote Login (SSH) is enabled", installed: "enabled", available: "review", lane: "batch", risk: 4.5, manual: "Turn off if unused" }};
    const loginDelta = {{ key: "persistence:app-bg:slack", source: "persistence", name: "New startup item: Slack", installed: "new", available: "fef83771", lane: "batch", risk: 5.5, manual: "Verify" }};
    const unsigned1 = {{ key: "persistence:u1", package_id: "u1", source: "persistence", name: "Unsigned startup item: com.a", installed: "script", available: "1111", lane: "now", risk: 7.5 }};
    const unsigned2 = {{ key: "persistence:u2", package_id: "u2", source: "persistence", name: "Unsigned startup item: com.b", installed: "script", available: "2222", lane: "now", risk: 7.5 }};

    if (MC.isFinding(blender)) throw new Error("blender should not be finding");
    for (const f of [sip, sshFyi, loginDelta, unsigned1]) {{
      if (!MC.isFinding(f)) throw new Error("expected finding: " + f.key);
    }}
    if (MC.routeOf(S, blender) !== "yours") throw new Error("blender should be yours");
    if (MC.routeOf(S, sip) !== "security") throw new Error("sip should be security");
    if (MC.routeOf(S, unsigned1) !== "security") throw new Error("unsigned1 should be security");
    if (MC.routeOf(S, sshFyi) !== "fyi") throw new Error("sshFyi should be fyi");
    if (MC.routeOf(S, loginDelta) !== "fyi") throw new Error("loginDelta should be fyi");

    // FYI rows expose direct 1-click Expected action
    const fyiAct = MC.itemAction(S, sshFyi);
    if (!fyiAct || fyiAct.short !== "Expected") throw new Error("expected 1-click Expected action on FYI");

    // Repetitive persistence items cluster into one suite row
    const pkgs = MC.groupByPackage([unsigned1, unsigned2]);
    const parts = MC.suites(S, pkgs);
    if (parts.length !== 1 || !parts[0].suite || !parts[0].suite.findingCluster) {{
      throw new Error("expected persistence items to cluster: " + JSON.stringify(parts));
    }}

    // Failed job stays visible even AFTER a newer snapshot recheck (snapTs > finished) until dismissed
    S.jobs = [{{ id: 99, item_key: "npm-global:npm", status: "failed", started: 1500, finished: 1505 }}];
    if (!MC.jobFor(S, "npm-global:npm")) throw new Error("failed job should persist after recheck");
    MC.dismissJob(99);
    if (MC.jobFor(S, "npm-global:npm")) throw new Error("dismissed job should disappear");

    // Manual tracking survives across calls
    S.allItems = [blender];
    MC.trackManual(blender.key, "command", "Blender");
    if (!MC.manualTrackFor(blender.key)) throw new Error("manual track missing");
    console.log("OK");
    """
    r = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=15)
    assert r.returncode == 0, f"stdout={r.stdout}\nstderr={r.stderr}"
