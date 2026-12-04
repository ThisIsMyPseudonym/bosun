"""Regression tests for Tier 0 correctness, security, and alert fixes."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from bosun import auth, config, launcher, manifests, notify, proc, usage
from bosun.collectors import containers
from bosun.enrich.release_notes import ReleaseNotes
from bosun.models import Item, Source
from bosun.server import create_app
from bosun.store import Store


def test_manifest_and_usage_caches_refresh_after_clear(tmp_path):
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"left-pad": "^1.0.0"}}), encoding="utf-8")
    src = tmp_path / "index.js"
    src.write_text('import x from "left-pad";\n', encoding="utf-8")

    assert "left-pad" in manifests.npm_declared(str(tmp_path))
    assert "left-pad" in usage.import_index(str(tmp_path))

    pkg.write_text(json.dumps({"dependencies": {"right-pad": "^2.0.0"}}), encoding="utf-8")
    src.write_text('import y from "right-pad";\n', encoding="utf-8")

    manifests.clear_caches()
    usage.clear_caches()

    dec = manifests.npm_declared(str(tmp_path))
    idx = usage.import_index(str(tmp_path))
    assert "right-pad" in dec and "left-pad" not in dec
    assert "right-pad" in idx and "left-pad" not in idx


def test_abandon_stale_fixes_preserves_gitdir_and_keys(tmp_path):
    store = Store(tmp_path / "bosun.db")
    fid = store.create_fix("repo:npm:a@proj", "proj", keys=["repo:npm:a@proj", "repo:npm:b@proj"])
    store.update_fix(fid, status="running", worktree=str(tmp_path / "wt"), result={"gitdir": "/tmp/real-gitdir"})
    assert store.abandon_stale_fixes() == 1
    row = store.fix(fid)
    assert row is not None
    assert row["status"] == "failed"
    assert row["result"]["error"] == "interrupted: server restarted"
    assert row["result"]["gitdir"] == "/tmp/real-gitdir"
    assert row["result"]["keys"] == ["repo:npm:a@proj", "repo:npm:b@proj"]


def test_local_only_docker_image_is_manual_and_not_upgradable(monkeypatch):
    scan = {"results": [{"packages": [{"vulnerabilities": [{
        "id": "GHSA-1",
        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2"}]}]}],
    }]}]}]}
    local = containers.parse_image_scan(json.dumps(scan), "my-app:dev", "1 day ago", local_only=True)
    pulled = containers.parse_image_scan(json.dumps(scan), "redis:7-alpine", "1 day ago", local_only=False)
    assert local is not None and not local.upgradable and local.manual and local.available == "rebuild"
    assert pulled is not None and pulled.upgradable and pulled.available == "rebuild / pull"

    out = '["my-app:dev"]\t[]\n["redis:7-alpine"]\t["redis@sha256:abc"]\n'
    monkeypatch.setattr(proc, "run", lambda argv, **kw: proc.Result(tuple(argv), 0, out, ""))
    assert containers._local_only_refs(["my-app:dev", "redis:7-alpine"]) == {"my-app:dev"}


def test_release_notes_caches_isolates_host_failures_and_guards_github_segments(tmp_path, monkeypatch):
    store = Store(tmp_path / "bosun.db")
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        if req.url.host == "dead.example":
            raise httpx.ConnectError("down", request=req)
        if req.url.host == "good.example":
            return httpx.Response(200, text="<html><body>Fixed CVE-2026-1234</body></html>",
                                  headers={"content-type": "text/html"})
        return httpx.Response(200, json=[{"tag_name": "v2.0.0", "name": "2.0.0", "body": "Security fix"}])

    monkeypatch.setattr("bosun.enrich.release_notes.public_https", lambda url: True)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    rn = ReleaseNotes(http=client, store=store)
    rn.has_gh = False

    # 3 failures on dead.example do not break good.example or github
    for i in range(4):
        rn.fetch(Item(Source.MAC_APP, f"dead.{i}", "Dead", "1.0", "2.0",
                      release_notes_url="https://dead.example/changelog"))
    assert sum(1 for u in calls if "dead.example" in u) == 3

    good = Item(Source.MAC_APP, "good.app", "Good", "1.0", "2.0",
                release_notes_url="https://good.example/release-notes")
    _, text1 = rn.fetch(good)
    _, text2 = rn.fetch(good)  # served from cache: no second HTTP request
    assert "CVE-2026-1234" in text1 and text2 == text1
    assert sum(1 for u in calls if "good.example" in u) == 1

    # generic homepages for Mac apps are NOT fetched as changelogs
    home = Item(Source.MAC_APP, "home.app", "Home", "1.0", "2.0", release_notes_url="https://home.example/")
    assert rn.fetch(home) == ("https://home.example/", "")
    assert not any("home.example" in u for u in calls)

    # traversal segments in GitHub URLs are rejected
    bad_gh = Item(Source.BREW, "bad", "bad", "1.0", "2.0", release_notes_url="https://github.com/../secret")
    assert rn.fetch(bad_gh)[1] == ""


def test_server_refuses_cross_port_same_site_browser_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("BOSUN_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("BOSUN_PORT", "8799")
    monkeypatch.setenv("BOSUN_SELF_UPDATE", "0")
    s = config.load_settings()
    app = create_app(s)
    client = TestClient(app, base_url="http://127.0.0.1:8799")
    key = auth.load_key(tmp_path)
    client.cookies.set(auth.cookie_name(8799), auth.cookie_value(key))

    assert client.get("/api/state", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200
    assert client.get("/api/state", headers={"Sec-Fetch-Site": "none"}).status_code == 200
    r_same_site = client.get("/api/state", headers={"Sec-Fetch-Site": "same-site"})
    r_cross = client.get("/", headers={"Sec-Fetch-Site": "cross-site"})
    assert r_same_site.status_code == 403 and "cross-origin" in r_same_site.json()["error"]
    assert r_cross.status_code == 403


def test_open_window_isolates_chromium_profile(tmp_path, monkeypatch):
    seen: list[list[str]] = []
    monkeypatch.setenv("BOSUN_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(launcher, "find_browser", lambda: "/usr/bin/chromium")
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda argv, **kw: seen.append(list(argv)))

    launcher.open_window("http://127.0.0.1:8787/login?code=abc")
    assert len(seen) == 1
    assert any(arg.startswith(f"--user-data-dir={tmp_path / 'browser-profile'}") for arg in seen[0])
    assert "--app=http://127.0.0.1:8787/login?code=abc" in seen[0]


def test_notify_gives_malicious_packages_top_priority_even_in_watch():
    mal = {"key": "repo:npm:evil@proj", "name": "evil", "source": "repo", "project": "proj",
           "project_name": "MyApp", "lane": "watch", "risk": 10.0, "kev": False, "malicious": True}
    got = notify.needs([mal], {}, pilot_on=True, busy=set())
    assert "project:proj#mal" in got and got["project:proj#mal"] == ("MyApp", True)
    note = notify.compose(exploited=["Chrome"], failed=[], ready=[], fresh=[], updated=0, malicious=["MyApp"])
    assert note is not None and note.title == "Malicious package: MyApp" and "malware" in note.body.lower()


def test_terminal_stacks_above_ask_bosun():
    root = Path(__file__).resolve().parents[1] / "src" / "bosun" / "static"
    term_css = (root / "terminal.css").read_text(encoding="utf-8")
    ask_css = (root / "assistant.css").read_text(encoding="utf-8")
    import re
    tz = int(re.search(r"\.termpanel\b[^}]*z-index:\s*(\d+)", term_css)[1])
    az = int(re.search(r"\.askpanel\b[^}]*z-index:\s*(\d+)", ask_css)[1])
    assert tz > az
