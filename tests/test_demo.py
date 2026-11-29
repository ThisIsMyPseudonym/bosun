import pytest
from fastapi.testclient import TestClient

from conftest import signed_in

from bosun import demo
from bosun.config import load_settings
from bosun.server import create_app
from bosun.store import Store

TOKEN = "t" * 32


@pytest.fixture
def client(tmp_path):
    s = load_settings()
    s = type(s)(**{**s.__dict__, "demo": True, "self_update": False, "data_dir": tmp_path})
    store = Store(tmp_path / "db.sqlite")
    demo.seed(store)
    c = TestClient(create_app(s, store, TOKEN), base_url=f"http://127.0.0.1:{s.port}", cookies=signed_in(s.port))
    c.headers["x-bosun-token"] = TOKEN
    return c


def test_demo_snapshot_loads_through_api_state(client, monkeypatch):
    monkeypatch.setattr("bosun.autopilot.WAIT_DAYS", 3)  # the suite turns the wait off; the demo shows it
    body = client.get("/api/state").json()
    items = body["snapshot"]["items"]
    assert 35 <= len(items) <= 45
    assert {i["lane"] for i in items} == set(demo.lanes.LANES)
    assert {i["kind"] for i in items} >= {"os", "browser", "app", "dev", "project"}
    assert any(i["kev"] and i["source"] == "repo" for i in items)
    assert body["machine"]["coverage"]["apps"] == 52
    assert [w["key"] for w in body["autopilot"]["waiting"]] == [demo.WAITING]


def test_demo_data_has_no_email_address_and_only_invented_paths(client):
    import re
    text = str(client.get("/api/state").json()["snapshot"])
    assert not re.search(r"\w@[A-Za-z][\w-]*\.[a-z]{2,}", text)  # an address; item keys like python@3.12 are not
    assert set(re.findall(r"/Users/([A-Za-z0-9_.-]+)", text)) == {"demo"}


def test_demo_refuses_an_install(client):
    r = client.post("/api/upgrade", json={"keys": ["brew:jq"]})
    assert r.status_code == 403 and "This is demo data" in r.text


def test_demo_refuses_actions_that_open_or_look_at_the_machine(client):
    for path, body in (("/api/open-updates", {}), ("/api/refresh", {}),
                       ("/api/runs/abcdef01/triage", {"deep": True}),
                       ("/api/triage/settings", {"auto": False}),
                       ("/api/ai/logins", {"provider": "claude", "id": "work", "label": "Work", "home": "/tmp"}),
                       ("/api/ai/logins/claude/default", {"excluded": True}),
                       ("/api/ai/routing", {"mode": "balance"}),
                       ("/api/ai/override", {"bucket": "claude", "on": True}),
                       ("/api/automations", {
                           "name": "Digest", "trigger": {"kind": "refresh"}, "conditions": {},
                           "action": "notify", "scope": {"digest": "what_changed"}, "mode": "run", "enabled": True,
                       }),
                       ("/api/automations/1/enabled", {"enabled": True}),
                       ("/api/automations/1/renew", {}),
                       ("/api/automations/1/delete", {}),
                       ("/api/automations/pause", {"on": True}),
                       ("/api/automations/firings/1/decide", {"approve": True}),
                       ("/api/computer-use/trust", {"prompt": False})):
        r = client.post(path, json=body)
        assert r.status_code == 403 and "This is demo data" in r.text
    for path in ("/api/ai/logins", "/api/ai/routing"):
        r = client.get(path)
        assert r.status_code == 403 and "This is demo data" in r.text


def test_demo_still_lets_you_read_and_put_an_item_away(client):
    assert client.get("/api/state").status_code == 200
    r = client.post("/api/view", json={"mode": "simple"})
    assert r.status_code == 200


def test_demo_ai_usage_shows_windows_and_pace(client, monkeypatch):
    from bosun.providers import accounts

    monkeypatch.setattr(accounts, "installed", lambda: (_ for _ in ()).throw(AssertionError("touched real CLIs")))
    r = client.get("/api/usage")
    assert r.status_code == 200
    body = r.json()
    assert body["demo"] is True
    by_bucket = {lg["bucket"]: lg for lg in body["logins"]}
    assert set(by_bucket) == {"claude", "codex"}
    claude_wins = {w["window"]: w for w in by_bucket["claude"]["windows"]}
    assert claude_wins["five_hour"]["share"] == pytest.approx(0.41)
    assert claude_wins["seven_day"]["share"] == pytest.approx(0.63)
    assert claude_wins["five_hour"]["pace"] is not None and claude_wins["five_hour"]["reset"]
    assert claude_wins["seven_day"]["pace"] is not None and claude_wins["seven_day"]["reset"]
    assert claude_wins["five_hour"]["bosun_share"] > 0
    codex_wins = {w["window"]: w for w in by_bucket["codex"]["windows"]}
    assert codex_wins["five_hour"]["share"] == pytest.approx(0.12)
    assert codex_wins["five_hour"]["pace"] is not None and codex_wins["five_hour"]["reset"]
    assert body["top_jobs"] and body["top_jobs"][0]["window_draw"] > 0
    assert body["routing"]["mode"] == "default" and body["routing"]["pins"] == {"fix": "claude"}
    assert body["detail"]["totals"]["calls"] > 0 and body["budgets_retired"] is None


def test_the_demo_never_starts_on_a_port_something_else_holds(tmp_path, monkeypatch, capsys):
    """The real dashboard may be running on the usual port: the demo picks a free one, and when it is told a
    port that is taken it says so and prints no link (a link to that port would open whatever holds it)."""
    import dataclasses
    import socket

    from bosun import cli
    from bosun.config import load_settings

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        taken = held.getsockname()[1]
        assert cli._free_port("127.0.0.1") != taken
        s = dataclasses.replace(load_settings(), data_dir=tmp_path, port=taken, demo=True, self_update=False)
        monkeypatch.setattr(cli, "wait_for_port", lambda host, port, seconds=3: False)
        assert cli.cmd_demo(None, s) == 1
    said = capsys.readouterr()
    assert f"Port {taken} is in use" in said.err and "login?code=" not in said.out


def test_demo_seeds_rules_only_triage_verdicts_and_never_starts_a_cli(tmp_path, monkeypatch):
    from pathlib import Path

    from bosun import proc
    from bosun.providers import catalog
    from bosun.triage import model as tmodel

    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    monkeypatch.delenv("SSH_TTY", raising=False)
    ai_binaries = frozenset(spec.binary for spec in catalog.CATALOG.values())
    allowed_probes = frozenset({"git", "launchctl", "defaults", "sw_vers", "uname"})
    seen_bins: list[str] = []
    real_run = proc.run

    def guard_proc(argv, *a, **k):
        exe = Path(argv[0]).name if argv else ""
        seen_bins.append(exe)
        if exe in ai_binaries:
            raise AssertionError(f"demo started an AI CLI: {argv}")
        if exe not in allowed_probes:
            raise AssertionError(f"demo started an unexpected CLI: {argv}")
        if exe == "launchctl":
            return proc.Result(tuple(argv), 0, "Background\n", "")
        return real_run(argv, *a, **k)

    monkeypatch.setattr(proc, "run", guard_proc)
    monkeypatch.setattr(tmodel, "run_model", lambda *a, **k: (_ for _ in ()).throw(AssertionError("demo called a model")))
    monkeypatch.setattr(tmodel, "_run_cli", lambda *a, **k: (_ for _ in ()).throw(AssertionError("demo ran a model CLI")))

    s = load_settings()
    s = type(s)(**{**s.__dict__, "demo": True, "self_update": False, "data_dir": tmp_path})
    store = Store(tmp_path / "demo-triage.db")
    demo.seed(store)
    c = TestClient(create_app(s, store, TOKEN), base_url=f"http://127.0.0.1:{s.port}", cookies=signed_in(s.port))
    c.headers["x-bosun-token"] = TOKEN

    problems = c.get("/api/runs", params={"status": "problems"}).json()
    assert len(problems) >= 2
    categories = set()
    for run in problems:
        tri = c.get(f"/api/runs/{run['trace_id']}/triage")
        assert tri.status_code == 200
        body = tri.json()
        assert body["status"] == "done" and body["source"] == "rules"
        assert body["triage_available"] is False
        categories.add(body["verdict"]["category"])
    assert {"permissions", "busy_or_locked"} <= categories
    assert not (set(seen_bins) & ai_binaries)

    # Failed demo jobs on /api/jobs also carry their seeded verdict summary
    failed_jobs = [j for j in c.get("/api/jobs").json() if j["status"] == "failed"]
    assert len(failed_jobs) >= 2
    assert all(j["triage"] is not None and j["triage"]["source"] == "rules" for j in failed_jobs)


def test_demo_serves_seeded_automations_and_firings(client):
    r = client.get("/api/automations")
    assert r.status_code == 200
    body = r.json()
    assert body["demo"] is True and body["paused"] is False
    by_preset = {a["preset"]: a for a in body["automations"]}
    assert {"what_changed", "nightly_fix"} <= set(by_preset)
    assert all(a["enabled"] is False for a in body["automations"])
    assert len(body["waiting_offers"]) >= 1
    assert body["waiting_offers"][0]["action_label"]
    rf = client.get("/api/automations/firings")
    assert rf.status_code == 200 and rf.json()["demo"] is True and len(rf.json()["firings"]) >= 2
    st = client.get("/api/state").json()
    assert st["demo"] is True and len(st["automation_offers"]) >= 1
