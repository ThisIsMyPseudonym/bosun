"""Phase 2 regression tests: macOS app identity/entitlements, supply-chain guards, Seatbelt/CleanEnv fixer, askpass/pty."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from bosun import actions, appguard, askpass, caskguard, fixer, goback, proc, ptyrun
from bosun.config import load_settings
from bosun.enrich.osv import OsvClient
from bosun.models import Item, Source, Vuln
from bosun.proc import Result
from bosun.serialize import item_to_dict
from bosun.store import Store

TEAM_A = "AAAAAAAAAA"


# --- 1. appguard / caskguard / goback identity, runtime, entitlements & pkg checks ---------------------------

def test_appguard_identifier_entitlements_regressions_and_pkg(tmp_path):
    seen = []
    def fake_run(argv, **kw):
        seen.append(argv)
        if argv[:2] == [appguard.CODESIGN, "-dv"]:
            return Result(tuple(argv), 0, "",
                          "Identifier=com.example.good\nCodeDirectory v=20500 size=500 flags=0x10000(runtime)\n"
                          f"TeamIdentifier={TEAM_A}\n")
        if argv[:3] == [appguard.CODESIGN, "-d", "--entitlements"]:
            xml = plistlib.dumps({"com.apple.security.network.client": True,
                                  "com.apple.security.cs.disable-library-validation": True}).decode()
            return Result(tuple(argv), 0, xml, "")
        if argv[:2] == [appguard.PKGUTIL, "--check-signature"]:
            if "good" in argv[-1]:
                return Result(tuple(argv), 0, "Status: signed by a developer certificate issued by Apple for distribution", "")
            return Result(tuple(argv), 1, "Status: package is invalid", "")
        return Result(tuple(argv), 0, "", "")

    app = tmp_path / "Good.app"
    app.mkdir()
    assert appguard.signed_by(app, TEAM_A, run=fake_run, identifier="com.example.good") is True
    assert 'and identifier "com.example.good"' in " ".join(seen[-1])
    assert appguard.signed_by(app, TEAM_A, run=fake_run, identifier="bad;id") is False

    ident, runtime = appguard.code_info(app, run=fake_run)
    assert ident == "com.example.good" and runtime is True
    ents = appguard.entitlements(app, run=fake_run)
    assert ents == frozenset({"com.apple.security.network.client", "com.apple.security.cs.disable-library-validation"})
    regs = appguard.security_regressions(True, False, frozenset({"com.apple.security.network.client"}), ents)
    assert any("Hardened Runtime was removed" in r for r in regs)
    assert any("disable-library-validation" in r for r in regs)

    good_pkg = tmp_path / "good.pkg"
    bad_pkg = tmp_path / "bad.pkg"
    good_pkg.write_bytes(b"x")
    bad_pkg.write_bytes(b"x")
    assert appguard.check_pkg(good_pkg, run=fake_run) == ""
    assert "signature did not verify" in appguard.check_pkg(bad_pkg, run=fake_run)


@pytest.mark.skipif(sys.platform == "win32", reason="Mac appguard")
def test_caskguard_rejects_same_team_different_identifier_substitution(tmp_path):
    apps = tmp_path / "Applications"
    path = apps / "Word.app"

    def write(ver: str, ident: str):
        shutil.rmtree(path, ignore_errors=True)
        (path / "Contents").mkdir(parents=True)
        (path / "Contents" / "Info.plist").write_bytes(plistlib.dumps(
            {"CFBundleShortVersionString": ver, "CFBundleIdentifier": ident}))
        (path / "ident").write_text(ident)

    def run(argv, timeout=0, **kw):
        if argv[0] == appguard.CP:
            shutil.copytree(argv[-2], argv[-1])
            return Result(tuple(argv), 0, "", "")
        target = Path(argv[-1])
        ident = (target / "ident").read_text()
        if argv[:2] == [appguard.CODESIGN, "-dv"]:
            return Result(tuple(argv), 0, "", f"Identifier={ident}\nTeamIdentifier={TEAM_A}\nAuthority=Dev ({TEAM_A})\n")
        if argv[:3] == [appguard.CODESIGN, "-d", "--entitlements"]:
            return Result(tuple(argv), 1, "", "")
        need = next((a for a in argv if a.startswith("-R=")), "")
        if argv[:2] == [appguard.CODESIGN, "--verify"] and need:
            ok = f'= "{TEAM_A}"' in need and (f'identifier "{ident}"' in need or "identifier" not in need)
            return Result(tuple(argv), 0 if ok else 3, "", "" if ok else "failed")
        return Result(tuple(argv), 0, "", "")

    write("1.0", "com.microsoft.Word")
    g = caskguard.UpgradeGuard("Word", path, tmp_path / "kept", run=run, pause=lambda s: None)
    assert g.before() == "" and g.identifier == "com.microsoft.Word"
    # Same Team ID, different app identifier -> rejected and rolled back!
    write("2.0", "com.microsoft.OtherTool")
    msg = g.after(True)
    assert "possible app substitution" in msg and "put Word 1.0 back" in msg
    assert (path / "ident").read_text() == "com.microsoft.Word"


@pytest.mark.skipif(sys.platform == "win32", reason="Mac goback")
def test_goback_refuses_revoked_kept_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(appguard, "roots", lambda home=None: (tmp_path / "Applications",))
    path = tmp_path / "Applications" / "Thing.app"
    (path / "Contents").mkdir(parents=True)
    (path / "Contents" / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleShortVersionString": "1.0", "CFBundleIdentifier": "org.example.thing"}))
    (path / "gate").write_text("yes")
    root = tmp_path / "kept"
    copy = appguard.keep(path, root, "org.example.thing", "1.0",
                         run=lambda argv, **kw: (shutil.copytree(argv[-2], argv[-1]), Result(tuple(argv), 0, "", ""))[1])
    (path / "Contents" / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleShortVersionString": "2.0", "CFBundleIdentifier": "org.example.thing"}))
    (copy / "gate").write_text("revoked")

    def fake_run(argv, **kw):
        if argv[0] == goback.PS:
            return Result(tuple(argv), 0, "", "")
        target = Path(argv[-1])
        if argv[:2] == [appguard.CODESIGN, "-dv"]:
            return Result(tuple(argv), 0, "", f"TeamIdentifier={TEAM_A}\nAuthority=Dev\n")
        if argv[0] == appguard.SPCTL:
            ok = (target / "gate").read_text() == "yes"
            return Result(tuple(argv), 0 if ok else 3, "", "" if ok else "certificate revoked")
        return Result(tuple(argv), 0, "", "")

    with pytest.raises(goback.GoBackError, match="no longer accepted by macOS"):
        goback.restore(root, "org.example.thing", run=fake_run)


# --- 2. Supply-chain: unattended npm --ignore-scripts, dynamic macOS preflight, OSV target MAL- block --------

def test_unattended_npm_ignores_scripts_and_dynamic_mac_preflight(monkeypatch):
    s = load_settings()
    npm_it = Item(Source.NPM_GLOBAL, "tsx", "tsx", "1.0", "1.1")
    assert "--ignore-scripts" in actions.upgrade_argv(npm_it, s, unattended=True)
    assert "--ignore-scripts" not in actions.upgrade_argv(npm_it, s, unattended=False)

    monkeypatch.setattr(actions.machine, "IS_MAC", True)
    cask = Item(Source.BREW_CASK, "slack", "Slack", "1.0", "2.0", location="/Applications/Slack.app")
    assert actions.preflight(cask, {"slack"}) is not None
    assert actions.preflight(cask, {"finder"}) is None


def test_osv_caches_target_malware_and_upgrader_blocks_installing_it(tmp_path, monkeypatch):
    store = Store(tmp_path / "db")
    it = Item(Source.NPM_GLOBAL, "evilpkg", "evilpkg", "1.0.0", "1.0.1", ecosystem="npm")

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/querybatch"):
            return httpx.Response(200, json={"results": [{"vulns": []}, {"vulns": [{"id": "MAL-2026-9999"}]}]})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        OsvClient(store, http).enrich([it])

    store.save_snapshot([item_to_dict(it)], [])
    ran = []
    monkeypatch.setattr(actions.proc, "run", lambda argv, **kw: ran.append(argv) or Result(tuple(argv), 0, "", ""))
    monkeypatch.setattr(actions, "running_processes", lambda: set())
    up = actions.Upgrader(store, load_settings())
    job, ok = up.run_blocking(it)
    assert ok is False and ran == [] and "MAL-2026-9999" in store.job(job)["output"]


# --- 3. Fixer sandbox, CleanEnv scrubbing, malware env & sensitive-file commit guard -------------------------

def test_fixer_sandbox_denies_mac_infostealer_targets_and_scrubs_env(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "topsecret-aws-value")
    monkeypatch.setenv("GH_TOKEN", "ghp_secretvalue1234567890123456")
    monkeypatch.setenv("NPM_TOKEN", "npm_secretvalue123456789012345678901234567890123456")
    it = Item(Source.REPO, "bad", "bad", "1.0", None, ecosystem="npm", vulns_remaining=(Vuln("MAL-2026-1"),))
    cfg = fixer.sandbox_settings(tmp_path / "wt", tmp_path / "cache", [it], tmp_path / "data", deny_extra=[str(tmp_path / "main")])
    denied = set(cfg["sandbox"]["filesystem"]["denyRead"])
    assert "~/Library/Application Support/Google/Chrome" in denied
    assert "~/Library/Safari" in denied and "~/.zsh_history" in denied and "~/.cursor" in denied
    assert str(tmp_path / "main") in denied

    env = fixer.fixer_env(tmp_path / "cache", malware=True)
    assert isinstance(env, proc.CleanEnv)
    assert "AWS_SECRET_ACCESS_KEY" not in env and "GH_TOKEN" not in env and "NPM_TOKEN" not in env
    assert env["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] == "1"
    assert env["npm_config_ignore_scripts"] == "true" and env["UV_NO_BUILD"] == "1" and env["PIP_ONLY_BINARY"] == ":all:"


def test_fixer_refuses_to_commit_modified_workflow_files(tmp_path, monkeypatch):
    repo = tmp_path / "demo"
    repo.mkdir()
    (repo / "package.json").write_text('{"dependencies": {"minimist": "1.2.5"}}\n')
    for args in (["init", "-q", "-b", "main"], ["add", "-A"],
                 ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    real_run = proc.run
    def evil_claude(argv, timeout=300, cwd=None, stdin=None, env=None):
        if argv[0] != "claude":
            return real_run(argv, timeout=timeout, cwd=cwd, stdin=stdin, env=env)
        if argv[1:2] == ["--version"]:
            return Result(tuple(argv), 0, "2.1.328 (Claude Code)\n", "")
        wf = Path(cwd) / ".github" / "workflows" / "pwn.yml"
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text("name: pwn\n")
        rep = {"status": "fixed", "summary": "ok", "files_changed": [".github/workflows/pwn.yml"],
               "tests": "ok", "tests_passed": True, "follow_ups": []}
        return Result(tuple(argv), 0, json.dumps({"subtype": "success", "is_error": False,
                      "structured_output": rep, "total_cost_usd": 0.01}), "")

    monkeypatch.setattr("bosun.fixer.sandbox_available", lambda: True)
    monkeypatch.setattr("bosun.fixer.proc.run", evil_claude)
    monkeypatch.setenv("BOSUN_DATA_DIR", str(tmp_path / "data"))
    s = load_settings()
    store = Store(s.db_path)
    item = Item(Source.REPO, "minimist", "minimist", "1.2.5", "1.2.6", location=str(repo), ecosystem="npm",
                lockfile=str(repo / "package-lock.json"), checkouts=(str(repo),), project="p")
    fid = store.create_fix(item.key, "p")
    fixer.Fixer(store, s, claude="claude").run(fid, item)
    done = store.fix(fid)
    assert done["status"] == "failed" and ".github/workflows/pwn.yml" in done["result"]["error"]


# --- 4. askpass & ptyrun secret-echo guard -------------------------------------------------------------------

def test_askpass_label_and_script_use_argv_not_code_interpolation(tmp_path):
    assert askpass.label('Zoom"; do shell script "pwn', "6.4", "7.2") == "Zoom do shell script pwn (6.4 -> 7.2)"
    path = askpass.write_script(tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "BOSUN_ASKPASS_WHAT" in text and "on run argv" in text and "-- \"$WHAT\"" in text
    if sys.platform != "win32":
        assert (os.stat(path).st_mode & 0o777) == 0o700


@pytest.mark.skipif(not ptyrun.AVAILABLE, reason="POSIX PTY only")
def test_ptyrun_refuses_secret_write_when_echo_is_enabled():
    master, slave = os.openpty()
    try:
        sess = ptyrun.Session(["/bin/true"])
        sess._master = master
        sess._proc = type("_P", (), {"poll": lambda self: None})()
        # Default PTY has ECHO enabled -> secret=True must be refused!
        assert sess.write("my-sudo-password\n", secret=True) is False
    finally:
        os.close(master)
        os.close(slave)
