"""Round 3 security review tests for R3, R4, R5, R6, R9, and Copy fixes."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from bosun import appguard, appupdaters, caskguard, goback, proc, takeover
from bosun.models import Item, Source
from test_computer_use_phase4_plans import _make_app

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
