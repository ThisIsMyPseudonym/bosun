"""Pure tests for data-driven Tier 1 plans and AX tree matching against Phase 2 fixtures."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

from bosun.computer_use.tree import AxTree
from bosun.inapp import (
    SPARKLE_PLAN,
    SQUIRREL_PLAN,
    MatchResult,
    Plan,
    Step,
    match_step,
    plan_for,
    sparkle_localized_strings,
)

AX_DIR = Path(__file__).parent / "fixtures" / "ax"


def _load(rel: str) -> AxTree:
    return AxTree.from_dict(json.loads((AX_DIR / rel).read_text(encoding="utf-8")))


def test_plan_selection_for_sparkle_squirrel_and_exclusions():
    assert plan_for("com.tinyspeck.slackmacgap") == SQUIRREL_PLAN
    assert plan_for("com.hnc.Discord") == SQUIRREL_PLAN
    assert plan_for("com.todesktop.230313mzl4w4u92") == SQUIRREL_PLAN
    assert plan_for("com.anthropic.claudefordesktop") == SQUIRREL_PLAN
    assert plan_for("com.microsoft.VSCode") == SQUIRREL_PLAN
    assert plan_for("com.example.sparkleapp", is_sparkle=True) == SPARKLE_PLAN
    assert plan_for("com.example.unknown") is None
    assert plan_for("com.microsoft.Word", is_sparkle=True) is None
    assert plan_for("com.apple.Safari", is_sparkle=True) is None
    assert plan_for("com.vivaldi.Vivaldi", is_sparkle=True) is None
    assert plan_for("com.google.Chrome", is_sparkle=True) is not None
    assert plan_for("com.google.Chrome", is_sparkle=True).family == "chromium"

    # Plans are frozen data with bounded steps and timeouts
    for plan in (SPARKLE_PLAN, SQUIRREL_PLAN):
        assert isinstance(plan, Plan)
        assert 1 <= len(plan.steps) <= 6
        assert 0 < plan.timeout_s <= 600.0
        for step in plan.steps:
            assert isinstance(step, Step)
            assert 0 < step.timeout_s <= plan.timeout_s


def test_sparkle_plan_matches_all_phase2_fixtures():
    step_open, step_install, step_relaunch = SPARKLE_PLAN.steps

    # Before: finds Check for Updates… in menu_bar with parent menu title
    m_before = match_step(_load("sparkle/2.0.0_before.json"), step_open)
    assert isinstance(m_before, MatchResult)
    assert m_before.outcome == "matched"
    assert m_before.node is not None and m_before.node.title == "Check for Updates…"
    assert m_before.menu_titles == ("SparkleApp", "Check for Updates…")

    # Offered: finds Install Update button
    m_offered = match_step(_load("sparkle/2.0.0_offered.json"), step_install)
    assert m_offered.outcome == "matched"
    assert m_offered.node is not None and m_offered.node.title == "Install Update"

    # Ready: finds Install and Relaunch button
    m_ready = match_step(_load("sparkle/2.0.0_ready.json"), step_relaunch)
    assert m_ready.outcome == "matched"
    assert m_ready.node is not None and m_ready.node.title == "Install and Relaunch"

    # Up to date -> not_offered
    m_utd = match_step(_load("sparkle/2.0.0_up_to_date.json"), step_install)
    assert m_utd.outcome == "not_offered"

    # Modal open with disabled menu item -> modal_blocked
    m_modal = match_step(_load("sparkle/2.0.0_modal_open.json"), step_open)
    assert m_modal.outcome == "modal_blocked"

    # Password prompt -> password stop
    m_pw = match_step(_load("sparkle/2.0.0_password_prompt.json"), step_relaunch)
    assert m_pw.outcome == "password"

    # SecurityAgent active -> password stop
    tree_sec = AxTree(bundle_id="com.example.sparkleapp", security_agent_active=True)
    assert match_step(tree_sec, step_install).outcome == "password"


def test_squirrel_plan_matches_all_phase2_fixtures():
    step_open, step_restart = SQUIRREL_PLAN.steps

    m_before = match_step(_load("squirrel/4.40.0_before.json"), step_open)
    assert m_before.outcome == "matched"
    assert m_before.menu_titles == ("Slack", "Check for Updates…")

    m_ready = match_step(_load("squirrel/4.40.0_ready.json"), step_restart)
    assert m_ready.outcome == "matched"
    assert m_ready.menu_titles == ("Slack", "Restart to Update")

    m_utd = match_step(_load("squirrel/4.40.0_up_to_date.json"), step_restart)
    assert m_utd.outcome == "not_offered"

    # Missing element in unexpected tree
    m_miss = match_step(_load("squirrel/4.40.0_before.json"), step_restart)
    assert m_miss.outcome == "missing"


def test_sparkle_localized_strings_from_bundle_lproj(tmp_path):
    bundle = tmp_path / "SparkleApp.app"
    fr = bundle / "Contents" / "Frameworks" / "Sparkle.framework" / "Versions" / "B" / "Resources" / "fr.lproj"
    fr.mkdir(parents=True)
    (fr / "Sparkle.strings").write_bytes(
        plistlib.dumps({"Install Update": "Installer la mise à jour", "Install and Relaunch": "Installer et relancer"})
    )
    de = bundle / "Contents" / "Resources" / "de.lproj"
    de.mkdir(parents=True)
    (de / "Localizable.strings").write_text('"Check for Updates…" = "Nach Updates suchen…";\n', encoding="utf-8")

    found_install = sparkle_localized_strings(bundle, ("Install Update",))
    assert "Installer la mise à jour" in found_install
    found_check = sparkle_localized_strings(bundle, ("Check for Updates…",))
    assert "Nach Updates suchen…" in found_check

    # Matcher uses extra_titles for non-English Sparkle button
    fr_tree = AxTree.from_dict({
        "bundle_id": "com.example.sparkleapp",
        "windows": [{
            "id": "e1", "role": "AXWindow", "title": "Mise à jour", "root": "windows", "path": [0],
            "children": [{
                "id": "e2", "role": "AXButton", "title": "Installer la mise à jour",
                "enabled": True, "actions": ["AXPress"], "root": "windows", "path": [0, 0],
            }],
        }],
    })
    res = match_step(fr_tree, SPARKLE_PLAN.steps[1], extra_titles=found_install)
    assert res.outcome == "matched" and res.node is not None and res.node.title == "Installer la mise à jour"


def test_release_notes_with_latest_version_do_not_trigger_false_not_offered():
    # Release notes containing "latest version" alongside an Install Update button must match Install Update
    tree_with_notes = AxTree.from_dict({
        "bundle_id": "com.example.sparkleapp",
        "windows": [{
            "id": "e1", "role": "AXWindow", "title": "Software Update", "root": "windows", "path": [0],
            "children": [
                {
                    "id": "e2", "role": "AXStaticText", "title": "",
                    "value": "Release notes: upgrade to the latest version for critical security fixes and improvements across macOS.",
                    "root": "windows", "path": [0, 0],
                },
                {
                    "id": "e3", "role": "AXScrollArea", "title": "", "root": "windows", "path": [0, 1],
                    "children": [{
                        "id": "e4", "role": "AXStaticText", "title": "",
                        "value": "You are getting the latest version of SparkleApp.",
                        "root": "windows", "path": [0, 1, 0],
                    }],
                },
                {
                    "id": "e5", "role": "AXButton", "title": "Install Update",
                    "enabled": True, "actions": ["AXPress"], "root": "windows", "path": [0, 2],
                },
            ],
        }],
    })
    res = match_step(tree_with_notes, SPARKLE_PLAN.steps[1])
    assert res.outcome == "matched" and res.node is not None and res.node.title == "Install Update"

    # Even without the Install button yet, long text or text inside AXScrollArea must NOT trigger not_offered
    notes_only = AxTree.from_dict({
        "bundle_id": "com.example.sparkleapp",
        "windows": [{
            "id": "e1", "role": "AXWindow", "title": "Downloading Update", "root": "windows", "path": [0],
            "children": [
                {
                    "id": "e2", "role": "AXStaticText", "title": "",
                    "value": "What's new in 2.1.0: this latest version includes performance improvements, bug fixes, and faster startup on Apple Silicon Macs.",
                    "root": "windows", "path": [0, 0],
                },
                {
                    "id": "e3", "role": "AXScrollArea", "title": "", "root": "windows", "path": [0, 1],
                    "children": [{
                        "id": "e4", "role": "AXStaticText", "title": "",
                        "value": "Latest version highlights.",
                        "root": "windows", "path": [0, 1, 0],
                    }],
                },
            ],
        }],
    })
    res_notes = match_step(notes_only, SPARKLE_PLAN.steps[1])
    assert res_notes.outcome == "missing"


def test_strings_decoding_prefers_utf8_over_utf16_bom_and_caches_per_run(tmp_path, monkeypatch):
    from bosun.computer_use import plans

    bundle = tmp_path / "SparkleApp.app"
    # Even-length UTF-8 file (previously decoded as garbage UTF-16 without error!)
    es = bundle / "Contents" / "Resources" / "es.lproj"
    es.mkdir(parents=True)
    utf8_text = '"Install Update" = "Instalar actualizacion!";\n'
    assert len(utf8_text.encode("utf-8")) % 2 == 0
    (es / "Sparkle.strings").write_bytes(utf8_text.encode("utf-8"))

    # UTF-16 with BOM file
    ja = bundle / "Contents" / "Resources" / "ja.lproj"
    ja.mkdir(parents=True)
    (ja / "Sparkle.strings").write_bytes('"Install and Relaunch" = "インストールして再起動";\n'.encode("utf-16"))

    # Garbage binary without UTF-16 BOM -> ignored cleanly
    bad = bundle / "Contents" / "Resources" / "zz.lproj"
    bad.mkdir(parents=True)
    (bad / "Sparkle.strings").write_bytes(b"\x80\x81\x82\x83")

    parse_calls = 0
    orig_parse = plans._parse_strings_file

    def counting_parse(p: Path) -> dict[str, str]:
        nonlocal parse_calls
        parse_calls += 1
        return orig_parse(p)

    monkeypatch.setattr(plans, "_parse_strings_file", counting_parse)
    mapped = plans.sparkle_localized_map(
        bundle,
        {
            "install_update": ("Install Update",),
            "install_and_relaunch": ("Install and Relaunch",),
        },
    )
    assert "Instalar actualizacion!" in mapped["install_update"]
    assert "インストールして再起動" in mapped["install_and_relaunch"]
    # Each of the 3 .strings files parsed only ONCE across all steps (not 3 * 2 = 6)
    assert parse_calls == 3
