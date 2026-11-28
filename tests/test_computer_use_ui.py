"""Tests for Phase 3 dashboard buttons, status, demo disable, and Run page in-app details (DOM-only, zero innerHTML)."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import pytest

from test_static_js import code_only

STATIC = pathlib.Path(__file__).resolve().parents[1] / "src" / "bosun" / "static"


def test_computer_use_js_never_uses_innerhtml():
    for name in ("ui.js", "rows.js", "drawer.js", "app.js", "runs.js", "automations_editor.js"):
        src = (STATIC / name).read_text(encoding="utf-8")
        assert "innerHTML" not in code_only(src), f"innerHTML found in {name}"


def test_dashboard_in_app_buttons_status_demo_and_run_page():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")

    ui_js = str(STATIC / "ui.js")
    drawer_js = str(STATIC / "drawer.js")
    runs_js = str(STATIC / "runs.js")

    script = f"""
    const fs = require("fs");
    function mkNode(tag) {{
      return {{
        tagName: tag.toUpperCase(), attrs: {{}}, style: {{}}, children: [], listeners: {{}},
        _text: "", className: "", hidden: false, open: false, disabled: false, value: "",
        get textContent() {{ return this._text || this.children.map((c) => typeof c === "string" ? c : c.textContent).join(""); }},
        set textContent(v) {{ this._text = String(v); this.children = []; }},
        setAttribute(k, v) {{ this.attrs[k] = String(v); if (k === "disabled") this.disabled = true; }},
        getAttribute(k) {{ return this.attrs[k] ?? null; }},
        addEventListener(ev, fn) {{ (this.listeners[ev] = this.listeners[ev] || []).push(fn); }},
        append(...kids) {{ for (const k of kids) this.children.push(k); }},
        querySelector() {{ return null; }},
        querySelectorAll() {{ return []; }},
      }};
    }}
    globalThis.window = globalThis;
    globalThis.location = {{ hash: "#/runs/abcd1234" }};
    globalThis.document = {{
      querySelector: () => ({{ content: "tok" }}),
      createElement: (tag) => mkNode(tag),
      createElementNS: (_ns, tag) => mkNode(tag),
      getElementById: () => null,
      body: mkNode("body"),
    }};
    eval(fs.readFileSync({json.dumps(ui_js)}, "utf8"));
    MC.actions = {{
      openApp: () => {{}}, updateInApp: () => {{}}, allowHelper: () => {{}},
      setState: () => {{}}, close: () => {{}}, open: () => {{}},
    }};
    MC.standing = () => ({{ state: "", back: "", said: "" }});
    MC.nameOf = (_S, k) => k;
    MC.runHref = (id) => "#/runs/" + id;
    MC.tile = () => mkNode("span");
    MC.backChip = () => null;
    MC.menu = () => {{}};
    MC.notNow = () => [];
    MC.render = () => {{}};
    MC.MACHINE = {{ kind: "mac", label: "This Mac", updates: "Software Update", helper_trusted: true }};

    const slack = {{
      key: "mac-app:com.tinyspeck.slackmacgap", source: "mac-app", package_id: "com.tinyspeck.slackmacgap",
      name: "Slack", installed: "4.40.0", available: "4.41.0", location: "/Applications/Slack.app",
      self_updates: true, manual: "Open Slack, then Slack menu > Check for Updates…", in_app_plan: "squirrel",
      risk: 2, lane: "batch", summary: {{ headline: "Bug fixes" }},
    }};
    const S = {{ demo: false, items: [slack], allItems: [slack], jobs: [], fixes: [], prefs: {{}}, inAppRuns: {{}} }};

    // 1. Eligible Mac app with trusted helper -> "Update Slack and restart it"
    const act = MC.itemAction(S, slack);
    if (!act || act.label !== "Update Slack and restart it") throw new Error("unexpected action: " + JSON.stringify(act));
    if (act.disabled) throw new Error("should not be disabled outside demo mode");

    // 2. Demo mode disables the button
    const actDemo = MC.itemAction({{ ...S, demo: true }}, slack);
    if (!actDemo || !actDemo.disabled) throw new Error("expected disabled action in demo mode: " + JSON.stringify(actDemo));

    // 3. Untrusted helper -> "Allow Bosun to update apps"
    MC.MACHINE.helper_trusted = false;
    const actTrust = MC.itemAction(S, slack);
    if (!actTrust || actTrust.label !== "Allow Bosun to update apps") throw new Error("expected Allow Bosun button, got " + JSON.stringify(actTrust));
    MC.MACHINE.helper_trusted = true;

    // 4. Drawer keeps manual menu text visible when Tier 1 stopped and displays rollback status
    eval(fs.readFileSync({json.dumps(drawer_js)}, "utf8"));
    const stoppedRun = {{
      id: 7, trace_id: "deadbeef1234", item_key: slack.key, bundle_id: slack.package_id, app_name: "Slack",
      tier: 1, plan: "squirrel", version_before: "4.40.0", version_wanted: "4.41.0", version_after: "4.40.0",
      status: "restored", step: "after_check", reason: "Signer mismatch <script>alert(1)</script>", restored: 1,
      created: Date.now() / 1000, finished: Date.now() / 1000,
    }};
    const drawerNodes = MC.views.drawer({{ ...S, inAppRuns: {{ [slack.key]: stoppedRun }} }}, {{ ...slack, in_app_run: stoppedRun }});
    const drawerText = drawerNodes.filter(Boolean).map((n) => n.textContent).join(" ");
    if (!drawerText.includes("Slack menu > Check for Updates…")) throw new Error("missing MENUS fallback text in drawer: " + drawerText);
    if (!drawerText.includes("put back")) throw new Error("missing rollback notice in drawer: " + drawerText);

    // 5. Run page renders in-app run details: what ran, step, result, and whether old copy was put back
    eval(fs.readFileSync({json.dumps(runs_js)}, "utf8"));
    if (!MC.inAppRunCard) throw new Error("MC.inAppRunCard helper missing in runs.js");
    const card = MC.inAppRunCard(stoppedRun);
    const cardText = card.textContent;
    for (const want of ["Slack", "squirrel", "after_check", "restored", "put back", "4.40.0", "4.41.0"]) {{
      if (!cardText.includes(want)) throw new Error("missing " + want + " in run card: " + cardText);
    }}
    """
    res = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr or res.stdout
