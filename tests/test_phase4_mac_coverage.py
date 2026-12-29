"""Phase 4 tests: Apple OS/Safari/Xcode CVEs, expanded CPE map, Sparkle release notes, Electron/MAS/depth-2
discovery, multi-Chromium relaunch, macOS dev toolchains, and opt-in browser extension auditing."""

from __future__ import annotations

import datetime as dt
import json
import plistlib
import re

import httpx

from bosun import appguard, appupdaters, kinds, lanes, relaunch, serialize
from bosun.collectors import browser_extensions as be
from bosun.collectors import mac
from bosun.enrich import cverecord, nvd, release_notes
from bosun.enrich.eol import EolClient
from bosun.models import Item, Source
from bosun.proc import Result
from bosun.store import Store


# --- 1. Apple OS / Safari / Xcode / XProtect CVE & Software Update coverage ----------------------------------

def test_apple_softwareupdate_sets_installed_versions_security_pocket_and_nvd_cpes(tmp_path):
    raw = """Software Update found the following new or updated software:
* Label: macOS Sequoia 15.4-24E248
\tTitle: macOS Sequoia 15.4, Version: 15.4, Size: 2100000KiB, Recommended: YES, Action: restart,
* Label: Safari18.4SequoiaAuto-18.4
\tTitle: Safari, Version: 18.4, Size: 180000KiB, Recommended: YES,
* Label: Command Line Tools for Xcode-16.3
\tTitle: Command Line Tools for Xcode, Version: 16.3, Size: 800000KiB, Recommended: YES,
* Label: XProtectPlistConfigData_10_15-5390
\tTitle: XProtectPlistConfigData, Version: 5390, Size: 500KiB, Recommended: YES,
"""
    items = mac.parse_softwareupdate(
        raw, os_version="15.3.2",
        installed_versions={"safari": "18.3.1", "clt": "16.2", "xprotect": "5380"},
    )
    by_title = {i.name: i for i in items}
    assert by_title["macOS Sequoia 15.4"].installed == "15.3.2" and by_title["macOS Sequoia 15.4"].security_pocket
    assert by_title["Safari"].installed == "18.3.1" and by_title["Safari"].security_pocket is True
    assert by_title["Command Line Tools for Xcode"].installed == "16.2"
    assert by_title["XProtectPlistConfigData"].installed == "5380" and by_title["XProtectPlistConfigData"].security_pocket

    assert nvd.cpe_for(by_title["macOS Sequoia 15.4"]) == "o:apple:macos"
    assert nvd.cpe_name("o:apple:macos", "15.3.2") == "cpe:2.3:o:apple:macos:15.3.2:*:*:*:*:*:*:*"
    assert nvd.cpe_for(by_title["Safari"]) == "apple:safari"
    assert nvd.cpe_for(by_title["Command Line Tools for Xcode"]) == "apple:xcode"
    assert serialize.cve_check(by_title["Safari"].seen_by("NVD")) == "checked"

    # NVD lookup budget bounds live uncached fetches and prioritizes Source.MACOS first
    seen_cpes: list[str] = []
    def handler(req: httpx.Request) -> httpx.Response:
        seen_cpes.append(req.url.params["cpeName"])
        return httpx.Response(200, json={"vulnerabilities": []})

    store = Store(tmp_path / "db")
    chrome = Item(Source.BREW_CASK, "google-chrome", "Google Chrome", "130.0", "131.0")
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        client = nvd.NvdClient(store, http=http, min_interval=0, max_lookups=2)
        client.enrich([chrome, by_title["Safari"]])
    assert len(seen_cpes) == 2 and all("apple:safari" in c for c in seen_cpes)


# --- 2. Expanded CPE map contract & Sparkle release notes ----------------------------------------------------

def test_cpe_map_contract_and_sparkle_release_notes():
    mapping = nvd.cpe_map()
    assert len(mapping) >= 120
    # First entry remains a winget id (required by existing fail-soft tests)
    assert ":" not in next(iter(mapping))
    for k, v in mapping.items():
        assert re.fullmatch(r"(?:o:)?[a-z0-9._-]+:[a-z0-9._+-]+", v), (k, v)
    # Key macOS apps are mapped for both app: and cask:
    for bundle_id, token in (
        ("com.1password.1password", "1password"),
        ("com.tinyspeck.slackmacgap", "slack"),
        ("com.brave.Browser", "brave-browser"),
        ("com.googlecode.iterm2", "iterm2"),
        ("org.wireshark.Wireshark", "wireshark-app"),
    ):
        assert mapping[f"app:{bundle_id}"] == mapping[f"cask:{token}"]

    xml = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
      <channel>
        <item>
          <title>Version 2.1.0</title>
          <sparkle:shortVersionString>2.1.0</sparkle:shortVersionString>
          <description><![CDATA[<p>Security fix for CVE-2026-55555 remote crash.</p>]]></description>
          <sparkle:releaseNotesLink>https://example.com/notes/2.1.0.html</sparkle:releaseNotesLink>
        </item>
        <item>
          <title>Version 2.0.0</title>
          <sparkle:shortVersionString>2.0.0</sparkle:shortVersionString>
          <description>Old release CVE-2020-0001</description>
        </item>
      </channel>
    </rss>"""
    notes, links = release_notes.parse_sparkle_notes(xml, "2.0.0", "2.1.0")
    assert "CVE-2026-55555" in notes and "CVE-2020-0001" not in notes
    assert cverecord.named(notes) == ("CVE-2026-55555",)
    assert links == ["https://example.com/notes/2.1.0.html"]


# --- 3. Electron app-update.yml, Mac App Store & depth-2 discovery ------------------------------------------

def test_electron_updater_mas_items_and_depth2_discovery(tmp_path):
    assert appupdaters.parse_electron_config("provider: generic\nurl: https://dl.example.com/app/\n") == (
        "https://dl.example.com/app/latest-mac.yml")
    assert appupdaters.parse_electron_config("provider: github\nowner: acme\nrepo: tool\n") == (
        "https://github.com/acme/tool/releases/latest/download/latest-mac.yml")
    assert appupdaters.parse_electron_config("provider: generic\nurl: http://insecure.example.com/\n") == ""
    assert appupdaters.parse_electron_latest("version: 3.4.5\nfiles:\n  - url: app.zip\n") == "3.4.5"

    # Mac App Store `mas outdated` and iTunes Lookup API hints
    parsed_mas = mac.parse_mas_outdated("497799835  Xcode (16.1 -> 16.2)\n803453959  Slack (4.40.0 -> 4.41.0)\n")
    assert parsed_mas["slack"] == ("4.40.0", "4.41.0")
    slack_mas = mac.App("/Applications/Slack.app", "Slack", "4.40.0", "com.tinyspeck.slackmacgap", True)
    bear_mas = mac.App("/Applications/Bear.app", "Bear", "2.3.0", "net.shinyfrog.bear", True)
    out = mac.mas_items([slack_mas, bear_mas], mas_outdated=parsed_mas, itunes_versions={"net.shinyfrog.bear": "2.4.0"})
    assert {i.package_id: i.available for i in out} == {
        "com.tinyspeck.slackmacgap": "4.41.0", "net.shinyfrog.bear": "2.4.0",
    }
    assert all(i.release_notes_url == "macappstore://showUpdatesPage" and i.self_updates for i in out)

    # Depth-2 discovery finds /Applications/Setapp/Foo.app while appguard.bundle() remains strictly depth-1
    nested = tmp_path / "Applications" / "Setapp" / "Foo.app"
    (nested / "Contents").mkdir(parents=True)
    (nested / "Contents" / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleIdentifier": "com.example.foo", "CFBundleShortVersionString": "1.2.0"}))
    found = mac.scan_apps((tmp_path / "Applications",))
    assert [a.bundle_id for a in found] == ["com.example.foo"]
    assert appguard.bundle(str(nested), home=tmp_path) is None


# --- 4. Multi-Chromium relaunch & macOS dev toolchains -------------------------------------------------------

def test_multi_chromium_relaunch_and_appleevent_quit(monkeypatch):
    assert {"chrome", "brave", "edge", "arc", "vivaldi"} <= set(relaunch.APPS)
    brave = relaunch.APPS["brave"]
    ps = "/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/132.1.0.0/Helpers/Brave Browser Helper\n"
    assert relaunch.mac_staged(brave, "133.1.0.0", ps) == "133.1.0.0"

    sent = []
    monkeypatch.setattr(relaunch.machine, "IS_WINDOWS", False)
    monkeypatch.setattr(relaunch.proc, "run", lambda argv, **kw: sent.append(argv) or Result(tuple(argv), 0, "", ""))
    relaunch._ask_to_quit(brave)
    assert sent and sent[0][0] == "/usr/bin/osascript" and sent[0][-1] == "com.brave.Browser"


def test_modern_mac_toolchains_mise_rustup_uv_pipx(tmp_path):
    mise_out = json.dumps({"node": [{"version": "18.20.4", "install_path": "/Users/me/.local/share/mise/node/18.20.4"}]})
    assert mac.parse_mise_ls(mise_out) == [("nodejs", "18.20.4", "/Users/me/.local/share/mise/node/18.20.4")]
    assert mac.parse_rustup_version("rustc 1.84.1 (e71f9a9a9 2025-01-27)\n") == "1.84.1"
    assert mac.parse_uv_tool_list("ruff v0.11.2\n- ruff\nmypy v1.15.0\n- mypy\n") == [("ruff", "0.11.2"), ("mypy", "1.15.0")]
    assert mac.parse_pipx_list(json.dumps({"venvs": {"httpie": {"metadata": {"main_package": {"package": "httpie", "package_version": "3.2.4"}}}}})) == [("httpie", "3.2.4")]

    store = Store(tmp_path / "db")
    store.cache_put("eol", "nodejs", [{"cycle": "18", "eol": "2025-04-30"}, {"cycle": "22", "eol": "2027-04-30"}])
    eol = EolClient(store, today=dt.date(2026, 12, 29))
    rt = mac.runtime_items([], {}, eol, mise_versions=[("nodejs", "18.20.4", "/mise/node/18.20.4")])
    assert len(rt) == 1 and rt[0].unsupported and "mise use -g nodejs@22" in rt[0].manual


# --- 5. Opt-in Browser Extension Collector -------------------------------------------------------------------

def test_browser_extensions_opt_in_chromium_and_firefox(tmp_path, monkeypatch):
    store = Store(tmp_path / "db")
    monkeypatch.delenv(be.ENV_FLAG, raising=False)
    assert be.is_enabled(store) is False
    store.set_setting(be.SETTING, "1")
    assert be.is_enabled(store) is True

    # Chromium profile with one unpacked high-priv extension, one benign store extension, and one built-in
    prof = tmp_path / "Default"
    prof.mkdir()
    (prof / "Preferences").write_text(json.dumps({"extensions": {"settings": {
        "evilid123": {
            "state": 1, "location": 4, "path": str(tmp_path / "unpacked"),
            "manifest": {"name": "Sneaky Helper", "version": "1.0",
                         "host_permissions": ["<all_urls>"], "permissions": ["cookies", "nativeMessaging"]},
        },
        "benignid456": {
            "state": 1, "location": 1,
            "manifest": {"name": "Color Picker", "version": "2.0",
                         "update_url": "https://clients2.google.com/service/update2/crx",
                         "permissions": ["activeTab"]},
        },
        "builtin789": {
            "state": 1, "location": 5,
            "manifest": {"name": "PDF Viewer", "version": "1.0", "permissions": ["<all_urls>", "cookies"]},
        },
    }}}), encoding="utf-8")
    exts = be.scan_chromium_profile("Chrome", prof)
    assert [e.ext_id for e in exts] == ["benignid456", "evilid123"]

    # Firefox profile with one unsigned extension
    ff = tmp_path / "ff"
    ff.mkdir()
    (ff / "extensions.json").write_text(json.dumps({"addons": [{
        "id": "evil@local", "type": "extension", "active": True, "location": "app-profile",
        "version": "0.1", "signedState": 0, "defaultLocale": {"name": "Unsigned Addon"},
        "userPermissions": {"permissions": ["cookies"], "origins": ["<all_urls>"]},
    }]}), encoding="utf-8")
    ff_exts = be.scan_firefox_profile(ff)

    items = be.extension_items(exts + ff_exts)
    assert {i.package_id for i in items} == {"chrome:evilid123", "firefox:evil@local"}
    assert all(i.flag_risk == 8.0 and kinds.kind(i) == "browser" for i in items)
    classified = lanes.classify(items, {})
    assert all(c.lane == "now" and c.readiness == "ready" for c in classified)
