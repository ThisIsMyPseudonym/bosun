"""Code-level policy gates for computer-use updates: browser deny-list, Microsoft AutoUpdate exclusion, macOS gate."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Any

from .. import appupdaters
from . import protocol

MAC_ONLY_MSG = "In-app computer use is only available on macOS"

# Browsers hold arbitrary untrusted web content and are excluded from Tier 2 at the server level.
BROWSER_BUNDLE_IDS: frozenset[str] = frozenset({
    "com.google.Chrome",
    "com.google.Chrome.beta",
    "com.google.Chrome.canary",
    "com.google.Chrome.dev",
    "com.brave.Browser",
    "com.brave.Browser.beta",
    "com.brave.Browser.nightly",
    "org.mozilla.firefox",
    "org.mozilla.firefoxdeveloperedition",
    "org.mozilla.nightly",
    "com.apple.Safari",
    "com.apple.SafariTechnologyPreview",
    "com.microsoft.edgemac",
    "com.microsoft.edgemac.Beta",
    "com.microsoft.edgemac.Dev",
    "com.microsoft.edgemac.Canary",
    "company.thebrowser.Browser",
    "company.thebrowser.dia",
    "org.chromium.Chromium",
    "com.vivaldi.Vivaldi",
    "com.operasoftware.Opera",
    "com.operasoftware.OperaGX",
    "com.kagi.kagimacOS",
    "app.zen-browser.zen",
    "io.github.zen-browser.zen",
    "org.torproject.torbrowser",
    "com.duckduckgo.macos.browser",
    "net.waterfox.waterfox",
})

_BROWSER_IDS_LOWER: frozenset[str] = frozenset(bid.lower() for bid in BROWSER_BUNDLE_IDS)

# Browsers permitted ONLY for scripted Tier 1 updates (never Tier 2 / record_tree; mirrors Swift `tier1BrowserBundleIds`).
TIER1_BROWSER_BUNDLE_IDS: frozenset[str] = frozenset({
    "com.google.Chrome",
    "com.brave.Browser",
    "org.mozilla.firefox",
})
_TIER1_BROWSER_IDS_LOWER: frozenset[str] = frozenset(bid.lower() for bid in TIER1_BROWSER_BUNDLE_IDS)

# Final menu titles allowed for `menu` verb in Tier 1 browser sessions (mirrors Swift `tier1BrowserAboutMenus`).
TIER1_BROWSER_ABOUT_MENUS: Mapping[str, frozenset[str]] = MappingProxyType({
    "com.google.Chrome": frozenset({"About Google Chrome"}),
    "com.brave.Browser": frozenset({"About Brave", "About Brave Browser"}),
    "org.mozilla.firefox": frozenset({"About Firefox", "About Mozilla Firefox"}),
})
_TIER1_BROWSER_MENUS_LOWER: Mapping[str, frozenset[str]] = MappingProxyType({
    bid.lower(): frozenset(t.lower() for t in titles)
    for bid, titles in TIER1_BROWSER_ABOUT_MENUS.items()
})
# Top-level app menu roots allowed for `menu` verb in Tier 1 browser sessions (mirrors Swift `tier1BrowserMenuRoots`).
TIER1_BROWSER_MENU_ROOTS: Mapping[str, frozenset[str]] = MappingProxyType({
    "com.google.Chrome": frozenset({"Chrome", "Google Chrome"}),
    "com.brave.Browser": frozenset({"Brave", "Brave Browser"}),
    "org.mozilla.firefox": frozenset({"Firefox", "Mozilla Firefox"}),
})
_TIER1_BROWSER_ROOTS_LOWER: Mapping[str, frozenset[str]] = MappingProxyType({
    bid.lower(): frozenset(t.lower() for t in roots)
    for bid, roots in TIER1_BROWSER_MENU_ROOTS.items()
})
TIER1_BROWSER_DENIED_VERBS: frozenset[str] = frozenset({"key", "quit"})

CHROMIUM_APPS: Mapping[str, str] = MappingProxyType({
    "com.google.Chrome": "chrome",
    "com.brave.Browser": "brave",
})
_CHROMIUM_BY_LOWER: Mapping[str, str] = MappingProxyType({bid.lower(): app_id for bid, app_id in CHROMIUM_APPS.items()})

FIREFOX_BUNDLE_ID = "org.mozilla.firefox"
ZOOM_BUNDLE_ID = "us.zoom.xos"
DOCKER_BUNDLE_ID = "com.docker.docker"
SPOTIFY_BUNDLE_ID = "com.spotify.client"


def is_browser(bundle_id: str, kind: str = "") -> bool:
    """True when the item is a browser by kind or by bundle identifier (case-insensitive)."""
    if kind.strip().lower() == "browser":
        return True
    return bundle_id.strip().lower() in _BROWSER_IDS_LOWER


def is_tier1_browser(bundle_id: str) -> bool:
    """True when `bundle_id` is a browser supported by a scripted Tier 1 update plan."""
    return bundle_id.strip().lower() in _TIER1_BROWSER_IDS_LOWER


def browser_allowed_for_reason(bundle_id: str, reason: str) -> bool:
    """True iff `bundle_id` is a Tier 1 browser AND `reason` is a scripted Tier 1 update reason."""
    return is_tier1_browser(bundle_id) and reason in protocol.TIER1_REASONS


def is_allowed_browser_menu_path(titles: Sequence[str], bundle_id: str) -> bool:
    """True iff `titles` is exactly `[<app menu name>, <About item>]` for `bundle_id`."""
    if len(titles) != 2 or not all(isinstance(t, str) for t in titles):
        return False
    bid = bundle_id.strip().lower()
    allowed_roots = _TIER1_BROWSER_ROOTS_LOWER.get(bid)
    allowed_items = _TIER1_BROWSER_MENUS_LOWER.get(bid)
    if not allowed_roots or not allowed_items:
        return False
    return titles[0].strip().lower() in allowed_roots and titles[1].strip().lower() in allowed_items


def check_browser_verb(bundle_id: str, verb: str, params: Mapping[str, Any] | None = None) -> str:
    """Return an error message if `verb`/`params` is refused for a browser session, else empty string."""
    if not is_browser(bundle_id):
        return ""
    if verb in TIER1_BROWSER_DENIED_VERBS:
        return f"Verb {verb} is not allowed in browser sessions"
    if verb == "press" and is_chromium(bundle_id):
        return "Verb press is not allowed in Chromium browser sessions"
    if verb == "menu":
        titles = (params or {}).get("titles")
        if not isinstance(titles, (list, tuple)) or not is_allowed_browser_menu_path(titles, bundle_id):
            return "Menu in a browser session is limited to its About item"
    return ""


def chromium_relaunch_id(bundle_id: str) -> str:
    """`relaunch.APPS` key for a supported Chromium browser (`'chrome'` or `'brave'`), else empty string."""
    return _CHROMIUM_BY_LOWER.get(bundle_id.strip().lower(), "")


def is_chromium(bundle_id: str) -> bool:
    """True when `bundle_id` is a Chromium browser handled via `relaunch.staged()` + `relaunch.relaunch()`."""
    return bool(chromium_relaunch_id(bundle_id))


def is_firefox(bundle_id: str) -> bool:
    """True when `bundle_id` is Mozilla Firefox."""
    return bundle_id.strip().lower() == FIREFOX_BUNDLE_ID.lower()


def is_zoom(bundle_id: str) -> bool:
    """True when `bundle_id` is Zoom."""
    return bundle_id.strip().lower() == ZOOM_BUNDLE_ID.lower()


def is_docker(bundle_id: str) -> bool:
    """True when `bundle_id` is Docker Desktop."""
    return bundle_id.strip().lower() == DOCKER_BUNDLE_ID.lower()


def is_spotify(bundle_id: str) -> bool:
    """True when `bundle_id` is Spotify."""
    return bundle_id.strip().lower() == SPOTIFY_BUNDLE_ID.lower()


def is_apple_bundle(bundle_id: str) -> bool:
    """True when the bundle identifier belongs to an Apple platform app (`com.apple.*`)."""
    return bundle_id.strip().lower().startswith("com.apple.")


def is_mau_app(bundle_id: str) -> bool:
    """True when the app is managed by Microsoft AutoUpdate (`msupdate`), which is out of scope for computer use."""
    return bundle_id.strip() in appupdaters.MAU_IDS


# Phase 3 Squirrel / Electron apps whose App menu exposes "Check for Updates…" -> "Restart to Update".
SQUIRREL_APPS: Mapping[str, str] = MappingProxyType({
    "com.tinyspeck.slackmacgap": "slack",
    "com.hnc.Discord": "discord",
    "com.todesktop.230313mzl4w4u92": "cursor",
    "com.anthropic.claudefordesktop": "claude",
    "com.microsoft.VSCode": "vscode",
})
_SQUIRREL_BY_LOWER: Mapping[str, str] = MappingProxyType({bid.lower(): slug for bid, slug in SQUIRREL_APPS.items()})


def squirrel_slug(bundle_id: str) -> str:
    """Short app slug for a known Squirrel/Electron app, or empty string."""
    return _SQUIRREL_BY_LOWER.get(bundle_id.strip().lower(), "")


def is_squirrel(bundle_id: str) -> bool:
    """True when `bundle_id` belongs to a known Phase 3 Squirrel/Electron app."""
    return bool(squirrel_slug(bundle_id))


def app_slug(bundle_id: str) -> str:
    """Short app slug for any known Tier 1 app, or empty string."""
    if is_firefox(bundle_id):
        return "firefox"
    if is_zoom(bundle_id):
        return "zoom"
    if is_docker(bundle_id):
        return "docker"
    if is_spotify(bundle_id):
        return "spotify"
    return squirrel_slug(bundle_id) or chromium_relaunch_id(bundle_id)
