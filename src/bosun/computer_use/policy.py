"""Code-level policy gates for computer-use updates: browser deny-list, Microsoft AutoUpdate exclusion, macOS gate."""

from __future__ import annotations

from .. import appupdaters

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


def is_browser(bundle_id: str, kind: str = "") -> bool:
    """True when the item is a browser by kind or by bundle identifier (case-insensitive)."""
    if kind.strip().lower() == "browser":
        return True
    return bundle_id.strip().lower() in _BROWSER_IDS_LOWER


def is_apple_bundle(bundle_id: str) -> bool:
    """True when the bundle identifier belongs to an Apple platform app (`com.apple.*`)."""
    return bundle_id.strip().lower().startswith("com.apple.")


def is_mau_app(bundle_id: str) -> bool:
    """True when the app is managed by Microsoft AutoUpdate (`msupdate`), which is out of scope for computer use."""
    return bundle_id.strip() in appupdaters.MAU_IDS


# Phase 3 Squirrel / Electron apps whose App menu exposes "Check for Updates…" -> "Restart to Update".
SQUIRREL_APPS: dict[str, str] = {
    "com.tinyspeck.slackmacgap": "slack",
    "com.hnc.Discord": "discord",
    "com.todesktop.230313mzl4w4u92": "cursor",
    "com.anthropic.claudefordesktop": "claude",
    "com.microsoft.VSCode": "vscode",
}
_SQUIRREL_BY_LOWER: dict[str, str] = {bid.lower(): slug for bid, slug in SQUIRREL_APPS.items()}


def squirrel_slug(bundle_id: str) -> str:
    """Short app slug for a known Squirrel/Electron app, or empty string."""
    return _SQUIRREL_BY_LOWER.get(bundle_id.strip().lower(), "")


def is_squirrel(bundle_id: str) -> bool:
    """True when `bundle_id` belongs to a known Phase 3 Squirrel/Electron app."""
    return bool(squirrel_slug(bundle_id))
