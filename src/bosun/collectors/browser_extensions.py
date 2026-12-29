"""Opt-in Chromium & Firefox browser extension security collector (read-only, skips Safari to avoid TCC prompts).

Disabled by default (`scan_browser_extensions != "1"` and `BOSUN_SCAN_BROWSER_EXTENSIONS != "1"`).
When enabled, inspects local extension manifests for:
- Sideloaded, unpacked, off-store, or enterprise-policy-forced extensions
- Extensions combining broad host access (`<all_urls>`, `*://*/*`, `https://*/*`) with sensitive
  permissions (`cookies`, `webRequest`, `webRequestBlocking`, `debugger`, `nativeMessaging`,
  `clipboardRead`, `proxy`, `privacy`)

Never reads browser cookies, history, logins, or Safari data.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import Settings
from ..models import Item, Source, Summary
from ..store import Store

log = logging.getLogger(__name__)

SETTING = "scan_browser_extensions"
ENV_FLAG = "BOSUN_SCAN_BROWSER_EXTENSIONS"
MAX_MANIFEST_BYTES = 2 * 1024 * 1024

# Chromium `Preferences` location codes (extensions::mojom::ManifestLocation)
# 1=INTERNAL (store), 2=EXTERNAL_PREF, 3=EXTERNAL_PREF_DOWNLOAD, 4=LOAD (unpacked),
# 5=COMPONENT (built-in), 6=EXTERNAL_POLICY, 7=EXTERNAL_POLICY_DOWNLOAD, 8=COMMAND_LINE
_CHROMIUM_SIDELOADED = frozenset({2, 4, 6, 8})
_CHROMIUM_BUILT_IN = frozenset({5, 10})
_OFFICIAL_STORE_HOSTS = (
    "clients2.google.com/service/update2/crx",
    "edge.microsoft.com/extensionwebstorebase",
    "go-updater.brave.com",
)
_BROAD_HOSTS = frozenset({"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*.*/"})
_SENSITIVE_PERMS = frozenset({
    "cookies", "webRequest", "webRequestBlocking", "debugger", "nativeMessaging",
    "clipboardRead", "proxy", "privacy", "declarativeNetRequestWithHostAccess",
})


@dataclass(frozen=True)
class Extension:
    browser: str
    profile: str
    ext_id: str
    name: str
    version: str
    location: str
    permissions: tuple[str, ...]
    broad_hosts: bool
    sideloaded: bool
    forced: bool = False
    unsigned: bool = False
    off_store: bool = False
    unreadable: bool = False


def is_enabled(store: Store | None = None) -> bool:
    env = os.environ.get(ENV_FLAG)
    if env is not None:
        return env.strip() == "1"
    return bool(store and store.setting(SETTING) == "1")


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _resolve_i18n_name(ext_dir: Path, raw_name: str, default_locale: str = "") -> str:
    if not raw_name.startswith("__MSG_") or not raw_name.endswith("__"):
        return raw_name
    key = raw_name[6:-2]
    locales = [default_locale, "en", "en_US"] if default_locale else ["en", "en_US"]
    for loc in locales:
        msg = _read_json(ext_dir / "_locales" / loc / "messages.json")
        if msg:
            entry = msg.get(key) or msg.get(key.lower())
            if isinstance(entry, dict) and isinstance(entry.get("message"), str) and entry["message"].strip():
                return entry["message"].strip()
    return raw_name


def _has_broad_hosts(manifest: dict[str, Any]) -> bool:
    hosts: list[str] = []
    for key in ("host_permissions", "permissions"):
        vals = manifest.get(key)
        if isinstance(vals, list):
            hosts.extend(str(v) for v in vals if isinstance(v, str))
    for cs in manifest.get("content_scripts") or []:
        if isinstance(cs, dict) and isinstance(cs.get("matches"), list):
            hosts.extend(str(v) for v in cs["matches"] if isinstance(v, str))
    return any(h in _BROAD_HOSTS or h.startswith("*://*.") for h in hosts)


def _sensitive_perms(manifest: dict[str, Any]) -> tuple[str, ...]:
    raw = manifest.get("permissions")
    if not isinstance(raw, list):
        return ()
    return tuple(sorted({str(p) for p in raw if isinstance(p, str) and p in _SENSITIVE_PERMS}))


def scan_chromium_profile(browser: str, profile_dir: Path) -> list[Extension]:
    """Read one Chromium-family profile's installed extensions (manifest + Preferences / Secure Preferences)."""
    settings: dict[str, Any] = {}
    unreadable_files: list[Path] = []
    for fname in ("Preferences", "Secure Preferences"):
        p = profile_dir / fname
        if not p.is_file():
            continue
        parsed = _read_json(p)
        if parsed is None:
            unreadable_files.append(p)
            continue
        part = ((parsed.get("extensions") or {}).get("settings") or {})
        if isinstance(part, dict):
            for eid, meta in part.items():
                if isinstance(meta, dict) and eid not in settings:
                    settings[eid] = meta
    ext_root = profile_dir / "Extensions"
    out: list[Extension] = []
    seen_ids: set[str] = set()
    if unreadable_files and not settings:
        out.append(Extension(
            browser=browser, profile=profile_dir.name, ext_id=f"unreadable:{profile_dir.name}",
            name=f"{browser} ({profile_dir.name}) extension metadata unreadable",
            version="unknown", location=str(unreadable_files[0]), permissions=(),
            broad_hosts=False, sideloaded=False, unreadable=True,
        ))

    # 1. Inspect extensions recorded in Preferences (catches unpacked & policy-forced extensions too)
    for ext_id, meta in sorted(settings.items()):
        if not isinstance(meta, dict):
            continue
        if meta.get("state") == 0:
            continue  # disabled
        loc_code = meta.get("location")
        if loc_code in _CHROMIUM_BUILT_IN:
            continue
        manifest = meta.get("manifest") if isinstance(meta.get("manifest"), dict) else None
        ext_path = str(meta.get("path") or "")
        ext_dir = Path(ext_path) if ext_path and Path(ext_path).is_absolute() else (ext_root / ext_id)
        if manifest is None and ext_dir.is_dir():
            manifest = _read_json(ext_dir / "manifest.json")
        if not manifest:
            continue
        seen_ids.add(ext_id)
        raw_name = str(manifest.get("name") or ext_id).strip()
        name = _resolve_i18n_name(ext_dir, raw_name, str(manifest.get("default_locale") or ""))
        ver = str(manifest.get("version") or "unknown").strip()
        update_url = str(manifest.get("update_url") or "")
        off_store = bool(update_url) and not any(h in update_url for h in _OFFICIAL_STORE_HOSTS)
        sideloaded = loc_code in _CHROMIUM_SIDELOADED
        forced = loc_code in (6, 7)
        out.append(Extension(
            browser=browser, profile=profile_dir.name, ext_id=ext_id, name=name[:120], version=ver,
            location=str(ext_dir), permissions=_sensitive_perms(manifest),
            broad_hosts=_has_broad_hosts(manifest), sideloaded=sideloaded, forced=forced, off_store=off_store,
        ))

    # 2. Fallback: scan Extensions/<id>/<version>/manifest.json for profiles without Preferences manifest copies
    if ext_root.is_dir():
        for id_dir in sorted(ext_root.iterdir()):
            if not id_dir.is_dir() or id_dir.name.startswith(".") or id_dir.name in seen_ids:
                continue
            ver_dirs = sorted([d for d in id_dir.iterdir() if d.is_dir() and not d.name.startswith(".")])
            if not ver_dirs:
                continue
            latest = ver_dirs[-1]
            manifest = _read_json(latest / "manifest.json")
            if not manifest:
                continue
            raw_name = str(manifest.get("name") or id_dir.name).strip()
            name = _resolve_i18n_name(latest, raw_name, str(manifest.get("default_locale") or ""))
            update_url = str(manifest.get("update_url") or "")
            off_store = bool(update_url) and not any(h in update_url for h in _OFFICIAL_STORE_HOSTS)
            out.append(Extension(
                browser=browser, profile=profile_dir.name, ext_id=id_dir.name, name=name[:120],
                version=str(manifest.get("version") or latest.name), location=str(latest),
                permissions=_sensitive_perms(manifest), broad_hosts=_has_broad_hosts(manifest),
                sideloaded=False, off_store=off_store,
            ))
    return out


def scan_firefox_profile(profile_dir: Path) -> list[Extension]:
    """Read one Firefox profile's `extensions.json`."""
    data = _read_json(profile_dir / "extensions.json")
    if not data or not isinstance(data.get("addons"), list):
        return []
    out: list[Extension] = []
    for addon in data["addons"]:
        if not isinstance(addon, dict) or addon.get("type") != "extension":
            continue
        if not addon.get("active") or addon.get("location") in ("app-builtin", "app-system-defaults"):
            continue
        ext_id = str(addon.get("id") or "").strip()
        if not ext_id:
            continue
        raw_loc = addon.get("defaultLocale")
        loc: dict[str, Any] = raw_loc if isinstance(raw_loc, dict) else {}
        name = str(loc.get("name") or ext_id).strip()[:120]
        ver = str(addon.get("version") or "unknown").strip()
        raw_perms = addon.get("userPermissions")
        user_perms: dict[str, Any] = raw_perms if isinstance(raw_perms, dict) else {}
        perms = tuple(sorted({str(p) for p in (user_perms.get("permissions") or []) if isinstance(p, str) and p in _SENSITIVE_PERMS}))
        origins = [str(o) for o in (user_perms.get("origins") or []) if isinstance(o, str)]
        broad = any(o in _BROAD_HOSTS or o.startswith("*://*.") for o in origins)
        signed_state = addon.get("signedState")
        unsigned = isinstance(signed_state, int) and signed_state <= 0
        sideloaded = str(addon.get("location") or "") not in ("app-profile",)
        out.append(Extension(
            browser="Firefox", profile=profile_dir.name, ext_id=ext_id, name=name, version=ver,
            location=str(addon.get("path") or profile_dir), permissions=perms,
            broad_hosts=broad, sideloaded=sideloaded, unsigned=unsigned,
        ))
    return out


def extension_items(exts: list[Extension]) -> list[Item]:
    """Convert scanned extensions into security findings (sideloaded/unsigned/forced or high-privilege combos)."""
    items: list[Item] = []
    seen_keys: set[str] = set()
    for e in sorted(exts, key=lambda x: (x.browser, x.ext_id, x.profile)):
        if e.unreadable:
            pid = f"{e.browser.lower().replace(' ', '-')}:{e.ext_id}"
            if pid not in seen_keys:
                seen_keys.add(pid)
                items.append(Item(
                    Source.BROWSER_EXT, pid, e.name, "unreadable", "review",
                    location=e.location, kind="browser", flag_risk=4.0,
                    reasons=(f"could not read or parse {Path(e.location).name} for {e.browser} profile {e.profile}",),
                    manual=f"Bosun could not read `{e.location}` to inspect installed {e.browser} extensions (check file permissions or review {e.browser} > Extensions directly).",
                    summary=Summary(headline=f"Could not audit {e.browser} ({e.profile}) extensions: {Path(e.location).name} unreadable",
                                    upgrade_value="low", migration_effort="none", generated_by="heuristic"),
                ))
            continue
        high_priv = e.broad_hosts and bool(e.permissions)
        risky_prov = e.sideloaded or e.unsigned or e.off_store or e.forced
        if not (risky_prov or high_priv):
            continue
        pid = f"{e.browser.lower().replace(' ', '-')}:{e.ext_id}"
        if pid in seen_keys:
            continue
        seen_keys.add(pid)
        reasons: list[str] = []
        if e.forced:
            reasons.append("installed/forced by external policy")
        elif e.sideloaded:
            reasons.append("sideloaded or unpacked outside the official extension store")
        if e.unsigned:
            reasons.append("extension is unsigned")
        if e.off_store:
            reasons.append("uses a custom non-store update URL")
        if high_priv:
            reasons.append(f"broad site access combined with sensitive permissions ({', '.join(e.permissions)})")
        if risky_prov and high_priv:
            risk, val = 8.0, "high"
            headline = f"Sideloaded/unverified {e.browser} extension with sensitive access to all websites"
        elif e.unsigned or e.forced or e.sideloaded:
            risk, val = 6.5 if (e.unsigned or e.forced) else 5.5, "medium"
            headline = f"Sideloaded or off-store {e.browser} extension ({e.name})"
        else:
            risk, val = 5.0, "medium"
            headline = f"{e.browser} extension has broad site access plus {', '.join(e.permissions[:3])}"
        items.append(Item(
            Source.BROWSER_EXT, pid, f"{e.name} ({e.browser} extension)", e.version, "review",
            location=e.location, kind="browser", flag_risk=risk, reasons=tuple(reasons),
            manual=f"Review `{e.name}` in {e.browser} > Extensions (profile: {e.profile}). Remove it if you did not "
                   "intentionally install it, or acknowledge it if it is a trusted tool (e.g. password manager).",
            summary=Summary(headline=headline, upgrade_value=val, migration_effort="none", generated_by="heuristic"),
        ))
    return items


def _mac_browser_roots(home: Path) -> tuple[list[tuple[str, Path]], Path]:
    app_sup = home / "Library" / "Application Support"
    chromium = [
        ("Chrome", app_sup / "Google" / "Chrome"),
        ("Chromium", app_sup / "Chromium"),
        ("Brave", app_sup / "BraveSoftware" / "Brave-Browser"),
        ("Edge", app_sup / "Microsoft Edge"),
        ("Arc", app_sup / "Arc" / "User Data"),
        ("Vivaldi", app_sup / "Vivaldi"),
    ]
    return chromium, app_sup / "Firefox" / "Profiles"


def collect_browser_extensions(s: Settings) -> list[Item]:
    store = Store(s.db_path)
    try:
        if not is_enabled(store):
            return []
    finally:
        store.close()
    home = Path.home()
    chromium_roots, ff_profiles = _mac_browser_roots(home)
    exts: list[Extension] = []
    for browser, root in chromium_roots:
        if not root.is_dir():
            continue
        for prof in sorted(root.iterdir()):
            if prof.is_dir() and (prof.name == "Default" or prof.name.startswith("Profile ")):
                exts.extend(scan_chromium_profile(browser, prof))
    if ff_profiles.is_dir():
        for prof in sorted(ff_profiles.iterdir()):
            if prof.is_dir() and (prof / "extensions.json").is_file():
                exts.extend(scan_firefox_profile(prof))
    return extension_items(exts)
