"""macOS real-world security posture checks (read-only, non-privileged, zero TCC prompts).

Checks the core Apple platform defenses that keep a Mac safe beyond app versions:
- FileVault user-credential disk protection (`fdesetup status`)
- System Integrity Protection & Signed System Volume (`csrutil status`, `csrutil authenticated-root status`)
- Gatekeeper app verification (`spctl --status`)
- Effective Software Update & XProtect data preferences (MDM Managed Preferences including
  `com.apple.applicationaccess` deferrals + local prefs)
- XProtect definition freshness (`/usr/bin/xprotect version`, `/var/protected/xprotect`, or legacy bundle)
- macOS Application Firewall (`socketfilterfw --getglobalstate`)
- Exposed network sharing services (SSH, Screen Sharing, per-user ARD running state, SMB) +
  non-loopback user TCP listeners (`lsof -nP -iTCP -sTCP:LISTEN`)
- Automatic login (`com.apple.loginwindow`) and screen-lock delay (`sysadminctl -screenLock status`)
- Explicit `unknown` reporting when a core posture tool fails or returns unrecognized output

All parsers are pure functions tested against captured macOS outputs; `collect_mac_posture` is the thin runner.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import proc
from ..config import Settings
from ..models import Item, Source, Summary
from .mac import plist_text, read_plist

log = logging.getLogger(__name__)

FDESETUP = "/usr/bin/fdesetup"
CSRUTIL = "/usr/bin/csrutil"
SPCTL = "/usr/sbin/spctl"
SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"
LAUNCHCTL = "/bin/launchctl"
XPROTECT_BIN = "/usr/bin/xprotect"
SYSADMINCTL = "/usr/sbin/sysadminctl"
LSOF = "/usr/sbin/lsof"

LOCAL_SU_PLIST = Path("/Library/Preferences/com.apple.SoftwareUpdate.plist")
MANAGED_SU_PLIST = Path("/Library/Managed Preferences/com.apple.SoftwareUpdate.plist")
MANAGED_APPACCESS_PLIST = Path("/Library/Managed Preferences/com.apple.applicationaccess.plist")
LOGINWINDOW_PLIST = Path("/Library/Preferences/com.apple.loginwindow.plist")
XPROTECT_PLISTS = (
    Path("/var/protected/xprotect/XProtect.bundle/Contents/Info.plist"),
    Path("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"),
)
XPROTECT_STALE_DAYS = 60
SCREEN_LOCK_MAX_S = 300  # > 5 minutes before requiring password after sleep/screensaver

# Network-exposed macOS sharing daemons: (domain_kind, launchd label, display name, risk, settings hint)
# domain_kind: "system" -> launchctl print system/<label>; "gui" -> launchctl print gui/<uid>/<label> (must be running)
EXPOSED_SERVICES: tuple[tuple[str, str, str, float, str], ...] = (
    ("system", "com.openssh.sshd", "Remote Login (SSH)", 4.5,
     "Turn it off if you don't need SSH access: System Settings > General > Sharing > Remote Login."),
    ("system", "com.apple.screensharing", "Screen Sharing (VNC)", 5.5,
     "Turn it off when not needed: System Settings > General > Sharing > Screen Sharing."),
    ("gui", "com.apple.RemoteDesktop.agent", "Remote Management (ARD)", 6.0,
     "Turn it off unless managed intentionally: System Settings > General > Sharing > Remote Management."),
    ("system", "com.apple.smbd", "File Sharing (SMB)", 4.5,
     "Turn it off when not sharing files on the network: System Settings > General > Sharing > File Sharing."),
)

# Built-in macOS user processes that routinely listen on non-loopback ports (Continuity/AirDrop/AirPlay)
_APPLE_EXPECTED_LISTENERS = frozenset({
    "rapportd", "ControlCe", "ControlCenter", "AirPlayXP", "sharingd", "mDNSRespo", "identitys",
})
_XPROTECT_VER_RE = re.compile(r"Version:\s*([0-9.]+)\s+Installed:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4})")
_SCREENLOCK_DELAY_RE = re.compile(r"screenLock\s+delay\s+is\s+(\d+)\s+seconds?", re.I)

Run = Callable[..., proc.Result]


def _posture_item(pid: str, name: str, installed: str, available: str, risk: float, headline: str,
                  manual: str, *, reasons: tuple[str, ...] = (), opens: str = "") -> Item:
    return Item(
        Source.POSTURE, pid, name, installed, available,
        location="This Mac", kind="os", flag_risk=risk, manual=manual, opens=opens, reasons=reasons,
        summary=Summary(headline=headline, upgrade_value="high" if risk >= 7.0 else "medium",
                        migration_effort="none", generated_by="heuristic"),
    )


def _unknown_item(pid: str, label: str, detail: str) -> Item:
    return _posture_item(
        f"unknown-{pid}", f"Could not check {label}", "unknown", "verify", 3.0,
        f"Bosun could not determine {label} status ({detail}). It is reported as unknown rather than healthy.",
        f"Check {label} manually in System Settings or Terminal.",
        reasons=(f"{label} check unavailable: {detail}",),
    )


def filevault_item(output: str) -> Item | None:
    low = (output or "").lower()
    if "filevault is on" in low or "encryption in progress" in low:
        return None
    if "filevault is off" in low:
        return _posture_item(
            "filevault-off", "FileVault disk protection is off", "off", "on", 8.5,
            "FileVault is off: on Apple silicon/T2 Macs hardware encryption still exists, but without FileVault "
            "macOS unlocks your disk at boot without your user password or recovery key.",
            "Turn on FileVault in System Settings > Privacy & Security > FileVault, and store the recovery key safely.",
            reasons=("FileVault user-credential disk encryption is disabled",),
        )
    return None


def sip_item(output: str) -> Item | None:
    low = (output or "").lower()
    if "status: enabled" in low and "custom configuration" not in low:
        return None
    if "custom configuration" in low:
        return _posture_item(
            "sip-custom", "System Integrity Protection (SIP) uses a custom configuration", "custom", "enabled", 7.5,
            "One or more System Integrity Protection safeguards have been individually disabled on this Mac.",
            "Inspect `csrutil status` and, unless required for kernel/security development, restore full SIP in Recovery (`csrutil enable`).",
            reasons=("System Integrity Protection (SIP) has a custom/weakened configuration",),
        )
    if "status: disabled" in low or "disabled." in low:
        return _posture_item(
            "sip-disabled", "System Integrity Protection (SIP) is disabled", "disabled", "enabled", 9.0,
            "macOS system files and kernel protections can be modified by root processes or malware.",
            "Re-enable SIP from macOS Recovery (hold Power on Apple silicon, open Terminal, run `csrutil enable`, then restart).",
            reasons=("System Integrity Protection (SIP) is disabled",),
        )
    return None


def ssv_item(output: str) -> Item | None:
    low = (output or "").lower()
    if "enabled" in low and "disabled" not in low:
        return None
    if "disabled" in low:
        return _posture_item(
            "ssv-disabled", "Signed System Volume (SSV) is disabled", "disabled", "enabled", 9.0,
            "macOS is not cryptographically verifying the sealed system volume at boot.",
            "Re-enable authenticated root from macOS Recovery (`csrutil authenticated-root enable`), then restart.",
            reasons=("Signed System Volume (authenticated-root) is disabled",),
        )
    return None


def gatekeeper_item(output: str) -> Item | None:
    low = (output or "").lower()
    if "assessments enabled" in low:
        return None
    if "assessments disabled" in low:
        return _posture_item(
            "gatekeeper-disabled", "Gatekeeper is disabled", "disabled", "enabled", 9.0,
            "macOS is not checking developer signatures or Apple notarization before opening downloaded apps.",
            "Re-enable Gatekeeper in System Settings > Privacy & Security (Allow applications from App Store & Known Developers) or run `sudo spctl --master-enable`.",
            reasons=("Gatekeeper assessments are disabled",),
        )
    return None


def firewall_item(output: str) -> Item | None:
    low = (output or "").lower()
    if "enabled" in low or "state = 1" in low or "state = 2" in low:
        return None
    if "disabled" in low or "state = 0" in low:
        return _posture_item(
            "firewall-off", "macOS Firewall is off", "off", "on", 5.5,
            "Incoming network connections to apps and local services are not filtered by the macOS Application Firewall.",
            "Turn on the firewall in System Settings > Network > Firewall (and consider turning on Stealth Mode under Options).",
            reasons=("macOS Application Firewall is disabled",),
        )
    return None


def _recognized_posture(pid: str, output: str) -> bool:
    """Whether a core posture tool produced recognizable healthy or unhealthy output."""
    low = (output or "").lower()
    if pid == "filevault":
        return any(tok in low for tok in ("filevault is on", "filevault is off", "encryption in progress"))
    if pid == "sip":
        return any(tok in low for tok in ("status: enabled", "status: disabled", "custom configuration", "disabled."))
    if pid == "ssv":
        return "enabled" in low or "disabled" in low
    if pid == "gatekeeper":
        return "assessments enabled" in low or "assessments disabled" in low
    if pid == "firewall":
        return any(tok in low for tok in ("enabled", "disabled", "state = 0", "state = 1", "state = 2"))
    return True


def _pref_off(value: Any) -> bool:
    return value is False or value == 0 or str(value).strip() == "0"


def softwareupdate_prefs_items(local_prefs: dict[str, Any] | None,
                               managed_prefs: dict[str, Any] | None = None,
                               appaccess_prefs: dict[str, Any] | None = None) -> list[Item]:
    """Effective macOS Software Update prefs: MDM Managed Preferences override local prefs.
    MDM update deferrals live in `com.apple.applicationaccess` (and occasionally `com.apple.SoftwareUpdate`)."""
    merged: dict[str, Any] = {**(local_prefs or {}), **(managed_prefs or {})}
    managed = managed_prefs or {}
    access = appaccess_prefs or {}
    items: list[Item] = []

    if "ConfigDataInstall" in merged and _pref_off(merged["ConfigDataInstall"]):
        by_mdm = "ConfigDataInstall" in managed
        items.append(_posture_item(
            "xprotect-auto-off", "Automatic XProtect & system data updates are off", "off", "on", 8.0,
            "Apple's malware signatures (XProtect) and system security data will not install automatically.",
            ("Managed by MDM profile (ConfigDataInstall=0). Ask your IT administrator to enable XProtect updates."
             if by_mdm else
             "Turn it on: System Settings > General > Software Update > Automatic Updates (ⓘ) > \"Install Security Responses and system files\"."),
            reasons=("ConfigDataInstall is disabled" + (" (enforced by MDM)" if by_mdm else ""),),
            opens="updates",
        ))

    if "AutomaticCheckEnabled" in merged and _pref_off(merged["AutomaticCheckEnabled"]):
        by_mdm = "AutomaticCheckEnabled" in managed
        items.append(_posture_item(
            "auto-check-updates-off", "Automatic macOS update checks are off", "off", "on", 7.0,
            "This Mac does not automatically check Apple for macOS and Safari security updates.",
            ("Managed by MDM profile (AutomaticCheckEnabled=0). Contact your IT administrator."
             if by_mdm else
             "Turn it on: System Settings > General > Software Update > Automatic Updates (ⓘ) > \"Check for updates\"."),
            reasons=("AutomaticCheckEnabled is disabled" + (" (enforced by MDM)" if by_mdm else ""),),
            opens="updates",
        ))

    delay_candidates = [
        v for src in (access, managed, local_prefs or {})
        for k in ("enforcedSoftwareUpdateDelay", "enforcedSoftwareUpdateMinorOSDeferredInstallDelay",
                  "enforcedSoftwareUpdateMajorOSDeferredInstallDelay")
        if isinstance((v := src.get(k)), int) and not isinstance(v, bool)
    ]
    delay = max(delay_candidates, default=0)
    if delay > 30:
        items.append(_posture_item(
            "mdm-update-deferral", f"macOS updates deferred by MDM ({delay} days)", f"{delay}d delay", "≤ 30d", 5.0,
            f"An MDM policy delays macOS software updates by up to {delay} days after Apple releases them.",
            "Check with your IT administrator if this deferral period is intentional for security updates.",
            reasons=(f"MDM software update deferral is set to {delay} days",),
        ))

    return items


def parse_xprotect_version(output: str, now: float | None = None) -> tuple[str, float] | None:
    """Parse `/usr/bin/xprotect version` -> `(version, installed_epoch)` or None."""
    m = _XPROTECT_VER_RE.search(output or "")
    if not m:
        return None
    try:
        parsed = dt.datetime.strptime(m.group(2), "%Y-%m-%d %H:%M:%S %z")
        return m.group(1), parsed.timestamp()
    except ValueError:
        return None


def xprotect_item(plist: dict[str, Any] | None, mtime: float | None, now: float | None = None,
                  *, version: str = "") -> Item | None:
    if (plist is None and not version) or mtime is None:
        return None
    ver = version or (plist_text(plist, "CFBundleShortVersionString") if plist else "") or "unknown"
    age_days = int(((time.time() if now is None else now) - mtime) // 86400)
    if age_days < XPROTECT_STALE_DAYS:
        return None
    return _posture_item(
        "xprotect-stale", f"XProtect malware definitions are {age_days} days old", f"v{ver} ({age_days}d old)",
        "current", 7.0,
        f"Apple's built-in malware definitions (XProtect v{ver}) have not updated in {age_days} days.",
        "Run `softwareupdate --background-critical` in Terminal, and make sure \"Install Security Responses and system files\" is on in Software Update.",
        reasons=(f"XProtect last updated {age_days} days ago (version {ver})",),
        opens="updates",
    )


def autologin_item(loginwindow_plist: dict[str, Any] | None) -> Item | None:
    """Flag macOS Automatic Login (`autoLoginUser` set in `/Library/Preferences/com.apple.loginwindow.plist`)."""
    user = (loginwindow_plist or {}).get("autoLoginUser")
    if not isinstance(user, str) or not user.strip():
        return None
    return _posture_item(
        "autologin-enabled", "Automatic login is enabled", "enabled", "off", 7.5,
        "This Mac logs into a user account automatically on restart without asking for a password.",
        "Turn off Automatic Login in System Settings > Users & Groups > Automatically log in as > Off.",
        reasons=("com.apple.loginwindow has autoLoginUser configured",),
    )


def screenlock_item(output: str) -> Item | None:
    """Flag disabled or excessively delayed screen lock (`sysadminctl -screenLock status`)."""
    low = (output or "").lower()
    if "screenlock is off" in low:
        return _posture_item(
            "screenlock-off", "Screen lock after sleep is off", "off", "immediate", 7.0,
            "This Mac does not require your password when waking from sleep or the screen saver.",
            "Set System Settings > Lock Screen > \"Require password after screen saver begins or display is turned off\" to Immediately.",
            reasons=("macOS screen lock password requirement is disabled",),
        )
    m = _SCREENLOCK_DELAY_RE.search(output or "")
    if m and int(m.group(1)) > SCREEN_LOCK_MAX_S:
        secs = int(m.group(1))
        mins = secs // 60
        return _posture_item(
            "screenlock-delayed", f"Screen lock password delay is {mins} minutes", f"{mins}m delay", "immediate", 5.0,
            f"Anyone can unlock this Mac without a password for {mins} minutes after sleep or the screen saver starts.",
            "Set System Settings > Lock Screen > \"Require password after screen saver begins or display is turned off\" to Immediately.",
            reasons=(f"screenLock delay is {secs} seconds (> {SCREEN_LOCK_MAX_S}s)",),
        )
    return None


def parse_non_loopback_listeners(lsof_output: str) -> list[tuple[str, str]]:
    """Parse `lsof -nP -iTCP -sTCP:LISTEN` -> sorted unique `[(command, host:port)]` bound beyond loopback."""
    found: set[tuple[str, str]] = set()
    for line in (lsof_output or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        cmd = parts[0].replace("\\x20", " ")
        if cmd in _APPLE_EXPECTED_LISTENERS:
            continue
        # Name field is e.g. `*:22000 (LISTEN)` or `192.168.4.46:3773 (LISTEN)` or `[::1]:7679 (LISTEN)`
        addr = parts[-2] if parts[-1] == "(LISTEN)" else parts[-1]
        host = addr.rsplit(":", 1)[0] if ":" in addr else ""
        if host in ("127.0.0.1", "[::1]", "localhost"):
            continue
        if ":" in addr:
            found.add((cmd, addr))
    return sorted(found)


def exposed_listeners_item(listeners: list[tuple[str, str]]) -> Item | None:
    if not listeners:
        return None
    # Collapse duplicate IPv4/IPv6 binds for the same command + port
    by_proc: dict[str, set[str]] = {}
    for cmd, addr in listeners:
        port = addr.rsplit(":", 1)[-1]
        by_proc.setdefault(cmd, set()).add(port)
    summary_parts = [f"{cmd} (:{', :'.join(sorted(ports))})" for cmd, ports in sorted(by_proc.items())]
    shown = ", ".join(summary_parts[:6]) + (f" and {len(summary_parts) - 6} more" if len(summary_parts) > 6 else "")
    return _posture_item(
        "network-listeners", f"Apps listening on non-loopback network ports ({len(by_proc)})",
        f"{len(by_proc)} app{'s' if len(by_proc) != 1 else ''}", "review", 4.0,
        f"Local processes are accepting connections on LAN/wildcard interfaces: {shown}.",
        "Verify each listener is intentional; bind dev servers to 127.0.0.1 or enable macOS Firewall to restrict incoming access.",
        reasons=(f"non-loopback TCP listeners observed: {shown}",),
    )


def exposed_services_items(active_labels: set[str]) -> list[Item]:
    items: list[Item] = []
    for _domain, label, name, risk, manual in EXPOSED_SERVICES:
        if label not in active_labels:
            continue
        items.append(_posture_item(
            f"service-{label}", f"{name} is enabled", "enabled", "review", risk,
            f"{name} is configured and active on this Mac. If you use it intentionally, acknowledge this item.",
            manual,
            reasons=(f"launchd service {label} is active",),
        ))
    return items


def _service_is_active(domain: str, label: str, run: Run) -> bool:
    target = f"gui/{os.getuid()}/{label}" if domain == "gui" else f"system/{label}"
    r = run([LAUNCHCTL, "print", target], timeout=15)
    if not r.ok:
        return False
    # For per-user agents like RemoteDesktop.agent that may be loaded on demand while inactive, require running state
    if domain == "gui":
        return "state = running" in (r.stdout or "").lower()
    return True


def _active_services(run: Run) -> set[str]:
    active: set[str] = set()
    for domain, label, *_ in EXPOSED_SERVICES:
        if _service_is_active(domain, label, run):
            active.add(label)
    return active


def collect_mac_posture(_: Settings, run: Run = proc.run) -> list[Item]:
    items: list[Item] = []
    checks: list[tuple[str, str, list[str], Callable[[str], Item | None]]] = [
        ("filevault", "FileVault", [FDESETUP, "status"], filevault_item),
        ("sip", "System Integrity Protection", [CSRUTIL, "status"], sip_item),
        ("ssv", "Signed System Volume", [CSRUTIL, "authenticated-root", "status"], ssv_item),
        ("gatekeeper", "Gatekeeper", [SPCTL, "--status"], gatekeeper_item),
        ("firewall", "macOS Firewall", [SOCKETFILTERFW, "--getglobalstate"], firewall_item),
    ]
    for pid, label, argv, parser in checks:
        if not Path(argv[0]).exists():
            items.append(_unknown_item(pid, label, f"{argv[0]} not found"))
            continue
        r = run(argv, timeout=20)
        # spctl --status exits 1 when assessments are disabled; tools may write to stdout or stderr
        out = f"{r.stdout}\n{r.stderr}"
        item = parser(out)
        if item is not None:
            items.append(item)
        elif not _recognized_posture(pid, out):
            detail = (r.stderr or r.stdout or f"exit {r.returncode}").strip()[:120]
            items.append(_unknown_item(pid, label, detail))

    items.extend(softwareupdate_prefs_items(
        read_plist(LOCAL_SU_PLIST), read_plist(MANAGED_SU_PLIST), read_plist(MANAGED_APPACCESS_PLIST)))

    # XProtect freshness: prefer `/usr/bin/xprotect version`, else `/var/protected/xprotect` or legacy bundle
    xp_checked = False
    if Path(XPROTECT_BIN).exists():
        r = run([XPROTECT_BIN, "version"], timeout=15)
        parsed = parse_xprotect_version(f"{r.stdout}\n{r.stderr}") if r.ok else None
        if parsed is not None:
            xp_checked = True
            xp = xprotect_item(None, parsed[1], version=parsed[0])
            if xp is not None:
                items.append(xp)
    if not xp_checked:
        for xp_plist in XPROTECT_PLISTS:
            if xp_plist.exists():
                try:
                    st = xp_plist.stat()
                    xp = xprotect_item(read_plist(xp_plist), st.st_mtime)
                    if xp is not None:
                        items.append(xp)
                    break
                except OSError:
                    pass

    auto = autologin_item(read_plist(LOGINWINDOW_PLIST))
    if auto is not None:
        items.append(auto)

    if Path(SYSADMINCTL).exists():
        r = run([SYSADMINCTL, "-screenLock", "status"], timeout=15)
        sl = screenlock_item(f"{r.stdout}\n{r.stderr}")
        if sl is not None:
            items.append(sl)

    if Path(LAUNCHCTL).exists():
        items.extend(exposed_services_items(_active_services(run)))

    if Path(LSOF).exists():
        r = run([LSOF, "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=15)
        if r.ok:
            lst = exposed_listeners_item(parse_non_loopback_listeners(r.stdout))
            if lst is not None:
                items.append(lst)

    return items
