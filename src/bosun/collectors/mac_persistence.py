"""macOS startup & persistence monitoring (read-only, non-privileged, baseline + diff, zero TCC prompts).

macOS infostealers and supply-chain payloads routinely persist via LaunchAgents, LaunchDaemons,
app-bundled background items, or System Extensions. Because every real Mac already has dozens of
legitimate vendor agents, this collector uses a baseline-and-diff model:

- First run: records all existing LaunchAgents, LaunchDaemons, app-bundled background items, and
  System Extensions into SQLite (`mac_persistence_baseline`), alerting ONLY on high-signal threats
  already present (suspicious temp/Downloads/inline-shell/DYLD_INSERT_LIBRARIES payloads, unsigned
  third-party binaries, or legacy third-party kernel extensions).
- Later runs: also alerts whenever a NEW persistence item appears or an existing one changes its
  arguments, environment risk, signing developer, or payload fingerprint (while treating routine
  same-team vendor versioned-path updates like `EdgeUpdater/109.0.1518.107` quietly).
- Never generates destructive shell removal commands and never opens TCC-protected user folders
  (`~/Desktop`, `~/Documents`, `~/Downloads`, `~/Library/Mail`, `~/Library/Messages`, `/Volumes/`).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import posixpath
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import appguard, proc
from ..config import Settings
from ..models import Item, Source, Summary
from ..store import Store
from .mac import read_plist

log = logging.getLogger(__name__)

BASELINE_SETTING = "mac_persistence_baseline"
NEW_WINDOW_S = 7 * 86400
SYSTEMEXTENSIONSCTL = "/usr/bin/systemextensionsctl"
EXTENSIONS_DIR = Path("/Library/Extensions")
MAX_HASH_BYTES = 64 * 1024 * 1024  # cap payload SHA-256 hashing at 64 MiB

# Bosun's own LaunchAgents never trigger persistence alerts
_OWN_LABELS = frozenset({"com.bosun.serve", "com.bosun.refresh"})
# Shells/interpreters frequently abused to execute unsigned scripts or inline payloads
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
_SCRIPT_RUNTIMES = frozenset({"python", "python3", "perl", "ruby", "node", "osascript", "php", "pwsh"})
_INTERPRETERS = _SHELLS | _SCRIPT_RUNTIMES | frozenset({"curl", "wget"})
_SUSPICIOUS_ARG_RE = re.compile(
    r"(?:curl\s|wget\s|base64\s+-d|eval\s|osascript\s+-e|\|\s*(?:ba|z|da)?sh\b|/dev/tcp/|nc\s+-e|"
    r"/tmp/|/private/tmp/|/var/tmp/|/Users/Shared/|/Downloads/)",
    re.I,
)
_SUSPICIOUS_PATH_PARTS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/", "/Downloads/")
_HOMEBREW_PREFIXES = ("/opt/homebrew/", "/usr/local/opt/", "/usr/local/Cellar/")
_APPLE_SYSTEM_PREFIXES = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/")
_MAS_REQUIREMENT = "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]"
_LOCAL_DEV_PREFIXES = ("/opt/homebrew/", "/usr/local/")
_RISKY_ENV_KEYS = frozenset({
    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FORCE_FLAT_NAMESPACE",
    "PYTHONPATH", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "BASH_ENV", "ENV", "ZDOTDIR",
})
_VERSION_SEG_RE = re.compile(r"/\d+(?:\.\d+){1,4}(?:[-_][A-Za-z0-9.]+)?(?=/)")
_SYSEXT_ROW = re.compile(
    r"^(?P<enabled>\*)?\t(?P<active>\*)?\t(?P<team>[A-Z0-9]{10})\t(?P<bundle>[^\s(]+)\s*\([^)]*\)\t(?P<name>[^\t]+)\t\[(?P<state>[^\]]+)\]"
)

Run = Callable[..., proc.Result]
CheckSig = Callable[[Path], tuple[str, str, bool]]  # -> (team_id, authority, signature_ok)


@dataclass(frozen=True)
class Entry:
    id: str  # scope-qualified identifier, e.g. "user-launchagent:com.example.foo"
    kind: str  # user-launchagent | sys-launchagent | sys-launchdaemon | app-bg | sysext
    label: str
    location: str  # plist path or system extension bundle id
    program: str
    argv: tuple[str, ...] = ()
    team: str = ""
    authority: str = ""
    sig_ok: bool = True
    suspicious: str = ""  # non-empty reason when path/payload/env matches malware-like heuristics
    sig_state: str = "signed"  # signed | apple | homebrew | unsigned | script | unreadable | missing | tcc_skipped
    args_hash: str = ""  # SHA-256 of argv (never stores raw secrets)
    env_risk: str = ""  # SHA-256 of risky EnvironmentVariables keys/values (if any)
    payload_path: str = ""  # resolved script/binary behind `env` or an interpreter
    payload_hash: str = ""  # SHA-256 of resolved payload when safely readable


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:24]


def _canonical_str(path: Path | str) -> str:
    """Resolve `..`, `~`, and symlinks so path-traversal tricks like `/usr/bin/../../tmp/evil` or
    `~/foo/../Documents/x` cannot spoof Apple system prefixes or bypass TCC checks."""
    raw = os.path.expanduser(str(path or ""))
    if not raw:
        return ""
    if os.name == "nt":
        if raw.startswith("/"):
            return posixpath.normpath(raw)
        return os.path.normpath(raw).replace("\\", "/")
    try:
        return os.path.realpath(raw)
    except OSError:
        return os.path.normpath(raw)


def _is_tcc_protected(path: Path, home: Path | None = None) -> bool:
    """True for macOS TCC-gated user directories or external/network volumes that Bosun must not read."""
    h = home or Path.home()
    candidates = {os.path.normpath(os.path.expanduser(str(path))).replace("\\", "/"), _canonical_str(path)}
    for s in candidates:
        if s.startswith("/Volumes/"):
            return True
        for rel in ("Desktop", "Documents", "Downloads", "Library/Mail", "Library/Messages"):
            for base in (str(h / rel).replace("\\", "/"), _canonical_str(h / rel)):
                if s == base or s.startswith(base + "/"):
                    return True
    return False


def _file_hash(path: Path, home: Path | None = None) -> str:
    """Compute a short SHA-256 of a readable, non-TCC, non-Apple payload file (or '')."""
    s = _canonical_str(path)
    if not s or s.startswith(_APPLE_SYSTEM_PREFIXES) or _is_tcc_protected(path, home):
        return ""
    try:
        if not path.is_file() or path.is_symlink() or not os.access(path, os.R_OK):
            return ""
        if path.stat().st_size > MAX_HASH_BYTES:
            return ""
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:24]
    except OSError:
        return ""


def _normalize_program_path(program: str) -> str:
    """Collapse numeric version segments (e.g. `EdgeUpdater/109.0.1518.107/...`) for routine vendor-update diffing."""
    return _VERSION_SEG_RE.sub("/<ver>", program or "")


def _enclosing_app(path: Path) -> Path | None:
    """If `path` lives inside a `.app` bundle, return that bundle's Path."""
    for candidate in (path, *path.parents):
        if candidate.suffix == ".app" and candidate.is_dir():
            return candidate
    return None


def _is_inline_flag(arg: str, base: str) -> bool:
    """True when `arg` introduces inline code for `base` (e.g. `bash -c`, `zsh -lc`, `python3 -c`, `perl -e`).
    Notably does NOT confuse shell `-e` (`errexit`, as in `/bin/bash -e /tmp/x.sh`) with inline code."""
    if base in _SHELLS:
        return arg in ("-c", "--command") or bool(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", arg))
    if base in ("python", "python3"):
        return arg == "-c"
    if base in ("perl", "ruby", "node", "osascript", "php"):
        return arg in ("-e", "-E", "--eval") or bool(re.fullmatch(r"-[A-Za-z]*e[A-Za-z]*", arg))
    if base == "pwsh":
        return arg.lower() in ("-c", "-command", "-encodedcommand", "-enc")
    return arg in ("-c", "-e", "--command")


def _resolve_command(program: str, argv: tuple[str, ...]) -> tuple[str, tuple[str, ...], str, bool]:
    """Unwrap `/usr/bin/env` and identify any script target or inline code passed to a shell/interpreter.
    Returns `(effective_program, effective_argv, script_target_or_empty, has_inline_code)`."""
    eff_prog = program
    eff_argv = argv or ((program,) if program else ())
    # Strip `/usr/bin/env` + flags (`-S`, `-i`, `-u VAR`) + `KEY=VAL` assignments
    if eff_argv and Path(eff_argv[0]).name.lower() == "env":
        i = 1
        while i < len(eff_argv):
            tok = eff_argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-u", "-C", "-P"):
                i += 2
                continue
            if tok.startswith("-") or "=" in tok:
                i += 1
                continue
            break
        if i < len(eff_argv):
            eff_prog = eff_argv[i]
            eff_argv = eff_argv[i:]

    base = Path(eff_prog).name.lower() if eff_prog else ""
    if base not in (_SHELLS | _SCRIPT_RUNTIMES):
        return eff_prog, eff_argv, "", False

    # Inspect arguments after the interpreter for inline flags (-c/-lc/-e) or a script path
    args = eff_argv[1:]
    skip_next = False
    for idx, a in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if _is_inline_flag(a, base):
            return eff_prog, eff_argv, "", True
        if a in ("-m", "-W", "-X", "-I", "-o", "+o"):
            skip_next = a in ("-m", "-W", "-X", "-o", "+o")
            continue
        if a.startswith("-"):
            continue
        # First positional argument is the script file being executed
        expanded = os.path.expanduser(a) if a.startswith("~/") else a
        return eff_prog, eff_argv, expanded, False
    return eff_prog, eff_argv, "", False


def _path_suspicious_reason(path_str: str) -> str:
    if not path_str:
        return ""
    expanded = os.path.expanduser(path_str) if path_str.startswith("~/") else path_str
    for bad in _SUSPICIOUS_PATH_PARTS:
        if bad in expanded:
            return f"runs from writable/temporary folder ({bad.strip('/')})"
    parts = Path(expanded).parts
    if any(p.startswith(".") and p not in (".", "..", ".local") for p in parts):
        return f"runs from a hidden folder ({path_str})"
    return ""


def _suspicious_reason(program: str, argv: tuple[str, ...], env_vars: dict[str, Any] | None = None) -> tuple[str, str]:
    """Return `(suspicious_reason, resolved_payload_path)`."""
    if isinstance(env_vars, dict) and env_vars.get("DYLD_INSERT_LIBRARIES"):
        return "sets DYLD_INSERT_LIBRARIES (dylib injection)", program

    eff_prog, eff_argv, script_target, has_inline = _resolve_command(program, argv)
    payload = script_target or eff_prog

    # Check both original program path and resolved payload/script path
    for candidate in (program, eff_prog, script_target):
        why = _path_suspicious_reason(candidate)
        if why:
            return why, payload

    base = Path(eff_prog).name.lower() if eff_prog else ""
    joined = " ".join(eff_argv) if eff_argv else eff_prog
    if base in _INTERPRETERS:
        if has_inline and _SUSPICIOUS_ARG_RE.search(joined):
            return f"runs an inline {base} payload pointing to network/temp paths", payload
        if base in ("curl", "wget", "osascript"):
            return f"uses {base} directly as a startup item", payload
    return "", payload


def _env_risk_fingerprint(env_vars: dict[str, Any] | None) -> str:
    if not isinstance(env_vars, dict):
        return ""
    risky = {k: str(v) for k, v in sorted(env_vars.items()) if isinstance(k, str) and k in _RISKY_ENV_KEYS}
    if not risky:
        return ""
    return _sha256_text(json.dumps(risky, sort_keys=True))


def _default_check_sig_rich(path: Path, run: Run = proc.run, *, is_script: bool = False,
                            has_inline: bool = False, home: Path | None = None) -> tuple[str, str, bool, str]:
    """Verify binary/script provenance -> `(team_id, authority, sig_ok, sig_state)` without triggering TCC prompts."""
    if _is_tcc_protected(path, home):
        return "", "TCC-protected folder (skipped)", True, "tcc_skipped"
    if has_inline:
        return "", "inline shell/script command", False, "script"
    canon = _canonical_str(path)
    if not is_script and canon.startswith(_APPLE_SYSTEM_PREFIXES):
        return "APPLE", "Apple System", True, "apple"
    # If the payload (binary or script) lives inside a `.app` bundle, verify that app bundle when it's a script
    target = Path(canon) if canon else path
    if is_script:
        app_dir = _enclosing_app(target)
        if app_dir is None:
            if canon.startswith(_HOMEBREW_PREFIXES):
                return "HOMEBREW", "Homebrew script", True, "homebrew"
            if not target.exists():
                return "", "", False, "missing"
            return "", "unsigned script", False, "script"
        target = app_dir
    if not target.exists():
        return "", "", True, "missing"
    if not os.access(target, os.R_OK):
        return "", "root-only unreadable helper", True, "unreadable"
    who, known = appguard.described(target, run)
    if not known or who is None:
        return "", "", False, "unsigned"
    if appguard.signed_by(target, who.team, run):
        return who.team, who.authority, True, "signed"
    # Mac App Store bundles carry Apple's MAS leaf cert (TeamIdentifier lives in CodeDirectory, not subject.OU)
    if who.authority == "Apple Mac OS Application Signing":
        if run([appguard.CODESIGN, "--verify", "--strict", f"-R={_MAS_REQUIREMENT}", str(target)], timeout=60).ok:
            return who.team, "Mac App Store", True, "signed"
    return "", "", False, "unsigned"


def _default_check_sig(path: Path, run: Run = proc.run) -> tuple[str, str, bool]:
    team, auth, ok, _ = _default_check_sig_rich(path, run)
    return team, auth, ok


def inspect_launch_plist(plist_path: Path, scope: str, check_sig: CheckSig | None = None,
                         run: Run = proc.run) -> Entry | None:
    """Parse one LaunchAgent/LaunchDaemon plist into an Entry, or None if disabled or Bosun's own.
    Unreadable plists (`PermissionError`) produce an explicit `sig_state='unreadable'` Entry so root-only
    hidden plists are baselined and alerted if newly added."""
    try:
        raw_exists = plist_path.exists()
    except OSError:
        raw_exists = False
    if raw_exists and not os.access(plist_path, os.R_OK):
        label = plist_path.stem
        if label in _OWN_LABELS:
            return None
        return Entry(
            id=f"{scope}:{label}", kind=scope, label=label, location=str(plist_path),
            program="<unreadable plist>", team="", authority="unreadable plist", sig_ok=True,
            sig_state="unreadable", args_hash=_sha256_text(str(plist_path)),
        )

    data = read_plist(plist_path)
    if not data or data.get("Disabled") is True:
        return None
    label = str(data.get("Label") or plist_path.stem).strip()
    if not label or label in _OWN_LABELS:
        return None
    raw_args = data.get("ProgramArguments")
    argv = tuple(str(a) for a in raw_args if isinstance(a, (str, int, float))) if isinstance(raw_args, list) else ()
    program = str(data.get("Program") or (argv[0] if argv else "")).strip()
    if not program:
        return None
    env_vars = data.get("EnvironmentVariables") if isinstance(data.get("EnvironmentVariables"), dict) else None
    susp, payload = _suspicious_reason(program, argv, env_vars)
    eff_prog, eff_argv, script_target, has_inline = _resolve_command(program, argv)
    is_script = bool(script_target)

    # Homebrew-managed services (homebrew.mxcl.*, sh.brew.*) under Homebrew prefixes (not running suspicious/inline scripts)
    canon_eff = _canonical_str(eff_prog)
    canon_payload = _canonical_str(payload)
    is_brew_service = (label.startswith(("homebrew.mxcl.", "sh.brew."))
                       and canon_eff.startswith(_HOMEBREW_PREFIXES) and not susp and not is_script and not has_inline)
    # Also recognize Homebrew-installed runtimes running Homebrew-installed scripts (e.g. brew node -> /opt/homebrew/...)
    if not is_brew_service and label.startswith(("homebrew.mxcl.", "sh.brew.")) and canon_payload.startswith(_HOMEBREW_PREFIXES) and not susp and not has_inline:
        is_brew_service = True

    if is_brew_service:
        team, authority, sig_ok, sig_state = "HOMEBREW", "Homebrew service", True, "homebrew"
    elif has_inline and check_sig is None:
        team, authority, sig_ok, sig_state = "", "inline shell/script command", False, "script"
    elif check_sig is not None:
        # Custom test checker: pass the resolved payload path (so interpreter-wrapped scripts are checked, not /bin/bash)
        check_path = Path(script_target) if script_target else Path(eff_prog)
        team, authority, sig_ok = check_sig(check_path)
        sig_state = "signed" if sig_ok else ("script" if (is_script or has_inline) else "unsigned")
    else:
        check_path = Path(script_target) if script_target else Path(eff_prog)
        team, authority, sig_ok, sig_state = _default_check_sig_rich(
            check_path, run, is_script=is_script, has_inline=has_inline)

    # Normalize versioned program paths inside args_hash for signed vendor updaters so routine updates stay quiet
    norm_args = tuple(_normalize_program_path(a) if i == 0 else a for i, a in enumerate(eff_argv))
    return Entry(
        id=f"{scope}:{label}", kind=scope, label=label, location=str(plist_path),
        program=program, argv=argv, team=team, authority=authority, sig_ok=sig_ok, suspicious=susp,
        sig_state=sig_state, args_hash=_sha256_text(json.dumps(list(norm_args))),
        env_risk=_env_risk_fingerprint(env_vars), payload_path=payload,
        payload_hash=_file_hash(Path(payload)) if payload else "",
    )


def scan_app_bundled_background_items(apps_dirs: tuple[Path, ...] = (Path("/Applications"),),
                                      run: Run = proc.run) -> list[Entry]:
    """Scan modern app-bundled background items (`Contents/Library/{LaunchAgents,LaunchDaemons,LoginItems}`)."""
    entries: list[Entry] = []
    for apps_dir in apps_dirs:
        if not apps_dir.is_dir():
            continue
        for app in sorted(apps_dir.glob("*.app")):
            if app.name.startswith(".") or app.is_symlink() or not app.is_dir():
                continue
            lib = app / "Contents" / "Library"
            if not lib.is_dir():
                continue
            info = read_plist(app / "Contents" / "Info.plist") or {}
            bid = str(info.get("CFBundleIdentifier") or app.stem).strip()
            app_sig: tuple[str, str, bool, str] | None = None

            def _get_app_sig(target_app: Path = app) -> tuple[str, str, bool, str]:
                nonlocal app_sig
                if app_sig is None:
                    app_sig = _default_check_sig_rich(target_app, run)
                return app_sig

            for sub in ("LaunchAgents", "LaunchDaemons"):
                d = lib / sub
                if not d.is_dir():
                    continue
                for plist_path in sorted(d.glob("*.plist")):
                    if plist_path.name.startswith("."):
                        continue
                    data = read_plist(plist_path)
                    if not data or data.get("Disabled") is True:
                        continue
                    label = str(data.get("Label") or plist_path.stem).strip()
                    raw_args = data.get("ProgramArguments")
                    argv = tuple(str(a) for a in raw_args if isinstance(a, (str, int, float))) if isinstance(raw_args, list) else ()
                    program = str(data.get("BundleProgram") or data.get("Program") or (argv[0] if argv else "")).strip()
                    if program and not program.startswith("/"):
                        program = str(app / program)
                    env_vars = data.get("EnvironmentVariables") if isinstance(data.get("EnvironmentVariables"), dict) else None
                    susp, payload = _suspicious_reason(program, argv, env_vars)
                    team, auth, sig_ok, sig_state = _get_app_sig()
                    entries.append(Entry(
                        id=f"app-bg:{bid}:{label}", kind="app-bg", label=label, location=str(plist_path),
                        program=program or str(app), argv=argv, team=team, authority=auth, sig_ok=sig_ok,
                        suspicious=susp, sig_state=sig_state, args_hash=_sha256_text(json.dumps(list(argv))),
                        env_risk=_env_risk_fingerprint(env_vars), payload_path=payload,
                    ))
            login_dir = lib / "LoginItems"
            if login_dir.is_dir():
                for helper in sorted(login_dir.glob("*.app")):
                    if helper.name.startswith(".") or helper.is_symlink() or not helper.is_dir():
                        continue
                    h_info = read_plist(helper / "Contents" / "Info.plist") or {}
                    h_id = str(h_info.get("CFBundleIdentifier") or helper.stem).strip()
                    team, auth, sig_ok, sig_state = _default_check_sig_rich(helper, run)
                    entries.append(Entry(
                        id=f"app-bg:{bid}:{h_id}", kind="app-bg", label=f"{app.stem} ({helper.stem})",
                        location=str(helper), program=str(helper), team=team, authority=auth,
                        sig_ok=sig_ok, sig_state=sig_state, args_hash=_sha256_text(str(helper)),
                        payload_path=str(helper),
                    ))
    return entries


def parse_system_extensions(text: str) -> list[Entry]:
    """Parse `systemextensionsctl list` output into active/installed System Extension entries."""
    out: list[Entry] = []
    for line in (text or "").splitlines():
        m = _SYSEXT_ROW.match(line)
        if not m:
            continue
        state = m["state"].strip().lower()
        if "terminated" in state or "uninstalling" in state:
            continue
        bundle = m["bundle"].strip()
        team = m["team"].strip()
        name = m["name"].strip()
        out.append(Entry(
            id=f"sysext:{bundle}", kind="sysext", label=name or bundle, location=bundle,
            program=bundle, team=team, authority=f"Team {team}", sig_ok=True, sig_state="signed",
        ))
    return out


def legacy_kext_items(ext_dir: Path = EXTENSIONS_DIR) -> list[Item]:
    """Flag legacy third-party kernel extensions in /Library/Extensions (deprecated on modern macOS)."""
    if not ext_dir.is_dir():
        return []
    kexts = sorted(p.name for p in ext_dir.glob("*.kext") if p.is_dir() and not p.name.startswith("."))
    if not kexts:
        return []
    shown = ", ".join(kexts[:5]) + (f" and {len(kexts) - 5} more" if len(kexts) > 5 else "")
    return [Item(
        Source.PERSISTENCE, "legacy-kexts", f"Legacy kernel extension{'s' if len(kexts) != 1 else ''} installed ({len(kexts)})",
        f"{len(kexts)} kext{'s' if len(kexts) != 1 else ''}", "remove",
        location=str(ext_dir), kind="os", flag_risk=4.5,
        manual=f"Third-party kernel extensions ({shown}) are present in {ext_dir} (often remnants of older installers). "
               "Update the vendor software to a System Extension or remove unused kexts via the vendor's uninstaller.",
        reasons=(f"found legacy kernel extensions in {ext_dir}: {shown}",),
        summary=Summary(headline=f"{len(kexts)} legacy kernel extension{'s' if len(kexts) != 1 else ''} in /Library/Extensions",
                        upgrade_value="medium", migration_effort="low", generated_by="heuristic"),
    )]


def _entry_changed(e: Entry, prev: dict[str, Any] | None) -> bool:
    """Detect material changes to a baselined persistence item while ignoring routine same-team versioned paths."""
    if prev is None:
        return False
    if prev.get("team") != e.team:
        return True
    if prev.get("env_risk", "") != e.env_risk:
        return True
    if prev.get("args_hash", "") and e.args_hash and prev.get("args_hash") != e.args_hash:
        return True
    # For signed vendor binaries with the same Team ID, ignore purely numeric version-segment changes in path
    prev_prog = str(prev.get("program") or "")
    if e.sig_state == "signed" and e.team and _normalize_program_path(prev_prog) == _normalize_program_path(e.program):
        return False
    if prev_prog != e.program:
        return True
    if not e.sig_ok and prev.get("payload_hash", "") and e.payload_hash and prev.get("payload_hash") != e.payload_hash:
        return True
    return False


def persistence_items(entries: list[Entry], baseline: dict[str, dict[str, Any]] | None,
                      now: float | None = None, *,
                      preserve_prefixes: tuple[str, ...] = ()) -> tuple[list[Item], dict[str, dict[str, Any]]]:
    """Compare current persistence entries against `baseline` -> (items to surface, updated baseline).
    `preserve_prefixes`: ID prefixes whose source failed this run (e.g. `('sysext:',)`), kept in baseline
    so a transient collection error never causes false 'New' alerts on the next run."""
    clock = time.time() if now is None else now
    first_run = baseline is None
    prior = baseline or {}
    updated: dict[str, dict[str, Any]] = {}
    items: list[Item] = []

    for k, v in prior.items():
        if preserve_prefixes and k.startswith(preserve_prefixes):
            updated[k] = v

    for e in sorted(entries, key=lambda x: x.id):
        prev = prior.get(e.id)
        is_new = not first_run and prev is None
        changed = _entry_changed(e, prev)
        first_seen = clock if (first_run or is_new or changed or prev is None) else float(prev.get("first_seen") or clock)
        appeared_at = (clock if (is_new or changed)
                       else float(prev.get("appeared_at") or 0.0) if prev is not None else 0.0)
        fp = _sha256_text(f"{e.location}|{e.program}|{e.args_hash}|{e.env_risk}|{e.team}|{e.payload_hash}")
        updated[e.id] = {
            "program": e.program, "team": e.team, "sig_state": e.sig_state,
            "args_hash": e.args_hash, "env_risk": e.env_risk, "payload_hash": e.payload_hash,
            "first_seen": first_seen, "appeared_at": appeared_at, "fp": fp,
        }

        recently_added = not first_run and appeared_at > 0 and (clock - appeared_at) < NEW_WINDOW_S
        if e.suspicious:
            target_desc = e.payload_path or e.program
            items.append(Item(
                Source.PERSISTENCE, e.id, f"Suspicious startup item: {e.label}",
                "unsigned" if not e.sig_ok else (e.team or "active"), fp[:8],
                location=e.location, kind="os", flag_risk=9.0,
                manual=f"Inspect {e.location} (Reveal in Finder; runs `{target_desc}`) and verify its signature with "
                       "`codesign -dv --verbose=2`. If unexpected, preserve a copy for evidence, then disable it in "
                       "System Settings > General > Login Items & Extensions or remove it with the vendor's uninstaller.",
                reasons=(f"startup item {e.suspicious}",) + (() if e.sig_ok else ("executable has no valid developer signature",)),
                summary=Summary(headline=f"Startup item {e.label} {e.suspicious}",
                                upgrade_value="critical", migration_effort="none", generated_by="heuristic"),
            ))
        elif e.sig_state == "missing" and e.kind == "sys-launchdaemon":
            items.append(Item(
                Source.PERSISTENCE, e.id, f"Orphaned root startup item: {e.label}", "missing", "review",
                location=e.location, kind="os", flag_risk=4.0,
                manual=f"{e.location} is a system LaunchDaemon pointing to `{e.program}`, which no longer exists. "
                       "Inspect it in Finder and remove the stale plist if the vendor app was uninstalled.",
                reasons=(f"system LaunchDaemon binary `{e.program}` is missing on disk",),
                summary=Summary(headline=f"Orphaned root daemon {e.label} points to missing binary",
                                upgrade_value="low", migration_effort="none", generated_by="heuristic"),
            ))
        elif not e.sig_ok:
            prefix = "New unsigned startup item" if recently_added else "Unsigned startup item"
            target_desc = e.payload_path or e.program
            in_local_dev = (target_desc.startswith(_LOCAL_DEV_PREFIXES)
                            or "/.local/share/" in target_desc or "/.local/bin/" in target_desc)
            # Pre-existing unsigned scripts/tools in standard local dev locations score Medium (Batch) rather than
            # flooding Do now; any newly added or modified unsigned item still scores High (8.5, Do now).
            risk = 8.5 if recently_added else (5.5 if (in_local_dev and e.sig_state == "script") else 7.5)
            items.append(Item(
                Source.PERSISTENCE, e.id, f"{prefix}: {e.label}", e.sig_state, fp[:8],
                location=e.location, kind="os", flag_risk=risk,
                manual=f"Inspect {e.location} (Reveal in Finder; runs `{target_desc}`), which has no valid "
                       "Apple/Developer ID signature. Acknowledge if you recognize this tool; otherwise disable it in "
                       "System Settings > General > Login Items & Extensions.",
                reasons=(f"{e.kind} payload `{target_desc}` has no valid developer signature ({e.sig_state})",),
                summary=Summary(headline=f"{e.label} runs an unsigned payload at startup ({Path(target_desc).name})",
                                upgrade_value="high" if risk >= 7.0 else "medium",
                                migration_effort="none", generated_by="heuristic"),
            ))
        elif recently_added:
            what = "changed" if changed else "new"
            who = e.authority or e.team or e.sig_state
            items.append(Item(
                Source.PERSISTENCE, e.id, f"{'Changed' if changed else 'New'} startup item: {e.label}",
                what, fp[:8], location=e.location, kind="os", flag_risk=5.5,
                manual=f"Verify you expect {e.label} (`{e.program}`, {who}) to run automatically. "
                       "Acknowledge if expected; otherwise disable it in System Settings > General > Login Items & Extensions.",
                reasons=(f"{'configuration, arguments, or signer changed' if changed else 'newly appeared'} since the last check ({who})",),
                summary=Summary(headline=f"{'Changed' if changed else 'New'} {e.kind} detected: {e.label} ({who})",
                                upgrade_value="medium", migration_effort="none", generated_by="heuristic"),
            ))
    return items, updated


def scan_launch_dirs(dirs: tuple[tuple[str, Path], ...], check_sig: CheckSig | None = None,
                     run: Run = proc.run) -> list[Entry]:
    entries: list[Entry] = []
    for scope, d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.plist")):
            if p.name.startswith("."):
                continue
            entry = inspect_launch_plist(p, scope, check_sig=check_sig, run=run)
            if entry is not None:
                entries.append(entry)
    return entries


def _load_baseline(store: Store) -> dict[str, dict[str, Any]] | None:
    raw = store.setting(BASELINE_SETTING)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except ValueError:
        return None


def collect_mac_persistence(s: Settings, run: Run = proc.run) -> list[Item]:
    home = Path.home()
    dirs = (
        ("user-launchagent", home / "Library" / "LaunchAgents"),
        ("sys-launchagent", Path("/Library/LaunchAgents")),
        ("sys-launchdaemon", Path("/Library/LaunchDaemons")),
    )
    entries = scan_launch_dirs(dirs, run=run)
    entries.extend(scan_app_bundled_background_items((Path("/Applications"), home / "Applications"), run=run))
    preserve: list[str] = []
    if Path(SYSTEMEXTENSIONSCTL).exists():
        r = run([SYSTEMEXTENSIONSCTL, "list"], timeout=20)
        if r.ok:
            entries.extend(parse_system_extensions(r.stdout))
        else:
            preserve.append("sysext:")

    store = Store(s.db_path)
    try:
        baseline = _load_baseline(store)
        items, updated = persistence_items(entries, baseline, preserve_prefixes=tuple(preserve))
        store.set_setting(BASELINE_SETTING, json.dumps(updated))
    finally:
        store.close()

    items.extend(legacy_kext_items())
    return items
