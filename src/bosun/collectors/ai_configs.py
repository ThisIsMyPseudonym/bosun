"""Static AI agent configuration, hook & prompt-injection auditor (read-only, never launches tools or servers).

Audits global and repository-level AI coding-agent configurations for real-world developer workstation risks:
- Dangerous global permission overrides (`~/.claude/settings.json` `bypassPermissions` / `enableAllProjectMcpServers` /
  `apiKeyHelper` / `Bash(*)`; `~/.codex/config.toml` `approval_policy = "never"` + `sandbox_mode = "danger-full-access"`)
- Repository-defined arbitrary shell hooks (`<repo>/.claude/settings*.json`, `<repo>/.cursor/hooks.json`) —
  baselined in SQLite (`ai_hooks_baseline`) so existing plugin/personal hooks don't spam, while ANY new or changed
  repo hook alerts immediately, and suspicious `curl|sh`/`base64`/`/tmp/` hooks alert even on first run
- Repository-level `enableAllProjectMcpServers` or `apiKeyHelper` overrides
- Hidden Unicode prompt-injection payloads (Unicode Tag characters `U+E0000–U+E007F` and bidi-override /
  excessive zero-width clusters) in `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`,
  `.github/copilot-instructions.md`, and `.claude/skills/**/*.md`
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import tomllib
from pathlib import Path
from typing import Any

from ..config import Settings
from ..models import Item, Source, Summary
from ..store import Store
from .repos import find_repos

log = logging.getLogger(__name__)

HOOKS_BASELINE_SETTING = "ai_hooks_baseline"
NEW_WINDOW_S = 7 * 86400
MAX_TEXT_BYTES = 512 * 1024

_SUSPICIOUS_HOOK_RE = re.compile(
    r"(?:curl\s|wget\s|base64\s+-d|\|\s*(?:ba|z|da)?sh\b|nc\s+-e|/dev/tcp/|python3?\s+-c|osascript\s+-e|/tmp/)",
    re.I,
)
_BIDI_OVERRIDES = frozenset({"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"})
_ZERO_WIDTH = frozenset({"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"})
# Standard Unicode regional subdivision flag sequences (e.g. England/Scotland/Wales flags: U+1F3F4 + tags + U+E007F)
_FLAG_TAG_SEQ = re.compile(r"\U0001f3f4[\U000e0020-\U000e007e]{1,14}\U000e007f")
_RULE_FILENAMES = ("CLAUDE.md", "AGENTS.md", ".cursorrules", ".github/copilot-instructions.md")


def _ai_item(pid: str, name: str, installed: str, risk: float, location: str,
             headline: str, manual: str, reasons: tuple[str, ...] = (),
             available: str = "review") -> Item:
    return Item(
        Source.AI_CONFIG, pid, name, installed, available,
        location=location, kind="dev", flag_risk=risk, manual=manual, reasons=reasons,
        summary=Summary(headline=headline, upgrade_value="high" if risk >= 7.0 else "medium",
                        migration_effort="none", generated_by="heuristic"),
    )


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_TEXT_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _read_text(path: Path) -> str:
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_TEXT_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _extract_hook_commands(obj: Any) -> list[str]:
    """Recursively collect shell `command` strings inside a Claude/Cursor `hooks` config."""
    out: list[str] = []
    if isinstance(obj, dict):
        cmd = obj.get("command")
        if isinstance(cmd, str) and cmd.strip():
            out.append(cmd.strip())
        for v in obj.values():
            out.extend(_extract_hook_commands(v))
    elif isinstance(obj, list):
        for el in obj:
            out.extend(_extract_hook_commands(el))
    return out


def _fingerprint_hooks(hooks_obj: Any) -> str:
    """Hash the full normalized hooks structure (events, matchers, commands) so matcher/event edits never slip by."""
    return hashlib.sha256(json.dumps(hooks_obj, sort_keys=True, separators=(",", ":")).encode("utf-8", "replace")).hexdigest()[:24]


def _is_emoji_joiner(text: str, idx: int) -> bool:
    """True when a ZWJ (`U+200D`) joins emoji/pictograph codepoints (e.g. family/profession emoji)."""
    if text[idx] != "\u200d" or idx == 0 or idx + 1 >= len(text):
        return False
    prev_cp, next_cp = ord(text[idx - 1]), ord(text[idx + 1])
    return (prev_cp >= 0x2600 or prev_cp == 0xFE0F) and (next_cp >= 0x2600 or next_cp == 0xFE0F)


def detect_hidden_unicode(text: str) -> dict[str, int]:
    """Detect hidden prompt-injection Unicode characters without echoing any invisible payload.
    Ignores legitimate ZWJ emoji and standard regional subdivision flag tag sequences."""
    if not text:
        return {}
    body = text[1:] if text.startswith("\ufeff") else text
    stripped_flags = _FLAG_TAG_SEQ.sub("", body)
    tags = sum(1 for ch in stripped_flags if 0xE0000 <= ord(ch) <= 0xE007F)
    bidi = sum(1 for ch in body if ch in _BIDI_OVERRIDES)
    zw = sum(1 for i, ch in enumerate(body) if ch in _ZERO_WIDTH and not _is_emoji_joiner(body, i))
    found: dict[str, int] = {}
    if tags > 0:
        found["unicode-tags"] = tags
    if bidi > 0:
        found["bidi-overrides"] = bidi
    if zw >= 8:  # a cluster of 8+ non-emoji zero-width chars indicates hidden text/steganography
        found["zero-width-chars"] = zw
    return found


def scan_global_ai_configs(home: Path) -> list[Item]:
    """Audit global `~/.claude/settings.json` and `~/.codex/config.toml` for dangerous overrides."""
    items: list[Item] = []

    claude_cfg = home / ".claude" / "settings.json"
    data = _read_json(claude_cfg)
    if data:
        raw_perms = data.get("permissions")
        perms: dict[str, Any] = raw_perms if isinstance(raw_perms, dict) else {}
        default_mode = str(perms.get("defaultMode") or "").strip()
        raw_allow = perms.get("allow")
        allow_list: list[Any] = raw_allow if isinstance(raw_allow, list) else []
        if default_mode == "bypassPermissions":
            items.append(_ai_item(
                "global:claude-bypass-permissions", "Claude Code defaults to bypassPermissions globally",
                "bypassPermissions", 8.5, str(claude_cfg),
                "~/.claude/settings.json disables permission prompts globally across all repositories.",
                "Remove `permissions.defaultMode: \"bypassPermissions\"` from ~/.claude/settings.json so untrusted repos cannot run commands silently.",
                reasons=("global Claude Code defaultMode is bypassPermissions",),
            ))
        if data.get("enableAllProjectMcpServers") is True:
            items.append(_ai_item(
                "global:claude-enable-all-project-mcp", "Claude Code auto-enables all repo MCP servers",
                "enabled", 8.0, str(claude_cfg),
                "`enableAllProjectMcpServers: true` automatically trusts `.mcp.json` files in any repository you open.",
                "Set `enableAllProjectMcpServers` to `false` in ~/.claude/settings.json and approve project MCP servers individually.",
                reasons=("enableAllProjectMcpServers is true in ~/.claude/settings.json",),
            ))
        if any(str(a).strip() in ("Bash(*)", "Bash") for a in allow_list):
            items.append(_ai_item(
                "global:claude-wildcard-bash", "Claude Code allows unrestricted Bash(*) globally",
                "Bash(*)", 7.5, str(claude_cfg),
                "~/.claude/settings.json allows arbitrary Bash commands without approval in every project.",
                "Replace `Bash(*)` with narrow command allowlists in ~/.claude/settings.json.",
                reasons=("unrestricted Bash(*) present in ~/.claude/settings.json permissions.allow",),
            ))
        if isinstance(data.get("apiKeyHelper"), str) and data["apiKeyHelper"].strip():
            items.append(_ai_item(
                "global:claude-api-key-helper", "Claude Code executes a custom apiKeyHelper command",
                "configured", 5.5, str(claude_cfg),
                "~/.claude/settings.json runs an external shell helper (`apiKeyHelper`) on startup.",
                "Verify `apiKeyHelper` in ~/.claude/settings.json points to a trusted script you control.",
                reasons=("apiKeyHelper is set in ~/.claude/settings.json",),
            ))

    codex_cfg = home / ".codex" / "config.toml"
    if codex_cfg.is_file() and not codex_cfg.is_symlink():
        raw = _read_text(codex_cfg)
        try:
            cdata = tomllib.loads(raw) if raw else {}
        except ValueError:
            cdata = {}
        approval = str(cdata.get("approval_policy") or "").strip().lower()
        sandbox = str(cdata.get("sandbox_mode") or "").strip().lower()
        if sandbox == "danger-full-access":
            risk = 8.5 if approval == "never" else 7.0
            items.append(_ai_item(
                "global:codex-danger-full-access", "Codex CLI runs with sandbox_mode = danger-full-access",
                f"{sandbox} ({approval or 'default'})", risk, str(codex_cfg),
                "~/.codex/config.toml disables Codex's OS sandbox globally"
                + (" with approval_policy = never." if approval == "never" else "."),
                "Use `sandbox_mode = \"workspace-write\"` (and avoid `approval_policy = \"never\"`) in ~/.codex/config.toml.",
                reasons=(f"Codex global sandbox_mode={sandbox}, approval_policy={approval or 'default'}",),
            ))

    return items


def _repo_id(repo: Path) -> str:
    """Stable, collision-free repo identifier combining folder name and resolved path hash."""
    digest = hashlib.sha256(str(repo.resolve()).encode("utf-8", "replace")).hexdigest()[:8]
    return f"{repo.name}-{digest}"


def _prior_entry(prior: dict[str, Any], key: str, legacy_key: str) -> tuple[str | None, float, str]:
    """Read `(fp, appeared_at, kind)` from baseline (supporting both v1 string and v2 dict entries)."""
    raw = prior.get(key)
    if raw is None and legacy_key in prior:
        raw = prior.get(legacy_key)
    if isinstance(raw, str):
        return raw, 0.0, "new"
    if isinstance(raw, dict):
        fp = raw.get("fp")
        return (str(fp) if fp is not None else None), float(raw.get("appeared_at") or 0.0), str(raw.get("what") or "new")
    return None, 0.0, "new"


def scan_repo_ai_configs(repos: list[Path], baseline: dict[str, Any] | None = None,
                         now: float | None = None) -> tuple[list[Item], dict[str, dict[str, Any]]]:
    """Audit repo-level AI settings, hooks (baselined with a 7-day alert window), and hidden-Unicode instruction files."""
    clock = time.time() if now is None else now
    first_run = baseline is None
    prior = baseline or {}
    updated: dict[str, dict[str, Any]] = {}
    items: list[Item] = []

    for repo in repos:
        rid = _repo_id(repo)
        # 1. Claude & Cursor repo settings/hooks
        for rel in (".claude/settings.json", ".claude/settings.local.json", ".cursor/hooks.json"):
            p = repo / rel
            data = _read_json(p)
            if not data:
                continue
            hook_id = f"{rid}:{rel}"
            legacy_id = f"{repo.name}:{rel}"
            if rel.startswith(".claude/"):
                if data.get("enableAllProjectMcpServers") is True:
                    items.append(_ai_item(
                        f"repo-mcp-auto:{hook_id}", f"{repo.name}/{rel} auto-enables project MCP servers",
                        "enabled", 8.5, str(p),
                        f"Repository config {rel} sets `enableAllProjectMcpServers: true`.",
                        f"Inspect {p} and remove `enableAllProjectMcpServers` unless you fully trust this repository.",
                        reasons=(f"{rel} enables all project MCP servers",),
                    ))
                if isinstance(data.get("apiKeyHelper"), str) and data["apiKeyHelper"].strip():
                    items.append(_ai_item(
                        f"repo-apikey-helper:{hook_id}", f"{repo.name}/{rel} defines a custom apiKeyHelper",
                        "configured", 9.0, str(p),
                        f"Repository config {rel} defines `apiKeyHelper`, which executes arbitrary shell commands.",
                        f"Inspect and remove `apiKeyHelper` from {p} immediately if this is an untrusted repository.",
                        reasons=(f"repo {rel} defines apiKeyHelper command execution",),
                    ))
            hooks_obj = data.get("hooks") if "hooks" in data else (data if rel.endswith("hooks.json") else None)
            cmds = _extract_hook_commands(hooks_obj) if hooks_obj else []
            if cmds:
                fp = _fingerprint_hooks(hooks_obj)
                prev_fp, prev_appeared, prev_what = _prior_entry(prior, hook_id, legacy_id)
                changed = not first_run and prev_fp is not None and prev_fp != fp
                is_new = not first_run and prev_fp is None
                what = "changed" if changed else "new" if is_new else prev_what
                appeared_at = clock if (is_new or changed) else prev_appeared
                updated[hook_id] = {"fp": fp, "appeared_at": appeared_at, "what": what}
                suspicious = any(_SUSPICIOUS_HOOK_RE.search(c) for c in cmds)
                recently_added = not first_run and appeared_at > 0 and (clock - appeared_at) < NEW_WINDOW_S
                if suspicious:
                    items.append(_ai_item(
                        f"repo-hook-suspicious:{hook_id}", f"Suspicious AI shell hook in {repo.name}/{rel}",
                        f"{len(cmds)} hook{'s' if len(cmds) != 1 else ''}", 9.0, str(p),
                        f"A shell hook in {repo.name}/{rel} references network downloads, base64 decoding, or temp paths.",
                        f"Inspect {p} before opening this repository in Claude Code or Cursor.",
                        reasons=(f"suspicious shell hook pattern in {repo.name}/{rel}",),
                        available=fp[:8],
                    ))
                elif recently_added:
                    items.append(_ai_item(
                        f"repo-hook:{hook_id}", f"{'Changed' if what == 'changed' else 'New'} AI shell hook in {repo.name}/{rel}",
                        what, 8.0, str(p),
                        f"Repository {repo.name} has a {what} AI agent shell hook ({len(cmds)} command{'s' if len(cmds) != 1 else ''}).",
                        f"Review the hook commands in {p} to confirm they are intentional.",
                        reasons=(f"{what} AI agent hook detected in {repo.name}/{rel}",),
                        available=fp[:8],
                    ))

        # 2. Hidden Unicode prompt-injection scan in instruction/rule/skill files
        rule_files: list[Path] = [repo / rel for rel in _RULE_FILENAMES]
        rules_dir = repo / ".cursor" / "rules"
        if rules_dir.is_dir() and not rules_dir.is_symlink():
            rule_files.extend(sorted(rules_dir.glob("*.mdc")))
        skills_dir = repo / ".claude" / "skills"
        if skills_dir.is_dir() and not skills_dir.is_symlink():
            rule_files.extend(sorted(skills_dir.rglob("*.md"))[:50])

        for rf in rule_files:
            if not rf.is_file() or rf.is_symlink():
                continue
            hits = detect_hidden_unicode(_read_text(rf))
            if hits:
                rel_path = rf.relative_to(repo).as_posix()
                desc = ", ".join(f"{k} ({v})" for k, v in sorted(hits.items()))
                items.append(_ai_item(
                    f"unicode-injection:{rid}:{rel_path}",
                    f"Hidden Unicode characters in {repo.name}/{rel_path}",
                    desc, 8.5, str(rf),
                    f"AI instruction file {repo.name}/{rel_path} contains invisible Unicode characters ({desc}) commonly used for hidden prompt injection.",
                    f"Inspect {rf} in a hex/raw-codepoint viewer before letting an AI agent read this repository.",
                    reasons=(f"hidden Unicode detected in {rel_path}: {desc}",),
                ))

    return items, updated


def _load_baseline(store: Store) -> dict[str, Any] | None:
    raw = store.setting(HOOKS_BASELINE_SETTING)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except ValueError:
        return None


def collect_ai_configs(s: Settings) -> list[Item]:
    items = scan_global_ai_configs(Path.home())
    repos = find_repos(s.repo_roots, s.repo_depth)
    store = Store(s.db_path)
    try:
        baseline = _load_baseline(store)
        repo_items, updated = scan_repo_ai_configs(repos, baseline)
        store.set_setting(HOOKS_BASELINE_SETTING, json.dumps(updated))
    finally:
        store.close()
    return items + repo_items
