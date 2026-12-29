"""Workstation credential hygiene & opt-in shell history scanner (read-only, strictly local metadata).

ON by default (metadata, permissions & structure only — NEVER stores or logs any secret values):
- `~/.ssh/*` private keys: overly permissive file mode (`mode & 0o077 != 0`) and unencrypted keys
  (never flags `.pub` public keys, `known_hosts`, `authorized_keys`, or `config`)
- Permissive file modes (`mode & 0o077 != 0`) on `~/.aws/credentials`, `~/.netrc`, `~/.pgpass`,
  `~/.my.cnf`, `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`, `~/.kube/config`, `~/.config/gh/hosts.yml`
- Plaintext static credentials in `~/.aws/credentials` (long-lived `AKIA*`), `~/.docker/config.json`
  (`auths` without `credsStore`/`credHelpers`), `~/.npmrc` (`_authToken`), `~/.pypirc`,
  `~/.git-credentials`, and `~/.config/gh/hosts.yml` (`oauth_token`)

OPT-IN (off by default: `scan_shell_history == "1"` or `BOSUN_SCAN_SHELL_HISTORY=1`):
- Scans `~/.zsh_history`, `~/.bash_history`, `~/.local/share/fish/fish_history` in memory for known
  token prefixes, reporting ONLY the history filename, match count, and token category names.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import stat
from pathlib import Path

from .. import machine
from ..config import Settings
from ..models import Item, Source, Summary
from ..store import Store
from .secrets import EXACT, FAKE

log = logging.getLogger(__name__)

HISTORY_SETTING = "scan_shell_history"
HISTORY_ENV_FLAG = "BOSUN_SCAN_SHELL_HISTORY"
MAX_FILE_BYTES = 10 * 1024 * 1024

_SSH_SKIP_NAMES = frozenset({"config", "known_hosts", "known_hosts.old", "authorized_keys", "environment"})
_PERM_FILES: tuple[tuple[str, str], ...] = (
    (".aws/credentials", "AWS credentials"),
    (".netrc", "netrc credentials"),
    (".pgpass", "PostgreSQL password file"),
    (".my.cnf", "MySQL client config"),
    (".npmrc", "npm config"),
    (".pypirc", "PyPI config"),
    (".git-credentials", "Git credentials"),
    (".kube/config", "Kubernetes config"),
    (".config/gh/hosts.yml", "GitHub CLI config"),
)
_HISTORY_FILES = (".zsh_history", ".bash_history", ".local/share/fish/fish_history")
_AWS_STATIC_KEY_RE = re.compile(r"^\s*aws_access_key_id\s*=\s*AKIA[0-9A-Z]{16}\b", re.M)
_NPM_TOKEN_RE = re.compile(r"^\s*(?:[^#\n]*:)?_authToken\s*=\s*([^\s$'\"]{10,}|['\"][^$'\"]{10,}['\"])", re.M)
_PYPI_PASS_RE = re.compile(r"^\s*password\s*[:=]\s*([^\s$'\"]{8,}|['\"][^$'\"]{8,}['\"])", re.M | re.I)
_GH_OAUTH_RE = re.compile(r"^\s*oauth_token\s*:\s*([^\s$'\"]{10,})", re.M)


def history_enabled(store: Store | None = None) -> bool:
    env = os.environ.get(HISTORY_ENV_FLAG)
    if env is not None:
        return env.strip() == "1"
    return bool(store and store.setting(HISTORY_SETTING) == "1")


def _cred_item(pid: str, name: str, installed: str, risk: float, location: str,
               headline: str, manual: str, reasons: tuple[str, ...] = ()) -> Item:
    return Item(
        Source.CREDS, pid, name, installed, "fix",
        location=location, kind="os", flag_risk=risk, manual=manual, reasons=reasons,
        summary=Summary(headline=headline, upgrade_value="high" if risk >= 7.0 else "medium",
                        migration_effort="none", generated_by="heuristic"),
    )


def _read_bounded(path: Path, limit: int = MAX_FILE_BYTES) -> str:
    try:
        if not path.is_file() or path.is_symlink():
            return ""
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > limit:
                fh.seek(size - limit)
            return fh.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _openssh_key_unencrypted(text: str) -> bool | None:
    """Parse OpenSSH private key header (`openssh-key-v1\\0` + ciphername) without needing external tools.
    Returns True if ciphername is `none`, False if encrypted, or None if not an OpenSSH key."""
    if "-----BEGIN OPENSSH PRIVATE KEY-----" not in text:
        return None
    body_lines = [
        ln.strip() for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("-----")
    ]
    if not body_lines:
        return None
    try:
        raw = base64.b64decode("".join(body_lines[:8]))
    except Exception:
        return None
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        return None
    idx = len(magic)
    if idx + 4 > len(raw):
        return None
    clen = int.from_bytes(raw[idx : idx + 4], "big")
    idx += 4
    if clen > 64 or idx + clen > len(raw):
        return None
    cipher = raw[idx : idx + clen].decode("ascii", errors="replace")
    return cipher == "none"


def is_unencrypted_private_key(text: str) -> bool:
    """True when `text` is a private key file stored without passphrase encryption."""
    if "PRIVATE KEY-----" not in text:
        return False
    if "-----BEGIN ENCRYPTED PRIVATE KEY-----" in text:
        return False
    openssh = _openssh_key_unencrypted(text)
    if openssh is not None:
        return openssh
    # Legacy PEM (RSA/EC/DSA): encrypted keys carry `Proc-Type: 4,ENCRYPTED` or `DEK-Info:` headers
    head = text[:512]
    return "ENCRYPTED" not in head and "DEK-Info:" not in head


def _is_mode_too_open(path: Path) -> int | None:
    """Return octal mode if group/other bits are set on POSIX, else None."""
    if machine.IS_WINDOWS:
        return None
    try:
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        mode = stat.S_IMODE(st.st_mode)
        return mode if (mode & 0o077) != 0 else None
    except OSError:
        return None


def scan_ssh_keys(home: Path) -> list[Item]:
    """Audit actual private keys in `~/.ssh` (never flagging `.pub`, `known_hosts`, or `config`)."""
    ssh_dir = home / ".ssh"
    if not ssh_dir.is_dir() or ssh_dir.is_symlink():
        return []
    items: list[Item] = []
    for p in sorted(ssh_dir.iterdir()):
        if p.name.startswith(".") or p.name.endswith(".pub") or p.name in _SSH_SKIP_NAMES:
            continue
        if p.is_symlink() or not p.is_file():
            continue
        head = _read_bounded(p, 4096)
        if "PRIVATE KEY-----" not in head:
            continue
        bad_mode = _is_mode_too_open(p)
        if bad_mode is not None:
            items.append(_cred_item(
                f"ssh-perm:{p.name}", f"SSH private key {p.name} has overly open permissions ({bad_mode:04o})",
                f"{bad_mode:04o}", 8.0, str(p),
                f"~/.ssh/{p.name} is readable by other users or groups on this machine ({bad_mode:04o}).",
                f"Tighten permissions now: `chmod 600 ~/.ssh/{p.name}`.",
                reasons=(f"private key ~/.ssh/{p.name} has mode {bad_mode:04o} (should be 0600)",),
            ))
        if is_unencrypted_private_key(head):
            items.append(_cred_item(
                f"ssh-unencrypted:{p.name}", f"SSH private key {p.name} has no passphrase",
                "no passphrase", 5.5, str(p),
                f"~/.ssh/{p.name} is stored without passphrase protection: any local process that reads it can use it directly.",
                f"Add a passphrase (and store it in macOS Keychain via `UseKeychain yes`): `ssh-keygen -p -f ~/.ssh/{p.name}`.",
                reasons=(f"private key ~/.ssh/{p.name} is unencrypted",),
            ))
    return items


def scan_dotfile_credentials(home: Path) -> list[Item]:
    """Audit standard workstation credential dotfiles for loose permissions and plaintext static secrets."""
    items: list[Item] = []
    items.extend(scan_ssh_keys(home))

    for rel, label in _PERM_FILES:
        p = home / rel
        bad_mode = _is_mode_too_open(p)
        if bad_mode is not None:
            items.append(_cred_item(
                f"perm:{rel}", f"~/{rel} has overly open permissions ({bad_mode:04o})",
                f"{bad_mode:04o}", 7.5, str(p),
                f"{label} (~/{rel}) is readable by group/others ({bad_mode:04o}).",
                f"Restrict access to your user only: `chmod 600 ~/{rel}`.",
                reasons=(f"credential file ~/{rel} has mode {bad_mode:04o} (should be 0600)",),
            ))

    # Plaintext static AWS keys
    aws_creds = home / ".aws" / "credentials"
    if aws_creds.is_file() and _AWS_STATIC_KEY_RE.search(_read_bounded(aws_creds, 256 * 1024)):
        items.append(_cred_item(
            "plaintext:aws-credentials", "Long-lived static AWS keys in ~/.aws/credentials",
            "static AKIA key", 5.0, str(aws_creds),
            "~/.aws/credentials holds long-lived static AWS IAM access keys (AKIA*) in plain text on disk.",
            "Prefer short-lived AWS IAM Identity Center (`aws sso login`) or rotate and restrict IAM permissions.",
            reasons=("static AKIA access key found in ~/.aws/credentials",),
        ))

    # Docker config with plaintext registry auths and no OS keychain credsStore
    docker_cfg = home / ".docker" / "config.json"
    if docker_cfg.is_file() and not docker_cfg.is_symlink():
        raw = _read_bounded(docker_cfg, 256 * 1024)
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            data = {}
        if isinstance(data, dict):
            raw_auths = data.get("auths")
            auths: dict[str, object] = raw_auths if isinstance(raw_auths, dict) else {}
            has_plain_auth = any(isinstance(v, dict) and bool(v.get("auth")) for v in auths.values())
            has_store = bool(data.get("credsStore") or data.get("credHelpers"))
            if has_plain_auth and not has_store:
                items.append(_cred_item(
                    "plaintext:docker-config", "Plaintext registry credentials in ~/.docker/config.json",
                    "no credsStore", 6.0, str(docker_cfg),
                    "Docker is storing base64-encoded registry passwords directly in ~/.docker/config.json without a credential helper.",
                    "Configure `\"credsStore\": \"osxkeychain\"` (or Docker Desktop/OrbStack keychain integration) and re-run `docker login`.",
                    reasons=("~/.docker/config.json contains plaintext base64 auths without credsStore",),
                ))

    # Plaintext npm auth token
    npmrc = home / ".npmrc"
    if npmrc.is_file() and _NPM_TOKEN_RE.search(_read_bounded(npmrc, 128 * 1024)):
        items.append(_cred_item(
            "plaintext:npmrc", "Plaintext npm auth token in ~/.npmrc",
            "plaintext token", 5.0, str(npmrc),
            "~/.npmrc stores a registry `_authToken` in plain text on disk (a frequent target of npm/macOS infostealers).",
            "Use granular short-lived tokens or `${NPM_TOKEN}` env substitution, and ensure `chmod 600 ~/.npmrc`.",
            reasons=("plaintext _authToken found in ~/.npmrc",),
        ))

    # Plaintext PyPI password/token
    pypirc = home / ".pypirc"
    if pypirc.is_file() and _PYPI_PASS_RE.search(_read_bounded(pypirc, 128 * 1024)):
        items.append(_cred_item(
            "plaintext:pypirc", "Plaintext PyPI credentials in ~/.pypirc",
            "plaintext password", 5.0, str(pypirc),
            "~/.pypirc stores a PyPI password or API token in plain text on disk.",
            "Prefer Trusted Publishing (OIDC) or macOS Keychain via `keyring`, and remove plaintext credentials from ~/.pypirc.",
            reasons=("plaintext password/token found in ~/.pypirc",),
        ))

    # Plaintext ~/.git-credentials
    git_creds = home / ".git-credentials"
    if git_creds.is_file() and any(ln.strip() and not ln.strip().startswith("#") for ln in _read_bounded(git_creds, 128 * 1024).splitlines()):
        items.append(_cred_item(
            "plaintext:git-credentials", "Plaintext Git credentials in ~/.git-credentials",
            "plaintext file", 6.0, str(git_creds),
            "~/.git-credentials stores Git passwords/PATs unencrypted on disk.",
            "Switch to macOS Keychain (`git config --global credential.helper osxkeychain`) and delete ~/.git-credentials.",
            reasons=("non-empty ~/.git-credentials file found on disk",),
        ))

    # Plaintext GitHub CLI token in ~/.config/gh/hosts.yml
    gh_hosts = home / ".config" / "gh" / "hosts.yml"
    if gh_hosts.is_file() and _GH_OAUTH_RE.search(_read_bounded(gh_hosts, 128 * 1024)):
        items.append(_cred_item(
            "plaintext:gh-hosts", "Plaintext GitHub token in ~/.config/gh/hosts.yml",
            "plaintext token", 5.0, str(gh_hosts),
            "GitHub CLI is storing an `oauth_token` in plain text instead of the OS keychain.",
            "Re-authenticate with `gh auth login` (without `--insecure-storage`) so tokens stay in macOS Keychain.",
            reasons=("plaintext oauth_token found in ~/.config/gh/hosts.yml",),
        ))

    return items


def scan_shell_history(home: Path) -> list[Item]:
    """Opt-in: scan shell history files in memory for known token patterns, returning ONLY counts and categories."""
    items: list[Item] = []
    for rel in _HISTORY_FILES:
        p = home / rel
        if not p.is_file() or p.is_symlink():
            continue
        text = _read_bounded(p)
        if not text:
            continue
        kinds_found: dict[str, int] = {}
        for line in text.splitlines():
            for rule, label, rx in EXACT:
                if rule == "private-key":
                    continue
                m = rx.search(line)
                if m and not FAKE.search(m.group(0)):
                    kinds_found[label] = kinds_found.get(label, 0) + 1
                    break
        if kinds_found:
            total = sum(kinds_found.values())
            summary_kinds = ", ".join(f"{lbl} ({n})" for lbl, n in sorted(kinds_found.items())[:5])
            items.append(_cred_item(
                f"history:{rel}", f"Tokens found in ~/{rel} ({total})",
                f"{total} match{'es' if total != 1 else ''}", 7.0, str(p),
                f"Your shell history (~/{rel}) contains {total} recognizable credential token{'s' if total != 1 else ''}: {summary_kinds}.",
                f"Rotate any still-active tokens, scrub matching lines from ~/{rel}, and avoid passing secrets directly in shell commands.",
                reasons=(f"detected token categories in ~/{rel}: {summary_kinds}",),
            ))
    return items


def collect_workstation_secrets(s: Settings) -> list[Item]:
    home = Path.home()
    items = scan_dotfile_credentials(home)
    store = Store(s.db_path)
    try:
        if history_enabled(store):
            items.extend(scan_shell_history(home))
    finally:
        store.close()
    return items
