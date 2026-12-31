"""Strict argv-only allowlist for running maintenance commands from Assistant chat in Bosun's terminal.

Every command passes through here on the server before Bosun's PTY launches it:
- No shell is ever invoked (`shell=False`, argv list only).
- Shell metacharacters / chaining / redirection / substitution (`;`, `&&`, `||`, `|`, `>`, `<`, `` ` ``, `$(`, `&`,
  newlines) are rejected outright.
- Only explicitly allowlisted package-manager, runtime, container, and macOS/Linux diagnostic/maintenance
  executables and subcommands are permitted, with strict argument validation.
"""

from __future__ import annotations

import re
import shlex
import shutil
from pathlib import Path

from .actions import _APT_NAME, _BREW_NAME, _IMAGE_REF, _PYPI_NAME, _SNAP_NAME, UnsafeItem, _check
from .collectors.mac import BREW_ENV, brew_bin

MAX_CMD_LEN = 500
_SHELL_META_RE = re.compile(r"(?:[;&|<>`\r\n\0]|\$\()")
_NPM_SPEC_RE = re.compile(r"^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+(?:@[0-9A-Za-z._^~-]+)?$", re.I)
_MISE_SPEC_RE = re.compile(r"^[a-zA-Z0-9._/-]+(?:@[a-zA-Z0-9._-]+)?$")
_SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9._:@/+=-]{1,120}$")
_LAUNCHD_TARGET_RE = re.compile(r"^(?:system|gui/\d+)/[a-zA-Z0-9._-]+$")
_CHMOD_MODES = frozenset({"600", "400", "700", "0600", "0400", "0700", "u=rw,go=", "go-rwx"})

_BREW_SUBS = frozenset({
    "upgrade", "install", "reinstall", "uninstall", "remove", "unpin", "pin",
    "link", "unlink", "cleanup", "doctor", "update", "info", "list", "outdated",
    "services", "autoremove", "uses", "deps",
})
_BREW_FLAGS = frozenset({
    "--formula", "--cask", "--greedy", "--pinned", "--installed", "--verbose", "-v",
    "--dry-run", "-n", "--overwrite", "--json=v2", "--json", "--prune=all", "-s",
    "--quiet", "-q", "--versions", "--fetch-HEAD", "--no-quarantine", "--adopt",
})
_NPM_MUTATE = frozenset({"install", "i", "update", "up", "uninstall", "rm", "remove"})
_NPM_SAFE = frozenset({"outdated", "ls", "list", "doctor"})
_SUDO_ALLOWED = frozenset({"softwareupdate", "apt", "apt-get", "snap", "dpkg", "launchctl", "spctl", "fwupdmgr"})


def _resolve_bin(name: str, fallback: str = "") -> str:
    found = shutil.which(name)
    if found:
        return found
    if fallback and Path(fallback).exists():
        return fallback
    raise UnsafeItem(f"{name!r} is not installed on this machine")


def _safe_home_path(raw: str, allowed_roots: tuple[Path, ...], allowed_files: tuple[Path, ...] = (),
                    *, home: Path | None = None) -> str:
    if not raw or "\0" in raw or raw.startswith("-"):
        raise UnsafeItem(f"invalid path: {raw!r}")
    h = home or Path.home()
    expanded = (h / raw[2:]) if raw.startswith("~/") else (h if raw == "~" else Path(raw).expanduser())
    try:
        resolved = expanded.resolve()
    except OSError as exc:
        raise UnsafeItem(f"could not resolve path {raw!r}: {exc}") from exc
    for f in allowed_files:
        try:
            if resolved == f.resolve():
                return str(resolved)
        except OSError:
            continue
    for root in allowed_roots:
        try:
            if resolved.is_relative_to(root.resolve()):
                return str(resolved)
        except OSError:
            continue
    raise UnsafeItem(f"path {raw!r} is outside the allowed folders for this command")


def _no_urls_or_paths(arg: str, what: str) -> str:
    if "://" in arg or arg.startswith(("/", ".", "~")) or ".." in arg:
        raise UnsafeItem(f"URLs and arbitrary paths are not allowed as {what}: {arg!r}")
    return arg


def _validate_brew(args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    if not args or args[0] not in _BREW_SUBS:
        raise UnsafeItem(f"brew subcommand {args[0] if args else ''!r} is not in Bosun's allowlist")
    sub = args[0]
    rest = args[1:]
    out = [brew_bin(), sub]
    if sub == "services":
        if not rest or rest[0] not in ("list", "info", "stop", "start", "restart"):
            raise UnsafeItem("only brew services list/info/start/stop/restart are allowed")
        out.append(rest[0])
        for tok in rest[1:]:
            if tok in ("--all", "--json"):
                out.append(tok)
            else:
                out.append(_check(_BREW_NAME, _no_urls_or_paths(tok, "brew formula"), "formula"))
        return out, "brew", dict(BREW_ENV)
    for tok in rest:
        if tok.startswith("-"):
            if tok not in _BREW_FLAGS:
                raise UnsafeItem(f"brew flag {tok!r} is not allowed here")
            out.append(tok)
        else:
            _no_urls_or_paths(tok, "brew package")
            if tok.endswith(".rb"):
                raise UnsafeItem("local Homebrew formula files (.rb) are not allowed")
            out.append(_check(_BREW_NAME, tok, "formula or cask"))
    return out, "brew", dict(BREW_ENV)


def _validate_npm(args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    if not args:
        raise UnsafeItem("npm needs a subcommand")
    sub, rest = args[0], args[1:]
    npm = _resolve_bin("npm", "/opt/homebrew/bin/npm")
    if sub == "cache":
        if rest in (["verify"], ["clean", "--force"]):
            return [npm, "cache", *rest], "npm-global", {}
        raise UnsafeItem("only `npm cache verify` or `npm cache clean --force` is allowed")
    if sub in _NPM_SAFE:
        allowed_flags = {"-g", "--global", "--json", "--depth=0", "--long"}
        for tok in rest:
            if tok not in allowed_flags:
                raise UnsafeItem(f"unsupported npm flag/arg {tok!r}")
        return [npm, sub, *rest], "npm-global", {}
    if sub in _NPM_MUTATE:
        has_global = any(t in ("-g", "--global") for t in rest)
        if not has_global:
            raise UnsafeItem("npm install/update/uninstall from chat must include -g (global)")
        out = [npm, sub]
        pkgs = 0
        for tok in rest:
            if tok in ("-g", "--global", "--ignore-scripts"):
                out.append(tok)
            elif tok.startswith("-"):
                raise UnsafeItem(f"npm flag {tok!r} is not allowed here")
            else:
                _no_urls_or_paths(tok, "npm package")
                if not _NPM_SPEC_RE.match(tok):
                    raise UnsafeItem(f"invalid npm package spec: {tok!r}")
                out.append(tok)
                pkgs += 1
        if pkgs == 0 and sub != "update":
            raise UnsafeItem("specify at least one npm package")
        return out, "npm-global", {}
    raise UnsafeItem(f"npm subcommand {sub!r} is not allowed here")


def _validate_pip(exe: str, args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    if not args:
        raise UnsafeItem("pip needs a subcommand")
    sub, rest = args[0], args[1:]
    bin_path = _resolve_bin(exe)
    if sub in ("list", "show", "check"):
        allowed = {"--outdated", "--format=json", "--user"}
        out = [bin_path, sub]
        for tok in rest:
            if tok.startswith("-"):
                if tok not in allowed:
                    raise UnsafeItem(f"pip flag {tok!r} is not allowed")
                out.append(tok)
            else:
                out.append(_check(_PYPI_NAME, _no_urls_or_paths(tok, "PyPI package"), "package"))
        return out, "pip-global", {}
    if sub in ("install", "uninstall"):
        out = [bin_path, sub]
        pkgs = 0
        for tok in rest:
            if tok in ("--upgrade", "-U", "--user", "-y", "--yes"):
                out.append(tok)
            elif tok.startswith("-"):
                raise UnsafeItem(f"pip flag {tok!r} is not allowed")
            else:
                _no_urls_or_paths(tok, "PyPI package")
                pkg = tok.split("==", 1)[0].split(">=", 1)[0]
                _check(_PYPI_NAME, pkg, "PyPI package")
                if not _SAFE_TOKEN_RE.match(tok):
                    raise UnsafeItem(f"invalid PyPI package spec: {tok!r}")
                out.append(tok)
                pkgs += 1
        if pkgs == 0:
            raise UnsafeItem("specify at least one package")
        return out, "pip-global", {}
    raise UnsafeItem(f"pip subcommand {sub!r} is not allowed")


def _validate_mise(args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    if not args or args[0] not in ("use", "upgrade", "install", "uninstall", "prune", "ls", "outdated", "doctor", "self-update"):
        raise UnsafeItem("unsupported mise subcommand")
    sub, rest = args[0], args[1:]
    out = [_resolve_bin("mise"), sub]
    allowed_flags = {"-g", "--global", "--yes", "-y", "--json", "--bump", "--dry-run"}
    for tok in rest:
        if tok.startswith("-"):
            if tok not in allowed_flags:
                raise UnsafeItem(f"mise flag {tok!r} is not allowed")
            out.append(tok)
        else:
            _no_urls_or_paths(tok, "mise tool")
            if not _MISE_SPEC_RE.match(tok):
                raise UnsafeItem(f"invalid mise tool spec: {tok!r}")
            out.append(tok)
    return out, "runtime", {}


def _validate_uv(args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    bin_path = _resolve_bin("uv")
    if args[:1] == ["tool"] and len(args) >= 2 and args[1] in ("upgrade", "install", "uninstall", "list"):
        out = [bin_path, "tool", args[1]]
        for tok in args[2:]:
            if tok in ("--all", "--force", "--reinstall"):
                out.append(tok)
            elif tok.startswith("-"):
                raise UnsafeItem(f"uv flag {tok!r} is not allowed")
            else:
                out.append(_check(_PYPI_NAME, _no_urls_or_paths(tok, "uv tool"), "tool"))
        return out, "brew", {}
    if args in (["self", "update"], ["cache", "clean"]):
        return [bin_path, *args], "brew", {}
    raise UnsafeItem("only `uv tool upgrade/install/uninstall/list`, `uv self update`, and `uv cache clean` are allowed")


def _validate_pipx(args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    if not args or args[0] not in ("upgrade", "upgrade-all", "install", "uninstall", "list"):
        raise UnsafeItem("unsupported pipx subcommand")
    out = [_resolve_bin("pipx"), args[0]]
    for tok in args[1:]:
        if tok.startswith("-"):
            raise UnsafeItem(f"pipx flag {tok!r} is not allowed")
        out.append(_check(_PYPI_NAME, _no_urls_or_paths(tok, "pipx package"), "package"))
    return out, "brew", {}


def _validate_rustup(args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    if not args or args[0] not in ("update", "show", "check", "toolchain"):
        raise UnsafeItem("unsupported rustup subcommand")
    out = [_resolve_bin("rustup"), args[0]]
    for tok in args[1:]:
        if not _SAFE_TOKEN_RE.match(tok) or tok.startswith("-"):
            raise UnsafeItem(f"invalid rustup argument: {tok!r}")
        out.append(tok)
    return out, "runtime", {}


def _validate_docker(args: list[str]) -> tuple[list[str], str, dict[str, str]]:
    if not args:
        raise UnsafeItem("docker needs a subcommand")
    bin_path = _resolve_bin("docker")
    if args[0] == "pull" and len(args) == 2:
        return [bin_path, "pull", _check(_IMAGE_REF, args[1], "image reference")], "image", {}
    if args in (["info"], ["version"], ["images"], ["ps"], ["ps", "-a"], ["image", "ls"], ["system", "df"]):
        return [bin_path, *args], "image", {}
    raise UnsafeItem("only `docker pull <image>` and read-only docker status commands are allowed")


def _validate_inner(exe: str, args: list[str], *, home: Path | None = None) -> tuple[list[str], str, dict[str, str]]:
    h = home or Path.home()
    base = Path(exe).name
    if base == "brew":
        return _validate_brew(args)
    if base == "npm":
        return _validate_npm(args)
    if base in ("pip", "pip3"):
        return _validate_pip(base, args)
    if base == "mise":
        return _validate_mise(args)
    if base == "uv":
        return _validate_uv(args)
    if base == "pipx":
        return _validate_pipx(args)
    if base == "rustup":
        return _validate_rustup(args)
    if base == "docker":
        return _validate_docker(args)
    if base == "softwareupdate":
        allowed = {"--list", "-l", "--background-critical", "--install", "-i", "--all", "-a", "--recommended", "-r"}
        if not args or not all(a in allowed for a in args):
            raise UnsafeItem("only standard softwareupdate flags (--list, --background-critical, -i -a) are allowed")
        return [_resolve_bin("softwareupdate", "/usr/sbin/softwareupdate"), *args], "macos", {}
    if base == "mas":
        if args in (["outdated"], ["list"], ["upgrade"]) or (len(args) == 2 and args[0] == "upgrade" and args[1].isdigit()):
            return [_resolve_bin("mas"), *args], "mac-app", {}
        raise UnsafeItem("only `mas outdated`, `mas list`, and `mas upgrade` are allowed")
    if base == "ssh-keygen":
        if len(args) == 3 and args[0] == "-p" and args[1] == "-f":
            target = _safe_home_path(args[2], (h / ".ssh",), home=h)
            return [_resolve_bin("ssh-keygen", "/usr/bin/ssh-keygen"), "-p", "-f", target], "creds", {}
        raise UnsafeItem("only `ssh-keygen -p -f ~/.ssh/<key>` is allowed")
    if base == "chmod":
        if len(args) == 2 and args[0] in _CHMOD_MODES:
            target = _safe_home_path(args[1], (h / ".ssh",), (h / ".npmrc", h / ".netrc", h / ".pypirc"), home=h)
            return [_resolve_bin("chmod", "/bin/chmod"), args[0], target], "creds", {}
        raise UnsafeItem("only tightening permissions (600/400/700) on ~/.ssh/*, ~/.npmrc, ~/.netrc, or ~/.pypirc is allowed")
    if base == "launchctl":
        if len(args) == 2 and args[0] in ("print", "bootout", "disable"):
            t = args[1]
            if _LAUNCHD_TARGET_RE.match(t):
                return [_resolve_bin("launchctl", "/bin/launchctl"), args[0], t], "persistence", {}
            if args[0] == "bootout" and t.endswith(".plist"):
                safe = _safe_home_path(t, (h / "Library" / "LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")), home=h)
                return [_resolve_bin("launchctl", "/bin/launchctl"), "bootout", safe], "persistence", {}
        if args == ["list"]:
            return [_resolve_bin("launchctl", "/bin/launchctl"), "list"], "persistence", {}
        raise UnsafeItem("only `launchctl print|bootout|disable <domain/label>` or `launchctl list` is allowed")
    if base == "codesign":
        if len(args) >= 2 and all(a in ("-dv", "--verbose=2", "--verbose=4", "--verify", "--deep", "--strict") for a in args[:-1]):
            target = _safe_home_path(args[-1], (Path("/Applications"), h / "Applications"), home=h)
            return [_resolve_bin("codesign", "/usr/bin/codesign"), *args[:-1], target], "mac-app", {}
        raise UnsafeItem("only `codesign -dv/--verify` on apps in Applications is allowed")
    if base == "csrutil" and args in (["status"], ["authenticated-root", "status"]):
        return [_resolve_bin("csrutil", "/usr/bin/csrutil"), *args], "posture", {}
    if base == "spctl" and args in (["--status"], ["--master-enable"]):
        return [_resolve_bin("spctl", "/usr/sbin/spctl"), *args], "posture", {}
    if base == "fdesetup" and args == ["status"]:
        return [_resolve_bin("fdesetup", "/usr/bin/fdesetup"), "status"], "posture", {}
    if base == "xprotect" and args == ["version"]:
        return [_resolve_bin("xprotect", "/usr/bin/xprotect"), "version"], "posture", {}
    if base == "sysadminctl" and args == ["-screenLock", "status"]:
        return [_resolve_bin("sysadminctl", "/usr/sbin/sysadminctl"), "-screenLock", "status"], "posture", {}
    if base == "lsof" and args == ["-nP", "-iTCP", "-sTCP:LISTEN"]:
        return [_resolve_bin("lsof", "/usr/sbin/lsof"), *args], "posture", {}
    if base == "dpkg" and args == ["--configure", "-a"]:
        return [_resolve_bin("dpkg", "/usr/bin/dpkg"), "--configure", "-a"], "apt", {}
    if base in ("apt", "apt-get") and args and args[0] in ("update", "upgrade", "autoremove", "install"):
        out = [_resolve_bin(base), args[0]]
        for tok in args[1:]:
            if tok in ("-y", "--only-upgrade"):
                out.append(tok)
            elif tok.startswith("-"):
                raise UnsafeItem(f"{base} flag {tok!r} is not allowed")
            else:
                out.append(_check(_APT_NAME, tok, "apt package"))
        return out, "apt", {}
    if base == "snap" and args and args[0] == "refresh":
        out = [_resolve_bin("snap"), "refresh"]
        for tok in args[1:]:
            out.append(_check(_SNAP_NAME, tok, "snap"))
        return out, "snap", {}
    if base == "fwupdmgr" and args in (["refresh"], ["get-updates"], ["enable-remote", "lvfs"]):
        return [_resolve_bin("fwupdmgr"), *args], "device", {}
    raise UnsafeItem(f"{base!r} is not in Bosun's allowlist of runnable commands. Copy and run it in your own terminal instead.")


def parse_command(raw: str, *, home: Path | None = None) -> tuple[list[str], str, str, dict[str, str]]:
    """Validate and parse one command line into `(argv, label, source_hint, env)` or raise `UnsafeItem`."""
    text = (raw or "").strip()
    if text.startswith("$ "):
        text = text[2:].strip()
    if not text:
        raise UnsafeItem("command is empty")
    if len(text) > MAX_CMD_LEN:
        raise UnsafeItem("command is too long")
    if _SHELL_META_RE.search(text):
        raise UnsafeItem("shell chaining, pipes, redirects, and subshells are not allowed; run one command at a time")
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise UnsafeItem(f"could not parse command: {exc}") from exc
    if not tokens:
        raise UnsafeItem("command is empty")
    use_sudo = False
    if Path(tokens[0]).name == "sudo":
        use_sudo = True
        tokens = tokens[1:]
        if not tokens or tokens[0].startswith("-"):
            raise UnsafeItem("sudo flags are not allowed; pass the plain command")
        if Path(tokens[0]).name not in _SUDO_ALLOWED:
            raise UnsafeItem(f"sudo with {tokens[0]!r} is not in Bosun's allowlist")
    argv, source_hint, env = _validate_inner(tokens[0], tokens[1:], home=home)
    if use_sudo:
        argv = [_resolve_bin("sudo", "/usr/bin/sudo"), *argv]
    label = text[:80]
    return argv, label, source_hint, env
