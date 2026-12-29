"""The MCP servers your AI tools load (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code,
Codex, Gemini CLI), checked for what makes them risky to run with your permissions:

- unpinned: `npx -y pkg` / `uvx pkg` fetch whatever was published last, every time the tool starts;
  a hijacked release runs at once with access to your files and keys
- an API key written into the config in plain text (any program you run can read it; dotfile
  backups and syncs carry it along)
- a remote server reached over plain http: the traffic, and any token in it, is readable on the way

Collecting is read-only. Pinning (mcp_pin.py) changes a config only when you click Pin.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path, PurePath
from urllib.parse import urlparse

from .. import machine
from ..config import Settings
from ..models import Item, Source, Summary
from .repos import find_repos
from .secrets import EXACT, FAKE

log = logging.getLogger(__name__)

_RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "PyPI", "pipx": "PyPI"}
_SHELL_CMDS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"})
_CONTAINER_CMDS = frozenset({"docker", "podman"})
_SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)", re.I)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
_GIT_SHA_RE = re.compile(r"@[0-9a-f]{40}(?:$|#)", re.I)
# Flags that consume the next argument as a value (not the package spec itself)
_VALUE_FLAGS_COMMON = frozenset({"--registry", "--index-url", "--extra-index-url", "--cache", "--userconfig", "-c"})
_VALUE_FLAGS_PY = _VALUE_FLAGS_COMMON | frozenset({"--python", "-p", "--with", "--with-editable", "--spec", "--index"})
_VALUE_FLAGS_JS = _VALUE_FLAGS_COMMON | frozenset({"--node-options", "--shell"})
_PROJECT_MCP_CONFIGS: tuple[tuple[str, str, str], ...] = (
    ("Project MCP", ".mcp.json", "mcpServers"),
    ("Project Cursor MCP", ".cursor/mcp.json", "mcpServers"),
    ("Project VS Code MCP", ".vscode/mcp.json", "servers"),
    ("Project Gemini MCP", ".gemini/settings.json", "mcpServers"),
    ("Project Codex MCP", ".codex/config.toml", "codex"),
)


@dataclass(frozen=True)
class Server:
    client: str  # "Cursor"
    name: str
    config: str  # the file it's declared in
    command: str = ""
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    url: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    writable: bool = False  # plain JSON Bosun can pin in place (not Codex's TOML, not JSON with comments)
    project_level: bool = False  # declared inside a code repo (.mcp.json, .cursor/mcp.json, etc.)


# --- where each tool keeps its MCP servers -------------------------------------------------

def _app_dir() -> Path:
    home = Path.home()
    if machine.IS_MAC:
        return home / "Library" / "Application Support"
    if machine.IS_WINDOWS:
        return Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    return Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))


def config_files() -> list[tuple[str, Path, str]]:
    """(client, path, format) for every config that may declare MCP servers."""
    home, app = Path.home(), _app_dir()
    return [
        ("Claude Code", home / ".claude.json", "claude-code"),
        ("Claude Desktop", app / "Claude" / "claude_desktop_config.json", "mcpServers"),
        ("Cursor", home / ".cursor" / "mcp.json", "mcpServers"),
        ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json", "mcpServers"),
        ("Gemini CLI", home / ".gemini" / "settings.json", "mcpServers"),
        ("VS Code", app / "Code" / "User" / "mcp.json", "servers"),
        ("VS Code", app / "Code" / "User" / "settings.json", "vscode-settings"),
        ("Codex", home / ".codex" / "config.toml", "codex"),
    ]


def strip_jsonc(text: str) -> str:
    """VS Code's JSON allows comments and trailing commas; drop them, leaving strings (and URLs) alone."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _servers(client: str, config: str, table: dict) -> list[Server]:
    out = []
    for name, spec in (table or {}).items():
        if not isinstance(spec, dict):
            continue
        env = spec.get("env") or {}
        headers = spec.get("headers") or spec.get("http_headers") or {}
        out.append(Server(client, str(name), config, str(spec.get("command") or ""),
                          tuple(str(a) for a in spec.get("args") or ()),
                          tuple((str(k), str(v)) for k, v in env.items()) if isinstance(env, dict) else (),
                          str(spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or ""),
                          tuple((str(k), str(v)) for k, v in headers.items()) if isinstance(headers, dict) else ()))
    return out


# formats Bosun can write back: strict JSON (Claude Code's goes through the `claude mcp` command)
WRITABLE = {"claude-code", "mcpServers", "servers"}


def parse_config(client: str, path: str, fmt: str, text: str) -> list[Server]:
    if fmt == "codex":
        return _servers(client, path, tomllib.loads(text).get("mcp_servers") or {})
    data = json.loads(strip_jsonc(text) if fmt == "vscode-settings" or client == "VS Code" else text)
    if fmt == "claude-code":  # user-wide servers, plus the ones added per project folder
        found = _servers(client, path, data.get("mcpServers") or {})
        projects = data.get("projects") or {}
        current = {f.replace("\\", "/").lower() for f in projects if "\\" not in f}
        for folder, proj in projects.items():
            # Claude Code on Windows files projects as C:/x now; a C:\x twin is left over and never loads
            if "\\" in folder and folder.replace("\\", "/").lower() in current:
                continue
            if isinstance(proj, dict):
                found += _servers(f"{client} ({PurePath(folder).name})", path, proj.get("mcpServers") or {})
        return found
    if fmt == "vscode-settings":
        return _servers(client, path, (data.get("mcp") or {}).get("servers") or {})
    return _servers(client, path, data.get(fmt) or {})


# --- what's risky about one server -------------------------------------------------------------

def locate(command: str, args: tuple[str, ...]) -> tuple[str, int, str] | None:
    """(ecosystem, index in args, how it's given) of the package a runner fetches. "how": "flag" for
    `uvx --from pkg==1.2 cmd` / `npx --package pkg@1 cmd`, "positional" for `npx -y pkg`."""
    tool = PurePath(command.replace("\\", "/")).name.lower().removesuffix(".cmd").removesuffix(".exe")
    skip = 0
    if tool in ("pnpm", "yarn", "bun") and list(args[:1]) in (["dlx"], ["x"]):
        tool, skip = "npx", 1
    elif tool == "uv" and list(args[:2]) == ["tool", "run"]:
        tool, skip = "uvx", 2
    elif tool == "pipx" and list(args[:1]) == ["run"]:
        skip = 1
    if tool not in _RUNNERS:
        return None
    eco = _RUNNERS[tool]
    rest = list(args[skip:])
    pkg_flags = ("--from", "--package") if eco == "PyPI" else ("--package", "-p")
    value_flags = _VALUE_FLAGS_PY if eco == "PyPI" else _VALUE_FLAGS_JS
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            i += 1
            break
        if a in pkg_flags and i + 1 < len(rest):
            return eco, skip + i + 1, "flag"
        if any(a.startswith(f"{pf}=") for pf in pkg_flags):
            return eco, skip + i, "flag"
        if a in value_flags:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        # First positional argument is the package spec; later flags (e.g. `npx -y foo -p 3000`) belong to the server
        return eco, skip + i, "positional"
    if i < len(rest):
        return eco, skip + i, "positional"
    return None


def package_spec(command: str, args: tuple[str, ...]) -> tuple[str, str] | None:
    """(ecosystem, package spec) a package runner fetches, e.g. ("npm", "@scope/server@latest")."""
    found = locate(command, args)
    return (found[0], args[found[1]]) if found else None


def bare(spec: str) -> str:
    """The registry package name without version or PyPI `[extras]`:
    "@scope/pkg@latest" -> "@scope/pkg", "mcp[cli]>=1" -> "mcp"."""
    no_ver = spec.rsplit("@", 1)[0] if spec.rfind("@") > 0 else re.split(r"[=<>~!]", spec)[0]
    return re.sub(r"\[[^\]]*\]$", "", no_ver).strip()


def bare_with_extras(spec: str) -> str:
    """Package name keeping PyPI `[extras]` intact for pinning (`mcp[cli]>=1` -> `mcp[cli]`)."""
    return (spec.rsplit("@", 1)[0] if spec.rfind("@") > 0 else re.split(r"[=<>~!]", spec)[0]).strip()


def _safe_spec(spec: str) -> str:
    """Strip any embedded user:password or query string from URL package specs before storing in findings."""
    s = (spec or "").strip()
    if "://" not in s:
        return s
    prefix = ""
    raw = s
    if s.startswith("git+"):
        prefix, raw = "git+", s[4:]
    u = urlparse(raw)
    if not u.scheme:
        return s
    hp = _host_port(raw, u)
    if hp == WITHHELD:
        return f"{prefix}{u.scheme}://{WITHHELD}"
    path = u.path or ""
    frag = f"#{u.fragment}" if u.fragment and not _SECRET_NAME.search(u.fragment) else ""
    return f"{prefix}{u.scheme}://{hp}{path}{frag}"


def pinned(ecosystem: str, spec: str) -> bool:
    s = (spec or "").strip()
    if s.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:[\\/]", s):
        return True  # a local path, not a registry lookup
    if s.startswith(("git+", "http://", "https://")):
        # Floating git branches/tags and unpinned tarball URLs are NOT pinned; require a 40-char commit SHA
        return bool(_GIT_SHA_RE.search(s))
    if ecosystem == "PyPI":
        m = re.search(r"(?:==|@)([^\s,;]+)$", s)
        if not m:
            return False
        ver = m.group(1)
        return bool(re.match(r"^\d+\.\d+(?:\.\d+)*", ver)) and "*" not in ver and "x" not in ver.lower()
    # npm treats 2-part versions like `pkg@1.2` as a range (`>=1.2.0 <1.3.0`); require full 3-part semver.
    version = s.rsplit("@", 1)[1] if s.rfind("@") > 0 else ""  # "@scope/pkg" has no version
    return bool(re.match(r"^\d+\.\d+\.\d+", version)) and "*" not in version and "x" not in version.lower()


def _plaintext(pairs: tuple[tuple[str, str], ...]) -> list[str]:
    hits = []
    for key, value in pairs:
        v = value.strip()
        if not v or v.startswith(("${", "$", "%", "{{", "env:")) or FAKE.search(v):
            continue  # a reference to an environment variable, or a placeholder
        if any(rx.search(v) for _, _, rx in EXACT) or (_SECRET_NAME.search(key) and len(v) >= 12):
            hits.append(key)
    return hits


def _args_and_url_secrets(args: tuple[str, ...], url: str) -> list[str]:
    """Detect recognizable secrets embedded in command args (`-e KEY=secret`, `--token ...`), authenticated URLs
    (`git+https://user:pass@...`), or URL query strings."""
    found: list[str] = []
    for i, a in enumerate(args):
        if a.startswith(("${", "$", "%", "{{")):
            continue
        if "://" in a:
            raw_u = a[4:] if a.startswith("git+") else a
            u = urlparse(raw_u)
            if (u.username or u.password) and not (u.password or u.username or "").startswith(("${", "$")):
                found.append("url-credentials")
                continue
        if "=" in a:
            k, v = a.split("=", 1)
            k_clean = k.lstrip("-")
            if v and not v.startswith(("${", "$")) and not FAKE.search(v):
                if any(rx.search(v) for _, _, rx in EXACT) or (_SECRET_NAME.search(k_clean) and len(v) >= 12):
                    found.append(k_clean or "arg")
                    continue
        if any(rx.search(a) and not FAKE.search(a) for _, _, rx in EXACT):
            found.append(args[i - 1].lstrip("-") if i > 0 and args[i - 1].startswith("-") else "arg")
    if url:
        u = urlparse(url)
        # Plain http:// URLs already emit a dedicated /http finding with credentials withheld; flag https:// userinfo here
        if u.scheme == "https" and (u.username or u.password) and not (u.password or u.username or "").startswith(("${", "$")):
            found.append("url-credentials")
        if "?" in url:
            query = url.split("?", 1)[1].split("#", 1)[0]
            for pair in query.split("&"):
                if "=" not in pair:
                    continue
                k, v = pair.split("=", 1)
                if v and not FAKE.search(v) and (
                    any(rx.search(v) for _, _, rx in EXACT) or (_SECRET_NAME.search(k) and len(v) >= 12)
                ):
                    found.append(f"url:{k}")
    return list(dict.fromkeys(found))


_DOCKER_VALUE_FLAGS = frozenset({
    "-e", "--env", "--env-file", "-p", "--publish", "--name", "--network", "--net", "--user", "-u",
    "-w", "--workdir", "--entrypoint", "--platform", "--pull", "--label", "-l", "--add-host",
    "--cap-add", "--cap-drop", "--security-opt", "--memory", "-m", "--cpus", "--device", "--restart",
    "--hostname", "-h", "--ipc", "--pid", "--uts", "--log-driver", "--log-opt",
})


def _docker_mount_is_root(val: str) -> bool:
    if val.startswith("/:"):
        return True
    for part in val.split(","):
        if part.strip() in ("source=/", "src=/"):
            return True
    return False


def _docker_mcp_issues(command: str, args: tuple[str, ...]) -> list[str]:
    """Spot risky `docker run` / `podman run` MCP invocations (privileged, docker.sock, host `/` mount, `:latest`)."""
    tool = PurePath(command.replace("\\", "/")).name.lower().removesuffix(".exe")
    if tool not in _CONTAINER_CMDS or "run" not in args[:3]:
        return []
    issues: list[str] = []
    image = ""
    skip_next = False
    after_run = args[args.index("run") + 1 :]
    for i, a in enumerate(after_run):
        if skip_next:
            skip_next = False
            continue
        if a == "--privileged" or a.lower() in ("--privileged=true", "--privileged=1"):
            issues.append("runs container with `--privileged`")
        elif a in ("-v", "--volume", "--mount") and i + 1 < len(after_run):
            val = after_run[i + 1]
            skip_next = True
            if "docker.sock" in val:
                issues.append("mounts the host Docker socket (`docker.sock`)")
            elif _docker_mount_is_root(val):
                issues.append("mounts the host root filesystem (`/`)")
        elif a.startswith(("-v=", "--volume=", "--mount=")):
            val = a.split("=", 1)[1]
            if "docker.sock" in val:
                issues.append("mounts the host Docker socket (`docker.sock`)")
            elif _docker_mount_is_root(val):
                issues.append("mounts the host root filesystem (`/`)")
        elif a in _DOCKER_VALUE_FLAGS:
            skip_next = True
        elif not a.startswith("-") and not image:
            image = a
            break
    if image and "@sha256:" not in image:
        tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else "latest"
        if tag == "latest":
            issues.append(f"pulls floating container tag `{image}`")
    return issues


def _is_inline_shell_mcp(command: str, args: tuple[str, ...]) -> bool:
    tool = PurePath(command.replace("\\", "/")).name.lower()
    return tool in _SHELL_CMDS and any(a in ("-c", "-lc", "/c", "-Command") for a in args[:3])


def server_items(sv: Server) -> list[Item]:
    items, where = [], f"{sv.client} MCP server"
    base = dict(location=sv.config, kind="dev")
    pkg = package_spec(sv.command, sv.args)
    if pkg and not pinned(*pkg):
        eco, spec = pkg
        shown_spec = _safe_spec(spec)
        how = (f"{shown_spec}@<40-char-commit-sha>" if "://" in spec
               else f"{bare(spec)}@<version>" if eco == "npm" else f"{bare(spec)}==<version>")
        risk = 7.5 if sv.project_level else 5.5
        items.append(Item(Source.MCP, f"{sv.client}/{sv.name}/unpinned", f"{sv.name} ({where})",
                          f"{PurePath(sv.command).name} {shown_spec}", None, flag_risk=risk, **base,
                          fix_kind="pin" if sv.writable and not sv.project_level and "://" not in spec else "",
                          manual=(("Pin lets Bosun do it: it sets the newest version that has been out three days (backing up the file first). "
                                   if sv.writable and not sv.project_level and "://" not in spec else "")
                                  + f"Or by hand: in {sv.config}, change `{shown_spec}` to `{how}`. "
                                  "Then it changes only when you change it."),
                          summary=Summary(headline=("Project-level MCP server runs an unpinned package when opened in an AI tool"
                                                    if sv.project_level else
                                                    "Runs whatever version was published last, each time it starts"),
                                          upgrade_value="high" if risk >= 7.0 else "medium",
                                          migration_effort="none", generated_by="heuristic")))
    if _is_inline_shell_mcp(sv.command, sv.args):
        risk = 8.5 if sv.project_level else 6.5
        items.append(Item(Source.MCP, f"{sv.client}/{sv.name}/shell", f"{sv.name}: runs inline shell command ({where})",
                          PurePath(sv.command).name, None, flag_risk=risk, **base,
                          manual=f"Inspect `{sv.name}` in {sv.config}. Replace inline shell wrappers with a pinned direct binary/package.",
                          summary=Summary(headline="MCP server invokes an inline shell command on startup",
                                          upgrade_value="high" if risk >= 7.0 else "medium",
                                          migration_effort="none", generated_by="heuristic")))
    docker_issues = _docker_mcp_issues(sv.command, sv.args)
    if docker_issues:
        severe = any("privileged" in x or "docker.sock" in x or "root filesystem" in x for x in docker_issues)
        risk = 8.5 if severe else 5.5
        items.append(Item(Source.MCP, f"{sv.client}/{sv.name}/docker", f"{sv.name}: risky Docker MCP config ({where})",
                          ", ".join(docker_issues[:2]), None, flag_risk=risk, **base,
                          manual=f"Review `{sv.name}` in {sv.config}: pin images by digest (`@sha256:...`) and avoid `--privileged`, `docker.sock`, or `/` mounts.",
                          reasons=tuple(docker_issues),
                          summary=Summary(headline=f"Docker MCP server {docker_issues[0]}",
                                          upgrade_value="high" if risk >= 7.0 else "medium",
                                          migration_effort="none", generated_by="heuristic")))
    keys = list(dict.fromkeys(_plaintext(sv.env + sv.headers) + _args_and_url_secrets(sv.args, sv.url)))
    if keys:
        items.append(Item(Source.MCP, f"{sv.client}/{sv.name}/plaintext", f"{sv.name}: key in plain text ({where})",
                          ", ".join(keys), None, flag_risk=3.0, **base,
                          manual=(f"Move {', '.join(keys)} out of {sv.config}: set it as an environment variable (or in "
                                  "your OS keychain) and reference it from the config, then rotate the key if this file "
                                  "has ever been synced, backed up or shared."),
                          summary=Summary(headline="An API key is stored in the config file in plain text",
                                          upgrade_value="low", migration_effort="none", generated_by="heuristic")))
    u = urlparse(sv.url) if sv.url else None
    if u and u.scheme == "http" and (u.hostname or "") not in _LOCAL_HOSTS:
        items.append(Item(Source.MCP, f"{sv.client}/{sv.name}/http", f"{sv.name}: unencrypted connection ({where})",
                          _host_port(sv.url, u), None, flag_risk=5.5, **base,
                          manual=f"Use the server's https:// address in {sv.config}, or remove it if it has none.",
                          summary=Summary(headline="Talks to a remote server over plain http: anyone on the way can read it",
                                          upgrade_value="medium", migration_effort="none", generated_by="heuristic")))
    return items


WITHHELD = "(address withheld)"  # also what migrations._withhold_http_addresses writes over old snapshots
_CLEAN_HOST = re.compile(r"[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]")


def _host_port(raw: str, u) -> str:
    """Where a URL points, without the user:password a URL can carry in front (`netloc` keeps them). A password
    with an unencoded / ? or # in it ends the netloc early: in http://u:secret/x@h/ urlparse finds host u, and in
    http://tok:12345#@h/ host tok and port 12345. So when an "@" is left outside the netloc, or the host or
    port isn't clean, nothing of the address is kept."""
    host = u.hostname or ""
    if ":" in host:  # IPv6: hostname drops the brackets
        host = f"[{host}]"
    try:
        port = u.port
    except ValueError:  # not a number: what follows the colon may be a password
        return WITHHELD
    rest = raw.split("//", 1)[-1]
    rest = rest[len(u.netloc):] if rest.startswith(u.netloc) else rest  # what follows the address
    if "@" in rest or not _CLEAN_HOST.fullmatch(host):  # (an "@" in a path is withheld too: it can't be told apart)
        return WITHHELD
    return f"{host}:{port}" if port else host


def _strict_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except ValueError:
        return False


def scan_project_mcp(repos: list[Path]) -> list[Item]:
    """Statically scan project-level MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
    `.gemini/settings.json`, `.codex/config.toml`) inside discovered git repos without ever executing them."""
    items: list[Item] = []
    for repo in repos:
        for label, rel, fmt in _PROJECT_MCP_CONFIGS:
            path = repo / rel
            if not path.is_file() or path.is_symlink():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                servers = parse_config(f"{label} ({repo.name})", str(path), fmt, text)
            except (ValueError, OSError) as exc:
                log.info("could not read project MCP config %s: %s", path, exc)
                continue
            for sv in servers:
                items += server_items(replace(sv, writable=False, project_level=True))
    return items


def collect_mcp(s: Settings | None) -> list[Item]:
    items: list[Item] = []
    for client, path, fmt in config_files():
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            servers = parse_config(client, str(path), fmt, text)
        except (ValueError, OSError) as exc:  # tomllib.TOMLDecodeError and JSONDecodeError are ValueErrors
            log.info("could not read %s MCP config %s: %s", client, path, exc)
            continue
        writable = fmt in WRITABLE and _strict_json(text)
        for sv in servers:
            items += server_items(replace(sv, writable=writable))
    if s is not None:
        items += scan_project_mcp(find_repos(s.repo_roots, s.repo_depth))
    return items
