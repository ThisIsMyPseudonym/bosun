"""Paths and settings. Everything overridable via MC_* environment variables."""

from __future__ import annotations

import math
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from . import machine

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BUNDLED_OSV_SCANNER = PROJECT_ROOT / "bin" / ("osv-scanner.exe" if machine.IS_WINDOWS else "osv-scanner")
BUNDLE_STABLE_S = 3.0  # how long a changed/staged bundle must remain stable before relaunch or verification
CHROMIUM_NO_UPDATE_WAIT_S = 90.0  # bounded wait before reporting Chromium has no_update_staged
PENDING_VERIFY_TTL_S = 24 * 3600.0  # max retention for a kept copy awaiting post-password verification
PENDING_VERIFY_GRACE_S = 600.0  # grace period after finished before unattended reconcile can verify/roll back
PENDING_VERIFY_GIVE_UP_S = 2 * PENDING_VERIFY_TTL_S  # close a row Bosun could never check, so it can't block updates
PENDING_VERIFY_MAX_PER_REFRESH = 1  # max pending_verify rows verified per refresh/recheck
PENDING_VERIFY_ROW_BUDGET_S = 90.0  # per-row verify budget; a deep codesign of a large app needs well over 15s


def _env_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    return Path(value).expanduser() if value else default


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    repo_roots: tuple[Path, ...]
    repo_depth: int
    osv_scanner: Path
    wsl_distro: str
    pip_launcher: tuple[str, ...]
    model: str  # explanations, fixes, and summaries that decide something (see Summarizer.model_for)
    host: str
    port: int
    nvd_api_key: str | None
    osv_auto_update: bool = True  # keep bin/osv-scanner installed and current (never a Homebrew or PATH copy)
    self_update: bool = True  # fast-forward this git checkout daily; the dashboard restarts onto it
    update_channel: str = "releases"  # signed release tags; "main" follows the branch (for the maintainer)
    # how long a release waits after this machine first sees it, before self-update installs it. Set by the
    # owner (environment, service files) only: no action or tool changes it, so an agent can't shorten it
    self_update_delay_hours: float = 24.0
    summary_model: str = "haiku"  # routine release-note summaries: structured extraction, a small model does it
    assistant_model: str = ""  # the Ask Bosun assistant; empty means the same as `model`
    demo: bool = False  # `bosun demo`: made-up data, and every action that changes or opens anything is refused

    @property
    def db_path(self) -> Path:
        return self.data_dir / "bosun.db"

    @property
    def claude_sandbox(self) -> Path:
        """Empty cwd for `claude -p` so no project CLAUDE.md/settings are picked up."""
        return self.data_dir / "claude-sandbox"


def _osv_scanner_default() -> Path:
    found = shutil.which("osv-scanner")
    return BUNDLED_OSV_SCANNER if BUNDLED_OSV_SCANNER.exists() or not found else Path(found)


def _delay_hours(raw: str | None) -> float:
    """BOSUN_SELF_UPDATE_DELAY_HOURS: hours, 0 or more, and at most a year. Anything else is the default: a typo
    must not turn the wait off."""
    try:
        hours = float(raw) if raw is not None and raw.strip() else 24.0
    except ValueError:
        return 24.0
    return min(hours, 8760.0) if math.isfinite(hours) and hours >= 0 else 24.0


def load_settings() -> Settings:
    home = Path.home()
    roots = os.environ.get("BOSUN_REPO_ROOTS")
    return Settings(
        data_dir=_env_path("BOSUN_DATA_DIR", machine.default_data_dir()),
        repo_roots=tuple(Path(p) for p in roots.split(os.pathsep)) if roots else (home,),
        repo_depth=int(os.environ.get("BOSUN_REPO_DEPTH", "3")),
        osv_scanner=_env_path("BOSUN_OSV_SCANNER", _osv_scanner_default()),
        wsl_distro=os.environ.get("BOSUN_WSL_DISTRO", "Ubuntu"),
        pip_launcher=tuple(os.environ["BOSUN_PIP_LAUNCHER"].split()) if os.environ.get("BOSUN_PIP_LAUNCHER")
        else tuple(machine.default_pip_launcher().split()) if machine.IS_WINDOWS else (machine.default_pip_launcher(),),
        model=os.environ.get("BOSUN_MODEL", "sonnet"),  # Claude Code model alias or full id
        host="127.0.0.1",  # never bind publicly: the API can run upgrades
        port=int(os.environ.get("BOSUN_PORT", "8787")),
        nvd_api_key=os.environ.get("NVD_API_KEY") or None,
        osv_auto_update=os.environ.get("BOSUN_OSV_AUTO_UPDATE", "1") != "0",
        self_update=os.environ.get("BOSUN_SELF_UPDATE", "1") != "0",
        update_channel=os.environ.get("BOSUN_UPDATE_CHANNEL", "releases").strip().lower() or "releases",
        self_update_delay_hours=_delay_hours(os.environ.get("BOSUN_SELF_UPDATE_DELAY_HOURS")),
        summary_model=os.environ.get("BOSUN_MODEL_SUMMARIZE", "haiku"),
        assistant_model=os.environ.get("BOSUN_MODEL_ASSISTANT", ""),
    )
