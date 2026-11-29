"""Post-click install completion polling with SecurityAgent/auth-prompt pause detection."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .. import config
from ..collectors.mac import App, app_is_newer
from . import guard

POLL_SLEEP_S = 1.0
SecurityAgentFn = Callable[[], bool]


def _plist_mtime_ns(bundle_path: Path) -> int:
    try:
        return (bundle_path / "Contents" / "Info.plist").stat().st_mtime_ns
    except OSError:
        return 0


def wait_for_install_completion(
    snap: guard.BeforeSnapshot,
    overall_deadline: float,
    *,
    read_app: Callable[[Path], App | None],
    pause: Callable[[float], None],
    clock: Callable[[], float],
    restart_wait_s: float | None = None,
    stable_s: float = config.BUNDLE_STABLE_S,
    check_auth: SecurityAgentFn | None = None,
) -> str:
    """Poll until a changed bundle stays stable, an auth prompt appears (`needs_password`), or deadline hits.

    `check_auth` is intentionally a system-wide fail-safe check so Bosun pauses whenever any macOS
    SecurityAgent/Touch ID prompt is active rather than timing out or rolling back underneath it.
    """
    now_t = clock()
    end = overall_deadline if restart_wait_s is None else min(overall_deadline, now_t + restart_wait_s)
    need_stable = stable_s if end > now_t else 0.0
    last_sig: tuple[str, str, str, int] | None = None
    stable_since: float | None = None
    while True:
        if check_auth is not None and check_auth():
            return "needs_password"
        exists = snap.bundle_path.exists() or snap.bundle_path.is_symlink()
        cur = read_app(snap.bundle_path) if exists else None
        if cur is None:
            last_sig, stable_since = None, None
            if clock() >= end:
                return "mid_swap"
        else:
            changed = (cur.bundle_id != snap.bundle_id) or app_is_newer(cur.version, snap.version, snap.build)
            if changed:
                sig = (cur.bundle_id, cur.version, cur.build, _plist_mtime_ns(snap.bundle_path))
                now_t = clock()
                if sig != last_sig:
                    last_sig, stable_since = sig, now_t
                if need_stable <= 0.0 or (stable_since is not None and now_t - stable_since >= need_stable) or now_t >= end:
                    return "changed"
            else:
                last_sig, stable_since = None, None
                if clock() >= end:
                    return "timeout_unchanged"
        pause(min(POLL_SLEEP_S, max(0.05, end - clock())))
