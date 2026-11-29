"""Safety guards for unattended pending_verify reconciliation: auth check, stability, running state, budgets."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import appguard, goback, notify, proc
from ..collectors.mac import App
from ..store import Store

log = logging.getLogger(__name__)

RunFn = Callable[..., proc.Result]
ReadFn = Callable[[Path], App | None]
IsRunningPathFn = Callable[[Path], bool | None]
AuthActiveFn = Callable[[], bool]

AUTH_PROCESS_NAMES: frozenset[str] = frozenset({
    "SecurityAgent",
    "authorizationhost",
    "LocalAuthenticationUIAgent",
    "coreautha",
})


class RowBudgetExceeded(Exception):
    """Raised when a synchronous reconcile step exceeds its per-row time budget."""


def default_auth_active(run: RunFn) -> bool:
    """Local check for active macOS auth UI processes; fails closed (True) if `ps` fails."""
    ps = run([goback.PS, "-axo", "comm="], timeout=15)
    if not ps.ok:
        return True
    return any(Path(line.strip()).name in AUTH_PROCESS_NAMES for line in ps.stdout.splitlines() if line.strip())


def check_is_running(
    bundle_path: Path, *, run: RunFn, is_running_fn: IsRunningPathFn | None,
) -> bool | None:
    """Return True if running, False if stopped, or None if running state cannot be determined (fail closed)."""
    if is_running_fn is not None:
        try:
            res = is_running_fn(bundle_path)
        except Exception:
            return None
        return None if res is None else bool(res)
    ps = run([goback.PS, "-axo", "comm="], timeout=15)
    if not ps.ok:
        return None
    return appguard.running(bundle_path, ps.stdout)


def _mtime_ns(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


def bundle_observation(bundle_path: Path, read: ReadFn) -> list[Any]:
    """Snapshot `(exists, bundle_id, version, build, plist_mtime_ns, bundle_mtime_ns)` for stability checks."""
    exists = bundle_path.exists() or bundle_path.is_symlink()
    app = read(bundle_path) if exists else None
    return [
        bool(exists),
        app.bundle_id if app else "",
        app.version if app else "",
        app.build if app else "",
        _mtime_ns(bundle_path / "Contents" / "Info.plist"),
        _mtime_ns(bundle_path),
    ]


def is_bundle_stable(
    store: Store, row_id: int, obs: list[Any], *, ts: float, stable_s: float,
) -> bool:
    """True only after `obs` matches an earlier recorded observation at least `stable_s` seconds prior."""
    key = str(row_id)
    prev = store.cache_get("pending_verify_obs", key)
    if not isinstance(prev, dict) or prev.get("sig") != obs:
        store.cache_put("pending_verify_obs", key, {"sig": obs, "at": ts})
        return False
    first_at = float(prev.get("at", ts))
    return (ts - first_at) >= stable_s


def bounded_run(run: RunFn, *, deadline: float | None, clock: Callable[[], float]) -> RunFn:
    """Wrap `run` so every subprocess timeout stays within `deadline`; raises `RowBudgetExceeded` on expiry."""
    if deadline is None:
        return run

    def _call(*args: Any, **kwargs: Any) -> proc.Result:
        rem = deadline - clock()
        if rem <= 0:
            raise RowBudgetExceeded("reconcile per-row time budget exceeded")
        kw = dict(kwargs)
        req_timeout = kw.get("timeout")
        kw["timeout"] = min(float(req_timeout), max(0.05, rem)) if req_timeout is not None else max(0.05, rem)
        res = run(*args, **kw)
        if not res.ok and clock() >= deadline:
            raise RowBudgetExceeded("reconcile per-row time budget exceeded")
        return res

    return _call


def bounded_pause(
    pause: Callable[[float], None], *, deadline: float | None, clock: Callable[[], float],
) -> Callable[[float], None]:
    """Wrap `pause` so retries (e.g. 8s Gatekeeper wait) never exceed `deadline`."""
    if deadline is None:
        return pause

    def _sleep(seconds: float) -> None:
        now = clock()
        if now >= deadline or (seconds > 0 and now + seconds >= deadline):
            raise RowBudgetExceeded("reconcile per-row time budget exceeded before retry")
        pause(seconds)

    return _sleep


def notify_reconcile(store: Store, title: str, body: str, *, ts: float) -> None:
    """Queue a user-visible notification describing an unattended reconcile outcome."""
    try:
        notify.enqueue_automation(store, title, body, now=ts)
    except Exception:
        log.warning("could not enqueue reconcile notification for %s", title, exc_info=True)
