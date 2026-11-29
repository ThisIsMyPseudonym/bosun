"""SQLite persistence for in-app update runs and `not_offered` verdicts, plus the Automator `in_app_reader`."""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import appguard, machine, redact
from ..automations.in_app import InAppUpdateEvent
from ..collectors.mac import read_app
from ..store import Store
from . import policy

VERDICT_TTL_S = 24 * 3600.0
MAX_REASON_CHARS = 1000
MAX_STEP_CHARS = 120
MAX_VERSION_CHARS = 80
SPARKLE_UPDATER_NAME = "the app's own update feed"


_QUOTED_PATH_RE = re.compile(r"""(['"])(?:~|/[A-Za-z0-9._-]|[A-Za-z]:\\)[^'"\n]*(?:[/\\][^'"\n]+)+\1""")
_MAC_SPACE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9:._/-])(?:/Users/[^\s\"'<>(),;:]+/Library/Application Support(?:/[^\s\"'<>(),;:]+)*"
    r"|/Library/Application Support(?:/[^\s\"'<>(),;:]+)*)"
)
_POSIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9:._/-])(?:~/[^\s\"'<>(),;:]+|"
    r"/(?:Users|Applications|Library|System|Volumes|private|var|tmp|opt|etc|home|usr|bin|sbin|root)(?:/[^\s\"'<>(),;:]+)*|"
    r"/[A-Za-z0-9._-]+(?:/[^\s\"'<>(),;:]+)+)"
)
_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:\\[^\s\"'<>(),;:]+")


def _clean(text: Any, limit: int = 200) -> str:
    return redact.text(str(text or "")).strip()[:limit]


def sanitize_reason(text: Any, limit: int = MAX_REASON_CHARS) -> str:
    """Redact credentials and strip local filesystem paths from run reason text."""
    s = str(text or "")
    if not s:
        return ""
    home = str(Path.home())
    if home and len(home) > 1 and home in s:
        s = s.replace(home, "~")
    s = _QUOTED_PATH_RE.sub("[path]", s)
    s = _MAC_SPACE_PATH_RE.sub("[path]", s)
    s = _POSIX_PATH_RE.sub("[path]", s)
    s = _WIN_PATH_RE.sub("[path]", s)
    return redact.text(s).strip()[:limit]


def _run_dict(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    if "reason" in out:
        out["reason"] = sanitize_reason(out["reason"])
    return out


def create_run(
    store: Store, *, trace_id: str, item_key: str, bundle_id: str, app_name: str,
    tier: int = 1, plan: str = "", version_before: str = "", version_wanted: str = "",
    actor: str = "user", step: str = "", kept_slot: str = "", now: float | None = None,
) -> int:
    """Insert a new `running` row in `in_app_runs` and return its id."""
    ts = time.time() if now is None else now
    with store._tx(write=True) as db:
        cur = db.execute(
            "INSERT INTO in_app_runs (trace_id, item_key, bundle_id, app_name, tier, plan, version_before, "
            "version_wanted, version_after, status, step, reason, restored, actor, created, finished, kept_slot) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', 'running', ?, '', 0, ?, ?, NULL, ?)",
            (_clean(trace_id, 64), _clean(item_key, 240), _clean(bundle_id, 200), _clean(app_name, 120),
             int(tier), _clean(plan, 40), _clean(version_before, MAX_VERSION_CHARS),
             _clean(version_wanted, MAX_VERSION_CHARS), _clean(step, MAX_STEP_CHARS),
             _clean(actor, 120) or "user", ts, _clean(kept_slot, 240)),
        )
        return int(cur.lastrowid)


def update_run(
    store: Store, run_id: int, *, step: str | None = None, plan: str | None = None,
    reason: str | None = None, version_before: str | None = None, kept_slot: str | None = None,
) -> None:
    """Update progress metadata on an active `in_app_runs` row (redacting all text)."""
    sets: list[str] = []
    args: list[Any] = []
    for col, val, cap in (
        ("step", step, MAX_STEP_CHARS), ("plan", plan, 40),
        ("version_before", version_before, MAX_VERSION_CHARS), ("kept_slot", kept_slot, 240),
    ):
        if val is not None:
            sets.append(f"{col} = ?")
            args.append(_clean(val, cap))
    if reason is not None:
        sets.append("reason = ?")
        args.append(sanitize_reason(reason, MAX_REASON_CHARS))
    if not sets:
        return
    with store._tx(write=True) as db:
        db.execute(f"UPDATE in_app_runs SET {', '.join(sets)} WHERE id = ?", (*args, run_id))


def finish_run(
    store: Store, run_id: int, *, status: str, step: str | None = None,
    version_after: str = "", reason: str = "", restored: bool = False,
    now: float | None = None, expected_status: str | None = None,
) -> bool:
    """Record terminal status on an `in_app_runs` row (with optional compare-and-set on `expected_status`)."""
    ts = time.time() if now is None else now
    sets = ["status = ?", "version_after = ?", "reason = ?", "restored = ?", "finished = ?"]
    args: list[Any] = [
        _clean(status, 32), _clean(version_after, MAX_VERSION_CHARS),
        sanitize_reason(reason, MAX_REASON_CHARS), int(bool(restored)), ts,
    ]
    if step is not None:
        sets.append("step = ?")
        args.append(_clean(step, MAX_STEP_CHARS))
    where = "WHERE id = ? AND status = ?" if expected_status is not None else "WHERE id = ?"
    where_args = (run_id, expected_status) if expected_status is not None else (run_id,)
    with store._tx(write=True) as db:
        cur = db.execute(f"UPDATE in_app_runs SET {', '.join(sets)} {where}", (*args, *where_args))
        return int(cur.rowcount) > 0


def get_run(store: Store, run_id: int) -> dict[str, Any] | None:
    with store._tx() as db:
        row = db.execute("SELECT * FROM in_app_runs WHERE id = ?", (run_id,)).fetchone()
    return _run_dict(row)


def get_by_trace(store: Store, trace_id: str) -> dict[str, Any] | None:
    if not trace_id:
        return None
    with store._tx() as db:
        row = db.execute(
            "SELECT * FROM in_app_runs WHERE trace_id = ? ORDER BY id DESC LIMIT 1",
            (trace_id,),
        ).fetchone()
    return _run_dict(row)


def list_runs(
    store: Store,
    *,
    bundle_id: str | None = None,
    item_key: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    where: list[str] = []
    args: list[Any] = []
    if bundle_id:
        where.append("bundle_id = ?")
        args.append(bundle_id)
    if item_key:
        where.append("item_key = ?")
        args.append(item_key)
    sql = "SELECT * FROM in_app_runs"
    if where:
        sql += f" WHERE {' AND '.join(where)}"
    sql += " ORDER BY created DESC, id DESC LIMIT ?"
    with store._tx() as db:
        rows = db.execute(sql, (*args, max(1, min(limit, 500)))).fetchall()
    return [r for r in (_run_dict(row) for row in rows) if r is not None]


def latest_for_item(store: Store, item_key: str) -> dict[str, Any] | None:
    rows = list_runs(store, item_key=item_key, limit=1)
    return rows[0] if rows else None


def latest_by_item(store: Store, *, limit: int = 200) -> dict[str, dict[str, Any]]:
    """Map `item_key` -> latest `in_app_runs` row (newest first)."""
    out: dict[str, dict[str, Any]] = {}
    for row in list_runs(store, limit=limit):
        key = str(row.get("item_key") or "")
        if key and key not in out:
            out[key] = row
    return out


def active_run(store: Store, *, bundle_id: str | None = None) -> dict[str, Any] | None:
    sql = "SELECT * FROM in_app_runs WHERE status = 'running'"
    args: tuple[Any, ...] = (bundle_id,) if bundle_id else ()
    if bundle_id:
        sql += " AND bundle_id = ?"
    with store._tx() as db:
        row = db.execute(f"{sql} ORDER BY created DESC, id DESC LIMIT 1", args).fetchone()
    return _run_dict(row)


def pending_verifications(store: Store, *, bundle_id: str | None = None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM in_app_runs WHERE status = 'pending_verify'"
    args: tuple[Any, ...] = (bundle_id,) if bundle_id else ()
    if bundle_id:
        sql += " AND bundle_id = ?"
    with store._tx() as db:
        rows = db.execute(f"{sql} ORDER BY created ASC, id ASC", args).fetchall()
    return [r for r in (_run_dict(row) for row in rows) if r is not None]


def protected_kept_slots(store: Store) -> tuple[frozenset[str], frozenset[str]]:
    """Return `(slot_tokens, legacy_bundle_ids)` still referenced by `running` or `pending_verify` rows."""
    with store._tx() as db:
        rows = db.execute(
            "SELECT bundle_id, kept_slot FROM in_app_runs WHERE status IN ('running', 'pending_verify')"
        ).fetchall()
    slots = frozenset(str(r["kept_slot"]).strip() for r in rows if str(r["kept_slot"] or "").strip())
    legacy_bundles = frozenset(
        str(r["bundle_id"]).strip() for r in rows
        if not str(r["kept_slot"] or "").strip() and str(r["bundle_id"] or "").strip()
    )
    return slots, legacy_bundles


def recover_running(store: Store, *, now: float | None = None, kept_root: Path | None = None, **kw: Any) -> int:
    """At dashboard startup, reconcile leftover `running` rows (running after-check when `kept_root` is given)."""
    if store.read_only:
        return 0
    if kept_root is not None:
        from . import recovery
        return recovery.recover_interrupted_runs(store, kept_root=kept_root, now=now, **kw)
    ts = time.time() if now is None else now
    with store._tx(write=True) as db:
        cur = db.execute(
            "UPDATE in_app_runs SET status = 'interrupted', reason = 'Bosun restarted before this finished', "
            "finished = ? WHERE status = 'running'",
            (ts,),
        )
        return int(cur.rowcount)


def record_verdict(
    store: Store,
    bundle_id: str,
    installed: str,
    available: str,
    verdict: str,
    *,
    now: float | None = None,
) -> None:
    """Persist an observed updater verdict (e.g. `not_offered`) keyed on `(bundle_id, installed, available)`."""
    bid = _clean(bundle_id, 200)
    inst = _clean(installed, MAX_VERSION_CHARS)
    avail = _clean(available, MAX_VERSION_CHARS)
    if not bid or not inst or not avail:
        return
    ts = time.time() if now is None else now
    with store._tx(write=True) as db:
        db.execute(
            "INSERT OR REPLACE INTO in_app_verdicts (bundle_id, installed, available, verdict, checked_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (bid, inst, avail, _clean(verdict, 40), ts),
        )


def get_verdict(
    store: Store,
    bundle_id: str,
    installed: str,
    available: str,
    *,
    now: float | None = None,
    ttl_s: float = VERDICT_TTL_S,
) -> dict[str, Any] | None:
    """Return a fresh verdict row for `(bundle_id, installed, available)`, or None when missing or expired."""
    if not bundle_id or not installed or not available:
        return None
    ts = time.time() if now is None else now
    with store._tx() as db:
        row = db.execute(
            "SELECT * FROM in_app_verdicts WHERE bundle_id = ? AND installed = ? AND available = ?",
            (bundle_id, installed, available),
        ).fetchone()
    if row is None:
        return None
    if ts - float(row["checked_at"]) > ttl_s:
        return None
    return dict(row)


def is_not_offered(
    store: Store,
    bundle_id: str,
    installed: str,
    available: str,
    *,
    now: float | None = None,
    ttl_s: float = VERDICT_TTL_S,
) -> bool:
    """True when this exact `(bundle_id, installed, available)` was observed `not_offered` within 24 hours."""
    row = get_verdict(store, bundle_id, installed, available, now=now, ttl_s=ttl_s)
    return row is not None and row.get("verdict") == "not_offered"


def latest_not_offered(
    store: Store,
    bundle_id: str,
    installed: str,
    *,
    now: float | None = None,
    ttl_s: float = VERDICT_TTL_S,
) -> dict[str, Any] | None:
    """Return the latest fresh `not_offered` verdict for `(bundle_id, installed)` (used by `appupdaters.Asker`)."""
    if not bundle_id or not installed:
        return None
    ts = time.time() if now is None else now
    with store._tx() as db:
        row = db.execute(
            "SELECT * FROM in_app_verdicts WHERE bundle_id = ? AND installed = ? AND verdict = 'not_offered' "
            "ORDER BY checked_at DESC LIMIT 1",
            (bundle_id, installed),
        ).fetchone()
    if row is None or ts - float(row["checked_at"]) > ttl_s:
        return None
    return dict(row)


def resolve_item_bundle(item: Mapping[str, Any]) -> tuple[str, bool]:
    """Return `(bundle_id, is_sparkle)` for a snapshot item, inspecting its bundle on disk when available."""
    source = str(item.get("source") or "")
    loc = str(item.get("location") or "")
    bundle_id = str(item.get("package_id") or "") if source == "mac-app" else ""
    is_sparkle = str(item.get("updater_name") or "").lower() == SPARKLE_UPDATER_NAME
    bundle_path = appguard.bundle(loc) if loc else None
    if bundle_path is not None:
        app = read_app(bundle_path)
        if app is not None:
            if app.bundle_id:
                bundle_id = app.bundle_id
            if app.feed:
                is_sparkle = True
    return bundle_id.strip(), is_sparkle


def item_plan_family(item: Mapping[str, Any]) -> str:
    """Return the Tier 1 plan family for an item, or `''` if unsupported."""
    if not item.get("self_updates") or item.get("source") not in ("mac-app", "brew-cask"):
        return ""
    loc = str(item.get("location") or "")
    if not loc.endswith(".app"):
        return ""
    bundle_id, is_sparkle = resolve_item_bundle(item)
    if not bundle_id:
        return ""
    from .catalog import plan_for
    plan = plan_for(bundle_id, is_sparkle=is_sparkle, kind=str(item.get("kind") or ""))
    return plan.family if plan is not None else ""


def in_app_reader(store: Store, *, now: float) -> tuple[InAppUpdateEvent, ...]:
    """Real `InAppUpdateReader` for `Automator`: eligible self-updating Mac apps not currently `not_offered`."""
    if not machine.IS_MAC:
        return ()
    snap = store.latest_snapshot() or {}
    items = snap.get("items") or []
    events: list[InAppUpdateEvent] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        available = str(item.get("available") or "").strip()
        installed = str(item.get("installed") or "").strip()
        key = str(item.get("key") or "").strip()
        if not available or not key or item.get("updater") == "not_offered":
            continue
        if not item_plan_family(item):
            continue
        bundle_id, _ = resolve_item_bundle(item)
        if is_not_offered(store, bundle_id, installed, available, now=now):
            continue
        slug = policy.app_slug(bundle_id) or str(item.get("name") or bundle_id).strip().lower()
        events.append(
            InAppUpdateEvent(
                app=slug,
                item_key=key,
                version=available,
                installed=installed,
                name=str(item.get("name") or ""),
                bundle_id=bundle_id,
                detected_at=now,
            )
        )
    return tuple(events)
