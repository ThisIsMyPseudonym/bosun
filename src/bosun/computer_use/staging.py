"""Staging directory for in-app update before-copies so no-op runs never clobber an earlier Go back copy."""

from __future__ import annotations

import json
import logging
import os
import secrets
import shutil
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import appguard, proc

log = logging.getLogger(__name__)

STAGING_DIR = ".in-app-staging"
META_FILE = "meta.json"

RunFn = Callable[..., proc.Result]


@dataclass(frozen=True)
class StagedMeta:
    """Pre-update identity saved beside a staged before-copy (also used by startup crash recovery)."""

    bundle_path: Path
    bundle_id: str
    app_name: str
    version: str
    build: str
    team: str
    authority: str
    deep_passed: bool
    kept_copy: Path


def _write_meta(meta_path: Path, payload: dict[str, Any]) -> None:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd = os.open(meta_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def stage_before_copy(
    path: Path,
    kept_root: Path,
    *,
    bundle_id: str,
    app_name: str,
    version: str,
    build: str,
    team: str,
    authority: str,
    deep_passed: bool,
    run: RunFn | None = None,
) -> Path:
    """Clone `path` into `<kept_root>/.in-app-staging/<bundle_id>-<tok>/<Name>.app` without touching Go back."""
    run_fn = run or proc.run
    clean_id = appguard._name(bundle_id, "bundle id")
    base = kept_root / STAGING_DIR
    base.mkdir(parents=True, exist_ok=True)
    slot = base / f"{clean_id}-{secrets.token_hex(6)}"
    slot.mkdir(parents=True, exist_ok=True)
    dest = slot / path.name
    try:
        appguard._copy(path, dest, run_fn)
        (slot / appguard.ORIGIN).write_text(str(path), encoding="utf-8")
        _write_meta(
            slot / META_FILE,
            {
                "bundle_path": str(path),
                "bundle_id": clean_id,
                "app_name": app_name,
                "version": version,
                "build": build,
                "team": team,
                "authority": authority,
                "deep_passed": bool(deep_passed),
                "app_dir_name": path.name,
            },
        )
    except Exception:
        shutil.rmtree(slot, ignore_errors=True)
        raise
    return dest


def is_staged(copy: Path | None) -> bool:
    """True when `copy` lives inside the temporary `.in-app-staging` area rather than the Go back slot."""
    if copy is None:
        return False
    return copy.parent.parent.name == STAGING_DIR


def slot_name(copy: Path | None) -> str:
    """Return the staging slot folder name (`<bundle_id>-<tok>`) for a staged copy, or ''."""
    return copy.parent.name if copy is not None and is_staged(copy) else ""


def discard_copy(copy: Path | None) -> None:
    """Delete a temporary staged before-copy; never touches an existing Go back copy."""
    if copy is None or not is_staged(copy):
        return
    slot = copy.parent
    if not slot.is_symlink():
        shutil.rmtree(slot, ignore_errors=True)


def promote_copy(
    copy: Path | None,
    kept_root: Path,
    *,
    bundle_id: str,
    version: str,
    bundle_path: Path,
) -> Path | None:
    """Move a staged before-copy into the permanent Go back slot (`<kept_root>/<bundle_id>/<version>/<App>.app`)."""
    if copy is None or not copy.is_dir():
        return None
    if not is_staged(copy):
        return copy
    slot = copy.parent
    home = kept_root / appguard._name(bundle_id, "bundle id")
    dest = home / appguard._folder(version) / copy.name
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(copy), str(dest))
    try:
        (dest.parent / appguard.ORIGIN).write_text(str(bundle_path), encoding="utf-8")
    except OSError:
        log.warning("promoted %s, but could not record origin", copy.name)
    for other in home.iterdir():
        if other.is_dir() and other != dest.parent:
            shutil.rmtree(other, ignore_errors=True)
    shutil.rmtree(slot, ignore_errors=True)
    appguard.prune(kept_root)
    return dest


def _parse_slot(slot: Path, bundle_id: str) -> StagedMeta | None:
    meta_path = slot / META_FILE
    if slot.is_symlink() or not slot.is_dir() or meta_path.is_symlink() or not meta_path.is_file():
        return None
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or raw.get("bundle_id") != bundle_id:
        return None
    app_name_dir = str(raw.get("app_dir_name") or "")
    if not app_name_dir or "/" in app_name_dir or not app_name_dir.endswith(".app"):
        return None
    kept_copy = slot / app_name_dir
    if kept_copy.is_symlink() or not kept_copy.is_dir():
        return None
    return StagedMeta(
        bundle_path=Path(str(raw.get("bundle_path") or "")),
        bundle_id=bundle_id,
        app_name=str(raw.get("app_name") or ""),
        version=str(raw.get("version") or ""),
        build=str(raw.get("build") or ""),
        team=str(raw.get("team") or ""),
        authority=str(raw.get("authority") or ""),
        deep_passed=bool(raw.get("deep_passed", False)),
        kept_copy=kept_copy,
    )


def load_staged_slot(kept_root: Path, bundle_id: str, slot_token: str) -> StagedMeta | None:
    """Load the exact staged before-copy slot identified by `slot_token` (never falls back to another slot)."""
    token = (slot_token or "").strip()
    if (
        not token
        or "/" in token
        or "\\" in token
        or ".." in token
        or not appguard._ID.fullmatch(bundle_id or "")
        or not token.startswith(f"{bundle_id}-")
    ):
        return None
    base = kept_root / STAGING_DIR
    if base.is_symlink() or not base.is_dir():
        return None
    return _parse_slot(base / token, bundle_id)


def count_staged(kept_root: Path, bundle_id: str) -> int:
    """How many readable staged slots exist for `bundle_id`."""
    base = kept_root / STAGING_DIR
    if base.is_symlink() or not base.is_dir() or not appguard._ID.fullmatch(bundle_id or ""):
        return 0
    slots = (p for p in base.iterdir() if p.is_dir() and not p.is_symlink() and p.name.startswith(f"{bundle_id}-"))
    return sum(1 for slot in slots if _parse_slot(slot, bundle_id) is not None)


def find_staged(kept_root: Path, bundle_id: str) -> StagedMeta | None:
    """Return the newest staged before-copy metadata for `bundle_id`, if one exists (for crash recovery)."""
    base = kept_root / STAGING_DIR
    if base.is_symlink() or not base.is_dir() or not appguard._ID.fullmatch(bundle_id or ""):
        return None
    candidates = sorted(
        (p for p in base.iterdir() if p.is_dir() and not p.is_symlink() and p.name.startswith(f"{bundle_id}-")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for slot in candidates:
        meta = _parse_slot(slot, bundle_id)
        if meta is not None:
            return meta
    return None


def prune_expired_staging(
    kept_root: Path,
    *,
    max_age_s: float,
    now: float,
    protected_slots: Collection[str] = (),
    protected_bundles: Collection[str] = (),
) -> int:
    """Remove expired staging slots older than `max_age_s`, never touching slots protected by live/pending rows."""
    base = kept_root / STAGING_DIR
    if base.is_symlink() or not base.is_dir():
        return 0
    keep_slots = frozenset(s for s in protected_slots if s)
    keep_prefixes = tuple(f"{b}-" for b in protected_bundles if b)
    removed = 0
    for slot in list(base.iterdir()):
        if slot.is_symlink() or not slot.is_dir():
            continue
        if slot.name in keep_slots or (keep_prefixes and slot.name.startswith(keep_prefixes)):
            continue
        try:
            age = now - slot.stat().st_mtime
        except OSError:
            continue
        if age >= max_age_s:
            shutil.rmtree(slot, ignore_errors=True)
            removed += 1
    return removed
