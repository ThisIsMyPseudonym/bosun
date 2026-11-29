"""Bundle path, signer, bundle-identifier, and Gatekeeper verification helpers for in-app updates."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from .. import appguard, proc
from ..collectors.mac import App, read_app

if TYPE_CHECKING:
    from .guard import BeforeSnapshot

GATEKEEPER_RETRY_S = 8
NO_SIGNER_MSG = "Bosun can't check who signed this app's updates, so it won't click its updater. Update it yourself."

RunFn = Callable[..., proc.Result]
ReadFn = Callable[[Path], App | None]


def validate_before_bundle(bundle_path: Path | str, app_name: str, home: Path | None) -> tuple[Path | None, str]:
    """Validate that `bundle_path` is a real user-owned `.app` bundle inside Applications."""
    raw = Path(str(bundle_path or ""))
    if raw.is_absolute() and raw.suffix == ".app" and raw.parent in appguard.roots(home):
        appguard.recover(raw)
    path = appguard.bundle(str(bundle_path or ""), home=home)
    if path is None:
        return None, "Not run: target app is not a real bundle inside Applications."
    try:
        if hasattr(os, "getuid") and os.stat(path).st_uid != os.getuid():
            return None, f"Not run: {app_name or path.stem} belongs to another user and cannot be replaced without admin rights."
    except OSError as exc:
        return None, f"Not run: could not inspect {app_name or path.stem} ({exc.__class__.__name__})."
    return path, ""


def resolve_before_signer(path: Path, name: str, run: RunFn) -> tuple[appguard.Signer | None, str]:
    """Return `(verified_signer, error)`. Refuses unsigned, ad-hoc, or unverifiable bundles (fail-closed)."""
    who, known = appguard.described(path, run)
    if not known:
        return None, (
            f"Not run: Bosun could not read who signed {name}, so it could not check the update against it. "
            "Nothing was changed."
        )
    if who is None or not who.team or not appguard.signed_by(path, who.team, run):
        return None, NO_SIGNER_MSG
    return who, ""


def verify_signature_and_gatekeeper(snap: BeforeSnapshot, run: RunFn, pause: Callable[[float], None]) -> str:
    """Verify `snap.bundle_path` is signed by `snap.team` and passes Gatekeeper (if it passed before)."""
    if not snap.team:
        return f"Stopped: Bosun has no reference developer signature for {snap.app_name}."
    if not appguard.signed_by(snap.bundle_path, snap.team, run, deep=snap.deep_passed):
        claims = appguard.signer(snap.bundle_path, run)
        return (
            f"Stopped: the new {snap.app_name} is signed by {claims.team if claims else 'nobody'}, "
            f"not by {snap.team} as your copy was, or its signature does not verify."
        )
    if snap.deep_passed:
        bad = appguard.assess(snap.bundle_path, run)
        if bad:
            pause(GATEKEEPER_RETRY_S)
            bad = appguard.assess(snap.bundle_path, run)
        if bad:
            return f"Stopped: the new {snap.app_name} did not check out: {bad}."
    return ""


def inspect_and_verify(
    snap: BeforeSnapshot, *, run: RunFn, read: ReadFn, pause: Callable[[float], None],
) -> tuple[App | None, str]:
    """Check bundle presence, Info.plist, bundle ID continuity, Team ID signature, and Gatekeeper."""
    if not (snap.bundle_path.exists() or snap.bundle_path.is_symlink()):
        return None, f"Update failed and left no {snap.app_name} in Applications."
    now_app = read(snap.bundle_path)
    if now_app is None:
        return None, f"Stopped: the updated {snap.app_name} bundle could not be read."
    if now_app.bundle_id != snap.bundle_id:
        return now_app, (
            f"Stopped: the updated {snap.app_name} changed bundle identifier from {snap.bundle_id} "
            f"to {now_app.bundle_id or 'none'}."
        )
    sig_err = verify_signature_and_gatekeeper(snap, run, pause)
    return now_app, sig_err


def verify_bundle(
    snap: BeforeSnapshot,
    *,
    run: RunFn | None = None,
    read: ReadFn = read_app,
    pause: Callable[[float], None] = time.sleep,
) -> str:
    """Verify the on-disk bundle against `snap`'s bundle ID, Team ID, and Gatekeeper status; '' on success."""
    _, err = inspect_and_verify(snap, run=run or proc.run, read=read, pause=pause)
    return err
