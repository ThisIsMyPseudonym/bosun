"""Client for Bosun Helper.app over a private 0700 Unix domain socket with per-launch HMAC auth.

Every target-app verb runs inside a user-confirmed session (`begin`, one or more steps, `end`).
The read-only `trusted` check runs standalone without a session or dialog and never acts on any app.
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import appguard, launcher, machine, proc
from . import bundle as helper_bundle, policy, protocol, session as helper_session
from .session import (
    DEFAULT_RETRIES,
    DEFAULT_SESSION_TIMEOUT_S,
    DEFAULT_TIMEOUT_S,
    DIALOG_TIMEOUT_S,
    MAX_HELPER_DEADLINE_S,
    MAX_SESSION_DEADLINE_S,
    WAITING_DIALOG_MESSAGE,
    ExpectedPid,
    HelperAuthError,
    HelperBusy,
    HelperDeclined,
    HelperError,
    HelperRateLimited,
    HelperSession,
    HelperTimeout,
    HelperUnavailable,
    HelperUntrusted,
    PeerCheck,
    RunFn,
    ScreenLockedError,
    ui_state,
    ui_states,
)

SOCKET_BASE_MAX = 60  # keeps `<base>/bh-<8hex>/s` comfortably within macOS's 104-byte sun_path limit

__all__ = [
    "DEFAULT_RETRIES",
    "DEFAULT_SESSION_TIMEOUT_S",
    "DEFAULT_TIMEOUT_S",
    "DIALOG_TIMEOUT_S",
    "MAX_HELPER_DEADLINE_S",
    "MAX_SESSION_DEADLINE_S",
    "SOCKET_BASE_MAX",
    "WAITING_DIALOG_MESSAGE",
    "ExpectedPid",
    "HelperAuthError",
    "HelperBusy",
    "HelperDeclined",
    "HelperError",
    "HelperRateLimited",
    "HelperSession",
    "HelperTimeout",
    "HelperUnavailable",
    "HelperUntrusted",
    "PeerCheck",
    "RunFn",
    "ScreenLockedError",
    "call",
    "helper_app_path",
    "open_session",
    "ui_state",
    "ui_states",
]


def helper_app_path() -> Path:
    """Installed path of `Bosun Helper.app` inside `Bosun.app`."""
    return launcher.MAC_APP / "Contents" / "Helpers" / "Bosun Helper.app"


def _private_dir(path: str) -> bool:
    """True when `path` is a real directory (not a symlink) owned by this user with no group/other access."""
    if not hasattr(os, "getuid"):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not (stat.S_IMODE(st.st_mode) & 0o077)


def _base_socket_dir() -> str:
    """A short 0700 directory owned by this user for Unix sockets (reuses providers/accounts pattern)."""
    for candidate in (
        os.environ.get("XDG_RUNTIME_DIR", ""),
        tempfile.gettempdir() if sys.platform == "darwin" else "",
    ):
        if candidate and len(candidate) <= SOCKET_BASE_MAX and _private_dir(candidate):
            return candidate
    own = f"/tmp/bosun-{os.getuid()}"
    try:
        os.mkdir(own, 0o700)
    except FileExistsError:
        pass
    if not _private_dir(own):
        raise HelperError(f"{own} is not a private 0700 folder of this user")
    return own


def _make_call_dir() -> tuple[Path, Path]:
    """Create a fresh per-call 0700 directory and return `(dir_path, sock_path)`."""
    base = Path(_base_socket_dir())
    for _ in range(8):
        call_dir = base / f"bh-{secrets.token_hex(4)}"
        try:
            os.mkdir(call_dir, 0o700)
        except FileExistsError:
            continue
        if not _private_dir(str(call_dir)):
            shutil.rmtree(call_dir, ignore_errors=True)
            raise HelperError("could not create a private 0700 socket directory")
        return call_dir, call_dir / "s"
    raise HelperError("could not allocate a unique socket directory")


def _validate_target(verb: str, bundle_id: str, bundle_path: Path | str | None, *, reason: str = "") -> tuple[str, str]:
    """Validate target bundle identifier and path for non-`trusted` verbs (matches Swift target policy)."""
    if verb == "trusted":
        return "", ""
    clean_id = bundle_id.strip()
    if not clean_id:
        raise HelperError(f"verb {verb!r} requires a target bundle_id")
    if policy.is_apple_bundle(clean_id):
        raise HelperError(f"refusing to target Apple platform app: {clean_id!r}")
    if policy.is_browser(clean_id) and not policy.browser_allowed_for_reason(clean_id, reason):
        raise HelperError(f"refusing to target browser: {clean_id!r}")
    resolved = appguard.bundle(str(bundle_path or ""))
    if resolved is None:
        raise HelperError(f"refusing to target non-Applications bundle path: {bundle_path!r}")
    return clean_id, str(resolved)


def _resolve_helper_app(data_dir: Path, helper_app: Path | None) -> Path:
    """Verify macOS platform, helper bundle installation, and matching build/signature markers."""
    if not machine.IS_MAC:
        raise HelperUnavailable(policy.MAC_ONLY_MSG)
    app = helper_app or helper_app_path()
    binary = app / "Contents" / "MacOS" / "bosun-helper"
    if not app.is_dir() or not binary.is_file() or binary.is_symlink():
        raise HelperUnavailable("Bosun Helper.app is not installed; run `uv run bosun install-launcher`")
    if helper_app is None and not launcher.helper_up_to_date(launcher.MAC_APP, data_dir=data_dir):
        raise HelperUnavailable("Bosun Helper.app does not match this Bosun version; run `uv run bosun install-launcher`")
    return app


def _exchange_trusted(
    srv: socket.socket,
    req: protocol.HelperRequest,
    launch_key: str,
    deadline: float,
    verify_peer: PeerCheck,
    expected_pid: ExpectedPid,
    stop: threading.Event,
    slot: dict[str, Any],
) -> None:
    """Accept one helper connection for standalone `trusted` check and verify its signed reply."""
    conn = helper_session.accept_single(srv, deadline, stop)
    if conn is None:
        return
    try:
        with conn:
            slot["peer_pid"] = helper_session.verify_peer_and_send_key(conn, launch_key, verify_peer, expected_pid)
            slot["reply"] = helper_session.exchange_frame(
                conn, launch_key, req, timeout=max(0.5, deadline - time.monotonic()),
            )
    except HelperError as exc:
        slot["error"] = exc


def _cleanup_trusted(
    srv: socket.socket,
    worker: threading.Thread | None,
    stop: threading.Event,
    slot: dict[str, Any],
    sock_path: Path,
    call_dir: Path,
) -> None:
    stop.set()
    try:
        srv.close()
    except OSError:
        pass
    if worker is not None and worker.is_alive():
        worker.join(timeout=1.0)
    if "reply" not in slot:
        helper_session.ensure_helper_gone(slot.get("peer_pid"))
    sock_path.unlink(missing_ok=True)
    shutil.rmtree(call_dir, ignore_errors=True)


def _finish_trusted_reply(data_dir: Path, slot: dict[str, Any], res: proc.Result) -> dict[str, Any]:
    if "error" in slot:
        raise slot["error"]
    if "reply" in slot:
        reply = dict(slot["reply"])
        if reply.get("ok") is False:
            helper_session.check_reply_error(data_dir, reply, 0, 1)
        if isinstance(reply.get("trusted"), bool):
            helper_bundle.record_trust_state(data_dir, bool(reply["trusted"]))
        return reply
    if res.returncode == 124:
        raise HelperTimeout("Bosun Helper timed out")
    detail = (res.stderr or res.stdout).strip()[:200] or f"exit {res.returncode}"
    raise HelperError(f"Bosun Helper did not answer ({detail})")


def _call_trusted(
    data_dir: Path, app: Path, params: Mapping[str, Any] | None, run: RunFn,
    timeout: float, verify_peer: PeerCheck, expected_pid: ExpectedPid,
) -> dict[str, Any]:
    """Run one standalone read-only `trusted` check with no session, no dialog, and no TCC prompt."""
    if params and params.get("prompt"):
        raise ValueError("trusted is read-only on Bosun Helper; prompt=True is not permitted")
    launch_key = protocol.new_launch_key()
    req = protocol.sign_request(launch_key, verb="trusted", params={"prompt": False})
    call_dir, sock_path = _make_call_dir()
    srv, stop, worker = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM), threading.Event(), None
    slot: dict[str, Any] = {}
    helper_deadline = max(0.1, min(timeout, MAX_HELPER_DEADLINE_S))
    try:
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(1)
        srv.settimeout(0.05)
        worker = threading.Thread(
            target=_exchange_trusted,
            args=(srv, req, launch_key, time.monotonic() + timeout, verify_peer, expected_pid, stop, slot),
            name="bosun-helper-ipc", daemon=True,
        )
        worker.start()
        argv = [
            "/usr/bin/open", "-W", "-n", "-g", "-a", str(app),
            "--args", "--sock", str(sock_path), "--deadline", f"{helper_deadline:.2f}",
        ]
        res = run(argv, timeout=timeout)
        stop.set()
        worker.join(timeout=2.0)
    finally:
        _cleanup_trusted(srv, worker, stop, slot, sock_path, call_dir)
    return _finish_trusted_reply(data_dir, slot, res)


def open_session(
    data_dir: Path,
    *,
    bundle_id: str,
    bundle_path: Path | str,
    reason: str = "in_app_update",
    helper_app: Path | None = None,
    run: RunFn | None = None,
    timeout: float = DEFAULT_SESSION_TIMEOUT_S,
    verify_peer: PeerCheck = protocol.check_peer_uid,
    expected_pid: ExpectedPid = None,
) -> HelperSession:
    """Create a user-confirmed `HelperSession` (`begin`, then any number of steps, then `end`)."""
    if reason not in protocol.ALLOWED_REASONS:
        raise ValueError(f"unsupported confirmation reason: {reason!r}")
    app = _resolve_helper_app(data_dir, helper_app)
    clean_id, clean_path = _validate_target("begin", bundle_id, bundle_path, reason=reason)
    call_dir, sock_path = _make_call_dir()
    return HelperSession(
        data_dir=data_dir,
        app=app,
        bundle_id=clean_id,
        bundle_path=clean_path,
        reason=reason,
        call_dir=call_dir,
        sock_path=sock_path,
        run=run or proc.run,
        timeout=timeout,
        verify_peer=verify_peer,
        expected_pid=expected_pid,
    )


def call(
    data_dir: Path,
    verb: str,
    *,
    bundle_id: str = "",
    bundle_path: Path | str | None = None,
    params: Mapping[str, Any] | None = None,
    reason: str = "in_app_update",
    helper_app: Path | None = None,
    run: RunFn | None = None,
    retries: int = DEFAULT_RETRIES,
    timeout: float = DEFAULT_TIMEOUT_S,
    verify_peer: PeerCheck = protocol.check_peer_uid,
    expected_pid: ExpectedPid = None,
) -> dict[str, Any]:
    """Run `trusted` standalone, or run a target-app verb inside a confirmed `begin`..`end` session."""
    run_fn = run or proc.run
    if not machine.IS_MAC:
        raise HelperUnavailable(policy.MAC_ONLY_MSG)
    if verb not in protocol.ALLOWED_VERBS:
        raise ValueError(f"unsupported helper verb: {verb!r}")
    if verb in ("begin", "end"):
        raise ValueError("use open_session() to manage begin/end session lifecycle")
    if verb == "trusted":
        app = _resolve_helper_app(data_dir, helper_app)
        return _call_trusted(data_dir, app, params, run_fn, timeout, verify_peer, expected_pid)
    with open_session(
        data_dir,
        bundle_id=bundle_id,
        bundle_path=bundle_path or "",
        reason=reason,
        helper_app=helper_app,
        run=run,
        timeout=max(timeout, DIALOG_TIMEOUT_S + 30.0),
        verify_peer=verify_peer,
        expected_pid=expected_pid,
    ) as sess:
        return sess.call(verb, params=params, retries=retries, timeout=timeout)
