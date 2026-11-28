"""Client for Bosun Helper.app over a private 0700 Unix domain socket with per-launch HMAC auth."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .. import appguard, launcher, machine, proc
from . import bundle as helper_bundle, policy, protocol

RunFn = Callable[..., proc.Result]
PeerCheck = Callable[[socket.socket], bool]
ExpectedPid = int | Callable[[], int | None] | None

SOCKET_BASE_MAX = 60  # keeps `<base>/bh-<8hex>/s` comfortably within macOS's 104-byte sun_path limit
DEFAULT_TIMEOUT_S = 20.0
MAX_HELPER_DEADLINE_S = 20.0
DEFAULT_RETRIES = 3


class HelperError(RuntimeError):
    """Base error for Bosun Helper communication or execution failures."""


class HelperUnavailable(HelperError):
    """Helper cannot run on this platform or is not installed."""


class HelperAuthError(HelperError):
    """Helper peer-credential or HMAC authentication failed."""


class HelperTimeout(HelperError):
    """Helper or Accessibility call timed out."""


class HelperUntrusted(HelperError):
    """macOS Accessibility permission has not been granted to Bosun Helper."""


class ScreenLockedError(HelperError):
    """Screen is locked or console session is inactive."""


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


def _validate_target(verb: str, bundle_id: str, bundle_path: Path | str | None) -> tuple[str, str]:
    """Validate target bundle identifier and path for non-`trusted` verbs (matches Swift target policy)."""
    if verb == "trusted":
        return "", ""
    clean_id = bundle_id.strip()
    if not clean_id:
        raise HelperError(f"verb {verb!r} requires a target bundle_id")
    if policy.is_apple_bundle(clean_id):
        raise HelperError(f"refusing to target Apple platform app: {clean_id!r}")
    if policy.is_browser(clean_id):
        raise HelperError(f"refusing to target browser: {clean_id!r}")
    resolved = appguard.bundle(str(bundle_path or ""))
    if resolved is None:
        raise HelperError(f"refusing to target non-Applications bundle path: {bundle_path!r}")
    return clean_id, str(resolved)


def _ensure_helper_gone(pid: int | None) -> None:
    """After a timeout or failed call, make sure a detached helper process actually exited."""
    if pid is None or pid <= 0 or pid == os.getpid() or os.name == "nt":
        return
    wait_until = time.monotonic() + 0.2
    while time.monotonic() < wait_until:
        if not proc.pid_alive(pid):
            return
        time.sleep(0.02)
    for sig, grace in ((signal.SIGTERM, 0.2), (signal.SIGKILL, 0.0)):
        if not proc.pid_alive(pid):
            return
        try:
            os.kill(pid, sig)
        except OSError:
            return
        if grace > 0:
            end = time.monotonic() + grace
            while time.monotonic() < end and proc.pid_alive(pid):
                time.sleep(0.02)


def _accept_single(srv: socket.socket, deadline: float, stop: threading.Event) -> socket.socket | None:
    """Accept at most one peer connection, immediately closing the listening socket so no second peer is served."""
    while time.monotonic() < deadline:
        try:
            conn, _ = srv.accept()
            try:
                srv.close()
            except OSError:
                pass
            return conn
        except TimeoutError:
            if stop.is_set():
                return None
        except OSError:
            return None
    return None


def _exchange(
    srv: socket.socket,
    req: protocol.HelperRequest,
    launch_key: str,
    deadline: float,
    verify_peer: PeerCheck,
    expected_pid: ExpectedPid,
    stop: threading.Event,
    slot: dict[str, Any],
) -> None:
    """Accept one helper connection, verify peer UID and optional PID, send key + signed request, verify reply."""
    conn = _accept_single(srv, deadline, stop)
    if conn is None:
        return
    try:
        with conn:
            if not verify_peer(conn):
                slot["error"] = HelperAuthError("helper socket peer UID mismatch")
                return
            want_pid = expected_pid() if callable(expected_pid) else expected_pid
            if want_pid is not None and not protocol.check_peer(conn, expected_pid=want_pid):
                slot["error"] = HelperAuthError("helper socket peer PID mismatch")
                return
            slot["peer_pid"] = protocol.peer_pid(conn)
            conn.settimeout(max(0.5, deadline - time.monotonic()))
            # LaunchServices `open` spawns the app via launchd and cannot inherit a pipe fd; deliver the
            # per-launch key as frame 1 only after verifying the 0700 directory and socket peer credentials.
            protocol.write_frame(conn, launch_key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
            protocol.write_frame(conn, req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
            raw = protocol.read_frame(conn, max_bytes=protocol.MAX_REPLY_BYTES)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict) or not protocol.verify_reply(launch_key, req.nonce, parsed):
            slot["error"] = HelperAuthError("helper reply MAC verification failed")
            return
        slot["reply"] = parsed["payload"]
    except (protocol.ProtocolError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        slot["error"] = HelperAuthError(f"invalid helper reply frame: {exc}")
    except TimeoutError:
        slot["error"] = HelperTimeout("timed out waiting for Bosun Helper reply")
    except OSError as exc:
        slot["error"] = HelperError(f"helper socket exchange failed: {exc}")


def _cleanup_call(
    srv: socket.socket,
    worker: threading.Thread | None,
    stop: threading.Event,
    slot: dict[str, Any],
    sock_path: Path,
    call_dir: Path,
) -> None:
    """Close socket, join IPC thread, terminate a lingering helper on failure, and delete the 0700 call dir."""
    stop.set()
    try:
        srv.close()
    except OSError:
        pass
    if worker is not None and worker.is_alive():
        worker.join(timeout=1.0)
    if "reply" not in slot:
        _ensure_helper_gone(slot.get("peer_pid"))
    sock_path.unlink(missing_ok=True)
    shutil.rmtree(call_dir, ignore_errors=True)


def _call_once(
    app: Path, verb: str, bundle_id: str, bundle_path: str,
    params: Mapping[str, Any] | None, run: RunFn, timeout: float,
    verify_peer: PeerCheck, expected_pid: ExpectedPid,
) -> dict[str, Any]:
    """Run one authenticated helper invocation over a fresh private Unix domain socket."""
    launch_key = protocol.new_launch_key()
    req = protocol.sign_request(
        launch_key, verb=verb, bundle_id=bundle_id, bundle_path=bundle_path, params=params,
    )
    call_dir, sock_path = _make_call_dir()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stop = threading.Event()
    slot: dict[str, Any] = {}
    worker: threading.Thread | None = None
    helper_deadline = max(0.1, min(timeout, MAX_HELPER_DEADLINE_S))
    try:
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(1)
        srv.settimeout(0.05)
        worker = threading.Thread(
            target=_exchange,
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
        _cleanup_call(srv, worker, stop, slot, sock_path, call_dir)
    if "error" in slot:
        raise slot["error"]
    if "reply" in slot:
        return dict(slot["reply"])
    if res.returncode == 124:
        raise HelperTimeout("Bosun Helper timed out")
    detail = (res.stderr or res.stdout).strip()[:200] or f"exit {res.returncode}"
    raise HelperError(f"Bosun Helper did not answer ({detail})")


def _check_reply_error(data_dir: Path, reply: Mapping[str, Any], attempt: int, attempts: int) -> bool:
    """Handle `ok: False` replies; return True to retry on AX timeout, else raise the mapped HelperError."""
    err = str(reply.get("error") or "")
    msg = str(reply.get("message") or "")
    if err in ("timeout", "ax_timeout"):
        if attempt + 1 < attempts:
            return True
        raise HelperTimeout(msg or "Accessibility call timed out")
    if err == "screen_locked":
        raise ScreenLockedError(msg or "Unlock your Mac and try again")
    if err == "untrusted":
        helper_bundle.record_trust_state(data_dir, False)
        raise HelperUntrusted(msg or "Accessibility permission is not granted")
    if err == "auth_failed":
        raise HelperAuthError(msg or "Helper authentication failed")
    if err == "target_refused":
        raise HelperError(msg or "Target refused by helper policy")
    return False


def call(
    data_dir: Path,
    verb: str,
    *,
    bundle_id: str = "",
    bundle_path: Path | str | None = None,
    params: Mapping[str, Any] | None = None,
    helper_app: Path | None = None,
    run: RunFn = proc.run,
    retries: int = DEFAULT_RETRIES,
    timeout: float = DEFAULT_TIMEOUT_S,
    verify_peer: PeerCheck = protocol.check_peer_uid,
    expected_pid: ExpectedPid = None,
) -> dict[str, Any]:
    """Invoke `Bosun Helper.app` for one verb, retrying AX timeouts up to `retries` times."""
    if not machine.IS_MAC:
        raise HelperUnavailable(policy.MAC_ONLY_MSG)
    if verb not in protocol.ALLOWED_VERBS:
        raise ValueError(f"unsupported helper verb: {verb!r}")
    clean_id, clean_path = _validate_target(verb, bundle_id, bundle_path)
    app = helper_app or helper_app_path()
    binary = app / "Contents" / "MacOS" / "bosun-helper"
    if not app.is_dir() or not binary.is_file() or binary.is_symlink():
        raise HelperUnavailable("Bosun Helper.app is not installed; run `uv run bosun install-launcher`")
    if helper_app is None and not launcher.helper_up_to_date(launcher.MAC_APP, data_dir=data_dir):
        raise HelperUnavailable("Bosun Helper.app does not match this Bosun version; run `uv run bosun install-launcher`")
    attempts = max(1, retries)
    for attempt in range(attempts):
        reply = _call_once(app, verb, clean_id, clean_path, params, run, timeout, verify_peer, expected_pid)
        if reply.get("ok") is False and _check_reply_error(data_dir, reply, attempt, attempts):
            continue
        if verb == "trusted" and isinstance(reply.get("trusted"), bool):
            helper_bundle.record_trust_state(data_dir, bool(reply["trusted"]))
        elif verb in ("state", "tree", "press", "key", "menu") and reply.get("ok") is True:
            helper_bundle.record_trust_state(data_dir, True)
        return reply
    raise HelperTimeout("Accessibility call timed out")
