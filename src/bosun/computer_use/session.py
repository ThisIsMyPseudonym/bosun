"""Confirmed multi-step Bosun Helper sessions, UI waiting state, and typed helper errors."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, NoReturn

from .. import proc, trace
from . import bundle as helper_bundle, policy, protocol

RunFn = Callable[..., proc.Result]
PeerCheck = Callable[[socket.socket], bool]
ExpectedPid = int | Callable[[], int | None] | None

WAITING_DIALOG_MESSAGE = "waiting for your OK in the Bosun Helper dialog"
DIALOG_TIMEOUT_S = 60.0
DEFAULT_TIMEOUT_S = 20.0
MAX_HELPER_DEADLINE_S = 20.0
MAX_SESSION_DEADLINE_S = 300.0
DEFAULT_SESSION_TIMEOUT_S = 300.0
DEFAULT_RETRIES = 3

_UI_LOCK = threading.Lock()
_UI_STATES: dict[str, dict[str, Any]] = {}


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


class HelperDeclined(HelperError):
    """User cancelled or timed out the native Bosun Helper confirmation dialog."""

    def __init__(self, message: str = "Cancelled by user", *, reason: str = "cancelled") -> None:
        super().__init__(message)
        self.reason = reason
        self.cancelled_by_user = True


class HelperRateLimited(HelperError):
    """Helper refused to open a confirmation dialog because one was just shown."""


class HelperBusy(HelperError):
    """Another Bosun Helper dialog or session is already running."""


def ui_states() -> dict[str, dict[str, Any]]:
    """All active computer-use dialog/session states keyed by session id."""
    with _UI_LOCK:
        return {sid: dict(val) for sid, val in _UI_STATES.items()}


def ui_state(session_id: str | None = None) -> dict[str, Any] | None:
    """Active computer-use state for `session_id` (or the current primary session for `/api/state`), else None."""
    with _UI_LOCK:
        if session_id is not None:
            entry = _UI_STATES.get(session_id)
            return dict(entry) if entry is not None else None
        if not _UI_STATES:
            return None
        for entry in reversed(tuple(_UI_STATES.values())):
            if entry.get("state") == "waiting_dialog":
                return dict(entry)
        return dict(next(reversed(_UI_STATES.values())))


def _set_ui_state(session_id: str, state: dict[str, Any] | None) -> None:
    with _UI_LOCK:
        if state is None:
            _UI_STATES.pop(session_id, None)
        else:
            _UI_STATES[session_id] = {**state, "session_id": session_id}


def ensure_helper_gone(pid: int | None) -> None:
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


def accept_single(srv: socket.socket, deadline: float, stop: threading.Event) -> socket.socket | None:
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


def verify_peer_and_send_key(
    conn: socket.socket,
    launch_key: str,
    verify_peer: PeerCheck,
    expected_pid: ExpectedPid,
) -> int | None:
    """Verify peer UID and optional PID before sending the per-launch key as frame 1."""
    if not verify_peer(conn):
        raise HelperAuthError("helper socket peer UID mismatch")
    want_pid = expected_pid() if callable(expected_pid) else expected_pid
    if want_pid is not None and not protocol.check_peer(conn, expected_pid=want_pid):
        raise HelperAuthError("helper socket peer PID mismatch")
    peer_pid = protocol.peer_pid(conn)
    protocol.write_frame(conn, launch_key.encode("utf-8"), max_bytes=protocol.MAX_KEY_FRAME_BYTES)
    return peer_pid


def exchange_frame(
    conn: socket.socket,
    launch_key: str,
    req: protocol.HelperRequest,
    *,
    timeout: float,
) -> dict[str, Any]:
    """Send one signed request frame and read + verify the signed reply payload."""
    try:
        conn.settimeout(max(0.5, timeout))
        protocol.write_frame(conn, req.to_bytes(), max_bytes=protocol.MAX_REQUEST_BYTES)
        raw = protocol.read_frame(conn, max_bytes=protocol.MAX_REPLY_BYTES)
        parsed = json.loads(raw.decode("utf-8"))
    except (protocol.ProtocolError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HelperAuthError(f"invalid helper reply frame: {exc}") from exc
    except TimeoutError as exc:
        raise HelperTimeout("timed out waiting for Bosun Helper reply") from exc
    except OSError as exc:
        raise HelperError(f"helper socket exchange failed: {exc}") from exc
    if not isinstance(parsed, dict) or not protocol.verify_reply(launch_key, req.nonce, parsed):
        raise HelperAuthError("helper reply MAC verification failed")
    return dict(parsed["payload"])


def check_reply_error(data_dir: Path, reply: Mapping[str, Any], attempt: int, attempts: int) -> bool:
    """Handle `ok: False` replies; return True to retry on AX timeout, else raise the mapped HelperError."""
    err = str(reply.get("error") or "")
    msg = str(reply.get("message") or "")
    if err in ("timeout", "ax_timeout"):
        if attempt + 1 < attempts:
            return True
        raise HelperTimeout(msg or "Accessibility call timed out")
    if err == "declined":
        reason = str(reply.get("reason") or "cancelled")
        raise HelperDeclined(msg or "Cancelled by user", reason=reason)
    if err == "rate_limited":
        raise HelperRateLimited(msg or "A confirmation dialog was just shown. Wait a few seconds and try again.")
    if err == "busy":
        raise HelperBusy(msg or "Another Bosun Helper dialog or session is already active.")
    if err == "screen_locked":
        raise ScreenLockedError(msg or "Unlock your Mac and try again")
    if err == "untrusted":
        helper_bundle.record_trust_state(data_dir, False)
        raise HelperUntrusted(msg or "Accessibility permission is not granted")
    if err == "auth_failed":
        raise HelperAuthError(msg or "Helper authentication failed")
    if err in (
        "target_refused", "target_mismatch", "session_required",
        "session_already_active", "invalid_reason", "prompt_refused", "verb_not_allowed",
    ):
        raise HelperError(msg or f"Helper refused request ({err})")
    return False


class HelperSession:
    """One user-confirmed Bosun Helper launch serving multiple steps against a single target app."""

    def __init__(
        self, *, data_dir: Path, app: Path, bundle_id: str, bundle_path: str, reason: str,
        call_dir: Path, sock_path: Path, run: RunFn, timeout: float,
        verify_peer: PeerCheck, expected_pid: ExpectedPid,
    ) -> None:
        self.session_id: str = secrets.token_hex(8)
        self.data_dir, self.app = data_dir, app
        self.bundle_id, self.bundle_path, self.reason = bundle_id, bundle_path, reason
        self._call_dir, self._sock_path, self._run = call_dir, sock_path, run
        self._timeout = max(0.1, min(timeout, MAX_SESSION_DEADLINE_S))
        self._verify_peer, self._expected_pid = verify_peer, expected_pid
        self._launch_key = protocol.new_launch_key()
        self._srv: socket.socket | None = None
        self._conn: socket.socket | None = None
        self._stop, self._launch_done = threading.Event(), threading.Event()
        self._launch_res: dict[str, Any] = {}
        self._launcher: threading.Thread | None = None
        self._peer_pid: int | None = None
        self._confirmed = self._closed = self._owns_ui = False
        self.app_name: str = ""
        self.pids: tuple[int, ...] = ()

    def __enter__(self) -> HelperSession:
        try:
            self._start_and_confirm()
        except BaseException:
            self.close(graceful=False)
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close(graceful=exc_type is None)

    def _spawn_helper(self) -> None:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self._sock_path))
        os.chmod(self._sock_path, 0o600)
        srv.listen(1)
        srv.settimeout(0.05)
        self._srv = srv
        argv = [
            "/usr/bin/open", "-W", "-n", "-g", "-a", str(self.app),
            "--args", "--sock", str(self._sock_path), "--deadline", f"{self._timeout:.2f}",
        ]

        def _run_launcher() -> None:
            try:
                self._launch_res["res"] = self._run(argv, timeout=self._timeout + DIALOG_TIMEOUT_S + 15.0)
            except BaseException as exc:
                self._launch_res["exc"] = exc
            finally:
                self._launch_done.set()
                self._stop.set()

        self._launcher = threading.Thread(target=_run_launcher, name="bosun-helper-launch", daemon=True)
        self._launcher.start()

    def _accept_and_handshake(self) -> None:
        assert self._srv is not None
        connect_wait = min(self._timeout, DEFAULT_TIMEOUT_S)
        conn = accept_single(self._srv, time.monotonic() + connect_wait, self._stop)
        if conn is None:
            self._raise_no_connection()
        self._conn = conn
        self._peer_pid = verify_peer_and_send_key(conn, self._launch_key, self._verify_peer, self._expected_pid)

    def _raise_no_connection(self) -> NoReturn:
        if "exc" in self._launch_res:
            raise HelperError(f"Bosun Helper launch failed: {self._launch_res['exc']}")
        res: proc.Result | None = self._launch_res.get("res")
        if res is not None and res.returncode == 124:
            raise HelperTimeout("Bosun Helper timed out")
        detail = ((res.stderr or res.stdout).strip()[:200] or f"exit {res.returncode}") if res else "timed out"
        raise HelperError(f"Bosun Helper did not answer ({detail})")

    def _handle_begin_reply(self, sp: trace.Span, reply: Mapping[str, Any]) -> None:
        if reply.get("ok") is False:
            if reply.get("error") == "declined":
                sp.status = "cancelled"
                sp.set(outcome="declined", reason=str(reply.get("reason") or "cancelled"))
                if (run_ctx := trace.current_run()) is not None:
                    run_ctx.cancel("Cancelled by user in Bosun Helper dialog")
            else:
                sp.fail(str(reply.get("message") or reply.get("error") or "begin failed"))
            check_reply_error(self.data_dir, reply, 0, 1)
            raise HelperError(str(reply.get("message") or "Bosun Helper begin failed"))
        self.app_name = str(reply.get("app_name") or "")
        raw_pids = reply.get("pids")
        self.pids = tuple(int(p) for p in raw_pids) if isinstance(raw_pids, list) else ()
        self._confirmed = True
        sp.set(outcome="allowed", app_name=self.app_name)

    def _start_and_confirm(self) -> None:
        self._spawn_helper()
        self._accept_and_handshake()
        assert self._conn is not None
        started = time.time()
        self._owns_ui = True
        _set_ui_state(self.session_id, {
            "state": "waiting_dialog", "message": WAITING_DIALOG_MESSAGE,
            "bundle_id": self.bundle_id, "app_name": "", "reason": self.reason, "started": started,
        })
        if (cur := trace.current_run()) is not None:
            cur.note(WAITING_DIALOG_MESSAGE)
        trace.event("helper_waiting_dialog", bundle_id=self.bundle_id, message=WAITING_DIALOG_MESSAGE)
        req = protocol.sign_request(
            self._launch_key, verb="begin", bundle_id=self.bundle_id,
            bundle_path=self.bundle_path, params={"reason": self.reason},
        )
        wait_s = max(DIALOG_TIMEOUT_S + 10.0, min(self._timeout, MAX_SESSION_DEADLINE_S))
        with trace.span(
            "helper", "confirm_dialog", bundle_id=self.bundle_id, reason=self.reason,
            state="waiting_dialog", message=WAITING_DIALOG_MESSAGE,
        ) as sp:
            reply = exchange_frame(self._conn, self._launch_key, req, timeout=wait_s)
            self._handle_begin_reply(sp, reply)
        verb_label = "reading" if self.reason == "record_tree" else "updating"
        _set_ui_state(self.session_id, {
            "state": "running", "message": f"{verb_label} {self.app_name}" if self.app_name else "running",
            "bundle_id": self.bundle_id, "app_name": self.app_name, "reason": self.reason, "started": started,
        })

    def call(
        self, verb: str, *, params: Mapping[str, Any] | None = None,
        retries: int = DEFAULT_RETRIES, timeout: float = DEFAULT_TIMEOUT_S,
    ) -> dict[str, Any]:
        """Run one target-scoped verb inside this confirmed session, retrying AX timeouts without re-prompting."""
        if verb not in protocol.SESSION_VERBS:
            raise ValueError(f"unsupported session verb: {verb!r}")
        if (denial := policy.check_browser_verb(self.bundle_id, verb, params)):
            raise HelperError(denial)
        if self._closed or not self._confirmed or self._conn is None:
            raise HelperError("Bosun Helper session is not open")
        attempts = max(1, retries)
        for attempt in range(attempts):
            req = protocol.sign_request(
                self._launch_key, verb=verb, bundle_id=self.bundle_id,
                bundle_path=self.bundle_path, params=params,
            )
            reply = exchange_frame(self._conn, self._launch_key, req, timeout=timeout)
            if reply.get("ok") is False and check_reply_error(self.data_dir, reply, attempt, attempts):
                continue
            if verb in ("state", "tree", "press", "key", "menu") and reply.get("ok") is True:
                helper_bundle.record_trust_state(self.data_dir, True)
            return reply
        raise HelperTimeout("Accessibility call timed out")

    def close(self, *, graceful: bool = True) -> None:
        """End the session cleanly (sending signed `end` when open), clean up helper and socket dir."""
        if self._closed:
            return
        self._closed = True
        ended_cleanly = False
        if graceful and self._confirmed and self._conn is not None:
            try:
                end_req = protocol.sign_request(
                    self._launch_key, verb="end", bundle_id=self.bundle_id, bundle_path=self.bundle_path,
                )
                exchange_frame(self._conn, self._launch_key, end_req, timeout=2.0)
                ended_cleanly = True
            except HelperError:
                pass
        self._stop.set()
        for sock in (self._conn, self._srv):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._conn = self._srv = None
        if self._launcher is not None and self._launcher.is_alive():
            self._launcher.join(timeout=2.0)
        if not ended_cleanly:
            ensure_helper_gone(self._peer_pid)
        if self._owns_ui:
            _set_ui_state(self.session_id, None)
            self._owns_ui = False
        self._sock_path.unlink(missing_ok=True)
        shutil.rmtree(self._call_dir, ignore_errors=True)
