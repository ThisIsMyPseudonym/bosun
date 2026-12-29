"""The Mac password window for updates that need admin rights (pkg installers, privileged helpers).

sudo runs the SUDO_ASKPASS helper when it needs a password; Homebrew passes ``-A`` whenever that
variable is set. The helper shows a standard macOS dialog and prints what you typed to sudo; Bosun
never sees, stores, or logs the password. It's only offered when the dashboard runs in your
logged-in session (a LaunchAgent), never from SSH or a background session where no one could answer.

On Linux the same role is played by pkexec: polkit's agent in the desktop session (GNOME, KDE, ...)
shows the password window and pkexec runs the one command as root. Offered under the same rule:
a graphical session, not SSH.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from pathlib import Path

from . import machine, proc

SCRIPT = """#!/bin/sh
# Bosun's SUDO_ASKPASS helper: asks for your Mac password in a standard dialog, hands it to sudo
# on stdout, and keeps nothing. Cancel (or no answer within 2 minutes) makes the update fail safely.
# Homebrew strips non-HOMEBREW_* variables from its child environment, so read HOMEBREW_BOSUN_ASKPASS_WHAT first.
WHAT="${HOMEBREW_BOSUN_ASKPASS_WHAT:-${BOSUN_ASKPASS_WHAT:-an update}}"
exec /usr/bin/osascript \\
  -e 'on run argv' \\
  -e 'set msg to "Bosun is installing " & (item 1 of argv) & ", which needs your Mac password."' \\
  -e 'set r to display dialog msg with title "Bosun" default answer "" with hidden answer with icon caution buttons {"Cancel", "OK"} default button "OK" giving up after 120' \\
  -e 'if gave up of r then error number -128' \\
  -e 'return text returned of r' \\
  -e 'end run' \\
  -- "$WHAT"
"""


def label(name: str, installed: str = "", available: str = "") -> str:
    """Plain, sanitized label shown in the macOS password dialog so you know what is asking for admin."""
    clean = lambda s: re.sub(r"[^A-Za-z0-9._+@ ()-]", "", (s or "")).strip()[:80]
    n, inst, avail = clean(name), clean(installed), clean(available)
    if not n:
        return "an update"
    if inst and avail:
        return f"{n} ({inst} -> {avail})"
    return f"{n} ({avail})" if avail else n


def _manager() -> str:
    """'Aqua' inside a logged-in GUI session; 'Background' over SSH or for daemons."""
    return proc.run(["launchctl", "managername"], timeout=10).stdout.strip()


def can_ask_password() -> bool:
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
        return False
    if machine.IS_LINUX:
        return bool(shutil.which("pkexec")) and bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))
    return machine.IS_MAC and _manager() == "Aqua"


def helper(data_dir: Path) -> str | None:
    """What upgrades that need the password run through, or None when nobody could answer it."""
    if not can_ask_password():
        return None
    return shutil.which("pkexec") if machine.IS_LINUX else str(write_script(data_dir))


def write_script(data_dir: Path) -> Path:
    """(Re)write the helper atomically via mkstemp, readable and runnable only by you."""
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / "askpass.sh"
    fd, tmp_name = tempfile.mkstemp(prefix=".askpass-", suffix=".tmp", dir=str(data_dir))
    tmp = Path(tmp_name)
    try:
        if not machine.IS_WINDOWS:
            os.fchmod(fd, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(SCRIPT)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return path
