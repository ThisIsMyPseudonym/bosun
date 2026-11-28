"""Build and verify `Bosun Helper.app` without mutating the bundle after code signing.

Build metadata markers live outside the bundle in a private `0700` state directory so
`codesign --verify --strict --deep` remains intact on the built bundle.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import stat
from collections.abc import Callable
from pathlib import Path

from .. import machine, proc

HELPER_SOURCE_DIR = Path(__file__).resolve().parents[1] / "mac" / "helper"
HELPER_INFO = {
    "CFBundleName": "Bosun Helper",
    "CFBundleDisplayName": "Bosun Helper",
    "CFBundleIdentifier": "com.bosun.helper",
    "CFBundleExecutable": "bosun-helper",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": "1.0",
    "LSUIElement": True,
    "LSMinimumSystemVersion": "13.0",
}

STATE_DIR: Path | None = None  # test override via conftest when data_dir is omitted


def helper_app(mac_app: Path) -> Path:
    return mac_app / "Contents" / "Helpers" / "Bosun Helper.app"


def helper_sources() -> tuple[Path, ...]:
    """All Swift source files compiled into `Bosun Helper.app`, in deterministic sorted order."""
    return tuple(sorted(HELPER_SOURCE_DIR.glob("*.swift")))


def helper_source_hash(sources: tuple[Path, ...] | None = None) -> str:
    h = hashlib.sha256()
    for src in (helper_sources() if sources is None else sources):
        h.update(src.name.encode("utf-8"))
        h.update(b"\0")
        h.update(src.read_bytes())
        h.update(b"\0")
    h.update(plistlib.dumps(HELPER_INFO, sort_keys=True))
    return h.hexdigest()


def helper_state_dir(data_dir: Path | None = None) -> Path:
    """External `0700` directory holding helper build/verification markers outside the signed bundle."""
    if data_dir is not None:
        return data_dir / "helper"
    if STATE_DIR is not None:
        return STATE_DIR
    raw = os.environ.get("BOSUN_DATA_DIR")
    base = Path(raw).expanduser() if raw else machine.default_data_dir()
    return base / "helper"


def _ensure_private_state_dir(state_dir: Path) -> Path:
    if state_dir.is_symlink():
        raise OSError(f"refusing symlinked helper state dir: {state_dir}")
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not machine.IS_WINDOWS:
        os.chmod(state_dir, 0o700)
        st = os.lstat(state_dir)
        if not stat.S_ISDIR(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o077):
            raise OSError(f"helper state dir is not 0700: {state_dir}")
    return state_dir


def _write_marker(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)


def helper_up_to_date(
    mac_app: Path,
    *,
    data_dir: Path | None = None,
    source_hash_fn: Callable[[], str] = helper_source_hash,
) -> bool:
    """True when `Bosun Helper.app` matches the repo source hash and recorded external binary hash."""
    bundle = helper_app(mac_app)
    binary = bundle / "Contents" / "MacOS" / "bosun-helper"
    plist = bundle / "Contents" / "Info.plist"
    if bundle.is_symlink() or binary.is_symlink() or plist.is_symlink():
        return False
    if not binary.is_file() or not plist.is_file():
        return False
    state_dir = helper_state_dir(data_dir)
    if state_dir.is_symlink() or not state_dir.is_dir():
        return False
    try:
        if (state_dir / "helper.sha256").read_text(encoding="utf-8").strip() != source_hash_fn():
            return False
        bin_marker = state_dir / "binary.sha256"
        return (
            not bin_marker.is_file()
            or bin_marker.read_text(encoding="utf-8").strip() == hashlib.sha256(binary.read_bytes()).hexdigest()
        )
    except OSError:
        return False


def _clean_legacy_bundle_markers(bundle: Path) -> None:
    """Remove any old `.sha256` files from `Contents/Resources` before signing so the bundle seal is clean."""
    res = bundle / "Contents" / "Resources"
    for name in ("helper.sha256", "binary.sha256"):
        (res / name).unlink(missing_ok=True)


def ensure_helper(
    mac_app: Path,
    *,
    compiler_fn: Callable[[], str | None],
    data_dir: Path | None = None,
    source_hash_fn: Callable[[], str] = helper_source_hash,
    sources_fn: Callable[[], tuple[Path, ...]] = helper_sources,
) -> str:
    """Build and ad-hoc sign `Bosun Helper.app`, recording markers outside the bundle in a 0700 state dir."""
    if not machine.IS_MAC or helper_up_to_date(mac_app, data_dir=data_dir, source_hash_fn=source_hash_fn):
        return ""
    compiler = compiler_fn()
    if not compiler:
        return "the Xcode command line tools aren't installed"
    bundle = helper_app(mac_app)
    contents = bundle / "Contents"
    (contents / "MacOS").mkdir(parents=True, exist_ok=True)
    binary, tmp = contents / "MacOS" / "bosun-helper", contents / "MacOS" / "bosun-helper.build"
    r = proc.run(
        [
            "xcrun", compiler, "-swift-version", "5", "-O", "-o", str(tmp),
            *(str(p) for p in sources_fn()),
            "-framework", "Cocoa", "-framework", "ApplicationServices", "-framework", "CryptoKit",
        ],
        timeout=300,
    )
    if not r.ok:
        tmp.unlink(missing_ok=True)
        return (r.stderr or r.stdout).strip()[-400:] or f"swiftc exit {r.returncode}"
    _clean_legacy_bundle_markers(bundle)
    (contents / "Info.plist").write_bytes(plistlib.dumps(HELPER_INFO, sort_keys=True))
    os.replace(tmp, binary)
    binary.chmod(0o755)
    sign = proc.run(
        ["/usr/bin/codesign", "--force", "--sign", "-", "--identifier", "com.bosun.helper", str(bundle)],
        timeout=60,
    )
    state_dir = helper_state_dir(data_dir)
    if not sign.ok:
        for p in (binary, state_dir / "helper.sha256", state_dir / "binary.sha256"):
            p.unlink(missing_ok=True)
        return (sign.stderr or sign.stdout).strip()[-400:] or f"codesign exit {sign.returncode}"
    _ensure_private_state_dir(state_dir)
    _write_marker(state_dir / "helper.sha256", source_hash_fn())
    _write_marker(state_dir / "binary.sha256", hashlib.sha256(binary.read_bytes()).hexdigest())
    return ""
