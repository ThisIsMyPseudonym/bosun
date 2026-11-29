"""Build and verify `Bosun Helper.app` without mutating the bundle after code signing.

Build metadata markers (`helper.sha256`, `binary.sha256`, `bundle.cdhash`) live outside the bundle
in a private `0700` state directory so `codesign --verify --strict --deep` remains intact on the built
bundle. Every verification requires a matching source hash, mandatory binary hash, passing strict
codesign verification, and matching build-time CDHash.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import plistlib
import re
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import machine, proc

CODESIGN = "/usr/bin/codesign"
HELPER_IDENTIFIER = "com.bosun.helper"
HELPER_SOURCE_DIR = Path(__file__).resolve().parents[1] / "mac" / "helper"
FORBIDDEN_BUILD_FLAGS: tuple[str, ...] = ("BOSUN_TEST_DIALOG", "BOSUN_TEST_SLOW_PATH")
HELPER_INFO = {
    "CFBundleName": "Bosun Helper",
    "CFBundleDisplayName": "Bosun Helper",
    "CFBundleIdentifier": HELPER_IDENTIFIER,
    "CFBundleExecutable": "bosun-helper",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": "1.0",
    "LSUIElement": True,
    "LSMinimumSystemVersion": "13.0",
}

_IDENT_RE = re.compile(r"^Identifier=(.+)$", re.M)
_CDHASH_RE = re.compile(r"^CDHash=([0-9a-fA-F]{32,128})$", re.M)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")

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


def bundle_cdhash(bundle: Path, run: Callable[..., proc.Result] | None = None) -> str | None:
    """Return the signed bundle's lowercase CDHash when its identifier is `com.bosun.helper`, else None."""
    run_fn = run or proc.run
    r = run_fn([CODESIGN, "-dv", "--verbose=4", str(bundle)], timeout=30)
    if not r.ok:
        return None
    text = f"{r.stderr}\n{r.stdout}"
    ident = _IDENT_RE.search(text)
    if not ident or ident.group(1).strip() != HELPER_IDENTIFIER:
        return None
    m = _CDHASH_RE.search(text)
    return m.group(1).lower() if m else None


def verify_signature(bundle: Path, expected_cdhash: str, run: Callable[..., proc.Result] | None = None) -> bool:
    """Run `codesign --verify --strict --deep` and match the bundle's CDHash against `expected_cdhash`."""
    run_fn = run or proc.run
    want = expected_cdhash.strip().lower()
    if not _HEX_RE.fullmatch(want):
        return False
    if not run_fn([CODESIGN, "--verify", "--strict", "--deep", str(bundle)], timeout=30).ok:
        return False
    actual = bundle_cdhash(bundle, run=run_fn)
    return actual is not None and hmac.compare_digest(actual, want)


def _read_text(path: Path) -> str | None:
    if path.is_symlink() or not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def helper_status(
    mac_app: Path,
    *,
    data_dir: Path | None = None,
    source_hash_fn: Callable[[], str] = helper_source_hash,
) -> dict[str, Any]:
    """Read-only verification of bundle presence, source/binary hashes, strict codesign, and CDHash."""
    bundle = helper_app(mac_app)
    binary = bundle / "Contents" / "MacOS" / "bosun-helper"
    plist = bundle / "Contents" / "Info.plist"
    if bundle.is_symlink() or binary.is_symlink() or plist.is_symlink() or not binary.is_file() or not plist.is_file():
        return {"installed": False, "up_to_date": False, "hash_changed": False, "signature_ok": False, "cdhash": ""}
    state_dir = helper_state_dir(data_dir)
    if state_dir.is_symlink() or not state_dir.is_dir():
        return {"installed": True, "up_to_date": False, "hash_changed": True, "signature_ok": False, "cdhash": ""}
    src_marker = _read_text(state_dir / "helper.sha256")
    bin_marker = _read_text(state_dir / "binary.sha256")
    cdhash_marker = _read_text(state_dir / "bundle.cdhash") or ""
    try:
        actual_bin_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    except OSError:
        return {"installed": True, "up_to_date": False, "hash_changed": True, "signature_ok": False, "cdhash": ""}
    hash_ok = (
        src_marker is not None
        and hmac.compare_digest(src_marker, source_hash_fn())
        and bin_marker is not None
        and hmac.compare_digest(bin_marker, actual_bin_hash)
    )
    if not hash_ok:
        return {"installed": True, "up_to_date": False, "hash_changed": True, "signature_ok": False, "cdhash": ""}
    sig_ok = verify_signature(bundle, cdhash_marker, run=proc.run)
    return {
        "installed": True,
        "up_to_date": sig_ok,
        "hash_changed": False,
        "signature_ok": sig_ok,
        "cdhash": cdhash_marker.lower() if sig_ok else "",
    }


def helper_up_to_date(
    mac_app: Path,
    *,
    data_dir: Path | None = None,
    source_hash_fn: Callable[[], str] = helper_source_hash,
) -> bool:
    """True when `Bosun Helper.app` matches repo source hash, mandatory binary hash, strict codesign, and CDHash."""
    return bool(helper_status(mac_app, data_dir=data_dir, source_hash_fn=source_hash_fn)["up_to_date"])


def _clean_legacy_bundle_markers(bundle: Path) -> None:
    """Remove any old `.sha256` files from `Contents/Resources` before signing so the bundle seal is clean."""
    res = bundle / "Contents" / "Resources"
    for name in ("helper.sha256", "binary.sha256"):
        (res / name).unlink(missing_ok=True)


def _clear_failed_build(binary: Path, state_dir: Path) -> None:
    for p in (binary, state_dir / "helper.sha256", state_dir / "binary.sha256", state_dir / "bundle.cdhash"):
        p.unlink(missing_ok=True)


def assert_no_test_build_flags(argv: list[str] | tuple[str, ...]) -> None:
    """Assert that no test-only Swift compile flags are present in a production helper build."""
    for arg in argv:
        if any(flag in arg for flag in FORBIDDEN_BUILD_FLAGS) or arg.startswith("-DBOSUN_TEST"):
            raise RuntimeError(f"refusing test-only compiler flag in production helper build: {arg}")


def _compile_helper(compiler: str, tmp: Path, sources: tuple[Path, ...]) -> str:
    argv = [
        "xcrun", compiler, "-swift-version", "5", "-O", "-o", str(tmp),
        *(str(p) for p in sources),
        "-framework", "Cocoa", "-framework", "ApplicationServices", "-framework", "CryptoKit",
    ]
    assert_no_test_build_flags(argv)
    r = proc.run(argv, timeout=300)
    if not r.ok:
        tmp.unlink(missing_ok=True)
        return (r.stderr or r.stdout).strip()[-400:] or f"swiftc exit {r.returncode}"
    return ""


def ensure_helper(
    mac_app: Path,
    *,
    compiler_fn: Callable[[], str | None],
    data_dir: Path | None = None,
    source_hash_fn: Callable[[], str] = helper_source_hash,
    sources_fn: Callable[[], tuple[Path, ...]] = helper_sources,
) -> str:
    """Build and ad-hoc sign `Bosun Helper.app` from repo source, recording external hash + CDHash markers."""
    if not machine.IS_MAC or helper_up_to_date(mac_app, data_dir=data_dir, source_hash_fn=source_hash_fn):
        return ""
    compiler = compiler_fn()
    if not compiler:
        return "the Xcode command line tools aren't installed"
    bundle = helper_app(mac_app)
    contents = bundle / "Contents"
    (contents / "MacOS").mkdir(parents=True, exist_ok=True)
    binary, tmp = contents / "MacOS" / "bosun-helper", contents / "MacOS" / "bosun-helper.build"
    err = _compile_helper(compiler, tmp, sources_fn())
    if err:
        return err
    _clean_legacy_bundle_markers(bundle)
    (contents / "Info.plist").write_bytes(plistlib.dumps(HELPER_INFO, sort_keys=True))
    os.replace(tmp, binary)
    binary.chmod(0o755)
    sign = proc.run(
        [CODESIGN, "--force", "--sign", "-", "--identifier", HELPER_IDENTIFIER, str(bundle)],
        timeout=60,
    )
    state_dir = helper_state_dir(data_dir)
    if not sign.ok:
        _clear_failed_build(binary, state_dir)
        return (sign.stderr or sign.stdout).strip()[-400:] or f"codesign exit {sign.returncode}"
    cdhash = bundle_cdhash(bundle, run=proc.run)
    if not cdhash or not verify_signature(bundle, cdhash, run=proc.run):
        _clear_failed_build(binary, state_dir)
        return "codesign verification failed on built Bosun Helper.app"
    _ensure_private_state_dir(state_dir)
    _write_marker(state_dir / "helper.sha256", source_hash_fn())
    _write_marker(state_dir / "binary.sha256", hashlib.sha256(binary.read_bytes()).hexdigest())
    _write_marker(state_dir / "bundle.cdhash", cdhash)
    return ""


def record_trust_state(data_dir: Path, trusted: bool, *, cdhash: str = "") -> None:
    """Persist the last observed Accessibility grant state (bound to bundle CDHash) for read-only doctor checks."""
    if not data_dir.is_dir():
        return
    try:
        state_dir = _ensure_private_state_dir(helper_state_dir(data_dir))
        recorded_cdhash = (cdhash or _read_text(state_dir / "bundle.cdhash") or "").strip().lower()
        payload = json.dumps(
            {"trusted": bool(trusted), "cdhash": recorded_cdhash, "checked_at": int(time.time())},
            sort_keys=True,
        )
        _write_marker(state_dir / "trust.json", payload)
    except OSError:
        pass


def read_trust_state(data_dir: Path, *, expected_cdhash: str = "") -> bool | None:
    """Read-only lookup of the last real helper run's Accessibility state; None when unknown or stale."""
    state_dir = helper_state_dir(data_dir)
    if state_dir.is_symlink() or not state_dir.is_dir():
        return None
    raw = _read_text(state_dir / "trust.json")
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("trusted"), bool):
        return None
    want = expected_cdhash.strip().lower()
    if want:
        got = str(parsed.get("cdhash") or "").strip().lower()
        if not got or not hmac.compare_digest(got, want):
            return None
    return bool(parsed["trusted"])
