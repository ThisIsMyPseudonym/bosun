"""Guards around a Mac app bundle that is about to be, or has just been, replaced.

An update replaces an app with whatever the installer brought. Three questions make that safe to do and possible
to take back, and none of them needs anything from outside this machine:

    signer(path)      who signed the app that is there now (its Team ID), to compare before and after
    assess(path)      is the bundle's signature intact, and does Gatekeeper accept it
    keep / restore    a copy of the bundle as it was, kept for a while, and the way back to it

The reference for "the right developer" is the copy already on the machine, not a table of expected ids: the app
the user installed and has been running is the one they trust. A new version signed by someone else stops.

Every path handled here is an app bundle directly inside an Applications folder (`bundle`), checked again at the
moment of use. Every command is a fixed argv list. Nothing here downloads, mounts or installs anything.
"""

from __future__ import annotations

import logging
import os
import plistlib
import re
import shutil
import stat
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import proc

log = logging.getLogger(__name__)

CODESIGN = "/usr/bin/codesign"
SPCTL = "/usr/sbin/spctl"
PKGUTIL = "/usr/sbin/pkgutil"
CP = "/bin/cp"
KEEP_DAYS = 14
KEEP_MAX_BYTES = 4 * 1024 ** 3  # all the kept copies together; the oldest go first (see prune)
REJECTED_KEEP = 5  # bundles set aside as not to be run: this many of the newest stay, older ones are removed
_REJECTED = re.compile(r"(?P<name>.+)-(?P<when>\d{8}-\d{6})(?:-\d+)?\.rejected")
ORIGIN = "origin"  # beside a kept bundle: the path it was copied from
MARK = ".bosun-kept"  # beside a kept bundle: Bosun made this folder, so its pruning may remove it

_TEAM = re.compile(r"^TeamIdentifier=([A-Z0-9]{10})$", re.M)
_AUTHORITY = re.compile(r"^Authority=(.+)$", re.M)
_CODE_ID = re.compile(r"^Identifier=(.+)$", re.M)
_FLAGS_RUNTIME = re.compile(r"^CodeDirectory\b.*flags=0x[0-9a-f]+\([^)]*\bruntime\b", re.M | re.I)
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")  # a bundle id or a version, as a folder name

# Entitlements that weaken macOS code-signing or allow dylib injection/debugging if unexpectedly introduced
DANGEROUS_ENTITLEMENTS = frozenset({
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.debugger",
})

Run = Callable[..., proc.Result]


class GuardError(RuntimeError):
    pass


def roots(home: Path | None = None) -> tuple[Path, ...]:
    return Path("/Applications"), (home or Path.home()) / "Applications"


def bundle(location: str, home: Path | None = None) -> Path | None:
    """The app bundle at `location`, only when it is a real `.app` folder directly inside an Applications folder
    (where `scan_apps` looks). Not a symlink, not inside a symlinked Applications folder, not a path that climbs
    out, not a bundle nested in another."""
    path = Path(location or "")
    if (not path.is_absolute() or path.suffix != ".app" or ".." in path.parts
            or path.parent not in roots(home) or path.parent.is_symlink()
            or path.is_symlink() or not path.is_dir()):
        return None
    return path


@dataclass(frozen=True)
class Signer:
    team: str  # the Developer ID Team ID: who signed it
    authority: str = ""  # the leaf certificate's name, for showing: "Developer ID Application: Example (TEAM)"


def parse_codesign(text: str) -> Signer | None:
    """`codesign -dv --verbose=2` -> who signed it, or None for an unsigned or ad-hoc signed app (no Team ID)."""
    team = _TEAM.search(text or "")
    if not team:
        return None
    authority = _AUTHORITY.search(text)
    return Signer(team[1], authority[1].strip() if authority else "")


def signer(path: Path, run: Run = proc.run) -> Signer | None:
    r = run([CODESIGN, "-dv", "--verbose=2", str(path)], timeout=60)
    return parse_codesign(f"{r.stderr}\n{r.stdout}") if r.ok else None  # codesign describes on stderr


def verified_signer(path: Path, run: Run = proc.run, deep: bool = False) -> Signer | None:
    """Like `signer`, but only returns the developer if `codesign --verify` confirms the signature chains to Apple
    with that Team ID (never trusting an unverified TeamIdentifier claim)."""
    who = signer(path, run)
    if who is None:
        return None
    return who if signed_by(path, who.team, run, deep=deep) else None


def described(path: Path, run: Run = proc.run) -> tuple[Signer | None, bool]:
    """-> (who the bundle says signed it, whether codesign could say). (None, True): unsigned or ad-hoc signed.
    (None, False): codesign failed for another reason, so nothing is known and nothing may be assumed."""
    r = run([CODESIGN, "-dv", "--verbose=2", str(path)], timeout=60)
    text = f"{r.stderr}\n{r.stdout}"
    if r.ok:
        return parse_codesign(text), True
    return None, "not signed at all" in text


def signed_by(path: Path, team: str, run: Run = proc.run, deep: bool = False, identifier: str = "") -> bool:
    """Does the bundle's signature verify, and chain to Apple with a leaf certificate of this team? `codesign
    -dv` only prints the Team ID a bundle claims; this is the check that the claim holds. The team is ten
    letters and digits, checked here, so the requirement text is fixed but for it.
    `deep`: nested code is checked in full too (`--deep --strict`). Without it a changed resource inside a nested
    framework passes. Some apps that run fine fail the deep check as shipped, so callers ask for it only of a
    bundle whose earlier copy passed it.
    `identifier`: when given, also binds the signature's CodeDirectory identifier so a different app signed by the
    same vendor Team ID (e.g. Microsoft, Google, Adobe) cannot be substituted."""
    if not re.fullmatch(r"[A-Z0-9]{10}", team or ""):
        return False
    need = f'anchor apple generic and certificate leaf[subject.OU] = "{team}"'
    if identifier:
        if not _ID.fullmatch(identifier):
            return False
        need += f' and identifier "{identifier}"'
    return run([CODESIGN, "--verify", *(["--deep", "--strict"] if deep else []), f"-R={need}", str(path)], timeout=600).ok


def code_info(path: Path, run: Run = proc.run) -> tuple[str, bool]:
    """-> (CodeDirectory identifier, hardened_runtime) from `codesign -dv --verbose=2`."""
    r = run([CODESIGN, "-dv", "--verbose=2", str(path)], timeout=60)
    if not r.ok:
        return "", False
    text = f"{r.stderr}\n{r.stdout}"
    ident = _CODE_ID.search(text)
    return (ident[1].strip() if ident else ""), bool(_FLAGS_RUNTIME.search(text))


def entitlements(path: Path, run: Run = proc.run) -> frozenset[str] | None:
    """Entitlement keys present on `path` (`codesign -d --entitlements :-`), or None if unreadable."""
    r = run([CODESIGN, "-d", "--entitlements", ":-", str(path)], timeout=60)
    if not r.ok:
        return None
    raw = r.stdout or ""
    start = raw.find("<?xml")
    if start < 0:
        return frozenset() if "<?xml" not in raw and not raw.strip() else None
    try:
        data = plistlib.loads(raw[start:].encode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return frozenset(k for k, v in data.items() if isinstance(k, str) and v)


def security_regressions(had_runtime: bool, has_runtime: bool,
                         before_ents: frozenset[str] | None, after_ents: frozenset[str] | None) -> list[str]:
    """Flag macOS security regressions between an installed app and its replacement."""
    issues: list[str] = []
    if had_runtime and not has_runtime:
        issues.append("Hardened Runtime was removed")
    if before_ents is not None and after_ents is not None:
        added = sorted((after_ents - before_ents) & DANGEROUS_ENTITLEMENTS)
        if added:
            issues.append(f"added sensitive entitlement(s): {', '.join(added)}")
    return issues


def check_pkg(pkg_path: Path, run: Run = proc.run) -> str:
    """Verify a macOS `.pkg` installer signature before `installer`/`sudo` runs any preinstall scripts.
    Returns "" if signed by a trusted Developer ID Installer or Apple certificate; otherwise why not."""
    if not pkg_path.is_file() or pkg_path.suffix.lower() != ".pkg":
        return f"{pkg_path.name} is not a .pkg file"
    r = run([PKGUTIL, "--check-signature", str(pkg_path)], timeout=60)
    text = f"{r.stdout}\n{r.stderr}"
    if not r.ok or "signed by a developer certificate issued by Apple" not in text and "signed by a certificate trusted by macOS" not in text:
        return f"installer package signature did not verify ({_last_line(r)})"
    return ""


def verifies_deep(path: Path, run: Run = proc.run) -> bool:
    return run([CODESIGN, "--verify", "--deep", "--strict", str(path)], timeout=600).ok


def assess(path: Path, run: Run = proc.run) -> str:
    """"" when the bundle's signature verifies in full and Gatekeeper accepts it; otherwise why not."""
    verify = run([CODESIGN, "--verify", "--deep", "--strict", str(path)], timeout=600)
    if not verify.ok:
        return f"its signature does not verify ({_last_line(verify)})"
    gate = run([SPCTL, "--assess", "--type", "execute", str(path)], timeout=600)
    return "" if gate.ok else f"Gatekeeper does not accept it ({_last_line(gate)})"


def _last_line(r: proc.Result) -> str:
    lines = [ln.strip() for ln in f"{r.stderr}\n{r.stdout}".splitlines() if ln.strip()]
    return lines[-1][:200] if lines else f"exit {r.returncode}"


def same_signer(before: Signer | None, after: Signer | None) -> bool:
    """Both are signed, by the same team. An app that had no Team ID can't vouch for its replacement."""
    return bool(before and after and before.team == after.team)


def running(path: Path, ps_text: str) -> bool:
    """Is anything inside this bundle running? `ps_text`: `ps -axo comm=` (macOS prints full paths)."""
    prefix = f"{path.as_posix().rstrip('/')}/"
    return any(line.strip().startswith(prefix) for line in ps_text.splitlines())


# --- a copy of the bundle as it was ---------------------------------------------------------------------------

def _name(value: str, what: str) -> str:
    if not _ID.fullmatch(value or ""):
        raise GuardError(f"refusing to keep a copy: invalid {what} {value!r}")
    return value


def _folder(version: str) -> str:
    """A version as a folder name: "4.0 beta", "1.2 (345)" are versions too. The copy's own Info.plist says the
    version; the folder is only where it sits."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", version or "").strip("._-")[:100] or "unknown"


def _copy(src: Path, dst: Path, run: Run) -> None:
    """`cp -cpR`: a clone on APFS (quick, and it takes no space until something changes). Where the volume can't
    clone, the same copy without -c."""
    r = run([CP, "-cpR", str(src), str(dst)], timeout=1800)
    if not r.ok:
        shutil.rmtree(dst, ignore_errors=True)
        r = run([CP, "-pR", str(src), str(dst)], timeout=1800)
    if not r.ok:
        shutil.rmtree(dst, ignore_errors=True)
        raise GuardError(f"could not copy {src.name}: {_last_line(r)}")


def keep(path: Path, root: Path, bundle_id: str, version: str, run: Run = proc.run, own: bool = True) -> Path:
    """Copy the bundle to `<root>/<bundle id>/<version>/<Name>.app` and return the copy. One version per app:
    an older kept copy of the same app is dropped once the new one is safely there.

    `own` is Bosun's own folder, made if it is missing. A folder you chose (`own=False`) is never made, and may
    hold other things: every step is a real folder (a link could lead the copy, or a removal, elsewhere), and
    only folders Bosun marked as its own copies are ever replaced or removed."""
    home = root / _name(bundle_id, "bundle id")
    folder = home / _folder(version)
    dest = folder / path.name
    if own:
        root.mkdir(parents=True, exist_ok=True)
    made: list[Path] = []  # what this made, removed again if the copy fails
    for step in (root, home, folder):
        try:
            st = os.lstat(step)
        except FileNotFoundError:
            if step == root:
                raise GuardError(f"{root} is not there")
            step.mkdir()
            made.append(step)
            continue
        if not stat.S_ISDIR(st.st_mode):
            raise GuardError(f"{step} is not a folder Bosun can keep a copy in")
    # in Bosun's own folder every folder is its own (a copy an older version cut short has no mark); in one you
    # chose, only what it marked
    if folder not in made and not own and not _ours(folder, legacy=False):
        raise GuardError(f"{folder} is already there and isn't a copy Bosun kept, so it was left alone")
    try:
        _write_plain(folder / MARK, "")  # first: a copy cut short is still Bosun's to clear away
        if dest.exists() or dest.is_symlink():
            shutil.rmtree(dest) if dest.is_dir() and not dest.is_symlink() else dest.unlink()
        _copy(path, dest, run)
    except (GuardError, OSError):
        for step in reversed(made):
            shutil.rmtree(step, ignore_errors=True)
        raise
    try:  # where it came from, for the way back (goback.py)
        _write_plain(folder / ORIGIN, str(path))
    except OSError:
        log.warning("kept %s, but could not note where it came from", path.name)
    try:  # the copy is safely there: clearing out the older one is housekeeping, and never undoes it
        for other in home.iterdir():
            if other != folder and _ours(other, legacy=own):
                shutil.rmtree(other, ignore_errors=True)
    except OSError as exc:
        log.warning("kept %s, but could not clear out its older copy: %s", path.name, exc)
    return dest


def _write_plain(path: Path, text: str) -> None:
    """Write a small file Bosun owns, never through a link someone left in its place."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _plain_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def prune_roots(roots: list[Path] | tuple[Path, ...], now: float | None = None) -> int:
    """Clear out what is past its time in each kept-copies folder (`kept_roots`). Only Bosun's own marked copies
    are touched in a user-chosen folder (`legacy=False`); the last folder is Bosun's own (`legacy=True`)."""
    if not roots:
        return 0
    *_, own = roots
    dropped = 0
    for root in roots:
        try:
            dropped += prune(root, now=now, legacy=root == own)
        except OSError as exc:  # clearing out is housekeeping: it never stands in the way of the caller
            log.warning("could not clear out old app copies in %s: %s", root, exc)
    return dropped


def keep_in(path: Path, roots: list[Path] | tuple[Path, ...], bundle_id: str, version: str,
            run: Run = proc.run) -> Path:
    """Clear out what is past its time in each kept-copies folder (kept_roots), then keep a copy in the first that
    works: a folder you chose only while it can be used at this moment, else Bosun's own (the last). A drive that
    went away, or one that can't hold an app bundle (FAT and exFAT can't hold its links), falls back to Bosun's
    own. Raises GuardError when no copy could be kept anywhere."""
    *chosen, own = roots
    prune_roots(roots)
    problems = []
    for root in roots:
        if root != own and not usable_folder(root):
            continue
        try:
            return keep(path, root, bundle_id, version, run, own=root == own)
        except (GuardError, OSError) as exc:
            problems.append(str(exc))
            if root != own:
                log.warning("could not keep a copy of %s in %s (%s): keeping it in Bosun's own folder", path.name, root, exc)
    raise GuardError("; ".join(problems) or "no folder to keep it in")


def set_aside_in(path: Path, roots: list[Path] | tuple[Path, ...]) -> Path:
    """set_aside in the folder you chose while it can be used, else (or if it can't take the bundle: FAT and exFAT
    can't hold an app's links) in Bosun's own. The bundle stays where it was until a move succeeds."""
    first = aside_root(roots)
    if first == roots[-1]:
        return set_aside(path, first)
    try:
        return set_aside(path, first)
    except OSError as exc:
        log.warning("could not set %s aside in %s (%s): using Bosun's own folder", path.name, first, exc)
        return set_aside(path, roots[-1])


def aside_root(roots: list[Path] | tuple[Path, ...]) -> Path:
    """Where a bundle that must not be run is set aside: the folder you chose while it can be used, else Bosun's own."""
    return next((r for r in roots[:-1] if usable_folder(r)), roots[-1])


def kept(root: Path, bundle_id: str) -> tuple[Path, str] | None:
    """-> (the kept bundle, its version) for this app, if one is still there."""
    home = root / bundle_id if _ID.fullmatch(bundle_id or "") else None
    if home is None or not home.is_dir():
        return None
    for version in sorted(home.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        apps = [p for p in version.glob("*.app") if p.is_dir()] if version.is_dir() else []
        if apps:
            return apps[0], version.name
    return None


def origin(copy: Path, home: Path | None = None) -> Path | None:
    """Where a kept bundle was installed, if that is noted and is still an app bundle in an Applications folder
    with the same name."""
    try:
        text = (copy.parent / ORIGIN).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    path = bundle(text, home)
    return path if path is not None and path.name == copy.name else None


def _clear(path: Path) -> None:
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def recover(path: Path) -> bool:
    """If a restore was cut short between its two renames (a crash, the power), the app is missing and what was
    there sits beside it under a hidden name: move it back. -> whether it did."""
    aside = path.with_name(f".{path.stem}.bosun-replaced.app")
    moved = False
    try:
        if not (path.exists() or path.is_symlink()) and aside.is_dir() and not aside.is_symlink():
            aside.rename(path)
            moved = True
    except OSError:
        log.warning("could not move %s back into place", aside)
    try:  # and any copy that was being staged, which would otherwise sit there, a whole app, until the next restore
        prefix = f".{path.stem}.bosun-restore"
        if path.parent.is_dir():
            for holder in path.parent.iterdir():
                if (holder.name == prefix or holder.name.startswith(f"{prefix}-")) and holder.is_dir() and not holder.is_symlink():
                    shutil.rmtree(holder, ignore_errors=True)
    except OSError:
        pass
    return moved


def restore(copy: Path, path: Path, run: Run = proc.run, team: str = "", deep: bool = False) -> None:
    """Put a kept bundle back at `path`. The copy lands beside the target first in a private randomized staging
    folder and, given `team`, must be signed by that team as it lies there (the kept copy sits in the user's data
    folder, where anything running as the user could have changed it). Then two renames: what is there moves aside,
    the copy moves in. If the second fails the first is undone, so there is never half an app; what was moved aside
    is deleted last.
    The copy is staged under its own name, inside a hidden folder: an app whose Info.plist names no executable
    is found by macOS through the bundle's name, and under any other name codesign calls it unsigned (seen with
    a real app, DB Browser for SQLite)."""
    aside = path.with_name(f".{path.stem}.bosun-replaced.app")
    recover(path)
    _clear(aside)
    holder = Path(tempfile.mkdtemp(prefix=f".{path.stem}.bosun-restore-", dir=str(path.parent)))
    staging = holder / path.name
    try:
        _copy(copy, staging, run)
    except GuardError:
        shutil.rmtree(holder, ignore_errors=True)
        raise
    if team and not signed_by(staging, team, run, deep=deep):
        shutil.rmtree(holder, ignore_errors=True)
        raise GuardError(f"the kept copy of {path.name} could not be verified as signed by its developer, so it was not put back")
    there = path.exists() or path.is_symlink()
    try:
        if there:
            path.rename(aside)
        try:
            staging.rename(path)
        except OSError:
            if there:
                aside.rename(path)
            raise
    except OSError as exc:
        shutil.rmtree(holder, ignore_errors=True)
        raise GuardError(f"could not put {path.name} back: {exc}") from exc
    shutil.rmtree(holder, ignore_errors=True)
    try:
        _clear(aside)
    except OSError:
        log.warning("put %s back, but could not remove what it replaced at %s", path.name, aside)


def kept_roots(data_dir: Path, chosen: Path | None = None) -> list[Path]:
    """Where kept copies are; a new one goes to the first. That is the folder you chose (BOSUN_KEPT_APPS_DIR,
    on another drive, say) while it can be used, and Bosun's own `kept-apps` otherwise, so an update never goes
    ahead without its way back because a drive is away. Bosun's own is always looked in too: a copy made there
    while the drive was away is still offered, and still removed when its time is up."""
    own = data_dir / "kept-apps"
    if chosen is not None and chosen != own and usable_folder(chosen):
        return [chosen, own]
    return [own]


def usable_folder(path: Path) -> bool:
    """A folder you chose for kept copies, as it is now: an absolute path to a real folder (not a link) that you
    own and can write in. It is never made here: for a drive that isn't plugged in, that would put a stray folder
    on the Mac's own disk, under /Volumes, where the drive should be."""
    if not path.is_absolute() or not hasattr(os, "getuid"):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and os.access(path, os.W_OK | os.X_OK)


def set_aside(path: Path, root: Path) -> Path:
    """Move a bundle that must not be run out of Applications, to `<root>/rejected/`, as something macOS will
    not treat as an app: no `.app` name (so it is not offered for the app's documents or opened by a
    double-click) and nothing in it marked executable. -> where it went."""
    rejected_dir = root / "rejected"
    rejected_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = rejected_dir / f"{path.stem}-{stamp}.rejected"
    n = 1
    while dest.exists() or dest.is_symlink():
        n += 1
        dest = rejected_dir / f"{path.stem}-{stamp}-{n}.rejected"
    try:
        shutil.move(str(path), str(dest))
    except OSError:
        if path.exists():  # across drives a move is a copy, then a removal: the copy failed, so clear its half
            shutil.rmtree(dest, ignore_errors=True)
        raise
    for dirpath, _dirs, files in os.walk(dest, followlinks=False):
        for name in files:
            f = Path(dirpath) / name
            try:
                st = f.lstat()
                if not os.path.islink(f) and (st.st_mode & 0o7111):
                    os.chmod(f, st.st_mode & 0o666)
            except OSError as exc:
                log.warning("could not strip execute bits on rejected file %s: %s", f, exc)
    _trim_rejected(root)
    return dest


def _on_disk(st: os.stat_result) -> int:
    """Bytes a file takes on disk; where the platform has no block count (Windows), its length."""
    blocks = getattr(st, "st_blocks", None)
    return blocks * 512 if blocks is not None else st.st_size


def disk_size(path: Path) -> int:
    """Bytes on disk under `path`, counted like `du`: symlinks are counted, never followed. (On APFS a clone
    counts in full, which is fine for a ceiling.)"""
    total = 0
    try:
        if path.is_symlink() or not path.is_dir():
            return _on_disk(path.lstat())
        total += _on_disk(path.lstat())
    except OSError:
        return 0
    for dirpath, dirs, files in os.walk(path, followlinks=False):
        for name in dirs + files:
            try:
                total += _on_disk((Path(dirpath) / name).lstat())
            except OSError:
                pass
    return total


_rejected_size: dict[str, int] = {}


def rejected(root: Path) -> list[dict]:
    """The bundles set aside under `<root>/rejected/`, newest first: name, when (epoch seconds), size on disk, path."""
    out = []
    for f in (root / "rejected").iterdir() if (root / "rejected").is_dir() else ():
        m = _REJECTED.fullmatch(f.name)
        if not m or not f.is_dir():
            continue
        try:
            when = time.mktime(time.strptime(m["when"], "%Y%m%d-%H%M%S"))
        except (ValueError, OverflowError):
            continue
        if str(f) not in _rejected_size:  # measured once: the page asks often, and a set-aside bundle never changes
            _rejected_size[str(f)] = disk_size(f)
        out.append({"name": m["name"], "when": when, "size": _rejected_size[str(f)], "path": str(f)})
    return sorted(out, key=lambda r: r["when"], reverse=True)


def _trim_rejected(root: Path) -> None:
    """Keep the newest few; remove the rest."""
    for old in rejected(root)[REJECTED_KEEP:]:
        shutil.rmtree(old["path"], ignore_errors=True)


def _ours(version: Path, legacy: bool = True) -> bool:
    """A kept copy Bosun made: its mark, or, in Bosun's own folder only (`legacy`), a copy from before the mark,
    known by where it came from noted beside an app bundle. A folder you chose may hold other things: anything
    without the mark is never Bosun's to remove, list or put back."""
    try:
        if not stat.S_ISDIR(os.lstat(version).st_mode):
            return False
        if _plain_file(version / MARK):
            return True
        return legacy and _plain_file(version / ORIGIN) and any(p.is_dir() for p in version.glob("*.app"))
    except OSError:  # something it can't read is not something it may remove
        return False


def prune(root: Path, now: float | None = None, days: float = KEEP_DAYS, max_bytes: int = KEEP_MAX_BYTES,
          legacy: bool = True) -> int:
    """Drop kept copies older than `days`, then the oldest of what is left while the rest take more than
    `max_bytes`; returns how many. Only copies Bosun made (`_ours`; `legacy` in its own folder) are touched, and a
    folder is removed only when this emptied it: the folder may be one you chose and share with other things.
    Something it can't read is passed over. A copy dated in the future (no copy Bosun made is) counts as old."""
    if not root.is_dir() or root.is_symlink():
        return 0
    clock = time.time() if now is None else now
    cutoff, dropped = clock - days * 86400, 0

    def drop(v: Path) -> None:
        nonlocal dropped
        shutil.rmtree(v, ignore_errors=True)
        dropped += 1
        try:
            if not any(v.parent.iterdir()):
                v.parent.rmdir()
        except OSError:
            pass

    def copies() -> list[tuple[float, Path]]:
        found = []
        try:
            homes = list(root.iterdir())
        except OSError:
            return []
        for home in homes:
            # real folders only: a symlink planted here must not lead the removal somewhere else
            if home.name == "rejected" or home.is_symlink() or not home.is_dir():
                continue  # bundles set aside as not to be run: the person decides what happens to those
            try:
                found += [(v.stat().st_mtime, v) for v in home.iterdir() if _ours(v, legacy)]
            except OSError:
                continue
        return sorted(found, key=lambda t: t[0])

    for made, v in copies():
        if made < cutoff or made > clock + 86400:
            drop(v)
    left = copies()
    sizes = {v: disk_size(v) for _, v in left}
    total = sum(sizes.values())
    fresh = clock - 86400
    for made, v in left:
        if total <= max_bytes:
            break
        if made > fresh:
            continue  # the way back from an update made in the last day is never the one to go, whatever its size
        drop(v)
        total -= sizes[v]
    return dropped
