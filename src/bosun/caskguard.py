"""An ordinary Homebrew cask upgrade of a Mac app: what Bosun checks before and after.

`brew upgrade --cask <token>` replaces the app with whatever Homebrew's catalogue names. Homebrew checks the
download against the catalogue's checksum, which says the file is the one the catalogue means, not who made it.
So the run is wrapped, with the same pieces a take-over uses (appguard):

    before   who signed the app that is there (its Team ID), whether macOS accepts it as it stands, and a copy
             of it, kept for appguard.KEEP_DAYS.
    after    the new app is signed by the same team and, if the old one passed, still verifies and is accepted
             by Gatekeeper. If not, the kept copy is put back and the job fails, saying so. If Homebrew failed
             and left no app at all, the copy is put back too.

"Signed by the same team" is checked with a code requirement (`appguard.signed_by`): the signature verifies and
chains to Apple with that team's certificate. The Team ID a bundle merely prints is never enough.

An app with no signature has nothing to compare and is upgraded as before, and one whose copy could not be kept
is still upgraded (the comparison needs no copy; only the way back does): if such an upgrade is then rejected,
the new app is moved out of Applications instead. The upgrade is not started when `codesign` cannot say who
signed the app that is there. It covers the cask's app in an Applications folder that belongs to this user; a
cask that installs something else, a second app of the same cask, an upgrade that renames the app, and an admin
cask run in Bosun's terminal are not covered. When an upgrade runs without the comparison, the job's record
says so (`note`).
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import appguard, machine, proc
from .collectors.mac import App, read_app
from .models import Item, Source

log = logging.getLogger(__name__)


def kept_root(data_dir: Path, chosen: Path | None = None) -> Path:
    return appguard.kept_roots(data_dir, chosen)[0]  # the same place a take-over keeps its copies


@dataclass
class UpgradeGuard:
    name: str
    path: Path
    root: Path
    run: Callable[..., proc.Result] = proc.run
    read: Callable[[Path], App | None] = read_app
    can_rollback: bool = True  # False for root-owned apps: Bosun still verifies them, but cannot restore without root
    unattended: bool = False  # True for Autopilot / non-interactive runs: stricter fail-closed semantics
    was: App | None = field(default=None, init=False)
    who: appguard.Signer | None = field(default=None, init=False)
    identifier: str = field(default="", init=False)  # CodeDirectory identifier when the old copy verified with it
    had_runtime: bool = field(default=False, init=False)
    ents_before: frozenset[str] | None = field(default=None, init=False)
    passed: bool = field(default=False, init=False)  # the old copy verified and Gatekeeper accepted it
    old_assessed: bool = field(default=False, init=False)  # Gatekeeper accepted the old copy (even without Team ID)
    copy: Path | None = field(default=None, init=False)
    put_back: bool = field(default=False, init=False)  # after(): the kept copy is in place again
    rejected: str = field(default="", init=False)  # after(): the version that was not accepted
    note: str = field(default="", init=False)  # for the job's record when the upgrade ran without the check
    pause: Callable[[float], None] = time.sleep
    also: tuple[Path, ...] = ()  # other folders with kept copies, pruned too (appguard.kept_roots)

    def _add_note(self, text: str) -> None:
        self.note = f"{self.note} {text}".strip() if self.note else text

    def before(self) -> str:
        """Why the upgrade must not start, or "". It stops when Bosun cannot tell who signed the app that
        is there (or, for unattended upgrades, when rollback preparation fails)."""
        self.was = self.read(self.path)
        self.who, known = appguard.described(self.path, self.run)
        if not known:
            return (f"Not run: Bosun could not read who signed {self.name}, so it could not check the update "
                    "against it. Nothing was changed.")
        if self.who is None:
            self._add_note(f"Upgraded without the developer check: {self.name} had no developer signature to compare with.")
        elif not appguard.signed_by(self.path, self.who.team, self.run):
            self.who = None  # it names a developer its signature does not bear out: no reference to hold to
            self._add_note(f"Upgraded without the developer check: the signature of the {self.name} that was installed "
                           "could not be tied to a developer (an App Store app, or a damaged signature).")
        self.old_assessed = appguard.assess(self.path, self.run) == ""
        self.passed = self.who is not None and self.old_assessed
        if self.who is not None:
            ident, self.had_runtime = appguard.code_info(self.path, self.run)
            if ident and appguard.signed_by(self.path, self.who.team, self.run, identifier=ident):
                self.identifier = ident
            self.ents_before = appguard.entitlements(self.path, self.run)
        if not self.can_rollback:
            self._add_note(f"{self.name} is owned by root, so Bosun will verify the update but cannot automatically roll it back.")
        elif self.was is not None:
            try:
                self.copy = appguard.keep_in(self.path, (self.root, *self.also), self.was.bundle_id,
                                             self.was.version, self.run)
            except (appguard.GuardError, OSError) as exc:
                log.warning("could not keep a copy of %s %s before its upgrade: %s", self.name, self.was.version, exc)
                if self.unattended:
                    return (f"Not run: Bosun could not back up {self.name} {self.was.version} before an unattended "
                            f"upgrade ({exc}). Nothing was changed.")
                self._add_note(f"Upgraded without a way back: Bosun could not keep a copy of "
                               f"{self.name} {self.was.version} ({exc}).")
        return ""

    def after(self, ok: bool) -> str:
        """"" when there is nothing to object to; otherwise what was wrong and what Bosun did about it. It never
        raises: a check that crashes is a check the new app did not pass."""
        try:
            return self._judge(ok)
        except Exception as exc:
            log.exception("the check of %s after its upgrade crashed", self.name)
            return self._back(f"Stopped: the new {self.name} did not check out: Bosun's check failed "
                              f"({exc.__class__.__name__}).")

    def _judge(self, ok: bool) -> str:
        if not (self.path.exists() or self.path.is_symlink()):
            # a cask may move/rename its app; for unattended runs refuse unverified disappearance,
            # while interactive runs record an explicit unchecked note. After a failure put the backup back.
            if ok:
                if self.unattended and self.who is not None:
                    return self._back(f"Stopped: {self.name} is no longer at {self.path} after the upgrade, so Bosun "
                                      "could not verify the new app.")
                self._add_note(f"Upgraded without the developer check: {self.name} is no longer at {self.path} "
                               "(renamed or moved), so Bosun could not verify the new app.")
                return ""
            return "" if self.copy is None else self._back(f"Homebrew failed and left no {self.name} in Applications.")
        if self.who is None:
            # Even when the old copy had no Developer ID Team ID, still verify Gatekeeper if the old copy passed it.
            if self.old_assessed:
                bad = appguard.assess(self.path, self.run)
                if bad:
                    self.pause(8)
                    bad = appguard.assess(self.path, self.run)
                if bad:
                    now = self.read(self.path)
                    self.rejected = now.version if now else ""
                    return self._back(f"Stopped: the new {self.name} did not check out: {bad}.")
            return ""
        now = self.read(self.path)
        self.rejected = now.version if now else ""
        # the signature must verify and chain to the same team (and same CodeDirectory identifier when the old
        # copy verified with one): not only a Team ID printed by a bundle that says so
        if not appguard.signed_by(self.path, self.who.team, self.run, deep=self.passed, identifier=self.identifier):
            claims = appguard.signer(self.path, self.run)
            if self.identifier and claims and claims.team == self.who.team and appguard.signed_by(
                    self.path, self.who.team, self.run, deep=self.passed):
                new_id, _ = appguard.code_info(self.path, self.run)
                return self._back(f"Stopped: the new {self.name} has code identifier {new_id or 'unknown'}, not "
                                  f"{self.identifier} as your copy did (possible app substitution).")
            return self._back(f"Stopped: the new {self.name} is signed by {claims.team if claims else 'nobody'}, not by "
                              f"{self.who.team} as your copy was, or its signature does not verify.")
        if self.passed:
            bad = appguard.assess(self.path, self.run)
            if bad:  # Gatekeeper may need the network for a notarisation ticket: one more try before undoing an update
                self.pause(8)
                bad = appguard.assess(self.path, self.run)
            if bad:
                return self._back(f"Stopped: the new {self.name} did not check out: {bad}.")
        _, has_runtime = appguard.code_info(self.path, self.run)
        ents_after = appguard.entitlements(self.path, self.run) if self.ents_before is not None else None
        regs = appguard.security_regressions(self.had_runtime, has_runtime, self.ents_before, ents_after)
        if regs:
            if self.unattended:
                return self._back(f"Stopped: the new {self.name} introduced a security regression ({'; '.join(regs)}).")
            self._add_note(f"Security change noted on {self.name}: {'; '.join(regs)}. "
                           "Review before relying on this version.")
        self.rejected = ""
        return ""

    def _back(self, why: str) -> str:
        old = self.was.version if self.was else "the previous version"
        left = "Homebrew's own record now says the new version; Bosun lists the update again as a reinstall, for you to decide."
        self.note = ""
        if not self.can_rollback:
            return (f"{why} {self.name} is owned by root, so Bosun could not roll it back automatically. "
                    f"Do not open {self.name} until you have verified or reinstalled it from its maker.")
        try:
            if self.copy is not None:
                appguard.restore(self.copy, self.path, self.run, team=self.who.team if self.who else "", deep=self.passed)
                self.put_back = True
                return f"{why} Bosun put {self.name} {old} back. {left}"
            problem = "Bosun has no kept copy to put back"
        except (appguard.GuardError, OSError) as exc:
            problem = f"Bosun could not put {old} back ({exc})"
        # the new app must not stay where it would be opened, or become what the next update is compared with
        try:
            if self.path.exists():
                moved = appguard.set_aside_in(self.path, (self.root, *self.also))
                return (f"{why} {problem}, so it moved the new {self.name} out of Applications, to {moved}. "
                        f"Reinstall {self.name} from its maker." + (f" Your earlier copy is at {self.copy}." if self.copy else ""))
        except OSError as exc:
            problem += f", and could not move the new one out of Applications ({exc})"
        return f"{why} {problem}: do not open {self.name} until you have reinstalled it from its maker."


def verify_fetched_pkg(token: str, brew: str, run: Callable[..., proc.Result] = proc.run) -> str:
    """For an admin/pkg cask, fetch the installer first and verify standalone `.pkg` signatures with `pkgutil`
    before `sudo installer` can execute any preinstall script. Fails closed if fetching or locating the cached
    installer fails, or if any cached `.pkg` is missing or fails signature verification."""
    env = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_ENV_HINTS": "1"}
    r = run([brew, "fetch", "--cask", token], timeout=600, env=env)
    if not r.ok:
        detail = appguard._last_line(r)
        return (f"Not run: could not fetch {token} to verify its installer package signature before asking for "
                f"your password ({detail}).")
    cache = run([brew, "--cache", "--cask", token], timeout=60, env=env)
    if not cache.ok:
        detail = appguard._last_line(cache)
        return f"Not run: could not locate the cached installer for {token} to verify its signature ({detail})."
    paths = [Path(line.strip()) for line in (cache.stdout or "").splitlines() if line.strip()]
    if not paths:
        return f"Not run: Homebrew returned no cached installer path for {token} to verify."
    for p in paths:
        if p.suffix.lower() == ".pkg":
            if not p.is_file():
                return f"Not run: cached installer package {p.name} for {token} was missing on disk."
            bad = appguard.check_pkg(p, run)
            if bad:
                return f"Not run: the downloaded installer package for {token} failed signature verification ({bad})."
    return ""


def for_item(item: Item | None, data_dir: Path, home: Path | None = None,
             chosen: Path | None = None, *, unattended: bool = False,
             allow_mac_app: bool = False) -> UpgradeGuard | None:
    """The guard for this upgrade, or None when it isn't a Homebrew cask upgrade/install of a Mac app bundle.
    User-owned apps get full backup + verification + rollback; root-owned apps (st_uid == 0) still get
    before/after signature & Gatekeeper verification (with `can_rollback=False`)."""
    if not machine.IS_MAC or item is None:
        return None
    if item.source != Source.BREW_CASK and not (allow_mac_app and item.source == Source.MAC_APP and bool(item.password_cask)):
        return None
    where = Path(item.location or "")
    if where.is_absolute() and where.suffix == ".app" and where.parent in appguard.roots(home):
        appguard.recover(where)  # a restore that was cut short: put the app back before judging anything
    path = appguard.bundle(item.location or "", home)
    if path is None:
        return None
    try:
        uid = os.stat(path).st_uid
    except OSError:
        return None
    root, *also = appguard.kept_roots(data_dir, chosen)
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        return UpgradeGuard(item.name, path, root, can_rollback=True, unattended=unattended, also=tuple(also))
    my_uid = getuid()
    if uid == my_uid:
        return UpgradeGuard(item.name, path, root, can_rollback=True, unattended=unattended, also=tuple(also))
    if uid == 0:
        return UpgradeGuard(item.name, path, root, can_rollback=False, unattended=unattended, also=tuple(also))
    return None
