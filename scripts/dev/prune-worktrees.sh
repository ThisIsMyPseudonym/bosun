#!/bin/bash
# Safely reap merged (or pushed) Bosun git worktrees and prune uv cache.
#
# Usage:
#   bash scripts/dev/prune-worktrees.sh                  # dry-run (default): merged into origin/main
#   bash scripts/dev/prune-worktrees.sh --apply          # remove clean worktrees merged into origin/main
#   bash scripts/dev/prune-worktrees.sh --include-pushed --apply
#                                                        # also remove clean worktrees pushed to any origin/* branch
#
# Never touches the primary checkout, never deletes git branch refs, and skips any worktree
# with real uncommitted changes (ignoring only untracked .DS_Store / .coverage files).

set -euo pipefail

apply=0
include_pushed=0
for arg in "$@"; do
  case "$arg" in
    --apply) apply=1 ;;
    --include-pushed) include_pushed=1 ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      printf 'prune-worktrees: unknown argument: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

common="$(git rev-parse --git-common-dir)"
case "$common" in
  /*) ;;
  *)  common="$(pwd -P)/$common" ;;
esac
primary="$(cd "$(dirname "$common")" && pwd -P)"
here="$(pwd -P)"

python3 - "$primary" "$here" "$apply" "$include_pushed" <<'PY'
import os, shutil, subprocess, sys
from pathlib import Path

primary = Path(sys.argv[1]).resolve()
here = Path(sys.argv[2]).resolve()
apply = sys.argv[3] == "1"
include_pushed = sys.argv[4] == "1"

def run(cmd, cwd=primary):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return r.returncode, r.stdout.strip(), r.stderr.strip()

_, wt_raw, _ = run(["git", "worktree", "list", "--porcelain"])
worktrees = []
cur = {}
for line in wt_raw.splitlines():
    if not line.strip():
        if cur:
            worktrees.append(cur)
            cur = {}
    else:
        k, _, v = line.partition(" ")
        cur[k] = v
if cur:
    worktrees.append(cur)

_, rem_raw, _ = run(["git", "for-each-ref", "--format=%(refname:short)", "refs/remotes/origin"])
rem_refs = [r for r in rem_raw.splitlines() if r and not r.endswith("/HEAD")]

candidates = []
skipped = []

for wt in worktrees:
    p = Path(wt["worktree"]).resolve()
    if p == primary:
        continue
    if p == here:
        skipped.append((str(p), "current working directory"))
        continue
    if not p.exists():
        continue

    rc, status, _ = run(["git", "status", "--porcelain"], cwd=p)
    dirty_lines = [l for l in status.splitlines() if l.strip()]
    non_junk = [l for l in dirty_lines if not (l.startswith("?? ") and (l.endswith(".DS_Store") or l.endswith(".coverage")))]
    if non_junk:
        skipped.append((str(p), f"dirty ({len(non_junk)} file(s))"))
        continue

    rc, head, _ = run(["git", "rev-parse", "HEAD"], cwd=p)
    if rc != 0:
        skipped.append((str(p), "cannot resolve HEAD"))
        continue

    rc_main, _, _ = run(["git", "merge-base", "--is-ancestor", head, "origin/main"])
    safe_reason = None
    if rc_main == 0:
        safe_reason = "merged in origin/main"
    elif include_pushed:
        for rr in rem_refs:
            rc_r, _, _ = run(["git", "merge-base", "--is-ancestor", head, rr])
            if rc_r == 0:
                safe_reason = f"pushed to {rr}"
                break

    if not safe_reason:
        skipped.append((str(p), "not merged in origin/main" + (" or any origin/*" if include_pushed else "")))
        continue

    candidates.append((p, safe_reason, bool(dirty_lines)))

print(f"Primary checkout: {primary}")
print(f"Mode: {'APPLY' if apply else 'DRY-RUN'}")
print(f"Safe to remove: {len(candidates)}, skipped: {len(skipped)}")

removed = 0
for p, reason, has_junk in candidates:
    if not apply:
        print(f"  [would remove] {p} ({reason})")
        continue
    cmd = ["git", "worktree", "remove", "--force", str(p)] if has_junk else ["git", "worktree", "remove", str(p)]
    rc, _, err = run(cmd)
    if rc == 0:
        print(f"  [removed] {p} ({reason})")
        removed += 1
    else:
        # Handle Finder recreating .DS_Store mid-delete after git unlinked the worktree
        if p.exists() and not (p / ".git").exists() and not (p / "src").exists():
            shutil.rmtree(p, ignore_errors=True)
            print(f"  [removed leftover] {p} ({reason})")
            removed += 1
        else:
            print(f"  [error] {p}: {err}", file=sys.stderr)

for p, reason in skipped:
    print(f"  [skip] {p}: {reason}")

if apply and removed > 0:
    run(["git", "worktree", "prune"])
    run(["git", "gc", "--auto"])
    if shutil.which("uv"):
        # --force avoids blocking on a long-running `uv run ... bosun serve` LaunchAgent
        rc, out, err = run(["uv", "cache", "prune", "--force"])
        if out or err:
            print(out or err)
PY
