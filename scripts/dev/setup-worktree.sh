#!/bin/bash
# Share Bosun worktree .venv on macOS via lockfile-keyed APFS copy-on-write clones.
#
# Usage: bash scripts/dev/setup-worktree.sh [--force-refresh]
#
# Designed for T3 `runOnWorktreeCreate` and manual git worktrees.
# Gives each linked worktree a real `.venv` directory cloned copy-on-write (`cp -cR`)
# from a same-volume store keyed by pyproject.toml + uv.lock + .python-version + arch,
# with site-packages bytecode pre-compiled once so pytest/ruff/mypy do not duplicate
# `.pyc` files per worktree, then links the worktree's own editable `bosun-watch` package.
#
# Environment knobs:
#   BOSUN_VENV_STORE_ROOT   Override store root (must reside on the same APFS volume).
#   BOSUN_VENV_KEEP         Number of newest stores to keep (default: 2).
#   BOSUN_VENV_LOCK_WAIT_S  Seconds to wait for the store build lock (default: 600).
#   BOSUN_FORCE_REFRESH     Set to 1 to replace an existing non-matching .venv.
#   BOSUN_ALLOW_PRIMARY     Set to 1 to allow running inside the primary checkout.
#   BOSUN_VENV_LOG          Log file path (default: ~/Library/Logs/bosun-setup-worktree.log).

set -uo pipefail
PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"

force_refresh="${BOSUN_FORCE_REFRESH:-0}"
for arg in "$@"; do
  case "$arg" in
    --force-refresh) force_refresh=1 ;;
    -h|--help)
      printf 'Usage: bash scripts/dev/setup-worktree.sh [--force-refresh]\n'
      exit 0
      ;;
    *)
      printf 'setup-worktree: unknown argument: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

worktree="$(pwd -P)"
log="${BOSUN_VENV_LOG:-$HOME/Library/Logs/bosun-setup-worktree.log}"
keep="${BOSUN_VENV_KEEP:-2}"
lock_wait_s="${BOSUN_VENV_LOCK_WAIT_S:-600}"

say() {
  printf '%s\n' "$*"
  mkdir -p "$(dirname "$log")" 2>/dev/null || true
  printf '%s [%s] %s\n' "$(date '+%F %T')" "$(basename "$worktree")" "$*" >> "$log" 2>/dev/null || true
}

warn() {
  printf 'WARN: %s\n' "$*" >&2
  mkdir -p "$(dirname "$log")" 2>/dev/null || true
  printf '%s [%s] WARN: %s\n' "$(date '+%F %T')" "$(basename "$worktree")" "$*" >> "$log" 2>/dev/null || true
}

resolve_primary() {
  local common
  common="$(git -C "$worktree" rev-parse --git-common-dir 2>/dev/null || true)"
  [[ -n "$common" ]] || return 0
  case "$common" in
    /*) ;;
    *)  common="$worktree/$common" ;;
  esac
  if [[ -d "$common" ]]; then
    (cd "$(dirname "$common")" 2>/dev/null && pwd -P) || true
  fi
}

primary="$(resolve_primary)"
if [[ "${BOSUN_ALLOW_PRIMARY:-0}" != "1" && -n "$primary" && "$worktree" == "$primary" ]]; then
  exit 0
fi

[[ -f "$worktree/pyproject.toml" && -f "$worktree/uv.lock" ]] || exit 0

if ! command -v uv >/dev/null 2>&1; then
  warn "uv not found on PATH; skipping worktree .venv setup"
  exit 1
fi

os_name="$(uname -s)"
arch_name="$(uname -m)"

if [[ "$os_name" == "Darwin" ]]; then
  export UV_LINK_MODE="${UV_LINK_MODE:-clone}"
else
  export UV_LINK_MODE="${UV_LINK_MODE:-hardlink}"
fi

# Non-macOS fallback: plain uv sync with hardlinks.
if [[ "$os_name" != "Darwin" ]]; then
  if [[ ! -d "$worktree/.venv" || "$force_refresh" == "1" ]]; then
    say "non-Darwin ($os_name): running uv sync --frozen (UV_LINK_MODE=$UV_LINK_MODE)"
    (cd "$worktree" && uv sync --frozen) || exit 1
  fi
  exit 0
fi

dev_of() {
  /usr/bin/stat -f '%d' "$1" 2>/dev/null || true
}

mount_of() {
  df -P "$1" 2>/dev/null | awk 'NR==2 {print substr($0, index($0, $6))}'
}

wt_dev="$(dev_of "$worktree")"
home_dev="$(dev_of "$HOME")"
internal_root="$HOME/.t3/bosun-venvs"

select_store_root() {
  if [[ -n "${BOSUN_VENV_STORE_ROOT:-}" ]]; then
    mkdir -p "$BOSUN_VENV_STORE_ROOT" 2>/dev/null || return 1
    local explicit_dev
    explicit_dev="$(dev_of "$BOSUN_VENV_STORE_ROOT")"
    if [[ -z "$explicit_dev" || "$explicit_dev" != "$wt_dev" ]]; then
      warn "refusing cross-volume BOSUN_VENV_STORE_ROOT=$BOSUN_VENV_STORE_ROOT"
      return 1
    fi
    printf '%s' "$BOSUN_VENV_STORE_ROOT"
    return 0
  fi

  if [[ -n "$wt_dev" && "$wt_dev" == "$home_dev" ]]; then
    printf '%s' "$internal_root"
    return 0
  fi

  local mnt
  mnt="$(mount_of "$worktree")"
  if [[ -z "$mnt" || "$mnt" == "/" ]]; then
    printf '%s' "$internal_root"
    return 0
  fi
  printf '%s' "$mnt/.bosun-venvs"
}

store_root="$(select_store_root || true)"
if [[ -z "$store_root" ]]; then
  warn "no same-volume APFS store available; running uv sync --frozen"
  (cd "$worktree" && uv sync --frozen) || exit 1
  exit 0
fi

compute_key() {
  local dir="$1"
  local pyver="default"
  [[ -f "$dir/.python-version" ]] && pyver="$(tr -d ' \t\r\n' < "$dir/.python-version")"
  {
    printf 'v1\nos=%s\narch=%s\npy=%s\n' "$os_name" "$arch_name" "$pyver"
    printf -- '---uv.lock---\n'
    cat "$dir/uv.lock"
  } | shasum -a 256 | cut -d' ' -f1
}

acquire_lock() {
  local guard="$1"
  local waited=0
  local owner lock_mtime now
  until mkdir "$guard" 2>/dev/null; do
    owner="$(cat "$guard/pid" 2>/dev/null || true)"
    if [[ -n "$owner" ]] && ! kill -0 "$owner" 2>/dev/null; then
      say "removing stale lock of pid $owner"
      rm -rf "$guard"
      continue
    fi
    if [[ -z "$owner" ]]; then
      lock_mtime="$(/usr/bin/stat -f '%m' "$guard" 2>/dev/null || date +%s)"
      now="$(date +%s)"
      if (( now - lock_mtime > 60 )); then
        rmdir "$guard" 2>/dev/null && continue
      fi
    fi
    (( waited == 0 )) && say "waiting for venv store lock (pid ${owner:-?})"
    (( waited >= lock_wait_s )) && return 1
    sleep 3
    waited=$((waited + 3))
  done
  printf '%s\n' "$$" > "$guard/pid"
  return 0
}

store_ok() {
  local dir="$1"
  local want="$2"
  [[ "$(cat "$dir/.venv/.bosun-store-key" 2>/dev/null)" == "$want" ]] \
    && [[ -x "$dir/.venv/bin/python" && -x "$dir/.venv/bin/pytest" ]]
}

prune_stores() {
  local stores=()
  local d
  while IFS= read -r d; do
    [[ -n "$d" ]] && stores+=("$d")
  done < <(
    for d in "$store_root"/*/; do
      [[ -d "$d" ]] || continue
      d="${d%/}"
      [[ "$(basename "$d")" =~ ^[0-9a-f]{64}$ ]] || continue
      printf '%s %s\n' "$(/usr/bin/stat -f '%m' "$d/.last-used" 2>/dev/null || echo 0)" "$d"
    done | sort -rn | cut -d' ' -f2-
  )

  (( ${#stores[@]} > keep )) || return 0

  local needed=""
  if [[ -n "$primary" ]]; then
    needed="$(git -C "$primary" worktree list --porcelain 2>/dev/null | sed -n 's/^worktree //p' | while IFS= read -r w; do
      local real w_dev
      real="$(cd "$w" 2>/dev/null && pwd -P)" || continue
      w_dev="$(dev_of "$real")"
      [[ "$w_dev" == "$wt_dev" && -f "$real/uv.lock" ]] || continue
      compute_key "$real"
    done | sort -u)"
  fi

  local idx h
  for (( idx = keep; idx < ${#stores[@]}; idx++ )); do
    d="${stores[$idx]}"
    h="$(basename "$d")"
    if [[ -n "$needed" ]] && printf '%s\n' "$needed" | grep -qx "$h"; then
      continue
    fi
    say "prune: removing old venv store ${h:0:12}"
    mv "$d" "$store_root/.trash-${h:0:12}.$$" 2>/dev/null && rm -rf "$store_root/.trash-${h:0:12}.$$"
  done
}

venv="$worktree/.venv"
want_key="$(compute_key "$worktree")"
have_key="$(cat "$venv/.bosun-store-key" 2>/dev/null || true)"

if [[ -d "$venv" && "$have_key" == "$want_key" && -x "$venv/bin/bosun" && "$force_refresh" != "1" ]]; then
  exit 0
fi

if [[ -e "$venv" && "$force_refresh" != "1" && -z "$have_key" ]]; then
  warn "kept existing $venv (no shared-store marker; pass --force-refresh to convert to APFS clone)"
  exit 0
fi

mkdir -p "$store_root" || { (cd "$worktree" && uv sync --frozen); exit $?; }
guard="$store_root/.lock"
if ! acquire_lock "$guard"; then
  warn "venv store lock timed out; falling back to uv sync --frozen"
  (cd "$worktree" && uv sync --frozen)
  exit $?
fi
trap 'rm -rf "$guard"' EXIT

store="$store_root/$want_key"
if ! store_ok "$store" "$want_key"; then
  say "building shared venv store ${want_key:0:12} (UV_LINK_MODE=$UV_LINK_MODE)"
  stage="$(mktemp -d "$store_root/.build-${want_key:0:12}.XXXXXX")" || {
    (cd "$worktree" && uv sync --frozen)
    exit $?
  }
  cp "$worktree/pyproject.toml" "$worktree/uv.lock" "$stage/"
  [[ -f "$worktree/.python-version" ]] && cp "$worktree/.python-version" "$stage/"
  if (cd "$stage" && uv sync --frozen --no-install-project --compile-bytecode) \
     && [[ -x "$stage/.venv/bin/python" && -x "$stage/.venv/bin/pytest" ]]; then
    printf '%s\n' "$want_key" > "$stage/.venv/.bosun-store-key"
    mkdir -p "$store"
    [[ -e "$store/.venv" ]] && mv "$store/.venv" "$stage/.venv.old"
    mv "$stage/.venv" "$store/.venv"
    cp "$worktree/uv.lock" "$store/uv.lock"
    rm -rf "$stage"
    say "built shared venv store ${want_key:0:12}"
  else
    rm -rf "$stage"
    warn "store build failed; falling back to uv sync --frozen"
    (cd "$worktree" && uv sync --frozen)
    exit $?
  fi
fi

touch "$store/.last-used"

tmp="$worktree/.venv.bosun-clone.$$"
if cp -cR "$store/.venv" "$tmp"; then
  if [[ -d "$venv" ]]; then
    stale="$worktree/.venv.bosun-stale.$$"
    mv "$venv" "$stale" && mv "$tmp" "$venv" && rm -rf "$stale"
  else
    mv "$tmp" "$venv"
  fi
  # Rewrite script shebangs in .venv/bin to point at this worktree's Python.
  python3 - "$venv" <<'PY'
import os, sys
venv = sys.argv[1]
bin_dir = os.path.join(venv, "bin")
new_py = ("#!" + os.path.join(venv, "bin", "python")).encode()
for name in os.listdir(bin_dir):
    p = os.path.join(bin_dir, name)
    if os.path.islink(p) or not os.path.isfile(p):
        continue
    try:
        with open(p, "rb") as f:
            first = f.readline()
        if first.startswith(b"#!") and b"/.venv/bin/python" in first and not first.startswith(new_py):
            with open(p, "rb") as f:
                lines = f.readlines()
            suffix = first.split(b"/.venv/bin/python", 1)[1]
            lines[0] = new_py + suffix
            with open(p, "wb") as f:
                f.writelines(lines)
    except OSError:
        pass
PY
  # Install this worktree's editable bosun-watch package offline (only 1 package; site-packages stays CoW-cloned).
  if (cd "$worktree" && uv sync --frozen --offline >/dev/null 2>&1); then
    say "cloned shared venv ${want_key:0:12} into $venv"
  elif (cd "$worktree" && uv sync --frozen >/dev/null 2>&1); then
    say "cloned shared venv ${want_key:0:12} into $venv (synced editable package)"
  else
    warn "cloned venv succeeded but editable install failed"
    exit 1
  fi
else
  rm -rf "$tmp"
  warn "APFS cp -cR failed; falling back to uv sync --frozen"
  (cd "$worktree" && uv sync --frozen) || exit 1
fi

prune_stores
exit 0
