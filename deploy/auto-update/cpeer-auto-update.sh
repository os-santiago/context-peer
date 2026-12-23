#!/bin/bash
# cpeer-auto-update: deterministic pull-based deployer for the context-peer client on a peer host.
#
# Every run (a systemd timer):
#   1. reads the head of main on GitHub;
#   2. does nothing if it is already deployed, or if its CI is not complete and green;
#   3. installs that exact commit into a fresh venv under releases/<sha>, smoke-tests `cpeer --help`;
#   4. switches the `current` symlink atomically, restarts the listed units, records the sha;
#   5. keeps the 3 most recently deployed releases for rollback (`--rollback`).
# No AI, no secrets: it only reads public repository metadata through `gh` (or anonymous curl).
set -euo pipefail

REPO=${CPEER_AU_REPO:-os-santiago/context-peer}
ROOT=${CPEER_AU_ROOT:-/var/lib/cpeer-auto-update}
PYTHON=${CPEER_AU_PYTHON:-python3}
GH=${CPEER_AU_GH:-gh}
RESTART=${CPEER_AU_RESTART:-}
KEEP=${CPEER_AU_KEEP:-3}

log() { echo "cpeer-auto-update: $*"; }
die() { echo "cpeer-auto-update: $*" >&2; exit 1; }

mkdir -p "$ROOT/releases"
exec 9>"$ROOT/lock"
flock -n 9 || { log "another run holds the lock"; exit 0; }

current_sha() { [ -L "$ROOT/current" ] && basename "$(readlink "$ROOT/current")" || true; }

switch_to() {
  ln -sfn "releases/$1" "$ROOT/current.new"
  mv -T "$ROOT/current.new" "$ROOT/current"
  echo "$1" >>"$ROOT/history"
  for unit in $RESTART; do systemctl try-restart "$unit" || log "restart of $unit failed"; done
  log "deployed $1"
}

if [ "${1:-}" = "--rollback" ]; then
  cur=$(current_sha)
  # Newest earlier release in the deploy history that still exists.
  prev=""
  while read -r h; do
    [ "$h" != "$cur" ] && [ -d "$ROOT/releases/$h" ] && { prev=$h; break; }
  done < <(tac "$ROOT/history" 2>/dev/null || true)
  [ -n "$prev" ] || die "no previous release to roll back to"
  switch_to "$prev"; exit 0
fi

sha=$("$GH" api "repos/$REPO/commits/main" --jq .sha)
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "unexpected main sha"
[ "$sha" = "$(current_sha)" ] && exit 0

# Every check run on the commit must be completed, and none may have failed.
states=$("$GH" api "repos/$REPO/commits/$sha/check-runs?per_page=100" --paginate \
  --jq '.check_runs[] | "\(.status)/\(.conclusion)"')
[ -n "$states" ] || { log "no CI yet for ${sha:0:12}; waiting"; exit 0; }
while read -r s; do
  case "$s" in
    completed/success|completed/skipped|completed/neutral) ;;
    completed/*) log "CI failed for ${sha:0:12} ($s); not deploying"; exit 0 ;;
    *) log "CI still running for ${sha:0:12}; waiting"; exit 0 ;;
  esac
done <<<"$states"

rel="$ROOT/releases/$sha"
# Built at its final path (a venv is not relocatable); `current` only moves after the smoke test.
rm -rf "$rel"
"$PYTHON" -m venv "$rel"
"$rel/bin/pip" install --quiet --disable-pip-version-check "git+https://github.com/$REPO@$sha" \
  || { rm -rf "$rel"; die "install of ${sha:0:12} failed"; }
"$rel/bin/cpeer" --help >/dev/null || { rm -rf "$rel"; die "smoke test of ${sha:0:12} failed"; }

switch_to "$sha"

# Prune: keep the KEEP most recently deployed releases (by history), never the current one.
keep=$(tac "$ROOT/history" | awk '!seen[$0]++' | head -n "$KEEP")
for dir in "$ROOT"/releases/*; do
  name=$(basename "$dir")
  grep -qxF "$name" <<<"$keep" || [ "$name" = "$sha" ] || rm -rf "$dir"
done
