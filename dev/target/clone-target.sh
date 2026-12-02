#!/usr/bin/env bash
# Populate the target source checkout used by the code collector.
#
#   dev/target/clone-target.sh [destination]
#
# The Wallfacer code collector reads the target sources from the workspace
# directory so that route handlers and their sinks can be bound together. The
# checkout is *not* vendored into the repository: it is a third-party clone at
# a pinned commit and is therefore fetched on demand.
set -euo pipefail

DEV_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$DEV_ROOT/.." && pwd)"
source "$DEV_ROOT/env.sh"

DEST="${1:-$REPO_ROOT/examples/juice-shop-lab/repos/juice-shop}"
COMMIT="${JUICE_SHOP_COMMIT:-}"

log() { printf '[clone-target] %s\n' "$*"; }
die() { printf '[clone-target][error] %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || die "git is required"

if [[ -d "$DEST/.git" ]]; then
  log "target checkout already present: $DEST"
  if [[ -n "$COMMIT" ]]; then
    current="$(git -C "$DEST" rev-parse HEAD)"
    if [[ "$current" != "$COMMIT" ]]; then
      log "fetching pinned commit $COMMIT"
      git -C "$DEST" fetch --depth 1 origin "$COMMIT" || git -C "$DEST" fetch origin
      git -C "$DEST" checkout --detach "$COMMIT"
    fi
  fi
  log "commit: $(git -C "$DEST" rev-parse --short HEAD)"
  exit 0
fi

mkdir -p "$(dirname "$DEST")"
log "cloning $JUICE_SHOP_REPO -> $DEST"
git clone --depth 1 "$JUICE_SHOP_REPO" "$DEST" >/dev/null

if [[ -n "$COMMIT" ]]; then
  log "checking out pinned commit $COMMIT"
  git -C "$DEST" fetch --depth 1 origin "$COMMIT" || git -C "$DEST" fetch origin
  git -C "$DEST" checkout --detach "$COMMIT"
fi

log "commit: $(git -C "$DEST" rev-parse --short HEAD)"
