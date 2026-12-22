#!/usr/bin/env bash
# Build the committed Trivy baseline of the running Gogs target.
#
# The baseline is a runtime baseline, not a base image baseline: the scan
# runs against the real filesystem of the running container, so the packages
# the deployment installed (git, sqlite3, the EDR agent) are part of the
# result.
#
#   examples/gogs-lab/scripts/make-baseline.sh
set -euo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$WORKSPACE/../.." && pwd)"
CONTAINER="${CONTAINER:-wallfacer-gogs}"
OUT_FILE="${OUT_FILE:-$WORKSPACE/sources/baseline/trivy_target.json}"
RAW_FILE="$(mktemp)"
ROOTFS="$(mktemp -d)"

cleanup() {
  rm -rf "${ROOTFS}" "${RAW_FILE}"
}
trap cleanup EXIT

echo "[baseline] exporting the filesystem of $CONTAINER"
docker export "$CONTAINER" | tar -x -C "$ROOTFS"

echo "[baseline] scanning the exported filesystem"
trivy fs --format json --scanners vuln --quiet "$ROOTFS" > "$RAW_FILE"

echo "[baseline] projecting the report onto the collector field set"
ARTIFACT_NAME="${ARTIFACT_NAME:-$(docker inspect --format '{{.Config.Image}}' "$CONTAINER" 2>/dev/null || echo "$CONTAINER")}"
python3 "$REPO_ROOT/scripts/make-trivy-fixture.py" --artifact-name "$ARTIFACT_NAME" "$RAW_FILE" "$OUT_FILE"
