#!/usr/bin/env bash
# Build the committed Trivy baseline of the running SearXNG target.
#
# The baseline is a runtime baseline, not a base image baseline: the scan
# runs against the real filesystem of the running container, so the Python
# dependencies that the workload installed are part of the result.
#
#   examples/searxng-lab/scripts/make-baseline.sh
set -euo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$WORKSPACE/../.." && pwd)"
CONTAINER="${CONTAINER:-wallfacer-searxng}"
OUT_FILE="${OUT_FILE:-$WORKSPACE/sources/baseline/trivy_target.json}"
RAW_FILE="$(mktemp)"
ROOTFS="$(mktemp -d)"

cleanup() {
  rm -rf "$ROOTFS" "$RAW_FILE"
}
trap cleanup EXIT

echo "[baseline] exporting the filesystem of $CONTAINER"
docker export "$CONTAINER" | tar -x -C "$ROOTFS"

echo "[baseline] scanning the exported filesystem"
trivy fs --format json --scanners vuln --quiet "$ROOTFS" > "$RAW_FILE"

echo "[baseline] projecting the report onto the collector field set"
python3 "$REPO_ROOT/scripts/make-trivy-fixture.py" "$RAW_FILE" "$OUT_FILE"