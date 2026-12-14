#!/usr/bin/env bash
# Build the committed Trivy baseline of the Java target.
#
# The scan runs against the target source tree, so the Maven dependency graph
# of the deployed application is part of the result: the baseline collector
# turns every "lang-pkgs / pom" finding into a component CVE node, and the CVE
# verifier decides whether the affected package is reachable in the code.
#
#   examples/java-lab/scripts/make-baseline.sh
set -euo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$WORKSPACE/../.." && pwd)"
TARGET_DIR="${TARGET_DIR:-$WORKSPACE/repos/ruoyi-vue}"
OUT_FILE="${OUT_FILE:-$WORKSPACE/sources/baseline/trivy_target.json}"
RAW_FILE="$(mktemp)"
trap 'rm -f "$RAW_FILE"' EXIT

if [ ! -d "$TARGET_DIR" ]; then
  echo "[baseline] target source not found: $TARGET_DIR" >&2
  exit 1
fi

echo "[baseline] scanning $TARGET_DIR"
trivy fs --format json --scanners vuln --quiet "$TARGET_DIR" > "$RAW_FILE"

echo "[baseline] projecting the report onto the collector field set"
python3 "$REPO_ROOT/scripts/make-trivy-fixture.py" "$RAW_FILE" "$OUT_FILE"
