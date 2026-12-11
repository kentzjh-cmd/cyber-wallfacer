#!/usr/bin/env bash
# Run the lab SAST scan over the target source tree and normalise the SARIF.
#
#   dev/sast/run-semgrep.sh [target-dir] [output-file]
#
# The scan combines the semgrep registry packs with the lab rules shipped in
# dev/sast/lab.rules.yaml. The resulting SARIF is rewritten so every artifact
# URI is relative to the scanned repository, which keeps the evidence readable
# and lets the Wallfacer code collector match sinks against source files.
set -euo pipefail

DEV_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$DEV_ROOT/.." && pwd)"
TARGET_DIR="${1:-$REPO_ROOT/examples/juice-shop-lab/repos/juice-shop}"
OUT_FILE="${2:-$REPO_ROOT/examples/juice-shop-lab/sources/code/semgrep.sarif.json}"
SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:latest}"
# Additional registry packs can be requested per project, e.g.
#   SEMGREP_EXTRA_CONFIGS="p/security-audit p/owasp-top-ten"
SEMGREP_EXTRA_CONFIGS="${SEMGREP_EXTRA_CONFIGS:-}"
RAW_DIR="$(mktemp -d)"

command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }
[[ -d "$TARGET_DIR" ]] || { echo "target not found: $TARGET_DIR" >&2; exit 1; }

echo "[sast] scanning $TARGET_DIR"
EXTRA_CONFIG_ARGS=()
for pack in $SEMGREP_EXTRA_CONFIGS; do
  EXTRA_CONFIG_ARGS+=(--config "$pack")
done

docker run --rm \
  -v "$(cd "$TARGET_DIR" && pwd):/workspace:ro" \
  -v "$RAW_DIR:/out" \
  -v "$DEV_ROOT/sast:/rules:ro" \
  "$SEMGREP_IMAGE" \
  semgrep scan \
    --sarif \
    --output /out/semgrep.raw.sarif.json \
    --config p/default \
    "${EXTRA_CONFIG_ARGS[@]}" \
    --config /rules/lab.rules.yaml \
    --metrics off \
    --disable-version-check \
    --exclude '**/node_modules/**' \
    --exclude '**/.github/**' \
    --exclude '**/terraform/**' \
    --exclude '**/test/**' \
    --exclude '**/tests/**' \
    --exclude '**/data/static/**' \
    --exclude '**/frontend/**' \
    /workspace

echo "[sast] normalising artifact URIs"
mkdir -p "$(dirname "$OUT_FILE")"
python3 - "$RAW_DIR/semgrep.raw.sarif.json" "$OUT_FILE" <<'PY'
import json
import sys
from pathlib import Path

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
data = json.loads(src.read_text(encoding="utf-8"))


def normalise(uri: str) -> str:
    for prefix in ("/workspace/", "workspace/"):
        if uri.startswith(prefix):
            return uri[len(prefix) :]
    return uri


count = 0
for run in data.get("runs", []):
    for result in run.get("results", []):
        for loc in result.get("locations", []):
            phys = loc.get("physicalLocation", {})
            art = phys.get("artifactLocation")
            if isinstance(art, dict) and "uri" in art:
                art["uri"] = normalise(str(art["uri"]))
                count += 1
    for art in run.get("artifacts", []) or []:
        if isinstance(art, dict) and "location" in art:
            loc = art["location"]
            if isinstance(loc, dict) and "uri" in loc:
                loc["uri"] = normalise(str(loc["uri"]))

dst.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"[sast] wrote {dst} ({count} locations normalised)")
PY

rm -rf "$RAW_DIR"
