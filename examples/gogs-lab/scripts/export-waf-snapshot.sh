#!/usr/bin/env bash
# Export the WAF rule snapshot of the running CRS proxy.
#
# The rules are read from the live ModSecurity container, so the snapshot
# describes the control plane that actually fronts the target.
#
#   examples/gogs-lab/scripts/export-waf-snapshot.sh
set -euo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINER="${WAF_CONTAINER:-wallfacer-waf-gogs}"
OUT_DIR="${OUT_DIR:-$WORKSPACE/sources/waf/crs}"

mkdir -p "${OUT_DIR}"
echo "[waf] exporting the rules of $CONTAINER"
docker cp "${CONTAINER}:/etc/modsecurity.d/owasp-crs/." "${OUT_DIR}/"
# The snapshot keeps the rule files only: the documentation and the linter
# configuration of the upstream project are not part of the control plane
# evidence and would only bloat the repository.
find "${OUT_DIR}" -type d -name docs -prune -exec rm -rf {} + 2>/dev/null || true
find "${OUT_DIR}" -type f \( -name "*.md" -o -name "*.toml" -o -name "*.example" \) -delete 2>/dev/null || true

echo "[waf] exporting the ModSecurity engine configuration"
docker cp "${CONTAINER}:/etc/modsecurity.d/modsecurity.conf" "${OUT_DIR}/../modsecurity.conf"
echo "[waf] snapshot written to $OUT_DIR"
ls -1 "${OUT_DIR}" | head -20
