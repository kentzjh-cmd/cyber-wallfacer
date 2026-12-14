#!/usr/bin/env bash
# Export the read-only WAF snapshot of the Java range node into the workspace.
#
# The snapshot is the ModSecurity configuration the range actually loads plus
# the OWASP CRS rule files it includes, so the WAF layer of the graph carries
# the real enforcement mode (SecRuleEngine) and the real rule set.
#
#   examples/java-lab/scripts/export-waf-snapshot.sh
set -euo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$WORKSPACE/../.." && pwd)"
RANGE_HOST="${RANGE_HOST:-tencent-43}"
OUT_DIR="$WORKSPACE/sources/waf/crs"

mkdir -p "$OUT_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "[waf] exporting the ModSecurity configuration from $RANGE_HOST"
scp -q "$RANGE_HOST":/etc/nginx/modsec-java/modsecurity.conf "$TMP/modsecurity.conf"
scp -q "$RANGE_HOST":/etc/nginx/modsec-java/virtual-patches.conf "$TMP/virtual-patches.conf"
ssh -o BatchMode=yes "$RANGE_HOST" \
  'sudo tar -C / -czf - usr/share/modsecurity-crs/rules etc/modsecurity/crs' \
  | tar -xzf - -C "$TMP"

cp "$TMP/modsecurity.conf" "$TMP/virtual-patches.conf" "$OUT_DIR/"
cp "$TMP/usr/share/modsecurity-crs/rules/"*.conf "$OUT_DIR/"
cp "$TMP/etc/modsecurity/crs/crs-setup.conf" "$OUT_DIR/"

RULES=$(grep -h -c '^SecRule' "$OUT_DIR"/*.conf | awk '{s+=$1} END {print s}')
MODE=$(grep -m1 '^SecRuleEngine' "$OUT_DIR/modsecurity.conf" | awk '{print $2}')
echo "[waf] snapshot: $(ls "$OUT_DIR" | wc -l) files, $RULES SecRule lines, SecRuleEngine=$MODE"
