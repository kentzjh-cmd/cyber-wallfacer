#!/usr/bin/env bash
# Provision the secret environment of the SearXNG lab.
#
# The script generates a fresh server secret for the target and the matching
# HMAC of the probe URL, then writes both into the workspace .env.local with
# mode 0600. The values never enter the repository: the manifest only names
# the variables, and the probe file only refers to them by name.
#
#   examples/searxng-lab/scripts/make-lab-secrets.sh
set -euo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${WORKSPACE}/.env.local"
PROBE_FILE="${WORKSPACE}/probes/searxng-crs.probes.json"

[[ -f "$PROBE_FILE" ]] || { echo "probe profile not found: $PROBE_FILE" >&2; exit 1; }

SECRET="$(openssl rand -hex 32)"

PROBE_URL="$(python3 - "$PROBE_FILE" <<'PY'
import json
import sys
from pathlib import Path

profile = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for probe in profile.get("probes", []):
    params = probe.get("params") or {}
    if "url" in params:
        print(params["url"])
        break
PY
)"

[[ -n "$PROBE_URL" ]] || { echo "no probe URL found in $PROBE_FILE" >&2; exit 1; }

# The application signs the URL with HMAC-SHA256 over the raw URL bytes.
HMAC="$(printf '%s' "$PROBE_URL" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $NF}')"

umask 077
touch "$ENV_FILE"
chmod 0600 "$ENV_FILE"

python3 - "$ENV_FILE" "$SECRET" "$HMAC" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
secret = sys.argv[2]
hmac = sys.argv[3]

lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
kept = [line for line in lines if not line.startswith(("SEARXNG_SECRET=", "SEARXNG_IMAGE_PROBE_HMAC="))]
kept.extend([f"SEARXNG_SECRET={secret}", f"SEARXNG_IMAGE_PROBE_HMAC={hmac}"])
path.write_text("\n".join(kept) + "\n", encoding="utf-8")
PY

chmod 0600 "$ENV_FILE"
echo "[searxng-lab] wrote the server secret and the probe HMAC to $ENV_FILE (mode 0600)"