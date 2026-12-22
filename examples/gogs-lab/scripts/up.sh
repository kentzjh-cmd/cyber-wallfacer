#!/usr/bin/env bash
# Start the Gogs lab target and its WAF entry.
#
#   examples/gogs-lab/scripts/up.sh
#
# The script is idempotent: the WAF proxy and the target are started with
# docker compose, and the target keeps its work directory in a named volume.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB_ROOT"

if [[ ! -f .env.local ]]; then
  echo "missing $LAB_ROOT/.env.local (copy .env.example and fill it in)" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1091
source .env.local
set +a

echo "[lab] starting the WAF entry"
docker compose -f compose/crs-proxy.compose.yml up -d

echo "[lab] starting the Gogs target"
docker compose -f compose/gogs-target.compose.yml up -d

echo "[lab] waiting for the target to answer on 127.0.0.1:18082"
for _ in $(seq 1 60); do
  if curl -fsS -o /dev/null http://127.0.0.1:18082/; then
    echo "[lab] the target is up"
    exit 0
  fi
  sleep 2
done

echo "[lab][warn] the target did not answer in time; check 'docker logs wallfacer-gogs'" >&2
exit 1
