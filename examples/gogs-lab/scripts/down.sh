#!/usr/bin/env bash
# Stop the Gogs lab target and its WAF entry (the volumes are kept).
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB_ROOT"

docker compose -f compose/gogs-target.compose.yml down
docker compose -f compose/crs-proxy.compose.yml down
