#!/usr/bin/env bash
# Create the local secret file of the lab (0600, never committed).
#
# The values of the shared lab services (Wazuh API, Wazuh indexer, Neo4j)
# are taken from an existing lab workspace when one is present; the
# administrator password of the Gogs target is generated.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB_ROOT"

if [[ -f .env.local ]]; then
  echo "$LAB_ROOT/.env.local already exists; leaving it untouched"
  exit 0
fi

api_password=""
neo4j_password=""
for candidate in ../juice-shop-lab/.env.local ../java-lab/.env.local; do
  if [[ -f "$candidate" ]]; then
    api_password="$(grep '^WAZUH_API_PASSWORD=' "$candidate" | cut -d= -f2- || true)"
    neo4j_password="$(grep '^NEO4J_PASSWORD=' "$candidate" | cut -d= -f2- || true)"
    break
  fi
done

umask 077
cat > .env.local <<EOF
# Local-only secrets of the Gogs lab (gitignored, 0600).
WAZUH_API_PASSWORD=$api_password
WAZUH_INDEXER_PASSWORD=SecretPassword
NEO4J_URI=bolt://127.0.0.1:7688
NEO4J_USER=neo4j
NEO4J_PASSWORD=$neo4j_password
GOGS_ADMIN_USER=wallfacer
GOGS_ADMIN_PASSWORD=$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')
GOGS_ADMIN_EMAIL=wallfacer@gogs.lab.local
EOF

echo "wrote $LAB_ROOT/.env.local"
