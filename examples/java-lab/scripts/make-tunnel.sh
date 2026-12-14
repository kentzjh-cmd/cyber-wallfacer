#!/usr/bin/env bash
# Keep the SSH tunnels of the Java range alive.
#
# Forward (operator workstation -> range node):
#   127.0.0.1:15085 -> range 127.0.0.1:5080   TLS WAF entry (Nginx + ModSecurity CRS)
#   127.0.0.1:18095 -> range 127.0.0.1:18080  direct target (never exposed publicly)
# Reverse (range node -> operator workstation):
#   range 127.0.0.1:1514 -> operator 127.0.0.1:1514  Wazuh agent event channel
#
# The 1515 enrollment port is deliberately NOT forwarded: the agent's own
# authd already binds it on the range node, and the agent is enrolled.
#
#   examples/java-lab/scripts/make-tunnel.sh
set -euo pipefail

RANGE_HOST="${RANGE_HOST:-tencent-43}"
WAF_PORT="${WAF_PORT:-15085}"
DIRECT_PORT="${DIRECT_PORT:-18095}"

while true; do
  ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
      -o ServerAliveCountMax=3 -o BatchMode=yes \
      -L "127.0.0.1:$WAF_PORT:127.0.0.1:5080" \
      -L "127.0.0.1:$DIRECT_PORT:127.0.0.1:18080" \
      -R 127.0.0.1:1514:127.0.0.1:1514 "$RANGE_HOST"
  echo "[tunnel] ssh exited, retrying in 5s"
  sleep 5
done
