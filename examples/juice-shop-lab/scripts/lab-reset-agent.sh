#!/usr/bin/env bash
# Wallfacer lab helper: reset the Wazuh agent record of the verification target.
#
# The Wazuh authd service refuses to enrol a second agent under a name that
# already exists, so a rebuilt target cannot re-enrol under its stable name.
# This helper removes the stale record of the lab's own agent on the lab's
# own manager before the target is rebuilt.
#
# It is an operator action on the lab's declared control plane. The read-only
# collector in wallfacer.collectors.live.wazuh never performs it.
#
# Usage: lab-reset-agent.sh [agent-name]
set -euo pipefail

MANAGER_CONTAINER="${WAZUH_MANAGER_CONTAINER:-wallfacer-wazuh-manager}"
AGENT_NAME="${1:-${WAZUH_AGENT_NAME:-wallfacer-target.lab.local}}"

if ! docker inspect "${MANAGER_CONTAINER}" >/dev/null 2>&1; then
  echo "[lab-reset-agent] the manager container ${MANAGER_CONTAINER} is not running"
  exit 0
fi

ids="$(docker exec "${MANAGER_CONTAINER}" /var/ossec/bin/manage_agents -l 2>/dev/null \
  | awk -v name="${AGENT_NAME}" '$0 ~ name {gsub(/[^0-9]/, "", $2); print $2}')"

if [[ -z "${ids}" ]]; then
  echo "[lab-reset-agent] no stale record for ${AGENT_NAME}"
  exit 0
fi

for id in ${ids}; do
  echo "[lab-reset-agent] removing the stale agent record ${id} (${AGENT_NAME})"
  printf '%s\ny\n' "${id}" | docker exec -i "${MANAGER_CONTAINER}" \
    /var/ossec/bin/manage_agents -r "${id}" >/dev/null 2>&1 || true
done

echo "[lab-reset-agent] done"
