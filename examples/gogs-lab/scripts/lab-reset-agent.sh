#!/usr/bin/env bash
# Remove the stale EDR agent record of the Gogs target from the lab manager.
#
# The Wazuh manager refuses a second registration under the same name, so a
# rebuilt target needs its old record cleared first. This is an operator
# action on the lab's own manager, never a collector mutation.
#
#   examples/gogs-lab/scripts/lab-reset-agent.sh [agent-name|agent-id]
set -euo pipefail

AGENT="${1:-wallfacer-gogs.lab.local}"
MANAGER="${WAZUH_MANAGER_CONTAINER:-wallfacer-wazuh-manager}"

if [[ "${AGENT}" =~ ^[0-9]+$ ]]; then
  agent_id="${AGENT}"
else
  agent_id="$(docker exec "${MANAGER}" /var/ossec/bin/manage_agents -l 2>/dev/null \
    | awk -v name="${AGENT}" '$0 ~ name {gsub(/[^0-9]/, "", $2); print $2; exit}')"
fi

if [[ -z "${agent_id}" ]]; then
  echo "no agent record named ${AGENT} on ${MANAGER}" >&2
  exit 1
fi

echo "[lab] removing the agent record ${agent_id} (${AGENT})"
docker exec "${MANAGER}" /var/ossec/bin/manage_agents -r "${agent_id}"
docker exec "${MANAGER}" /var/ossec/bin/manage_agents -l
