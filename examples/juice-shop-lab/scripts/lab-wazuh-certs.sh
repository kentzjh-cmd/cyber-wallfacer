#!/usr/bin/env bash
# Wallfacer lab helper: generate the Wazuh indexer certificates.
#
# The Wazuh stack of the verification environment bind-mounts the indexer
# certificates into the manager and the indexer containers. They are
# generated locally by the official certs-generator image and are therefore
# never committed (a .pem/.key is a secret file by convention and by the
# repository .gitignore), so a fresh checkout has to generate them once
# before the stack can start.
#
# Two host details make this necessary:
#
# * the indexer refuses to start with the default vm.max_map_count (65530),
#   and the setting is not namespaced, so a privileged container raises it
#   without requiring passwordless sudo;
# * the certs-generator leaves the certificate directory owned by root with
#   mode 0500, so the files are only readable by the docker daemon (which
#   runs as root) and not by the invoking user. The verification therefore
#   runs inside a container as well.
#
# Usage: lab-wazuh-certs.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# COMPOSE may carry arguments (e.g. "docker compose"), so it is kept as one
# word and expanded unquoted on purpose.
COMPOSE="${COMPOSE:-docker compose}"
CERTS_REL="src/wallfacer/lab/assets/compose/wazuh/config/wazuh_indexer_ssl_certs"
CERTS_DIR="${REPO_ROOT}/${CERTS_REL}"
CERTS_COMPOSE="${REPO_ROOT}/src/wallfacer/lab/assets/compose/wazuh/generate-indexer-certs.yml"
REQUIRED_MIN_MAP_COUNT=262144

if [[ ! -f "${CERTS_COMPOSE}" ]]; then
  echo "[lab-wazuh-certs] the certs compose file is missing: ${CERTS_COMPOSE}" >&2
  exit 1
fi

current="$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)"
if [[ "${current}" -lt "${REQUIRED_MIN_MAP_COUNT}" ]]; then
  echo "[lab-wazuh-certs] raising vm.max_map_count (${current} -> ${REQUIRED_MIN_MAP_COUNT})"
  docker run --rm --privileged --pid=host alpine:3.20 \
    sysctl -w "vm.max_map_count=${REQUIRED_MIN_MAP_COUNT}" >/dev/null
fi

echo "[lab-wazuh-certs] generating the indexer certificates into ${CERTS_REL}"
# shellcheck disable=SC2086 # COMPOSE is intentionally a command with arguments
${COMPOSE} -f "${CERTS_COMPOSE}" run --rm generator

# The generator leaves the directory root-owned and mode 0500. The daemon
# reads the certificates as root, so the containers work either way, but a
# non-traversable directory breaks every tool that walks the repository
# (mypy, ruff, ripgrep). The directory therefore gets a traversable mode
# again while the certificate files keep their restrictive 0400 mode.
docker run --rm -v "${REPO_ROOT}:/repo" alpine:3.20 \
    chmod 0755 "/repo/${CERTS_REL}"

# The certificates themselves are verified from inside a container, because
# the invoking user cannot read them.
if ! docker run --rm -v "${REPO_ROOT}:/repo:ro" alpine:3.20 \
    test -f "/repo/${CERTS_REL}/root-ca.pem" \
    -a -f "/repo/${CERTS_REL}/root-ca-manager.pem"; then
  echo "[lab-wazuh-certs] the certificates were not generated" >&2
  exit 1
fi

echo "[lab-wazuh-certs] done"
