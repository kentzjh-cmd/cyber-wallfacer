#!/usr/bin/env bash
# Wallfacer Gogs lab target entrypoint.
#
# Two jobs, in this order:
#   1. enrol and start the baked-in Wazuh EDR agent against the lab manager;
#   2. render the deployment configuration and start the unmodified Gogs
#      release binary.
#
# Nothing here touches the application code: the released binary is executed
# as it was built and published by upstream.
set -euo pipefail

MANAGER="${WAZUH_MANAGER:-127.0.0.1}"
AGENT_NAME="${WAZUH_AGENT_NAME:-$(hostname)}"
WORK_DIR="${GOGS_WORK_DIR:-/data/gogs}"
GOGS_BIN=/opt/gogs/gogs
GOGS_TEMPLATE=/opt/gogs/app.ini.template
CONF="${WORK_DIR}/custom/conf/app.ini"
SECRET_FILE="${WORK_DIR}/custom/conf/secret.key"

log() { echo "[wallfacer-gogs] $*"; }
warn() { echo "[wallfacer-gogs][warn] $*" >&2; }

# --- 1. EDR agent ------------------------------------------------------------
log "wazuh manager=${MANAGER} agent=${AGENT_NAME}"

# The manager address in the image is a placeholder; the entrypoint rewrites
# it from the environment before the agent starts.
sed -i "s|<address>.*</address>|<address>${MANAGER}</address>|" /var/ossec/etc/ossec.conf

# Enrol once. The lab manager runs authd with use_password=no, so the agent
# needs no shared secret. A rebuilt target reuses the same agent name and
# the manager refuses a duplicate name while the old record exists; that is
# an operator action on the lab manager, not a collector mutation.
if [[ ! -s /var/ossec/etc/client.keys ]]; then
  log "enrolling the wazuh agent"
  if ! /var/ossec/bin/agent-auth -m "${MANAGER}" -A "${AGENT_NAME}" -G default; then
    warn "enrolment failed: the manager refuses a duplicate agent name."
    warn "clear the stale record with scripts/lab-reset-agent.sh on the host, then restart."
  fi
fi

if [[ -s /var/ossec/etc/client.keys ]]; then
  log "starting the wazuh agent daemons"
  /var/ossec/bin/wazuh-control start || warn "the wazuh agent failed to start; continuing"
fi

# --- 2. Gogs deployment state -----------------------------------------------
mkdir -p "${WORK_DIR}/custom/conf" "${WORK_DIR}/data" "${WORK_DIR}/log" "${WORK_DIR}/repositories" "${WORK_DIR}/ssh"
chown -R git:git "${WORK_DIR}"

random_hex() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# The server secret is generated once and then kept in the work directory
# volume, so a restart of the container keeps the existing sessions. A
# configuration rendered by an older template is migrated here: its secret
# is taken over instead of being replaced.
if [[ ! -s "${SECRET_FILE}" && -s "${CONF}" ]]; then
  legacy_secret="$(sed -n 's/^SECRET_KEY *= *//p' "${CONF}" | head -1)"
  if [[ -n "${legacy_secret}" ]]; then
    log "taking over the server secret of the existing configuration"
    umask 077
    printf '%s\n' "${legacy_secret}" > "${SECRET_FILE}"
    chown git:git "${SECRET_FILE}"
  fi
fi

if [[ ! -s "${SECRET_FILE}" ]]; then
  log "generating the server secret"
  umask 077
  printf '%s\n' "$(random_hex)" > "${SECRET_FILE}"
  chown git:git "${SECRET_FILE}"
fi
secret_key="$(cat "${SECRET_FILE}")"

# The configuration is deployment state, not application code. It is
# rendered from the template on every start, so an updated template always
# reaches the running target; the server secret is the only part that is
# carried over from the previous rendering.
log "rendering the Gogs configuration"
  sed -e "s|__EXTERNAL_URL__|${GOGS_ROOT_URL:-http://gogs.lab.local:18082/}|g" \
      -e "s|__DOMAIN__|${GOGS_DOMAIN:-gogs.lab.local}|g" \
      -e "s|__HTTP_PORT__|${GOGS_HTTP_PORT:-3000}|g" \
      -e "s|__DB_PATH__|${WORK_DIR}/data/gogs.db|g" \
      -e "s|__REPO_ROOT__|${WORK_DIR}/repositories|g" \
      -e "s|__LOG_ROOT__|${WORK_DIR}/log|g" \
      -e "s|__SECRET_KEY__|${secret_key}|g" \
      "${GOGS_TEMPLATE}" > "${CONF}"
chown git:git "${CONF}"

# The administrator of the lab target is created on first start. The
# credentials come from the container environment, never from the image.
if [[ -n "${GOGS_ADMIN_PASSWORD:-}" ]]; then
  if gosu git "${GOGS_BIN}" admin create-user \
        --name "${GOGS_ADMIN_USER:-wallfacer}" \
        --password "${GOGS_ADMIN_PASSWORD}" \
        --email "${GOGS_ADMIN_EMAIL:-wallfacer@gogs.lab.local}" \
        --admin \
        --config "${CONF}"; then
    log "administrator created"
  else
    log "administrator already present"
  fi
fi

log "starting Gogs on 0.0.0.0:${GOGS_HTTP_PORT:-3000}"
# The application resolves its relative paths (data, sessions, log) against the
# working directory, exactly like the upstream systemd unit does.
cd "${WORK_DIR}"
exec gosu git "${GOGS_BIN}" web --config "${CONF}"
