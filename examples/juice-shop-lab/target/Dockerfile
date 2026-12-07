# Wallfacer lab target image with the Wazuh EDR agent preinstalled.
#
# The agent is baked into the image instead of being installed at runtime so
# that the EDR coverage of the verification target survives a rebuild of the
# lab. Enrolment happens on first start: the entrypoint registers against
# the manager declared by the environment and then starts the daemons.
FROM ubuntu:24.04

# The agent package is not committed to the repository; fetch it into this
# directory before the build:
#   curl -fsSL -o wazuh-agent_4.14.11-1_amd64.deb \
#     https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb
ARG WAZUH_AGENT_DEB=wazuh-agent_4.14.11-1_amd64.deb
COPY ${WAZUH_AGENT_DEB} /tmp/wazuh-agent.deb

RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends /tmp/wazuh-agent.deb \
    && rm -f /tmp/wazuh-agent.deb \
    && rm -rf /var/lib/apt/lists/*

# The manager address is a placeholder: the entrypoint rewrites it from the
# WAZUH_MANAGER environment variable before the agent starts.
RUN sed -i 's|<address>MANAGER_IP</address>|<address>127.0.0.1</address>|' /var/ossec/etc/ossec.conf

COPY entrypoint.sh /usr/local/bin/wallfacer-target-entrypoint.sh
RUN chmod 0755 /usr/local/bin/wallfacer-target-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/wallfacer-target-entrypoint.sh"]
