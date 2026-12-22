# Wallfacer Gogs lab target: a server-style deployment of a real upstream product.
#
# The application is Gogs v0.14.4 installed from the *official release
# tarball* (https://dl.gogs.io), whose sha256 is pinned to the upstream
# checksum file. The upstream installation guide deploys Gogs exactly this
# way on a plain Linux server, so the container reproduces that deployment
# form instead of the upstream docker image.
#
# The released binary is used as is: the application code is NOT modified,
# patched or instrumented. Everything the lab needs (configuration, data
# directory, admin account) is deployment state, not code.
#
# The Wazuh EDR agent is baked into the image so the workload carries its
# own EDR coverage; the agent enrols against the lab manager on first start.
FROM ubuntu:24.04 AS fetch

ARG GOGS_VERSION=0.14.4
# Upstream checksum: https://dl.gogs.io/0.14.4/checksum_sha256.txt
ARG GOGS_SHA256=9ee864cb64688daf3b73cb1ea4b8e871ecf55b0630a50e12918de5ac19b258d0
ARG WAZUH_AGENT_DEB_URL=https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb
# Upstream checksum: https://packages.wazuh.com/4.x/checksums/wazuh/4.14.11/wazuh-agent_4.14.11-1_amd64.deb.sha512
ARG WAZUH_AGENT_DEB_SHA512=be316bf792cf03c5af52d82b989d73771c47d3aab3e847bd97d5bfe65903fb3d510d5959348d69a3d23ab8e648161c716dd07e1d261856538315918e8e370ca6

RUN set -eux; \
    apt-get update -qq; \
    apt-get install -y -qq --no-install-recommends ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*; \
    curl -fsSL -o /tmp/gogs.tar.gz "https://dl.gogs.io/${GOGS_VERSION}/gogs_v${GOGS_VERSION}_linux_amd64.tar.gz"; \
    echo "${GOGS_SHA256}  /tmp/gogs.tar.gz" | sha256sum -c -; \
    mkdir -p /opt; \
    tar xzf /tmp/gogs.tar.gz -C /opt; \
    mv /opt/gogs /opt/gogs-dist; \
    rm -f /tmp/gogs.tar.gz; \
    curl -fsSL -o /tmp/wazuh-agent.deb "${WAZUH_AGENT_DEB_URL}"; \
    echo "${WAZUH_AGENT_DEB_SHA512}  /tmp/wazuh-agent.deb" | sha512sum -c -

FROM ubuntu:24.04

ARG GOGS_VERSION=0.14.4
ENV DEBIAN_FRONTEND=noninteractive \
    GOGS_WORK_DIR=/data/gogs

# A server deployment needs the same runtime dependencies as the upstream
# guide: git for the repositories, sqlite3 for the default database and
# python for the repository hooks.
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      ca-certificates \
      curl \
      git \
      gosu \
      libsqlite3-0 \
      openssh-client\
      procps \
      python3 \
      sqlite3 \
      tzdata \
 && rm -rf /var/lib/apt/lists/*

# The EDR agent lives in the image: the coverage of the workload is part of
# the image instead of a manual step, exactly like the other lab targets.
COPY --from=fetch /tmp/wazuh-agent.deb /tmp/wazuh-agent.deb
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends /tmp/wazuh-agent.deb \
 && rm -f /tmp/wazuh-agent.deb \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i 's|<address>MANAGER_IP</address>|<address>127.0.0.1</address>|' /var/ossec/etc/ossec.conf

COPY --from=fetch /opt/gogs-dist /opt/gogs
RUN groupadd -g 1001 git \
 && useradd -u 1001 -g 1001 -m -d /home/git -s /bin/bash git \
 && mkdir -p /data/gogs/custom/conf /data/gogs/data /data/gogs/log /data/gogs/repositories /var/log/gogs \
 && chown -R git:git /opt/gogs /data/gogs /var/log/gogs

COPY target/entrypoint.sh /usr/local/bin/wallfacer-gogs-entrypoint.sh
COPY target/app.ini.template /opt/gogs/app.ini.template
RUN chmod 0755 /usr/local/bin/wallfacer-gogs-entrypoint.sh

EXPOSE 3000 2222
ENTRYPOINT ["/usr/local/bin/wallfacer-gogs-entrypoint.sh"]
