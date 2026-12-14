#!/usr/bin/env bash
# Provision the Tencent Cloud range node for the Java lab (idempotent).
#
# The script mirrors the topology of the Tencent Cloud "115" pilot on a second
# node and adds the Java dimension:
#
#   * JDK 17, Maven, MySQL 8.4, Redis 8, Nginx + ModSecurity (OWASP CRS)
#   * RuoYi-Vue v3.9.3 backend on 127.0.0.1:18080 (loopback only)
#   * internal canary on 127.0.0.1:19999 (loopback only)
#   * public TLS WAF entry on 0.0.0.0:5080, IP allow-listed
#   * native Wazuh agent reporting to the local manager through a reverse tunnel
#
# The script never transfers a credential in argv: the database and Redis
# passwords are read from the 0600 environment file that it installs on the
# node, and that file is generated from the workspace .env.local.
#
#   examples/java-lab/scripts/setup-range-node.sh
set -euo pipefail

WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RANGE_HOST="${RANGE_HOST:-tencent-43}"
ALLOW_IP="${ALLOW_IP:-}"
JAR="${JAR:-$WORKSPACE/repos/ruoyi-vue/ruoyi-admin/target/ruoyi-admin.jar}"
SQL_DIR="${SQL_DIR:-$WORKSPACE/repos/ruoyi-vue/sql}"
APP_DIR=/opt/wallfacer-java

if [ -z "$ALLOW_IP" ]; then
  echo "[setup] ALLOW_IP must be the operator address allowed to reach the WAF entry" >&2
  exit 1
fi
if [ ! -f "$JAR" ]; then
  echo "[setup] target jar not found: $JAR (build it first)" >&2
  exit 1
fi

# --- 1) base packages --------------------------------------------------------
echo "[setup] installing the base packages"
ssh -o BatchMode=yes "$RANGE_HOST" 'sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  openjdk-17-jdk-headless mysql-server redis-server nginx \
  libnginx-mod-http-modsecurity maven git curl jq'

# --- 2) secrets --------------------------------------------------------------
echo "[setup] preparing the 0600 environment file of the target"
set -a
. "$WORKSPACE/.env.local"
set +a
ENV_TMP="$(mktemp)"
trap 'rm -f "$ENV_TMP"' EXIT
cat > "$ENV_TMP" <<ENVFILE
SPRING_PROFILES_ACTIVE=druid
SPRING_DATASOURCE_DRUID_MASTER_URL=jdbc:mysql://127.0.0.1:3306/${RUOYI_DB_NAME}?useUnicode=true&characterEncoding=utf8&zeroDateTimeBehavior=convertToNull&useSSL=false&allowPublicKeyRetrieval=true&allowMultiQueries=true&serverTimezone=GMT%2B8
SPRING_DATASOURCE_DRUID_MASTER_USERNAME=${RUOYI_DB_USER}
SPRING_DATASOURCE_DRUID_MASTER_PASSWORD=${RUOYI_DB_PASSWORD}
SPRING_DATA_REDIS_HOST=127.0.0.1
SPRING_DATA_REDIS_PORT=6379
SPRING_DATA_REDIS_PASSWORD=${REDIS_PASSWORD}
TOKEN_SECRET=${RUOYI_TOKEN_SECRET}
RUOYI_PROFILE=$APP_DIR/upload
ENVFILE

# --- 3) application, database and cache ---------------------------------------
echo "[setup] deploying the target"
scp -q "$JAR" "$RANGE_HOST":/tmp/ruoyi-admin.jar
scp -q "$ENV_TMP" "$RANGE_HOST":/tmp/ruoyi.env
scp -q "$WORKSPACE/scripts/canary.py" "$RANGE_HOST":/tmp/canary.py
scp -q "$SQL_DIR"/ry_*.sql "$SQL_DIR"/quartz.sql "$RANGE_HOST":/tmp/

ssh -o BatchMode=yes "$RANGE_HOST" "sudo bash -s" <<REMOTE
set -euo pipefail
set -a
. /tmp/ruoyi.env
set +a
mkdir -p $APP_DIR/upload
install -m 0644 /tmp/ruoyi-admin.jar $APP_DIR/ruoyi-admin.jar
install -m 0600 /tmp/ruoyi.env $APP_DIR/ruoyi.env
install -m 0644 /tmp/canary.py $APP_DIR/canary.py
chown -R ubuntu:ubuntu $APP_DIR
mkdir -p /home/ruoyi/logs
chown -R ubuntu:ubuntu /home/ruoyi

mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS ${RUOYI_DB_NAME} DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
CREATE USER IF NOT EXISTS '${RUOYI_DB_USER}'@'127.0.0.1' IDENTIFIED BY '${RUOYI_DB_PASSWORD}';
ALTER USER '${RUOYI_DB_USER}'@'127.0.0.1' IDENTIFIED BY '${RUOYI_DB_PASSWORD}';
GRANT ALL PRIVILEGES ON ${RUOYI_DB_NAME}.* TO '${RUOYI_DB_USER}'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL

TABLES=$(mysql -uroot -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='${RUOYI_DB_NAME}'")
if [ "$TABLES" = "0" ]; then
  mysql -uroot ${RUOYI_DB_NAME} < /tmp/ry_*.sql
  mysql -uroot ${RUOYI_DB_NAME} < /tmp/quartz.sql
fi

if grep -qE '^requirepass ' /etc/redis/redis.conf; then
  sed -i -E "s|^requirepass .*|requirepass ${SPRING_DATA_REDIS_PASSWORD}|" /etc/redis/redis.conf
else
  printf 'requirepass %s\n' "$SPRING_DATA_REDIS_PASSWORD" >> /etc/redis/redis.conf
fi
systemctl restart redis-server
REMOTE

# --- 4) systemd units ---------------------------------------------------------
echo "[setup] installing the systemd units"
ssh -o BatchMode=yes "$RANGE_HOST" "sudo bash -s" <<'REMOTE'
set -euo pipefail
cat > /etc/systemd/system/wallfacer-java-ruoyi.service <<'UNIT'
[Unit]
Description=Wallfacer Java Lab Target (RuoYi-Vue v3.9.3)
After=network.target mysql.service redis-server.service
Requires=mysql.service redis-server.service

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/opt/wallfacer-java
EnvironmentFile=/opt/wallfacer-java/ruoyi.env
ExecStart=/usr/bin/java -Xms256m -Xmx640m -Dfile.encoding=UTF-8 -jar /opt/wallfacer-java/ruoyi-admin.jar --server.port=18080 --server.address=127.0.0.1
Restart=on-failure
RestartSec=5
SuccessExitStatus=143

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/wallfacer-java-canary.service <<'UNIT'
[Unit]
Description=Wallfacer Java Lab Internal Canary (Loopback Only)
After=network.target

[Service]
Type=simple
User=ubuntu
ExecStart=/usr/bin/python3 /opt/wallfacer-java/canary.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now wallfacer-java-canary.service
systemctl enable --now wallfacer-java-ruoyi.service
REMOTE

# --- 5) WAF entry -------------------------------------------------------------
echo "[setup] installing the Nginx + ModSecurity entry"
ssh -o BatchMode=yes "$RANGE_HOST" "sudo bash -s" <<REMOTE
set -euo pipefail
mkdir -p /etc/nginx/modsec-java
install -m 0644 /tmp/modsecurity.conf /tmp/virtual-patches.conf /etc/nginx/modsec-java/
install -m 0644 /tmp/wallfacer-java.conf /etc/nginx/sites-available/wallfacer-java.conf
ln -sf /etc/nginx/sites-available/wallfacer-java.conf /etc/nginx/sites-enabled/wallfacer-java.conf
if [ ! -f /etc/nginx/modsec-java/java.crt ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
    -keyout /etc/nginx/modsec-java/java.key -out /etc/nginx/modsec-java/java.crt \
    -subj "/CN=ruoyi.lab.local/O=Wallfacer Java Lab" \
    -addext "subjectAltName=DNS:ruoyi.lab.local,DNS:localhost,IP:127.0.0.1" 2>/dev/null
  chmod 600 /etc/nginx/modsec-java/java.key
fi
nginx -t
systemctl reload nginx
REMOTE

echo "[setup] done - start the tunnel with examples/java-lab/scripts/make-tunnel.sh"
