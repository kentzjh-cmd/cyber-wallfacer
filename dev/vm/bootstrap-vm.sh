#!/usr/bin/env bash
# Runs INSIDE the KVM target host (installed by cloud-init at first boot).
#
# Responsibilities:
#   1. install Node.js 22 (npmmirror binary, no apt dependency)
#   2. unpack the Juice Shop source shipped on the CD-ROM image
#   3. npm ci (postinstall builds the Angular frontend and the server bundle)
#   4. run the target under systemd as an unprivileged service account
#
# Everything is idempotent: re-running the script keeps the existing install.
set -euo pipefail

# cloud-init writes the lab settings; the defaults keep the script standalone.
if [[ -f /etc/wallfacer/bootstrap.env ]]; then
  # shellcheck disable=SC1091
  . /etc/wallfacer/bootstrap.env
fi

NODE_VERSION="${JUICE_SHOP_NODE_VERSION:-v22.22.3}"
NODE_MIRROR="${JUICE_SHOP_NODE_MIRROR:-https://npmmirror.com/mirrors/node}"
NPM_REGISTRY="${JUICE_SHOP_REGISTRY:-https://registry.npmmirror.com}"
APP_DIR=/srv/juice-shop
APP_USER=juiceshop
SRC_CD=/dev/sr0

log() { printf '[bootstrap] %s\n' "$*"; }
die() { printf '[bootstrap][error] %s\n' "$*" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive

# --- 1. wait for the network ---------------------------------------------------
log "waiting for network"
for _ in $(seq 1 60); do
  if getent hosts registry.npmmirror.com >/dev/null 2>&1 || ping -c1 -W1 192.168.56.1 >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

# --- 2. node.js -----------------------------------------------------------------
install_node() {
  local arch="$1"
  case "$arch" in
    x86_64) node_arch="x64" ;;
    aarch64) node_arch="arm64" ;;
    *) die "unsupported arch $arch" ;;
  esac
  local tarball="node-${NODE_VERSION}-linux-${node_arch}.tar.xz"
  local url="${NODE_MIRROR}/${NODE_VERSION}/${tarball}"
  log "downloading $url"
  curl -fL --retry 3 --retry-delay 3 -o "/tmp/${tarball}" "$url" || die "node download failed"
  tar -xJf "/tmp/${tarball}" -C /usr/local --strip-components=1
  rm -f "/tmp/${tarball}"
  hash -r
}

current_node_version() {
  [[ -x /usr/local/bin/node ]] && /usr/local/bin/node -v 2>/dev/null || true
}

if [[ "$(current_node_version)" != "${NODE_VERSION}" ]]; then
  log "installing node ${NODE_VERSION} (current: $(current_node_version || echo none))"
  install_node "$(uname -m)"
fi
log "node $(node -v), npm $(npm -v)"

# --- 3. application source ------------------------------------------------------
if [[ ! -f "$APP_DIR/package.json" ]]; then
  unpacked=0
  mkdir -p /mnt/wallfacer-src
  for dev in /dev/sr0 /dev/sr1 /dev/sr2 /dev/sdb1; do
    [[ -e "$dev" ]] || continue
    if mount -o ro "$dev" /mnt/wallfacer-src 2>/dev/null; then
      if [[ -f /mnt/wallfacer-src/juice-shop-src.tar.gz ]]; then
        log "unpacking source from $dev"
        mkdir -p /srv
        tar -xzf /mnt/wallfacer-src/juice-shop-src.tar.gz -C /srv || die "cannot unpack source"
        unpacked=1
        umount /mnt/wallfacer-src
        break
      fi
      umount /mnt/wallfacer-src
    fi
  done
  if [[ "$unpacked" == "1" && -d "/srv/juice-shop" ]]; then
    mv /srv/juice-shop "$APP_DIR"
  elif [[ "$unpacked" != "1" ]]; then
    log "no source CD found, falling back to git clone"
    git clone --depth 1 "${JUICE_SHOP_REPO:-https://github.com/juice-shop/juice-shop.git}" "$APP_DIR" \
      || die "cannot clone juice shop source"
  fi
fi
log "application source at $APP_DIR"

# --- 4. dependencies ------------------------------------------------------------
# The marker keeps the (slow) install idempotent: it is only redone when the
# node version changed or the install never completed.
NPM_MARKER=/var/lib/wallfacer/npm-deps.done
NPM_MARKER_VERSION="$(cat "$NPM_MARKER" 2>/dev/null || true)"
if [[ "$NPM_MARKER_VERSION" != "$NODE_VERSION" ]]; then
  log "installing npm dependencies (builds the Angular frontend, expect several minutes)"
  cd "$APP_DIR"
  npm config set registry "$NPM_REGISTRY"
  rm -rf node_modules
  npm ci --no-audit --no-fund || die "npm ci failed"
  mkdir -p "$(dirname "$NPM_MARKER")"
  printf '%s' "$NODE_VERSION" >"$NPM_MARKER"
fi

# --- 5. service account ---------------------------------------------------------
id -u "$APP_USER" >/dev/null 2>&1 || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$APP_USER"

# --- 6. systemd unit ------------------------------------------------------------
cat >/etc/systemd/system/juice-shop.service <<'UNIT'
[Unit]
Description=OWASP Juice Shop target (white-box lab instance)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=juiceshop
Group=juiceshop
WorkingDirectory=/srv/juice-shop
Environment=NODE_ENV=production
Environment=PORT=3000
Environment=HOST=127.0.0.1
Environment=PROTECT_FRESH_JUICE_SHOP_DB=1
ExecStart=/usr/local/bin/node build/app
Restart=always
RestartSec=5
StandardOutput=append:/var/log/juice-shop.log
StandardError=append:/var/log/juice-shop.log
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT

mkdir -p /var/log
touch /var/log/juice-shop.log
chown "$APP_USER:$APP_USER" /var/log/juice-shop.log
chown -R "$APP_USER:$APP_USER" "$APP_DIR"
systemctl daemon-reload
systemctl enable juice-shop
systemctl restart juice-shop

# --- 7. wait for the API ---------------------------------------------------------
log "waiting for the target API on 127.0.0.1:3000"
ready=0
for _ in $(seq 1 90); do
  if curl -fsS --max-time 3 "http://127.0.0.1:3000/rest/products/search?q=" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 3
done
if [[ "$ready" != "1" ]]; then
  log "target did not become ready; last log lines:"
  tail -n 40 /var/log/juice-shop.log || true
  die "juice shop did not start"
fi

curl -fsS "http://127.0.0.1:3000/rest/products/search?q=" -o /tmp/probe.json || true
log "target ready: $(head -c 120 /tmp/probe.json 2>/dev/null || echo '{}')"
mkdir -p /etc/wallfacer
date -Is >/etc/wallfacer/bootstrap.done
log "bootstrap finished"
