#!/usr/bin/env bash
# Build the KVM target host used by the Wallfacer local dev lab.
#
# Creates:
#   $LAB_STATE_DIR/vm/noble-server-cloudimg-amd64.img   base cloud image
#   $LAB_STATE_DIR/vm/target.qcow2                       writable overlay disk
#   $LAB_STATE_DIR/vm/seed.iso                           cloud-init seed
#   $LAB_STATE_DIR/vm/juice-shop-src.iso                 Juice Shop source CD
#   $LAB_STATE_DIR/vm/id_ed25519                         SSH key for the target
#
# The Juice Shop checkout is cloned on the host (white-box source for the
# Wallfacer code collector) and shipped into the VM as a CD-ROM image so the
# running target is byte-identical to the analysed source.
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/env.sh"

STATE_DIR="$LAB_STATE_DIR/vm"
CLOUD_IMG="$STATE_DIR/noble-server-cloudimg-amd64.img"
DISK_IMG="$VM_DISK_IMAGE"
SEED_ISO="$STATE_DIR/seed.iso"
SRC_ISO="$STATE_DIR/juice-shop-src.iso"
SSH_KEY="$VM_SSH_KEY"
REPO_DIR="$WORKSPACE_DIR/repos/juice-shop"

log() { printf '[build-vm] %s\n' "$*"; }
die() { printf '[build-vm][error] %s\n' "$*" >&2; exit 1; }

mkdir -p "$STATE_DIR" "$VM_SNAPSHOT_DIR"

# --- 1. base cloud image ------------------------------------------------------
if [[ ! -f "$CLOUD_IMG" ]]; then
  log "downloading cloud image: $VM_IMAGE_URL"
  curl -fL --retry 3 --retry-delay 5 -o "$CLOUD_IMG.part" "$VM_IMAGE_URL" \
    || die "cloud image download failed"
  mv "$CLOUD_IMG.part" "$CLOUD_IMG"
fi
log "cloud image ready: $(du -h "$CLOUD_IMG" | cut -f1)"

# --- 2. ssh key ----------------------------------------------------------------
if [[ ! -f "$SSH_KEY" ]]; then
  log "generating ssh key: $SSH_KEY"
  ssh-keygen -t ed25519 -N "" -f "$SSH_KEY" -C "wallfacer-target" >/dev/null
fi
PUB_KEY="$(cat "${SSH_KEY}.pub")"

# --- 3. juice shop source ------------------------------------------------------
if [[ ! -d "$REPO_DIR/.git" ]]; then
  log "cloning juice shop source -> $REPO_DIR"
  mkdir -p "$(dirname "$REPO_DIR")"
  git clone --depth 1 "$JUICE_SHOP_REPO" "$REPO_DIR" \
    || die "juice shop clone failed"
fi
if [[ -n "$JUICE_SHOP_COMMIT" ]]; then
  git -C "$REPO_DIR" fetch --depth 1 origin "$JUICE_SHOP_COMMIT" \
    && git -C "$REPO_DIR" checkout -q "$JUICE_SHOP_COMMIT" \
    || die "cannot checkout $JUICE_SHOP_COMMIT"
fi
JUICE_COMMIT="$(git -C "$REPO_DIR" rev-parse HEAD)"
log "juice shop source @ $JUICE_COMMIT"

# Ship the source (without node_modules / build output) as a CD-ROM image.
log "packing juice shop source -> $SRC_ISO"
SRC_TAR="$STATE_DIR/juice-shop-src.tar.gz"
tar -C "$(dirname "$REPO_DIR")" \
  --exclude='node_modules' --exclude='.git' --exclude='dist' \
  -czf "$SRC_TAR" "$(basename "$REPO_DIR")"
genisoimage -quiet -o "$SRC_ISO" -graft-points "$SRC_TAR"

# --- 4. writable overlay disk --------------------------------------------------
if [[ ! -f "$DISK_IMG" ]]; then
  log "creating overlay disk: $DISK_IMG (${VM_DISK_GB}G)"
  qemu-img create -f qcow2 -F qcow2 -b "$CLOUD_IMG" "$DISK_IMG" "${VM_DISK_GB}G" \
    || die "qemu-img create failed"
fi

# --- 5. cloud-init seed --------------------------------------------------------
log "rendering cloud-init seed"
cat >"$STATE_DIR/user-data.yaml" <<EOF
#cloud-config
hostname: ${VM_NAME}
fqdn: ${VM_NAME}.lab.local
manage_etc_hosts: true
users:
  - name: ${VM_USER}
    groups: [adm, sudo]
    shell: /bin/bash
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    lock_passwd: true
    ssh_authorized_keys:
      - ${PUB_KEY}
ssh_pwauth: false
disable_root: true
growpart:
  mode: auto
  devices: ["/"]
resize_rootfs: true
package_update: false
packages:
  - ca-certificates
  - curl
  - jq
  - git
  - build-essential
  - python3
  - python3-venv
  - sqlite3
  - libsqlite3-0
  - net-tools
  - iproute2
write_files:
  - path: /etc/wallfacer/bootstrap.sh
    permissions: "0755"
    encoding: b64
    content: $(base64 -w0 "$DEV_ROOT/vm/bootstrap-vm.sh")
  - path: /etc/wallfacer/bootstrap.env
    permissions: "0644"
    content: |
      JUICE_SHOP_NODE_VERSION=${JUICE_SHOP_NODE_VERSION}
      JUICE_SHOP_NODE_MIRROR=${JUICE_SHOP_NODE_MIRROR}
      JUICE_SHOP_REGISTRY=${JUICE_SHOP_REGISTRY}
      JUICE_SHOP_REPO=${JUICE_SHOP_REPO}
runcmd:
  - [ bash, -lc, "/etc/wallfacer/bootstrap.sh >/var/log/wallfacer-bootstrap.log 2>&1" ]
  - [ bash, -lc, "touch /var/lib/cloud/instance/boot-finished-wallfacer" ]
final_message: "wallfacer target bootstrap finished"
EOF

# A fresh instance id makes cloud-init re-run its modules on an existing disk,
# so rebuilding the seed re-provisions the target instead of being ignored.
cat >"$STATE_DIR/meta-data.yaml" <<EOF
instance-id: wallfacer-target-$(date +%Y%m%d%H%M%S)
local-hostname: ${VM_NAME}
EOF

cloud-localds "$SEED_ISO" "$STATE_DIR/user-data.yaml" "$STATE_DIR/meta-data.yaml"
log "seed image: $SEED_ISO"

cat <<EOF

[build-vm] target host is ready to boot:
  image    : $DISK_IMG
  seed     : $SEED_ISO
  source cd: $SRC_ISO
  ssh key  : $SSH_KEY
  juice src: $JUICE_COMMIT

Next:
  source dev/env.sh
  $DEV_ROOT/vm/vmctl.sh start
EOF
