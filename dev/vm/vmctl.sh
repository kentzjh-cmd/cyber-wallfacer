#!/usr/bin/env bash
# Lifecycle control for the KVM target host.
#
#   vmctl.sh build     build the disk image, cloud-init seed and source CD
#   vmctl.sh start     boot the target (background, headless)
#   vmctl.sh stop      graceful shutdown
#   vmctl.sh status    show VM state, IP and target health
#   vmctl.sh ssh CMD   run a command inside the target
#   vmctl.sh console   attach to the serial console
#   vmctl.sh snapshot  create a qcow2 snapshot of the current state
#   vmctl.sh destroy   remove the VM disk and state
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/env.sh"

STATE_DIR="$LAB_STATE_DIR/vm"
DISK_IMG="$VM_DISK_IMAGE"
SEED_ISO="$STATE_DIR/seed.iso"
SRC_ISO="$STATE_DIR/juice-shop-src.iso"
PID_FILE="$STATE_DIR/qemu.pid"
LOG_FILE="$STATE_DIR/qemu.log"
SERIAL_SOCK="$STATE_DIR/serial.sock"
SSH_KEY="$VM_SSH_KEY"
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10"

log() { printf '[vmctl] %s\n' "$*"; }
die() { printf '[vmctl][error] %s\n' "$*" >&2; exit 1; }

# The QEMU user-mode network does not forward inbound traffic to the guest
# address, so the only reachable SSH endpoint is the hostfwd on the loopback.
vm_ip() { printf '%s' "$VM_HOST"; }
ssh_host() { printf '127.0.0.1'; }

ssh_cmd() {
  ssh $SSH_OPTS -i "$SSH_KEY" -p "$VM_SSH_PORT" "${VM_USER}@$(ssh_host)" "$@"
}

wait_for_ssh() {
  local tries="${1:-60}"
  for _ in $(seq 1 "$tries"); do
    if ssh_cmd true >/dev/null 2>&1; then
      return 0
    fi
    sleep 5
  done
  return 1
}

cmd_start() {
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    log "target already running (pid $(cat "$PID_FILE"))"
    return 0
  fi
  [[ -f "$DISK_IMG" ]] || die "no disk image, run: $DEV_ROOT/vm/build-vm.sh"
  [[ -f "$SEED_ISO" ]] || die "no cloud-init seed, run: $DEV_ROOT/vm/build-vm.sh"

  # The WAF reaches the target through the docker bridge gateway, so the
  # forwarded port has to be published on that address as well.
  if ! ip -4 addr show 2>/dev/null | grep -q "$LAB_NETWORK_GATEWAY"; then
    log "docker bridge gateway $LAB_NETWORK_GATEWAY missing, creating network $LAB_NETWORK"
    docker network inspect "$LAB_NETWORK" >/dev/null 2>&1 \
      || docker network create --subnet 172.21.0.0/16 "$LAB_NETWORK" >/dev/null
    sleep 2
  fi

  local hostfwd="hostfwd=tcp:127.0.0.1:${VM_SSH_PORT}-:22"
  hostfwd+=",hostfwd=tcp:127.0.0.1:${VM_APP_HOST_PORT}-:${VM_APP_PORT}"
  hostfwd+=",hostfwd=tcp:${LAB_NETWORK_GATEWAY}:${VM_APP_HOST_PORT}-:${VM_APP_PORT}"

  log "booting $VM_NAME (${VM_CPUS} vCPU / ${VM_MEMORY_MB} MB)"
  rm -f "$SERIAL_SOCK"
  qemu-system-x86_64 \
    -name "$VM_NAME" \
    -machine q35,accel=kvm:tcg \
    -cpu host \
    -smp "$VM_CPUS" \
    -m "$VM_MEMORY_MB" \
    -drive "file=${DISK_IMG},if=virtio,format=qcow2,cache=writeback" \
    -drive "file=${SEED_ISO},media=cdrom,readonly=on" \
    -drive "file=${SRC_ISO},media=cdrom,readonly=on" \
    -netdev "user,id=net0,net=192.168.56.0/24,host=192.168.56.1,dhcpstart=192.168.56.10,${hostfwd}" \
    -device virtio-net-pci,netdev=net0 \
    -device virtio-rng-pci \
    -display none \
    -vga none \
    -serial "unix:${SERIAL_SOCK},server=on,wait=off" \
    -monitor none \
    -pidfile "$PID_FILE" \
    -daemonize >>"$LOG_FILE" 2>&1 || die "qemu failed to start (see $LOG_FILE)"

  log "waiting for ssh on 127.0.0.1:${VM_SSH_PORT}"
  if ! wait_for_ssh 60; then
    log "target did not answer ssh; last serial output:"
    tail -n 30 "$LOG_FILE" 2>/dev/null || true
    die "ssh timeout"
  fi
  log "target is up: $(ssh_cmd 'hostname; ip -4 -o addr show scope global | awk "{print \$4}"' | tr '\n' ' ')"
}

cmd_stop() {
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid="$(cat "$PID_FILE")"
    if kill -0 "$pid" 2>/dev/null; then
      log "stopping vm (pid $pid)"
      kill -TERM "$pid" 2>/dev/null || true
      for _ in $(seq 1 30); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
      done
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
  fi
  log "stopped"
}

cmd_status() {
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "state: running (pid $(cat "$PID_FILE"))"
  else
    echo "state: stopped"
    return 1
  fi
  echo "ssh   : ${VM_USER}@127.0.0.1:${VM_SSH_PORT} (hostfwd)"
  echo "target: http://127.0.0.1:${VM_APP_HOST_PORT} (host) / ${VM_HOST}:${VM_APP_PORT} (guest)"
  echo "waf   : http://127.0.0.1:${SAFELINE_TENGINE_HTTP_PORT} with Host: ${WAF_HOST_HEADER}"
  if ssh_cmd true >/dev/null 2>&1; then
    echo "guest : reachable"
    echo "api   : $(curl -s --max-time 5 "http://127.0.0.1:${VM_APP_HOST_PORT}/rest/products/search?q=" | head -c 100)"
  else
    echo "guest : ssh unreachable"
  fi
}

cmd_snapshot() {
  [[ -f "$PID_FILE" ]] || die "vm not running"
  local name="${1:-snapshot-$(date +%Y%m%d-%H%M%S)}"
  mkdir -p "$VM_SNAPSHOT_DIR"
  qemu-img create -f qcow2 -F qcow2 -b "$DISK_IMG" "$VM_SNAPSHOT_DIR/${name}.qcow2" >/dev/null
  log "snapshot created: $VM_SNAPSHOT_DIR/${name}.qcow2"
}

cmd_console() {
  log "attaching serial console (Ctrl-a x to detach)"
  socat - UNIX-CONNECT:"$SERIAL_SOCK" 2>/dev/null || nc -U "$SERIAL_SOCK"
}

cmd_destroy() {
  cmd_stop
  rm -f "$DISK_IMG" "$SEED_ISO" "$SRC_ISO"
  log "vm state removed (base image and ssh key kept)"
}

case "${1:-}" in
  build) "$DEV_ROOT/vm/build-vm.sh" ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart) cmd_stop; cmd_start ;;
  status) cmd_status ;;
  ssh) shift; ssh_cmd "$@" ;;
  console) cmd_console ;;
  snapshot) shift; cmd_snapshot "$@" ;;
  destroy) cmd_destroy ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
