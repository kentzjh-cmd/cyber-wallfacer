#!/usr/bin/env bash
# Shared configuration for the local Cyber Wallfacer development environment.
#
# Every listener binds to 127.0.0.1 (or a docker bridge gateway) so the lab is
# never reachable from the LAN. Source this file from any dev script:
#
#   source "$(dirname "$0")/env.sh"
#
# Override any value by exporting it before sourcing (e.g. WAZUH_IMAGE_TAG).

# --- Repository layout -------------------------------------------------------
DEV_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$DEV_ROOT/.." && pwd)"
export DEV_ROOT REPO_ROOT
export WORKSPACE_DIR="${WORKSPACE_DIR:-$REPO_ROOT/examples/juice-shop-lab}"
export LAB_STATE_DIR="${LAB_STATE_DIR:-$DEV_ROOT/.lab}"

# --- Neo4j (Wallfacer dedicated) --------------------------------------------
# NOTE: 7474/7687 are already taken by another local stack (PentAGI), so
# Wallfacer uses a dedicated pair to keep both graphs isolated.
export NEO4J_IMAGE="${NEO4J_IMAGE:-neo4j:5.26.2}"
export NEO4J_HTTP_PORT="${NEO4J_HTTP_PORT:-7475}"
export NEO4J_BOLT_PORT="${NEO4J_BOLT_PORT:-7688}"
export NEO4J_AUTH="${NEO4J_AUTH:-neo4j/wallfacer_dev_only}"
export NEO4J_HEAP_INITIAL="${NEO4J_HEAP_INITIAL:-512m}"
export NEO4J_HEAP_MAX="${NEO4J_HEAP_MAX:-1g}"
export NEO4J_PAGECACHE="${NEO4J_PAGECACHE:-512m}"

# --- SafeLine CE (雷池 WAF) --------------------------------------------------
# The lab SafeLine deployment already lives in /home/volvo/target/safeline with
# its console on 9444 and two protection apps (juice.lab.local / dvwa.lab.local).
# SAFELINE_DIR is reused so the existing admin credential and site config survive.
export SAFELINE_DIR="${SAFELINE_DIR:-/home/volvo/target/safeline}"
export SAFELINE_IMAGE_PREFIX="${SAFELINE_IMAGE_PREFIX:-swr.cn-east-3.myhuaweicloud.com/chaitin-safeline}"
export SAFELINE_IMAGE_TAG="${SAFELINE_IMAGE_TAG:-latest}"
export SAFELINE_MGT_PORT="${SAFELINE_MGT_PORT:-9444}"
export SAFELINE_TENGINE_HTTP_PORT="${SAFELINE_TENGINE_HTTP_PORT:-8080}"
export SAFELINE_TENGINE_HTTPS_PORT="${SAFELINE_TENGINE_HTTPS_PORT:-8444}"
export SAFELINE_SUBNET_PREFIX="${SAFELINE_SUBNET_PREFIX:-172.22.222}"
export SAFELINE_CONSOLE="${SAFELINE_CONSOLE:-https://127.0.0.1:${SAFELINE_MGT_PORT}}"

# --- Docker "lab" network used by SafeLine and the target containers --------
export LAB_NETWORK="${LAB_NETWORK:-lab-shared}"
export LAB_NETWORK_GATEWAY="${LAB_NETWORK_GATEWAY:-172.21.0.1}"

# --- Wazuh (OSS EDR) ---------------------------------------------------------
export WAZUH_IMAGE_TAG="${WAZUH_IMAGE_TAG:-4.14.11}"
export WAZUH_MANAGER_API_PORT="${WAZUH_MANAGER_API_PORT:-55000}"
export WAZUH_AGENT_EVENT_PORT="${WAZUH_AGENT_EVENT_PORT:-1514}"
export WAZUH_AGENT_AUTH_PORT="${WAZUH_AGENT_AUTH_PORT:-1515}"
export WAZUH_INDEXER_PORT="${WAZUH_INDEXER_PORT:-9200}"
export WAZUH_DASHBOARD_PORT="${WAZUH_DASHBOARD_PORT:-9445}"
# Addresses the agent inside the VM dials to reach the manager.
# 192.168.56.1 = QEMU user-mode gateway (proxies to the host loopback).
# 172.21.0.1   = docker bridge gateway (fallback path).
export WAZUH_MANAGER_ADDRESS="${WAZUH_MANAGER_ADDRESS:-192.168.56.1}"
export WAZUH_API_USER="${WAZUH_API_USER:-wazuh-wui}"

# --- KVM target host ---------------------------------------------------------
export VM_NAME="${VM_NAME:-wallfacer-target}"
export VM_HOST="${VM_HOST:-192.168.56.10}"
export VM_CPUS="${VM_CPUS:-2}"
export VM_MEMORY_MB="${VM_MEMORY_MB:-6144}"
export VM_DISK_GB="${VM_DISK_GB:-20}"
export VM_IMAGE_URL="${VM_IMAGE_URL:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}"
export VM_USER="${VM_USER:-wallfacer}"
export VM_SSH_KEY="${VM_SSH_KEY:-$LAB_STATE_DIR/vm/id_ed25519}"
export VM_SSH_PORT="${VM_SSH_PORT:-18022}"
# Juice Shop inside the VM, published on the host for the WAF and for probes.
export VM_APP_PORT="${VM_APP_PORT:-3000}"
export VM_APP_HOST_PORT="${VM_APP_HOST_PORT:-18080}"
export VM_DISK_IMAGE="${VM_DISK_IMAGE:-$LAB_STATE_DIR/vm/target.qcow2}"
export VM_CLOUD_IMAGE="${VM_CLOUD_IMAGE:-$LAB_STATE_DIR/vm/noble-server-cloudimg-amd64.img}"
export VM_SNAPSHOT_DIR="${VM_SNAPSHOT_DIR:-$LAB_STATE_DIR/vm/snapshots}"

# --- Target application ------------------------------------------------------
export JUICE_SHOP_REPO="${JUICE_SHOP_REPO:-https://github.com/juice-shop/juice-shop.git}"
export JUICE_SHOP_COMMIT="${JUICE_SHOP_COMMIT:-}"
export JUICE_SHOP_REGISTRY="${JUICE_SHOP_REGISTRY:-https://registry.npmmirror.com}"
export JUICE_SHOP_NODE_VERSION="${JUICE_SHOP_NODE_VERSION:-v22.22.3}"
export JUICE_SHOP_NODE_MIRROR="${JUICE_SHOP_NODE_MIRROR:-https://npmmirror.com/mirrors/node}"

# --- Containerized lab targets (A/B baseline, no WAF) -------------------------
export LAB_JUICE_SHOP_PORT="${LAB_JUICE_SHOP_PORT:-3000}"
export LAB_DVWA_PORT="${LAB_DVWA_PORT:-8081}"
export LAB_JUICE_SHOP_HOST="${LAB_JUICE_SHOP_HOST:-juice.lab.local}"
export LAB_DVWA_HOST="${LAB_DVWA_HOST:-dvwa.lab.local}"

# --- WAF routing -------------------------------------------------------------
# Host header used by SafeLine to pick the protection app.
export WAF_HOST_HEADER="${WAF_HOST_HEADER:-juice.lab.local}"
# Direct (no WAF) vs protected entry points used by the live probe.
export LAB_DIRECT_URL="${LAB_DIRECT_URL:-http://127.0.0.1:${VM_APP_HOST_PORT}}"
export LAB_WAF_URL="${LAB_WAF_URL:-http://127.0.0.1:${SAFELINE_TENGINE_HTTP_PORT}}"

export COMPOSE="docker compose"
