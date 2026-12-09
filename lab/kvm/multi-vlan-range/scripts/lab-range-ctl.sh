#!/usr/bin/env bash
# ============================================================================
# KVM Multi-VLAN Defensive Lab Lifecycle Controller
#
# Manages the 4 non-routed libvirt networks (`artex-vlan10-sim`,
# `artex-vlan20-dmz`, `artex-vlan30-int`, `artex-vlan99-mgmt`), verifies
# zero-<forward> isolation invariants, and wraps VM snapshot/revert loops.
#
# Usage:
#   ./lab-range-ctl.sh check
#   ./lab-range-ctl.sh net-up
#   ./lab-range-ctl.sh net-down
#   ./lab-range-ctl.sh verify-isolation
#   ./lab-range-ctl.sh snapshot <snap-name> [vm1 vm2 ...]
#   ./lab-range-ctl.sh revert   <snap-name> [vm1 vm2 ...]
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NET_DIR="${LAB_ROOT}/networks"
LIBVIRT_URI="${LIBVIRT_URI:-qemu:///system}"

NETWORKS=(
  artex-vlan10-sim
  artex-vlan20-dmz
  artex-vlan30-int
  artex-vlan99-mgmt
)

DEFAULT_RANGE_VMS=(
  waf01
  web01
  lnx01
  k8s01
  aof01
)

virsh_cmd() {
  virsh -c "$LIBVIRT_URI" "$@"
}

cmd_check() {
  echo "=== Checking KVM / libvirt prerequisites ==="
  for bin in virsh qemu-img tc ip nft; do
    if command -v "$bin" >/dev/null 2>&1; then
      echo "  [ok] $bin -> $(command -v "$bin")"
    else
      echo "  [warn] $bin not found in PATH"
    fi
  done
  if [[ -r /dev/kvm ]]; then
    echo "  [ok] /dev/kvm accessible"
  else
    echo "  [warn] /dev/kvm not readable by current user ($(whoami))"
  fi
  cmd_verify_isolation
}

cmd_verify_isolation() {
  echo "=== Verifying zero-<forward> isolation invariant in network XMLs ==="
  local failed=0
  for xml in "${NET_DIR}"/net-vlan*.xml; do
    if sed 's/<!--.*-->//g' "$xml" | grep -qi "<forward"; then
      echo "  [FAIL] $xml contains a <forward> directive (breaks lab isolation)!" >&2
      failed=1
    else
      echo "  [ok] $(basename "$xml") has NO <forward> directive"
    fi
  done
  # Also verify live libvirt definitions if networks exist
  for net in "${NETWORKS[@]}"; do
    if virsh_cmd net-info "$net" >/dev/null 2>&1; then
      if virsh_cmd net-dumpxml "$net" | sed 's/<!--.*-->//g' | grep -qi "<forward"; then
        echo "  [FAIL] Live libvirt network '$net' has <forward> enabled!" >&2
        failed=1
      else
        echo "  [ok] Live network '$net' is strictly isolated"
      fi
    fi
  done
  return "$failed"
}

cmd_net_up() {
  cmd_verify_isolation
  for xml in "${NET_DIR}"/net-vlan*.xml; do
    local name
    name="$(sed -n 's:.*<name>\(.*\)</name>.*:\1:p' "$xml" | head -n1)"
    if ! virsh_cmd net-info "$name" >/dev/null 2>&1; then
      virsh_cmd net-define "$xml"
    fi
    virsh_cmd net-autostart "$name" >/dev/null 2>&1 || true
    if ! virsh_cmd net-info "$name" | grep -q "Active:.*yes"; then
      virsh_cmd net-start "$name"
    fi
    echo "  [up] $name"
  done
}

cmd_net_down() {
  for net in "${NETWORKS[@]}"; do
    if virsh_cmd net-info "$net" >/dev/null 2>&1; then
      virsh_cmd net-destroy "$net" 2>/dev/null || true
      virsh_cmd net-undefine "$net" 2>/dev/null || true
      echo "  [down] $net"
    fi
  done
}

cmd_snapshot() {
  local snap="${1:-}"
  if [[ -z "$snap" ]]; then
    echo "Usage: $0 snapshot <snap-name> [vm1 vm2 ...]" >&2
    exit 1
  fi
  shift || true
  local vms=("$@")
  [[ ${#vms[@]} -eq 0 ]] && vms=("${DEFAULT_RANGE_VMS[@]}")
  for vm in "${vms[@]}"; do
    if virsh_cmd dominfo "$vm" >/dev/null 2>&1; then
      virsh_cmd snapshot-create-as "$vm" --name "$snap" --description "Clean baseline ($snap)" --atomic
      echo "  [snap] $vm -> $snap"
    else
      echo "  [skip] VM '$vm' not defined"
    fi
  done
}

cmd_revert() {
  local snap="${1:-}"
  if [[ -z "$snap" ]]; then
    echo "Usage: $0 revert <snap-name> [vm1 vm2 ...]" >&2
    exit 1
  fi
  shift || true
  local vms=("$@")
  [[ ${#vms[@]} -eq 0 ]] && vms=("${DEFAULT_RANGE_VMS[@]}")
  for vm in "${vms[@]}"; do
    if virsh_cmd dominfo "$vm" >/dev/null 2>&1; then
      virsh_cmd snapshot-revert "$vm" "$snap" --running
      echo "  [revert] $vm -> $snap"
    else
      echo "  [skip] VM '$vm' not defined"
    fi
  done
}

ACTION="${1:-check}"
shift || true
case "$ACTION" in
  check)            cmd_check "$@" ;;
  verify-isolation) cmd_verify_isolation "$@" ;;
  net-up)           cmd_net_up "$@" ;;
  net-down)         cmd_net_down "$@" ;;
  snapshot)         cmd_snapshot "$@" ;;
  revert)           cmd_revert "$@" ;;
  *)
    echo "Usage: $0 {check|verify-isolation|net-up|net-down|snapshot|revert}" >&2
    exit 1
    ;;
esac
