#!/usr/bin/env bash
# ============================================================================
# Host-Side Passive L2 SPAN / Mirror Setup (tc mirred) for KVM Bridges
#
# Mirrors all ingress + egress frames from the isolated lab bridges
# (`virbr-dmz20`, `virbr-int30`, and optionally `virbr-sim10`) onto the
# passive capture vnet interface attached to `nsm01` (Zeek + Suricata + YAF).
#
# Usage:
#   sudo ./setup-span-mirror.sh attach <nsm_capture_vnet> [bridges...]
#   sudo ./setup-span-mirror.sh detach [bridges...]
#   sudo ./setup-span-mirror.sh status [bridges...]
#
# Example:
#   # Find nsm01's IP-less capture vnet on the KVM host:
#   virsh domiflist nsm01
#   sudo ./setup-span-mirror.sh attach vnet7 virbr-dmz20 virbr-int30 virbr-sim10
# ============================================================================
set -euo pipefail

ACTION="${1:-status}"
shift || true

DEFAULT_BRIDGES=(virbr-dmz20 virbr-int30 virbr-sim10)

ensure_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Run with sudo / root privileges (modifies tc qdiscs)." >&2
    exit 1
  fi
}

case "$ACTION" in
  attach)
    ensure_root
    TARGET_DEV="${1:-}"
    if [[ -z "$TARGET_DEV" ]]; then
      echo "Usage: sudo $0 attach <nsm_capture_vnet> [bridges...]" >&2
      exit 1
    fi
    shift || true
    BRIDGES=("$@")
    [[ ${#BRIDGES[@]} -eq 0 ]] && BRIDGES=("${DEFAULT_BRIDGES[@]}")

    ip link show "$TARGET_DEV" >/dev/null 2>&1 || {
      echo "ERROR: Target capture interface '$TARGET_DEV' not found." >&2
      exit 1
    }

    # Ensure passive capture tap is UP, promiscuous, with ARP disabled (RX-only sensor feed)
    ip link set dev "$TARGET_DEV" up promisc on arp off

    for br in "${BRIDGES[@]}"; do
      if ! ip link show "$br" >/dev/null 2>&1; then
        echo "[skip] Bridge $br does not exist yet."
        continue
      fi
      # Clear existing ingress/prio qdiscs idempotently
      tc qdisc del dev "$br" ingress 2>/dev/null || true
      tc qdisc del dev "$br" root 2>/dev/null || true

      # Mirror bridge ingress frames -> TARGET_DEV
      tc qdisc add dev "$br" handle ffff: ingress
      tc filter add dev "$br" parent ffff: protocol all u32 match u32 0 0 \
        action mirred egress mirror dev "$TARGET_DEV"

      # Mirror bridge egress frames -> TARGET_DEV
      tc qdisc add dev "$br" handle 1: root prio
      tc filter add dev "$br" parent 1: protocol all u32 match u32 0 0 \
        action mirred egress mirror dev "$TARGET_DEV"

      echo "[ok] Mirrored $br (ingress+egress) -> $TARGET_DEV"
    done
    ;;

  detach)
    ensure_root
    BRIDGES=("$@")
    [[ ${#BRIDGES[@]} -eq 0 ]] && BRIDGES=("${DEFAULT_BRIDGES[@]}")
    for br in "${BRIDGES[@]}"; do
      tc qdisc del dev "$br" ingress 2>/dev/null || true
      tc qdisc del dev "$br" root 2>/dev/null || true
      echo "[ok] Cleared SPAN qdiscs on $br"
    done
    ;;

  status)
    BRIDGES=("$@")
    [[ ${#BRIDGES[@]} -eq 0 ]] && BRIDGES=("${DEFAULT_BRIDGES[@]}")
    for br in "${BRIDGES[@]}"; do
      if ip link show "$br" >/dev/null 2>&1; then
        echo "=== $br ==="
        tc filter show dev "$br" parent ffff: 2>/dev/null || true
        tc filter show dev "$br" parent 1: 2>/dev/null || true
      else
        echo "=== $br (not present) ==="
      fi
    done
    ;;

  *)
    echo "Usage: $0 {attach <nsm_capture_vnet>|detach|status} [bridges...]" >&2
    exit 1
    ;;
esac
