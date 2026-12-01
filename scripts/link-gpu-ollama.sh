#!/usr/bin/env bash
# ==============================================================================
# Secure SSH-Tunneled Link to Remote/LAN GPU Ollama Host (e.g., Windows GPU PC)
# ==============================================================================
# Keeps Ollama bound strictly to 127.0.0.1:11434 on the GPU PC (zero exposed
# LAN Ollama port!) and forwards localhost:<LOCAL_PORT> -> 127.0.0.1:11434 over
# SSH so `artex-hunt` satisfies its strict localhost-only Ollama guardrail.
#
# Usage:
#   ./scripts/link-gpu-ollama.sh <user>@<gpu-host-ip> [local-port]
#
# Example:
#   ./scripts/link-gpu-ollama.sh analyst@192.168.1.50 11435
#   # Then in another shell:
#   ARTEX_OLLAMA_URL=http://127.0.0.1:11435 .venv/bin/artex-hunt health
# ==============================================================================
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <user>@<gpu-host-ip> [local-port (default: 11435)]" >&2
  exit 1
fi

TARGET="$1"
LOCAL_PORT="${2:-11435}"

if [[ ! "${LOCAL_PORT}" =~ ^[0-9]+$ ]] || (( LOCAL_PORT < 1024 || LOCAL_PORT > 65535 )); then
  echo "Invalid local-port '${LOCAL_PORT}': must be an unprivileged TCP port (1024-65535)." >&2
  exit 1
fi

echo "[*] Forwarding 127.0.0.1:${LOCAL_PORT} -> ${TARGET} (127.0.0.1:11434) over SSH..."
echo "[*] Keep this terminal open, then run:"
echo "    export ARTEX_OLLAMA_URL=http://127.0.0.1:${LOCAL_PORT}"
echo "    .venv/bin/artex-hunt health"
exec ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L "127.0.0.1:${LOCAL_PORT}:127.0.0.1:11434" -- "${TARGET}"
