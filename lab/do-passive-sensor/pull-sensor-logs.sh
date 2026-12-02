#!/usr/bin/env bash
# ==============================================================================
# One-Way Read-Only Pull & Offline Analysis for Tier 2 DigitalOcean Passive Sensor
# ==============================================================================
# Pulls Nginx logs and rotating PCAPs FROM the disposable DigitalOcean droplet
# INTO gitignored `quarantine/do_sensor/<timestamp>/`, extracts TLS JA4 hashes
# locally offline, and runs Stage-1 deterministic `artex-hunt scan` with passive
# honey-route canaries enabled.
#
# Usage:
#   ./lab/do-passive-sensor/pull-sensor-logs.sh sensorpull@<droplet-ip> [ssh-key-path]
# ==============================================================================
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <user>@<droplet-ip-or-host> [ssh-key-path]" >&2
  exit 1
fi

TARGET="$1"
SSH_KEY="${2:-}"

# Strict target validation (reject whitespace, option injection, or shell metacharacters)
if [[ ! "${TARGET}" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+$ ]] || [[ "${TARGET}" == -* ]]; then
  echo "Refusing invalid SSH target '${TARGET}' (expected user@ip-or-host)." >&2
  exit 1
fi

if [[ -n "${SSH_KEY}" ]]; then
  if [[ ! -f "${SSH_KEY}" ]]; then
    echo "SSH identity file not found: ${SSH_KEY}" >&2
    exit 1
  fi
  if [[ "${SSH_KEY}" == *[[:space:]]* ]]; then
    echo "Refusing SSH key path containing whitespace: ${SSH_KEY}" >&2
    exit 1
  fi
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TS_UTC="$(date -u +%Y%m%d_%H%M%SZ)"
DEST_DIR="${ROOT_DIR}/quarantine/do_sensor/${TS_UTC}"
PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

mkdir -p "${DEST_DIR}/nginx" "${DEST_DIR}/pcap"

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15)
if [[ -n "${SSH_KEY}" ]]; then
  SSH_OPTS+=(-o IdentitiesOnly=yes -i "${SSH_KEY}")
fi

echo "[1/4] One-way read-only pull of Nginx logs -> ${DEST_DIR}/nginx/ ..."
rsync -az --no-links --no-devices --no-specials --chmod=F600,D700 \
  -e "ssh ${SSH_OPTS[*]}" \
  "${TARGET}:/var/log/sensor/nginx/" "${DEST_DIR}/nginx/"

echo "[2/4] One-way read-only pull of rotating PCAPs -> ${DEST_DIR}/pcap/ ..."
rsync -az --no-links --no-devices --no-specials --chmod=F600,D700 \
  -e "ssh ${SSH_OPTS[*]}" \
  "${TARGET}:/var/log/sensor/pcap/" "${DEST_DIR}/pcap/"

echo "[3/4] Extracting TLS ClientHello JA4 fingerprints offline from pulled PCAPs..."
"${PYTHON_BIN}" - "${ROOT_DIR}" "${DEST_DIR}" <<'PY'
import json
import sys
from pathlib import Path

root_dir = Path(sys.argv[1])
dest_dir = Path(sys.argv[2])
sys.path.insert(0, str(root_dir / "lab" / "kvm"))
from export_sensor_to_jsonl import extract_pcap_tls_ja4

summary: dict[str, dict[str, list[str]]] = {}
for pcap in sorted((dest_dir / "pcap").glob("*.pcap")):
    try:
        ja4_map = extract_pcap_tls_ja4(pcap)
    except Exception as exc:
        summary[pcap.name] = {"error": [str(exc)]}
        continue
    ja4s = sorted({ja4 for _sni, ja4 in ja4_map.values() if ja4})
    snis = sorted({sni for sni, _ja4 in ja4_map.values() if sni})
    summary[pcap.name] = {"ja4": ja4s, "sni": snis}

out_path = dest_dir / "ja4_summary.json"
out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
total_ja4 = len({j for v in summary.values() for j in v.get("ja4", [])})
print(f"      Extracted {total_ja4} unique TLS JA4 fingerprint(s) across {len(summary)} PCAP(s) -> {out_path}")
PY

ACCESS_LOG="${DEST_DIR}/nginx/access.log"
if [[ -s "${ACCESS_LOG}" ]]; then
  echo "[4/4] Running Stage-1 deterministic scan (sanitized + passive honey-route canaries)..."
  if [[ -x "${ROOT_DIR}/.venv/bin/artex-hunt" ]]; then
    ARTEX_CMD=("${ROOT_DIR}/.venv/bin/artex-hunt")
  elif command -v artex-hunt >/dev/null 2>&1; then
    ARTEX_CMD=(artex-hunt)
  else
    ARTEX_CMD=("${PYTHON_BIN}" -m artex_defense.cli)
  fi
  "${ARTEX_CMD[@]}" scan "${ACCESS_LOG}" \
    --sanitize \
    --canary-path /api/v1/internal/credential-export \
    --canary-path /admin/backup/config.json \
    --canary-path /api/v1/debug/tokens \
    --canary-path /.env \
    --out "${DEST_DIR}/stage1_candidates.json"

  echo ""
  echo "[*] Pull & Stage-1 scan complete. Optional Stage-2 RTX 5090 Gemma 4 triage:"
  echo "    ARTEX_OLLAMA_URL=http://127.0.0.1:11435 .venv/bin/artex-hunt triage \\"
  echo "      ${ACCESS_LOG} \\"
  echo "      --canary-path /api/v1/internal/credential-export \\"
  echo "      --canary-path /admin/backup/config.json \\"
  echo "      --canary-path /api/v1/debug/tokens \\"
  echo "      --canary-path /.env \\"
  echo "      --model gemma4:31b"
else
  echo "[4/4] ${ACCESS_LOG} is empty (no HTTP hits yet)."
fi
