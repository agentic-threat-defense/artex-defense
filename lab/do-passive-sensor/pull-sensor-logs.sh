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

echo "[1/5] One-way read-only pull of Nginx logs -> ${DEST_DIR}/nginx/ ..."
rsync -az --no-links --no-devices --no-specials --chmod=F600,D700 \
  -e "ssh ${SSH_OPTS[*]}" \
  "${TARGET}:/var/log/sensor/nginx/" "${DEST_DIR}/nginx/"

echo "[2/5] One-way read-only pull of rotating PCAPs -> ${DEST_DIR}/pcap/ ..."
rsync -az --no-links --no-devices --no-specials --chmod=F600,D700 \
  -e "ssh ${SSH_OPTS[*]}" \
  "${TARGET}:/var/log/sensor/pcap/" "${DEST_DIR}/pcap/"

echo "[3/5] Extracting TLS ClientHello JA4 fingerprints offline from pulled PCAPs..."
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
  echo "[4/5] Running Stage-1 deterministic scan (sanitized + passive honey-route canaries)..."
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

  echo "[5/5] Computing 3-tier passive funnel attribution summary -> ${DEST_DIR}/funnel_summary.json ..."
  "${PYTHON_BIN}" - "${ACCESS_LOG}" "${DEST_DIR}/funnel_summary.json" <<'PY'
import collections
import json
import re
import sys
from pathlib import Path

log_path = Path(sys.argv[1])
out_path = Path(sys.argv[2])
log_re = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<req>[^"]*)" (?P<status>\d+)')

by_ip_paths: dict[str, list[str]] = collections.defaultdict(list)
total_reqs = 0
for line in log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
    m = log_re.match(line.strip())
    if not m:
        continue
    total_reqs += 1
    parts = m.group("req").split()
    uri = parts[1].split("?", 1)[0] if len(parts) >= 2 else ""
    by_ip_paths[m.group("ip")].append(uri)

def tier_stats(path: str, prereq: str | None = None) -> dict[str, int]:
    hits = 0
    ips = set()
    chained_ips = set()
    for ip, uris in by_ip_paths.items():
        cnt = sum(1 for u in uris if u == path)
        if cnt:
            hits += cnt
            ips.add(ip)
            if prereq and prereq in uris:
                chained_ips.add(ip)
    return {"hits": hits, "unique_ips": len(ips), "chained_from_prereq_ips": len(chained_ips)}

summary = {
    "total_requests": total_reqs,
    "unique_ips": len(by_ip_paths),
    "discovery_surfaces": {
        "/": tier_stats("/"),
        "/robots.txt": tier_stats("/robots.txt"),
        "/openapi.json": tier_stats("/openapi.json"),
        "/api/v1/update-documents": tier_stats("/api/v1/update-documents", prereq="/openapi.json"),
    },
    "funnel_tiers": {
        "tier1_blind_sweeper_env": tier_stats("/.env"),
        "tier2a_robots_disallow_violator": tier_stats("/admin/backup/config.json", prereq="/robots.txt"),
        "tier2b_openapi_spec_harvester": tier_stats("/api/v1/debug/tokens", prereq="/openapi.json"),
        "tier3_html_comment_reader": tier_stats("/api/v1/internal/credential-export", prereq="/"),
    },
}
out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

print(f"      Requests: {total_reqs} | Unique IPs: {len(by_ip_paths)}")
print("      --- Discovery Surfaces ---")
for k, v in summary["discovery_surfaces"].items():
    print(f"      {k:28s}: {v['hits']:4d} hits | {v['unique_ips']:3d} IPs")
print("      --- 3-Tier Passive Honey-Route Attribution ---")
for k, v in summary["funnel_tiers"].items():
    chain_note = f" (chained from prereq: {v['chained_from_prereq_ips']} IPs)" if "tier1" not in k else ""
    print(f"      {k:34s}: {v['hits']:4d} hits | {v['unique_ips']:3d} IPs{chain_note}")
PY

  echo ""
  echo "[*] Pull & Stage-1 scan complete. Optional Stage-2 local GPU Gemma 4 triage:"
  echo "    ARTEX_OLLAMA_URL=http://127.0.0.1:11435 .venv/bin/artex-hunt triage \\"
  echo "      ${ACCESS_LOG} \\"
  echo "      --min-score 50 \\"
  echo "      --canary-path /api/v1/internal/credential-export \\"
  echo "      --canary-path /admin/backup/config.json \\"
  echo "      --canary-path /api/v1/debug/tokens \\"
  echo "      --canary-path /.env \\"
  echo "      --model gemma4:26b"
else
  echo "[4/5] ${ACCESS_LOG} is empty (no HTTP hits yet)."
fi
