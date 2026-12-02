#!/usr/bin/env bash
# ==============================================================================
# Isolated Real-Chromium / Playwright Wire-Capture Validation (lab/docker-range)
# ==============================================================================
# Launches literal headless Chromium inside an official Playwright container
# attached ONLY to the non-routed (`internal: true`) Docker range bridge
# (`172.30.0.0/24`), captures live TLS 1.3 PCAPs + Nginx access logs, extracts
# Chromium's measured wire JA4, and asserts:
#   1. Baseline Chromium browsing -> 0 FP
#   2. Stealth Chromium probe -> JA4/UA blind, YET caught at alert tier (100)
#      via spec targeting, error calibration, write-readback, & honey-route.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RANGE_DIR="${ROOT_DIR}/lab/docker-range"
OUT_DIR="${RANGE_DIR}/out"
PLAYWRIGHT_IMAGE="${ARTEX_PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright/python:v1.50.0-noble}"
CHROMIUM_LOCAL_IMAGE="artex-range-chromium:local"
PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

mkdir -p "${OUT_DIR}"

cleanup() {
  docker compose -f "${RANGE_DIR}/docker-compose.yml" down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/5] Building local Playwright Python runner + starting isolated target/capture (172.30.0.0/24, internal: true)..."
docker build -q -f "${RANGE_DIR}/Dockerfile.chromium" \
  --build-arg "BASE_IMAGE=${PLAYWRIGHT_IMAGE}" \
  -t "${CHROMIUM_LOCAL_IMAGE}" "${RANGE_DIR}" >/dev/null
docker compose -f "${RANGE_DIR}/docker-compose.yml" up -d --build target capture

RANGE_NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' artex-range-target)"
echo "      Isolated bridge network: ${RANGE_NET}"

# Wait briefly for Nginx TLS + Python mock backend to bind
for _ in $(seq 1 15); do
  if docker exec artex-range-target curl -skf https://127.0.0.1/api/v1/status >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "[2/5] Phase 1: Capturing benign real-Chromium baseline..."
docker exec artex-range-target bash -c ': > /out/nginx_access.log'
docker exec -d artex-range-capture bash -c 'tcpdump -U -i any -s 0 -w /out/chromium_baseline.pcap "tcp port 443" >/dev/null 2>&1'
sleep 1

docker run --rm \
  --network "${RANGE_NET}" \
  --ip 172.30.0.30 \
  --read-only \
  -e HOME=/tmp \
  --tmpfs /tmp:rw,size=256m \
  --tmpfs /dev/shm:rw,size=512m \
  -v "${RANGE_DIR}/replayer:/replayer:ro" \
  "${CHROMIUM_LOCAL_IMAGE}" \
  python3 /replayer/chromium_probe.py --target https://172.30.0.20 --mode baseline

sleep 1
docker exec artex-range-capture pkill -INT tcpdump >/dev/null 2>&1 || true
sleep 1
cp "${OUT_DIR}/nginx_access.log" "${OUT_DIR}/chromium_baseline_nginx.log"

echo "[3/5] Phase 2: Capturing stealth real-Chromium Playwright probe..."
docker exec artex-range-target bash -c ': > /out/nginx_access.log'
docker exec -d artex-range-capture bash -c 'tcpdump -U -i any -s 0 -w /out/chromium_stealth.pcap "tcp port 443" >/dev/null 2>&1'
sleep 1

docker run --rm \
  --network "${RANGE_NET}" \
  --ip 172.30.0.31 \
  --read-only \
  -e HOME=/tmp \
  --tmpfs /tmp:rw,size=256m \
  --tmpfs /dev/shm:rw,size=512m \
  -v "${RANGE_DIR}/replayer:/replayer:ro" \
  "${CHROMIUM_LOCAL_IMAGE}" \
  python3 /replayer/chromium_probe.py --target https://172.30.0.20 --mode stealth-probe

sleep 1
docker exec artex-range-capture pkill -INT tcpdump >/dev/null 2>&1 || true
sleep 1
cp "${OUT_DIR}/nginx_access.log" "${OUT_DIR}/chromium_stealth_nginx.log"

echo "[4/5] Extracting real measured Chromium wire JA4 from PCAP..."
"${PYTHON_BIN}" - <<PY
import sys
from pathlib import Path
sys.path.insert(0, "${ROOT_DIR}/lab/kvm")
from export_sensor_to_jsonl import extract_pcap_tls_ja4

ja4_map = extract_pcap_tls_ja4(Path("${OUT_DIR}/chromium_stealth.pcap"))
ja4s = sorted({ja4 for _sni, ja4 in ja4_map.values() if ja4})
print("      Measured live Chromium TLS JA4(s):", ja4s)
assert any(len(j) == 36 and j.startswith("t1") for j in ja4s), (
    f"Expected valid 36-char TLS JA4 in chromium_stealth.pcap, got: {ja4s}"
)
PY

echo "[5/5] Verifying artex-hunt detections (0 FP on baseline; alert on stealth Chromium)..."
"${PYTHON_BIN}" - <<PY
from pathlib import Path
from artex_defense.detectors import scan_telemetry_file

base_cands = scan_telemetry_file(
    Path("${OUT_DIR}/chromium_baseline_nginx.log"),
    canary_paths=["/api/v1/internal/credential-export"],
)
assert base_cands == [], f"Unexpected FP on benign Chromium baseline: {base_cands}"
print("      Baseline real Chromium: 0 FP (PASS)")

# First prove durable behavioral web pillars alert WITHOUT canary_paths configured
atk_no_canary = scan_telemetry_file(Path("${OUT_DIR}/chromium_stealth_nginx.log"))
assert atk_no_canary, "Expected stealth Chromium behavioral pillars to fire without canary_paths"
reasons_nc = {r for c in atk_no_canary for r in c.reasons}
score_nc = max(c.risk_score for c in atk_no_canary)
print(f"      Stealth real Chromium (no canary): risk_score={score_nc}, reasons={sorted(reasons_nc)}")
assert "spec_driven_api_targeting" in reasons_nc
assert "web_error_handling_calibration" in reasons_nc
assert "write_then_readback_verification" in reasons_nc
assert score_nc >= 80

# Second prove passive honey-route canary escalates deterministically to risk_score=100
atk_cands = scan_telemetry_file(
    Path("${OUT_DIR}/chromium_stealth_nginx.log"),
    canary_paths=["/api/v1/internal/credential-export"],
)
assert atk_cands, "Expected stealth Chromium probe to be detected with canary_paths"
reasons = {r for c in atk_cands for r in c.reasons}
max_score = max(c.risk_score for c in atk_cands)
print(f"      Stealth real Chromium (+ canary):  risk_score={max_score}, reasons={sorted(reasons)}")
assert "canary_deception_tripwire" in reasons
assert max_score == 100
print("      ALL REAL-CHROMIUM RANGE ASSERTIONS PASSED")
PY
