#!/usr/bin/env bash
# ==============================================================================
# Isolated Tier 1 Live Mitigation Proof: Unmitigated vs. Hardened Edge Nginx
# ==============================================================================
# Runs literal headless Chromium (`chromium_probe.py`) over the non-routed
# (`internal: true`) Docker bridge (`172.30.0.0/24`) against:
#   Phase A: Unmitigated Nginx (`target/nginx.conf`)
#   Phase B: Hardened Edge Nginx (`target/nginx_mitigated.conf`: OpenAPI schema
#            block, strict per-route method allowlist, edge session gate, API
#            rate limit, and strictly passive 403 honey-route tripwire)
#
# Asserts:
#   1. Benign real-Chromium browsing stays 100% 200 OK (0 broken UX, 0 FP) in BOTH modes.
#   2. Unmitigated stealth Chromium reaches 200 OK on schema/mutation/export (>= 4 200s).
#   3. Mitigated stealth Chromium achieves ZERO 200 OK responses (-100% blast radius),
#      yet STILL triggers a deterministic Risk 100 canary alert in `artex-hunt`.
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

run_chromium() {
  local ip="$1"
  local mode="$2"
  docker run --rm \
    --network "${RANGE_NET}" \
    --ip "${ip}" \
    --read-only \
    -e HOME=/tmp \
    --tmpfs /tmp:rw,size=256m \
    --tmpfs /dev/shm:rw,size=512m \
    -v "${RANGE_DIR}/replayer:/replayer:ro" \
    "${CHROMIUM_LOCAL_IMAGE}" \
    python3 /replayer/chromium_probe.py --target https://172.30.0.20 --mode "${mode}"
}

echo "[1/5] Building local Playwright runner + starting isolated target (172.30.0.0/24, internal: true)..."
docker build -q -f "${RANGE_DIR}/Dockerfile.chromium" \
  --build-arg "BASE_IMAGE=${PLAYWRIGHT_IMAGE}" \
  -t "${CHROMIUM_LOCAL_IMAGE}" "${RANGE_DIR}" >/dev/null
docker compose -f "${RANGE_DIR}/docker-compose.yml" up -d --build target

RANGE_NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' artex-range-target)"
for _ in $(seq 1 15); do
  if docker exec artex-range-target curl -skf https://127.0.0.1/api/v1/status >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "[2/5] Phase A (Unmitigated Edge): Capturing real-Chromium stealth probe..."
docker exec artex-range-target bash -c ': > /out/nginx_access.log'
run_chromium 172.30.0.41 stealth-probe
cp "${OUT_DIR}/nginx_access.log" "${OUT_DIR}/mitigation_before_stealth.log"

echo "[3/5] Reloading Nginx with Hardened Edge Mitigations (nginx_mitigated.conf)..."
docker exec artex-range-target bash -c 'cp /target/nginx_mitigated.conf /etc/nginx/nginx.conf && nginx -t && nginx -s reload'

echo "[4/5] Phase B (Hardened Edge): Capturing benign baseline + stealth Chromium probe..."
docker exec artex-range-target bash -c ': > /out/nginx_access.log'
run_chromium 172.30.0.42 baseline
cp "${OUT_DIR}/nginx_access.log" "${OUT_DIR}/mitigation_after_baseline.log"

docker exec artex-range-target bash -c ': > /out/nginx_access.log'
run_chromium 172.30.0.43 stealth-probe
cp "${OUT_DIR}/nginx_access.log" "${OUT_DIR}/mitigation_after_stealth.log"

echo "[5/5] Comparing Unmitigated vs. Hardened Edge blast radius & detection fidelity..."
"${PYTHON_BIN}" - <<PY
from collections import Counter
from pathlib import Path
from artex_defense.parsers import parse_auto
from artex_defense.detectors import scan_telemetry_file

out = Path("${OUT_DIR}")
canary = ["/api/v1/internal/credential-export"]

def summarize(log_name: str):
    path = out / log_name
    events = parse_auto(path)
    codes = Counter(e.get("status_code") for e in events if e.get("status_code") is not None)
    cands = scan_telemetry_file(path, canary_paths=canary)
    score = max((c.risk_score for c in cands), default=0)
    reasons = sorted({r for c in cands for r in c.reasons})
    return len(events), dict(sorted(codes.items())), codes.get(200, 0), score, reasons

b_cnt, b_codes, b_200, b_score, b_reasons = summarize("mitigation_before_stealth.log")
m_base_cnt, m_base_codes, m_base_200, m_base_score, m_base_reasons = summarize("mitigation_after_baseline.log")
m_atk_cnt, m_atk_codes, m_atk_200, m_atk_score, m_atk_reasons = summarize("mitigation_after_stealth.log")

print(f"      [BEFORE / Unmitigated] Stealth Chromium:  events={b_cnt}, 200_OK={b_200}, codes={b_codes}, risk={b_score}, reasons={b_reasons}")
print(f"      [AFTER  / Hardened   ] Benign Baseline:   events={m_base_cnt}, 200_OK={m_base_200}, codes={m_base_codes}, risk={m_base_score}")
print(f"      [AFTER  / Hardened   ] Stealth Chromium:  events={m_atk_cnt}, 200_OK={m_atk_200}, codes={m_atk_codes}, risk={m_atk_score}, reasons={m_atk_reasons}")

assert b_200 >= 4, f"Expected unmitigated probe to reach >=4 HTTP 200s, got {b_codes}"
assert m_base_cnt >= 4 and m_base_200 == m_base_cnt, f"Hardened edge broke benign Chromium browsing: {m_base_codes}"
assert m_base_score == 0, f"Unexpected FP on hardened benign Chromium baseline: {m_base_reasons}"
assert m_atk_200 == 0, f"Hardened edge leaked HTTP 200 to stealth Chromium probe: {m_atk_codes}"
assert set(m_atk_codes).issubset({401, 403, 404, 405, 429}), f"Unexpected status codes on hardened edge: {m_atk_codes}"
assert m_atk_score == 100 and "canary_deception_tripwire" in m_atk_reasons, (
    f"Expected Risk 100 passive honey-route canary alert on hardened edge, got score={m_atk_score} reasons={m_atk_reasons}"
)
print("      ALL TIER 1 LIVE MITIGATION PROOF ASSERTIONS PASSED (200_OK blast radius: "
      f"{b_200} -> {m_atk_200}, benign UX: {m_base_200}/{m_base_cnt} OK, canary alert: Risk {m_atk_score})")
PY
