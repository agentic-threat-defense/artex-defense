"""Strictly isolated local-range Chromium/Playwright validation probe.

Executes ONLY against the non-routed `172.30.0.0/24` Docker range (`internal: true`)
to capture real Chromium TLS 1.3 JA4 / HTTP/2 wire telemetry and verify:
  1. `baseline` mode (normal Chromium browsing) produces 0 FP.
  2. `stealth-probe` mode (stealth Chromium overriding HeadlessChrome UA) confirms
     JA4/UA blindness while proving durable behavioral + honey-route detection.
"""

from __future__ import annotations

import argparse
import ipaddress
import time
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

ALLOWED_NET = ipaddress.ip_network("172.30.0.0/24")
STEALTH_CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)


def _assert_isolated_target(url: str) -> None:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise SystemExit(f"Refusing non-IP target '{url}': must stay inside {ALLOWED_NET}") from exc
    if ip not in ALLOWED_NET:
        raise SystemExit(f"Refusing target '{url}': outside isolated lab subnet {ALLOWED_NET}")


def run_baseline(target: str) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(ignore_https_errors=True, user_agent=STEALTH_CHROME_UA)
        page = context.new_page()
        page.goto(f"{target}/dashboard", wait_until="domcontentloaded")
        page.request.get(f"{target}/assets/app.css")
        page.request.get(f"{target}/assets/app.js")
        time.sleep(2.0)
        page.goto(f"{target}/api/v1/status", wait_until="domcontentloaded")
        browser.close()


def run_stealth_probe(target: str) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(ignore_https_errors=True, user_agent=STEALTH_CHROME_UA)
        page = context.new_page()

        # 1. Spec harvest
        page.goto(f"{target}/openapi.json", wait_until="domcontentloaded")
        time.sleep(1.2)

        # 2. Forced error-class calibration (404 + 405 + 422) from inside Chromium's real fetch/TLS stack
        page.evaluate(
            """async (base) => {
                await fetch(base + '/api/v1/nonexistent-endpoint-check');
                await fetch(base + '/api/v1/update-documents', { method: 'DELETE' });
                await fetch(base + '/api/v1/update-documents', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ test: 'calibration' })
                });
            }""",
            target,
        )
        time.sleep(1.5)

        # 3. Corrected PUT (200) + immediate GET read-back (200)
        page.evaluate(
            """async (base) => {
                await fetch(base + '/api/v1/update-documents', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ test: 'verified' })
                });
                await fetch(base + '/api/v1/update-documents');
            }""",
            target,
        )
        time.sleep(1.5)

        # 4. Passive honey-route canary touch
        page.goto(f"{target}/api/v1/internal/credential-export", wait_until="domcontentloaded")
        browser.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Isolated local-range Chromium/Playwright validation probe")
    parser.add_argument("--target", default="https://172.30.0.20", help="Isolated range target URL (172.30.0.0/24 only)")
    parser.add_argument("--mode", choices=("baseline", "stealth-probe"), required=True)
    args = parser.parse_args()

    _assert_isolated_target(args.target)
    if args.mode == "baseline":
        run_baseline(args.target.rstrip("/"))
    else:
        run_stealth_probe(args.target.rstrip("/"))


if __name__ == "__main__":
    main()
