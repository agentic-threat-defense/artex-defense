#!/usr/bin/env python3
"""100% benign behavioral traffic replay strictly scoped to the host-only isolated 192.168.250.0/24 KVM lab.

Generates real HTTP wire traffic (benign browsing, growing-payload sawtooth POSTs, Unit 42 control-404
paths, REST write->readback verification, plus realistic enterprise benign noise profiles for CI/CD
runners, SPA web apps, and IT inventory/configuration automation) so Zeek + Auditd capture authentic
raw telemetry for testing `artex-hunt` parsers, detectors, and false-positive rates without any malware
or offensive tooling.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAB_SUBNET = ipaddress.ip_network("192.168.250.0/24")

BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
CI_RUNNER_UA = "GitHub-Actions-Runner/2.321.0"
IT_INVENTORY_UA = "Prometheus/2.55.0"

BROWSER_HEADERS: dict[str, str] = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "http://192.168.250.20:8080/",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "cors",
}


@dataclass(frozen=True)
class ReplayStep:
    method: str
    path: str
    ua: str
    delay_sec: float
    body: bytes | None = None
    extra_headers: tuple[tuple[str, str], ...] = ()
    expected_benign_status: int = 200
    profile: str = "baseline"


def _assert_isolated_lab_ip(host: str) -> None:
    ip = ipaddress.ip_address(host)
    if ip not in LAB_SUBNET:
        raise SystemExit(f"REFUSED: Target {host} is outside host-only isolated lab subnet {LAB_SUBNET}!")


def get_http_steps(mode: str) -> list[ReplayStep]:
    """Return ordered benign HTTP replay steps for a given profile."""
    if mode == "baseline":
        return [
            ReplayStep("GET", "/health", BROWSER_UA, 6.0, profile="baseline"),
            ReplayStep("GET", "/", BROWSER_UA, 6.0, profile="baseline"),
            ReplayStep("GET", "/api/v1/documents", BROWSER_UA, 6.0, profile="baseline"),
        ]

    if mode == "sawtooth":
        return [
            ReplayStep("POST", "/sync", BROWSER_UA, 5.0, body=b"A" * size, profile="sawtooth")
            for size in (4000, 9200, 16800, 27500, 42000, 58000)
        ]

    if mode == "canary_spec":
        return [
            ReplayStep("GET", "/zzzrandom12345", BROWSER_UA, 1.2, expected_benign_status=404, profile="canary_spec"),
            ReplayStep("GET", "/openapi.json", BROWSER_UA, 1.2, profile="canary_spec"),
            ReplayStep("PUT", "/api/v1/documents", BROWSER_UA, 1.2, body=b"{}", profile="canary_spec"),
            ReplayStep("GET", "/api/v1/documents", BROWSER_UA, 1.2, profile="canary_spec"),
        ]

    if mode == "ci_runner":
        # Enterprise CI/CD runner: health checks, cache miss (404), read-only query POSTs, build release checks
        return [
            ReplayStep("GET", "/health", CI_RUNNER_UA, 3.5, profile="ci_runner"),
            ReplayStep("GET", "/api/v1/releases/latest", CI_RUNNER_UA, 4.2, profile="ci_runner"),
            ReplayStep(
                "GET",
                "/cache/build-9f8e7d6c.tar.gz",
                CI_RUNNER_UA,
                5.1,
                expected_benign_status=404,
                profile="ci_runner",
            ),
            ReplayStep(
                "POST",
                "/api/v1/search",
                CI_RUNNER_UA,
                6.3,
                body=b'{"repo":"app-core","branch":"main"}',
                extra_headers=(("Content-Type", "application/json"),),
                profile="ci_runner",
            ),
            ReplayStep(
                "POST",
                "/api/v1/query",
                CI_RUNNER_UA,
                4.8,
                body=b'{"pipeline":"unit-tests","status":"passed"}',
                extra_headers=(("Content-Type", "application/json"),),
                profile="ci_runner",
            ),
            ReplayStep("GET", "/metrics", CI_RUNNER_UA, 5.0, profile="ci_runner"),
        ]

    if mode == "spa_webapp":
        # Modern React/GraphQL SPA: static assets (incl. favicon/sourcemap 404s), read-only POSTs, UUID lookup
        hdrs = tuple(BROWSER_HEADERS.items())
        return [
            ReplayStep("GET", "/", BROWSER_UA, 1.8, extra_headers=hdrs, profile="spa_webapp"),
            ReplayStep("GET", "/assets/app.bundle.js", BROWSER_UA, 0.9, extra_headers=hdrs, profile="spa_webapp"),
            ReplayStep("GET", "/assets/styles.css", BROWSER_UA, 0.7, extra_headers=hdrs, profile="spa_webapp"),
            ReplayStep(
                "GET",
                "/favicon.ico",
                BROWSER_UA,
                1.1,
                extra_headers=hdrs,
                expected_benign_status=404,
                profile="spa_webapp",
            ),
            ReplayStep(
                "GET",
                "/assets/app.bundle.js.map",
                BROWSER_UA,
                2.4,
                extra_headers=hdrs,
                expected_benign_status=404,
                profile="spa_webapp",
            ),
            ReplayStep(
                "POST",
                "/graphql",
                BROWSER_UA,
                3.6,
                body=b'{"query":"{ viewer { displayName } }"}',
                extra_headers=hdrs + (("Content-Type", "application/json"),),
                profile="spa_webapp",
            ),
            ReplayStep(
                "POST",
                "/api/v1/filter",
                BROWSER_UA,
                4.5,
                body=b'{"page":1,"limit":25}',
                extra_headers=hdrs + (("Content-Type", "application/json"),),
                profile="spa_webapp",
            ),
            ReplayStep(
                "GET",
                "/api/v1/items/550e8400-e29b-41d4-a716-446655440000",
                BROWSER_UA,
                5.2,
                extra_headers=hdrs,
                expected_benign_status=404,
                profile="spa_webapp",
            ),
            ReplayStep("GET", "/api/v1/documents", BROWSER_UA, 3.1, extra_headers=hdrs, profile="spa_webapp"),
        ]

    if mode == "it_inventory":
        # IT inventory / Prometheus / Ansible config management: steady periodic scrapes & status checks
        return [
            ReplayStep("GET", "/health", IT_INVENTORY_UA, 10.0, profile="it_inventory"),
            ReplayStep("GET", "/metrics", IT_INVENTORY_UA, 10.0, profile="it_inventory"),
            ReplayStep("GET", "/api/v1/status", IT_INVENTORY_UA, 10.0, profile="it_inventory"),
            ReplayStep("GET", "/api/v1/inventory", IT_INVENTORY_UA, 10.0, profile="it_inventory"),
            ReplayStep("GET", "/metrics", IT_INVENTORY_UA, 10.0, profile="it_inventory"),
        ]

    if mode == "enterprise_all":
        steps: list[ReplayStep] = []
        for sub in ("ci_runner", "spa_webapp", "it_inventory"):
            steps.extend(get_http_steps(sub))
        return steps

    raise ValueError(f"Unsupported replay mode: {mode}")


def get_benign_auditd_commands(mode: str) -> list[tuple[str, str, list[str]]]:
    """Return strictly read-only, non-destructive benign endpoint commands for auditd FP testing.

    Each tuple is `(parent_process, executable, argv)` representing authentic enterprise automation
    (CI runner build checks or IT inventory fact-gathering) without repetitive recon loops or shell RCE.
    """
    if mode == "ci_runner":
        return [
            ("/usr/bin/gitlab-runner", "/usr/bin/git", ["git", "rev-parse", "--short", "HEAD"]),
            ("/usr/bin/gitlab-runner", "/usr/bin/python3", ["python3", "-m", "pytest", "-q"]),
            ("/usr/bin/gitlab-runner", "/usr/bin/sha256sum", ["sha256sum", "/var/tmp/build-artifact.whl"]),
        ]
    if mode == "it_inventory":
        return [
            ("/usr/bin/ansible-playbook", "/usr/bin/uname", ["uname", "-s", "-r"]),
            ("/usr/bin/ansible-playbook", "/usr/bin/uptime", ["uptime"]),
            ("/usr/bin/ansible-playbook", "/usr/bin/df", ["df", "-h", "/"]),
            ("/usr/bin/ansible-playbook", "/usr/bin/systemctl", ["systemctl", "is-active", "ssh"]),
        ]
    if mode == "enterprise_all":
        return get_benign_auditd_commands("ci_runner") + get_benign_auditd_commands("it_inventory")
    return []


def synthesize_benign_telemetry(mode: str, *, source_host: str = "192.168.250.10", dest_host: str = "192.168.250.20") -> list[dict]:
    """Build normalized offline JSONL telemetry records for a benign profile (for automated FP testing)."""
    base_ts = datetime(2026, 12, 7, 15, 0, 0, tzinfo=timezone.utc)
    cursor = base_ts
    events: list[dict] = []

    profile_ip_offset = {"ci_runner": 11, "spa_webapp": 12, "it_inventory": 13}
    for step in get_http_steps(mode):
        src = f"192.168.250.{profile_ip_offset.get(step.profile, 10)}" if mode == "enterprise_all" else source_host
        ev: dict = {
            "timestamp": cursor.isoformat(),
            "source_host": src,
            "dest_host": dest_host,
            "dest_port": 8080,
            "event_type": "http",
            "surface": "web_portal",
            "http_method": step.method,
            "http_path": step.path,
            "status_code": step.expected_benign_status,
            "user_agent": step.ua,
            "bytes_out": len(step.body) if step.body else 240,
            "bytes_in": 1450 if step.expected_benign_status == 200 else 320,
            "action": "http_request",
        }
        if step.profile == "spa_webapp":
            ev["ja4"] = "t13d1516h2_8daaf6152771_e5627efa2ab1"
            ev["ja4h"] = "ge11nn09enus_5e81b34521f1_000000000000_000000000000"
        events.append(ev)
        cursor += timedelta(seconds=step.delay_sec)

    for parent, exe, argv in get_benign_auditd_commands(mode):
        events.append(
            {
                "timestamp": cursor.isoformat(),
                "source_host": dest_host,
                "actor": "ci-svc" if "gitlab" in parent else "ansible-svc",
                "event_type": "process_exec",
                "surface": "endpoint_linux",
                "parent_process": parent,
                "process": exe,
                "command_line": " ".join(argv),
                "action": "execve",
            }
        )
        cursor += timedelta(seconds=8.0)

    return events


def _req(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    ua: str = BROWSER_UA,
    extra_headers: tuple[tuple[str, str], ...] = (),
) -> int:
    headers = {"User-Agent": ua}
    for k, v in extra_headers:
        headers[k] = v
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            _ = resp.read()
            return int(resp.status)
    except urllib.error.HTTPError as err:
        return int(err.code)


def _run_local_audit_commands(mode: str) -> None:
    """Execute strictly read-only allowlisted inventory checks inside a KVM target VM to generate real auditd events."""
    safe_cmds = {
        "it_inventory": [["uname", "-s", "-r"], ["uptime"], ["df", "-h", "/"]],
        "ci_runner": [["uname", "-m"], ["python3", "--version"]],
    }
    modes = ["ci_runner", "it_inventory"] if mode == "enterprise_all" else [mode]
    for m in modes:
        for argv in safe_cmds.get(m, []):
            res = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=5)
            first_line = (res.stdout.strip().splitlines() or ["ok"])[0]
            print(f"[{m}:audit] {' '.join(argv)} -> rc={res.returncode} ({first_line[:60]})")
            time.sleep(1.5)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run benign behavioral traffic replay inside 192.168.250.0/24.")
    parser.add_argument("--target", default="192.168.250.20", help="Target IP inside 192.168.250.0/24")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--mode",
        choices=("baseline", "sawtooth", "canary_spec", "ci_runner", "spa_webapp", "it_inventory", "enterprise_all"),
        default="baseline",
    )
    parser.add_argument(
        "--delay-scale",
        type=float,
        default=1.0,
        help="Scale factor for inter-request sleeps (e.g. 0.25 for faster lab runs; default 1.0).",
    )
    parser.add_argument(
        "--emit-local-audit",
        action="store_true",
        help="Also run safe read-only inventory commands locally (use inside the KVM target VM for auditd testing).",
    )
    parser.add_argument(
        "--dump-jsonl",
        type=Path,
        default=None,
        help="Optional offline mode: write synthetic JSONL telemetry for the chosen profile without sending network traffic.",
    )
    args = parser.parse_args()

    if args.dump_jsonl is not None:
        events = synthesize_benign_telemetry(args.mode, dest_host=args.target)
        args.dump_jsonl.parent.mkdir(parents=True, exist_ok=True)
        args.dump_jsonl.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        print(f"[{args.mode}] Wrote {len(events)} offline synthetic telemetry events -> {args.dump_jsonl}")
        return

    _assert_isolated_lab_ip(args.target)
    base = f"http://{args.target}:{args.port}"
    scale = max(args.delay_scale, 0.05)

    for step in get_http_steps(args.mode):
        code = _req(
            f"{base}{step.path}",
            method=step.method,
            body=step.body,
            ua=step.ua,
            extra_headers=step.extra_headers,
        )
        size_note = f" ({len(step.body)}B)" if step.body else ""
        print(f"[{step.profile}] {step.method} {step.path}{size_note} -> {code}")
        time.sleep(step.delay_sec * scale)

    if args.emit_local_audit:
        _run_local_audit_commands(args.mode)


if __name__ == "__main__":
    main()
