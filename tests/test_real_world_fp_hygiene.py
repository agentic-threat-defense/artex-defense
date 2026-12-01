"""Regression tests for real-world false-positive hygiene and native Zeek ASCII TSV parsing.

Each test locks down an empirical false positive or parser gap discovered while benchmarking
`artex-hunt scan` untouched against 309,171 uncurated public production & enterprise events
(Elastic Nginx/Apache access logs + Brimdata WRCCDC Zeek http/ssl/dns logs).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from artex_defense.detectors import scan_telemetry_file
from artex_defense.parsers import detect_log_format, parse_auto


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def test_public_files_script_downloads_do_not_trigger_webshell_but_cms_or_exec_do(tmp_path: Path) -> None:
    # Benign public downloads of .py/.sh scripts under /files/ -> 0 FP
    benign = tmp_path / "benign_files_downloads.jsonl"
    benign.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": "2026-12-01T01:00:00Z",
                        "surface": "web_portal",
                        "source_host": "46.32.254.207",
                        "event_type": "http",
                        "http_method": "GET",
                        "http_path": "/files/fastest_sites/fastest_sites-20110317.py",
                        "status_code": 200,
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2026-12-01T01:00:05Z",
                        "surface": "web_portal",
                        "source_host": "82.127.237.118",
                        "event_type": "http",
                        "http_method": "GET",
                        "http_path": "/files/wifipencap.sh",
                        "status_code": 200,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert scan_telemetry_file(benign) == []

    # True positives: PHP under /files/, .sh under wp-content/uploads/, or ?cmd= execution -> STILL CAUGHT
    for label, method, path in [
        ("php", "GET", "/files/avatars/shell.php"),
        ("cms_sh", "GET", "/wp-content/uploads/2026/12/stage.sh"),
        ("exec_q", "GET", "/files/util.py?cmd=id"),
        ("put_py", "PUT", "/files/drop.py"),
    ]:
        tp = tmp_path / f"tp_{label}.jsonl"
        tp.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-01T01:05:00Z",
                    "surface": "web_portal",
                    "source_host": "198.51.100.77",
                    "event_type": "http",
                    "http_method": method,
                    "http_path": path,
                    "status_code": 200,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        cands = scan_telemetry_file(tp)
        assert cands and any("web_ssrf_or_upload_webshell" in c.reasons for c in cands), label


def test_blog_debugging_slug_does_not_trigger_sensitive_web_pivot(tmp_path: Path) -> None:
    p = tmp_path / "benign_googlebot_debug_article.jsonl"
    base = datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc)
    rows = [
        ("/blog/geekery/old-broken-1", 404),
        ("/blog/geekery/old-broken-2", 404),
        ("/blog/geekery/old-broken-3", 404),
        ("/blog/geekery/debugging-java-performance.html", 200),
        ("/blog/geekery/admin-guide-intro.html", 200),
    ]
    p.write_text(
        "\n".join(
            json.dumps(
                {
                    "timestamp": _iso(base, i * 10),
                    "surface": "web_portal",
                    "source_host": "66.249.73.135",
                    "event_type": "http",
                    "http_method": "GET",
                    "http_path": path,
                    "status_code": code,
                }
            )
            for i, (path, code) in enumerate(rows)
        )
        + "\n",
        encoding="utf-8",
    )
    cands = scan_telemetry_file(p)
    assert all("web_error_correction_pivot" not in c.reasons for c in cands)


def test_browser_static_asset_page_loads_and_nat_apt_patch_drift_produce_zero_fp(tmp_path: Path) -> None:
    # 1. Browser loading 20 static CSS/PNG/JS/TTF assets in 2s -> 0 FP
    base = datetime(2026, 12, 1, 3, 0, 0, tzinfo=timezone.utc)
    assets_path = tmp_path / "benign_browser_assets.jsonl"
    assets = [
        ("/presentations/demo/", 200),
        *[
            (f"/presentations/demo/assets/img_{i}.png" if i % 2 == 0 else f"/presentations/demo/css/s_{i}.css", 200)
            for i in range(20)
        ],
    ]
    assets_path.write_text(
        "\n".join(
            json.dumps(
                {
                    "timestamp": _iso(base, i * 0.1),
                    "surface": "web_portal",
                    "source_host": "86.76.247.183",
                    "event_type": "http",
                    "http_method": "GET",
                    "http_path": path,
                    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                    "status_code": code,
                }
            )
            for i, (path, code) in enumerate(assets)
        )
        + "\n",
        encoding="utf-8",
    )
    assert scan_telemetry_file(assets_path) == []

    # 2. Corporate NAT running 3 minor patch versions of Debian APT-HTTP/1.3 hitting 1 broken mirror URL -> 0 FP
    apt_path = tmp_path / "benign_nat_apt_mirror.jsonl"
    apt_uas = [
        "Debian APT-HTTP/1.3 (0.8.16~exp12ubuntu10.16)",
        "Debian APT-HTTP/1.3 (0.8.16~exp12ubuntu10.17)",
        "Debian APT-HTTP/1.3 (0.8.16~exp12ubuntu10.22)",
    ]
    apt_rows = []
    t = 0.0
    for cycle in range(2):
        for j in range(4):
            apt_rows.append(
                {
                    "timestamp": _iso(base, t),
                    "surface": "web_portal",
                    "source_host": "80.91.33.133",
                    "event_type": "http",
                    "http_method": "GET",
                    "http_path": "/downloads/product_1",
                    "user_agent": apt_uas[(cycle * 4 + j) % len(apt_uas)],
                    "status_code": 404,
                }
            )
            t += 1.0
        t += 28.0
    apt_path.write_text("\n".join(json.dumps(r) for r in apt_rows) + "\n", encoding="utf-8")
    assert scan_telemetry_file(apt_path) == []


def test_raw_dns_and_ssl_browsing_bursts_do_not_trigger_think_act_bimodal(tmp_path: Path) -> None:
    # Browser opening 5 TLS handshakes, pausing 25s to read, opening 5 more TLS handshakes -> no think_act FP
    base = datetime(2026, 12, 1, 4, 0, 0, tzinfo=timezone.utc)
    ssl_path = tmp_path / "benign_zeek_ssl_browsing.log"
    domains = [
        "www.google.com",
        "apis.google.com",
        "www.gstatic.com",
        "github.com",
        "avatars.githubusercontent.com",
        "duckduckgo.com",
        "addons.mozilla.org",
        "tiles.services.mozilla.com",
        "docs.python.org",
        "pypi.org",
    ]
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tssl",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tserver_name",
    ]
    t = 0.0
    for idx, dom in enumerate(domains):
        ts_epoch = (base + timedelta(seconds=t)).timestamp()
        lines.append(f"{ts_epoch:.6f}\tC{idx}\t10.47.6.100\t50{idx:03d}\t198.51.100.{idx+1}\t443\tTLSv13\t{dom}")
        t += 25.0 if idx == 4 else 0.4
    ssl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert detect_log_format(lines) == "zeek_tsv"
    parsed = parse_auto(ssl_path)
    assert len(parsed) == 10
    assert parsed[0]["appliance"] == "zeek_ssl"
    assert parsed[0]["dest_host"] == "www.google.com"

    cands = scan_telemetry_file(ssl_path)
    assert all("think_act_bimodal_cadence" not in c.reasons for c in cands)
    assert all(c.alert_tier != "alert" for c in cands)
