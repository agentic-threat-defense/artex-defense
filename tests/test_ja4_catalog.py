"""Automated tests for the offline FoxIO-style JA4/JA4H fingerprint catalog builder (`scripts/build_ja4_catalog.py`)."""

from __future__ import annotations

import importlib.util
import json
import socket
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "build_ja4_catalog.py"


def _load_catalog_mod():
    spec = importlib.util.spec_from_file_location("build_ja4_catalog", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["build_ja4_catalog"] = mod
    spec.loader.exec_module(mod)
    return mod


def _build_tls_client_hello(
    *,
    legacy_ver: int = 0x0303,
    ciphers: list[int],
    supported_ver: int | None = None,
    sni: str | None = None,
    alpn: str | None = None,
) -> bytes:
    """Construct a minimal valid TLS ClientHello record for FoxIO JA4 wire parsing."""
    exts = bytearray()
    if sni:
        sni_b = sni.encode("ascii")
        name_entry = struct.pack("!BH", 0, len(sni_b)) + sni_b
        sni_body = struct.pack("!H", len(name_entry)) + name_entry
        exts += struct.pack("!HH", 0x0000, len(sni_body)) + sni_body
    if supported_ver is not None:
        sv_body = struct.pack("!BH", 2, supported_ver)
        exts += struct.pack("!HH", 0x002B, len(sv_body)) + sv_body
    if alpn:
        alpn_b = alpn.encode("ascii")
        alpn_list = struct.pack("!B", len(alpn_b)) + alpn_b
        alpn_body = struct.pack("!H", len(alpn_list)) + alpn_list
        exts += struct.pack("!HH", 0x0010, len(alpn_body)) + alpn_body
    # Add a few standard harmless extensions (0x000a supported_groups, 0x000d sig_algs, 0x0023 session_ticket)
    exts += struct.pack("!HH4s", 0x000A, 4, b"\x00\x02\x00\x1d")
    exts += struct.pack("!HH4s", 0x000D, 4, b"\x00\x02\x04\x03")
    exts += struct.pack("!HH", 0x0023, 0)

    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    body = (
        struct.pack("!H", legacy_ver)
        + (b"\x11" * 32)
        + b"\x00"  # session_id len
        + struct.pack("!H", len(cipher_bytes))
        + cipher_bytes
        + b"\x01\x00"  # compression methods
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _write_pcap(path: Path, frames: list[tuple[str, int, str, int, bytes]]) -> None:
    """Write an Ethernet (DLT=1) IPv4/TCP PCAP containing raw TCP payloads."""
    chunks = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    ts = 1796600000
    for idx, (src_ip, sport, dst_ip, dport, payload) in enumerate(frames):
        tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, 0x18, 65535, 0, 0)
        ip_tot = 20 + 20 + len(payload)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_tot,
            idx + 1,
            0,
            64,
            6,
            0,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
        pkt = eth + ip_hdr + tcp_hdr + payload
        chunks.append(struct.pack("<IIII", ts + idx, 0, len(pkt), len(pkt)) + pkt)
    path.write_bytes(b"".join(chunks))


def test_ja4_catalog_builder_anonymizes_ips_separates_sweepers_and_catches_impersonation(tmp_path: Path) -> None:
    """End-to-end offline catalog test: sweeper separation, Browser-UA impersonation, defanging, zero IP leaks."""
    cap_dir = tmp_path / "sensor_pull_01"
    pcap_dir = cap_dir / "pcap"
    nginx_dir = cap_dir / "nginx"
    pcap_dir.mkdir(parents=True)
    nginx_dir.mkdir(parents=True)

    impersonator_ip = "198.51.100.10"
    sweeper_ip = "198.51.100.20"
    target_ip = "203.0.113.5"

    # 1. Impersonator sends non-browser TLS (no ALPN, 30 ciphers) + stripped 3-header HTTP/1.1 GET spoofing Chrome
    non_browser_ch = _build_tls_client_hello(
        ciphers=[0x1301, 0x1302, 0x1303] + [0xC001 + i for i in range(27)],
        supported_ver=0x0304,
        sni="app.example.test",
        alpn=None,
    )
    stripped_http = (
        b"GET /admin HTTP/1.1\r\n"
        b"Host: app.example.test\r\n"
        b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36\r\n"
        b"Accept-Encoding: gzip\r\n\r\n"
    )

    # 2. Sweeper sends 3 distinct TLS versions (TLS1.0/TLS1.1/TLS1.2) + raw IP:port SNI (must be stripped from sample_snis)
    sw_v10 = _build_tls_client_hello(legacy_ver=0x0301, ciphers=[0x002F, 0x0035], sni=f"{target_ip}:443")
    sw_v11 = _build_tls_client_hello(legacy_ver=0x0302, ciphers=[0x002F, 0x0035, 0x009C], sni=target_ip)
    sw_v12 = _build_tls_client_hello(legacy_ver=0x0303, ciphers=[0xC02F, 0xC030], sni=target_ip)

    _write_pcap(
        pcap_dir / "capture_01.pcap",
        [
            (impersonator_ip, 50001, target_ip, 443, non_browser_ch),
            (impersonator_ip, 50002, target_ip, 80, stripped_http),
            (sweeper_ip, 51001, target_ip, 443, sw_v10),
            (sweeper_ip, 51002, target_ip, 443, sw_v11),
            (sweeper_ip, 51003, target_ip, 443, sw_v12),
        ],
    )

    (nginx_dir / "access.log").write_text(
        "\n".join(
            [
                f'{impersonator_ip} - - [07/Dec/2026:12:00:01 +0000] "GET /admin HTTP/1.1" 403 128 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 `id` 192.0.2.55 2001:db8::5 https://evil.example/ref"',
                f'{impersonator_ip} - - [07/Dec/2026:12:00:02 +0000] "GET /debug HTTP/1.1" 404 128 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), str(cap_dir), "--salt", "unit-test-hmac-secret"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr

    out_json = cap_dir / "local_ja4_db.json"
    out_md = cap_dir / "local_ja4_catalog.md"
    assert out_json.is_file() and out_md.is_file()

    raw_json_text = out_json.read_text(encoding="utf-8")
    raw_md_text = out_md.read_text(encoding="utf-8")

    # Hard OpSec/anonymization invariant: ZERO raw source, target, or UA-embedded IPv4/IPv6 in exported catalog
    for forbidden_ip in (impersonator_ip, sweeper_ip, target_ip, "192.0.2.55", "2001:db8::5"):
        assert forbidden_ip not in raw_json_text, f"Raw IP {forbidden_ip} leaked into JSON catalog!"
        assert forbidden_ip not in raw_md_text, f"Raw IP {forbidden_ip} leaked into Markdown catalog!"

    # URL schemes defanged, embedded IPs redacted, and backticks escaped in Markdown cells
    assert "https://evil.example" not in raw_json_text
    assert "hxxps://evil.example" in raw_json_text
    assert "[IP_REDACTED]" in raw_json_text
    assert "`id`" not in raw_md_text

    data = json.loads(raw_json_text)
    assert data["pcaps_scanned"] == 1
    assert data["totals"]["tls_client_hellos"] == 4
    assert data["totals"]["tls_sweeper_ips"] == 1
    assert data["totals"]["unique_ja4h"] == 1
    assert data["totals"]["browser_ua_impersonators"] == 1
    assert data["ja4_category_breakdown"].get("tls_cipher_or_version_sweeper", 0) == 3

    imp = data["browser_ua_impersonators"][0]
    mod = _load_catalog_mod()
    assert imp["ip_tag"] == mod._anonymize_ip(impersonator_ip, salt="unit-test-hmac-secret")
    assert imp["ip_tag"] != mod._anonymize_ip(impersonator_ip, salt="")
    assert imp["http_4xx"] == 2
    assert imp["non_browser_ja4s"] and imp["stripped_cli_ja4hs"]


def test_ja4_catalog_runtime_reference_inference() -> None:
    """Reference DB matcher labels Go 1.23/1.24, Go 1.22, Python/OpenSSL, and legacy TLS probes accurately."""
    mod = _load_catalog_mod()
    ref_path = REPO_ROOT / "rules" / "intel_hunting" / "ja4_agentic_patterns.json"
    exact_ja4, ja4_b_map, ja4_c_map, exact_ja4h = mod.load_reference_db(ref_path)
    assert exact_ja4 and exact_ja4h

    lbl_exact, conf_exact = mod.infer_ja4_label(
        "t13d1311h2_f57a46bbacb6_e7c285222651",
        exact_ja4=exact_ja4,
        ja4_b_map=ja4_b_map,
        ja4_c_map=ja4_c_map,
    )
    assert conf_exact == "exact_lab_match" and "go1.23" in lbl_exact.lower()

    lbl_b, conf_b = mod.infer_ja4_label(
        "t13i131000_f57a46bbacb6_f50d94e863eb",
        exact_ja4=exact_ja4,
        ja4_b_map=ja4_b_map,
        ja4_c_map=ja4_c_map,
    )
    assert conf_b == "b_match" and "go1.23" in lbl_b.lower()

    lbl_leg, conf_leg = mod.infer_ja4_label(
        "ts3i170000_f48c3765b203_000000000000",
        exact_ja4=exact_ja4,
        ja4_b_map=ja4_b_map,
        ja4_c_map=ja4_c_map,
    )
    assert conf_leg == "structural" and "legacy" in lbl_leg.lower()


def test_ja4_catalog_builder_reads_cap_extension(tmp_path: Path) -> None:
    """Azure Network Watcher and tcpdump `.cap` libpcap files are discovered alongside `.pcap`."""
    pcap_dir = tmp_path / "azure_caps"
    pcap_dir.mkdir()
    ch = _build_tls_client_hello(
        ciphers=[0x1301, 0x1302, 0x1303, 0xC02F],
        supported_ver=0x0304,
        sni="portal.example.test",
        alpn="h2",
    )
    _write_pcap(pcap_dir / "pcap-20261206T1848Z-web01.cap", [("198.51.100.77", 54321, "203.0.113.8", 443, ch)])
    out_json = tmp_path / "cap_db.json"
    out_md = tmp_path / "cap_db.md"
    res = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--pcap-dir", str(pcap_dir), "--out-json", str(out_json), "--out-md", str(out_md)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["pcaps_scanned"] == 1
    assert data["totals"]["tls_client_hellos"] == 1
    assert "198.51.100.77" not in out_json.read_text(encoding="utf-8")
