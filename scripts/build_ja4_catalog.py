#!/usr/bin/env python3
"""Offline FoxIO-style Local JA4 + JA4H Fingerprint Catalog Builder.

Reads ONLY local PCAPs and optional Nginx/Apache combined access logs (100%
offline, zero network calls), extracts spec-compliant FoxIO JA4 and JA4H
fingerprints via `artex-defense`, cross-references against
`rules/intel_hunting/ja4_agentic_patterns.json`, separates TLS cipher/version
sweepers from real client runtimes, correlates per-IP HTTP User-Agents & JA4H,
flags Browser-UA vs. non-browser JA4/JA4H impersonators, and writes an
anonymized JSON database + Markdown report (raw source IPs are never exported).

Usage:
  python3 scripts/build_ja4_catalog.py quarantine/do_sensor/<pull_timestamp>
  python3 scripts/build_ja4_catalog.py --pcap-dir ./pcaps --access-log ./access.log \
    --out-json ./ja4_db.json --out-md ./ja4_catalog.md
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT / "lab" / "kvm") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "lab" / "kvm"))

from artex_defense.detectors import (  # noqa: E402
    _is_non_browser_ja4,
    _is_non_browser_ja4h,
    _ja4_stack_key,
)
from export_sensor_to_jsonl import (  # noqa: E402
    extract_pcap_http_ja4h,
    extract_pcap_tls_ja4,
)

NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<req>[^"]*)" (?P<status>\d+) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)
BROWSER_UA_RE = re.compile(r"(?:Chrome|Firefox|Edg)/(?:9\d|1\d{2})", re.IGNORECASE)
HONEST_AUTO_UA_RE = re.compile(
    r"(?:HeadlessChrome|Electron/|Playwright|Selenium|Cypress|;\s*wv\)|Googlebot|bingbot|Applebot|Slurp|DuckDuckBot|Infrawatch)",
    re.IGNORECASE,
)
URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)
IPV4_EMBED_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_EMBED_RE = re.compile(r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])")

# Supplemental well-known browser JA4_b cipher-suite markers (enrichment only)
KNOWN_BROWSER_JA4_B: dict[str, str] = {
    "8daaf6152771": "Chromium / Chrome / Edge (BoringSSL TLS 1.3)",
    "5b57614c22b0": "Firefox (NSS TLS 1.3)",
}


def _anonymize_ip(ip: str, *, salt: str = "") -> str:
    """Return a deterministic pseudonymized source tag (`SRC_<10hex>`).

    Without `--salt`, uses plain SHA-256[:10] for consistent offline quarantine
    correlation across runs (not cryptographically irreversible over IPv4's 2^32
    space). Supply `--salt` (or `ARTEX_CATALOG_SALT`) for keyed HMAC-SHA256
    pseudonymization before sharing catalogs externally.
    """
    raw = ip.strip().encode("utf-8")
    if salt:
        digest = hmac.new(salt.encode("utf-8"), raw, hashlib.sha256).hexdigest()[:10]
    else:
        digest = hashlib.sha256(raw).hexdigest()[:10]
    return f"SRC_{digest}"


def _is_ip_literal(value: str) -> bool:
    s = value.strip()
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    elif s.count(":") == 1 and s.rsplit(":", 1)[1].isdigit():
        s = s.rsplit(":", 1)[0]
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _sanitize_text(value: str, max_len: int = 120) -> str:
    cleaned = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", value).strip()
    cleaned = URL_SCHEME_RE.sub(lambda m: "hxxps://" if "s" in m.group(0).lower() else "hxxp://", cleaned)
    cleaned = IPV4_EMBED_RE.sub("[IP_REDACTED]", cleaned)
    cleaned = IPV6_EMBED_RE.sub(lambda m: "[IP_REDACTED]" if _is_ip_literal(m.group(0)) else m.group(0), cleaned)
    return cleaned[:max_len]


def _md_code_cell(value: str, max_len: int = 55) -> str:
    """Escape pipes and backticks so untrusted strings cannot break Markdown table cells."""
    return value[:max_len].replace("|", "/").replace("`", "'")


def load_reference_db(patterns_path: Path) -> tuple[dict[str, str], dict[str, str], dict[str, str], dict[str, str]]:
    """Load wire-verified JA4/JA4H runtime labels from `ja4_agentic_patterns.json`."""
    exact_ja4: dict[str, str] = {}
    ja4_b_map: dict[str, str] = dict(KNOWN_BROWSER_JA4_B)
    ja4_c_map: dict[str, str] = {}
    exact_ja4h: dict[str, str] = {}

    if not patterns_path.is_file():
        return exact_ja4, ja4_b_map, ja4_c_map, exact_ja4h

    data = json.loads(patterns_path.read_text(encoding="utf-8"))
    for entry in data.get("runtime_reference_fingerprints", []):
        ftype = entry.get("fingerprint_type")
        val = entry.get("value", "")
        runtime = entry.get("runtime", "unknown")
        stack = entry.get("stack", "")
        label = f"{runtime} ({stack})".strip() if stack else runtime
        if ftype == "ja4" and len(val) == 36:
            exact_ja4[val] = label
            parts = val.split("_")
            if len(parts) == 3:
                ja4_b_map.setdefault(parts[1], runtime)
                ja4_c_map.setdefault(parts[2], runtime)
        elif ftype == "ja4h" and val:
            exact_ja4h[val] = label
    return exact_ja4, ja4_b_map, ja4_c_map, exact_ja4h


def infer_ja4_label(
    ja4: str,
    *,
    exact_ja4: dict[str, str],
    ja4_b_map: dict[str, str],
    ja4_c_map: dict[str, str],
) -> tuple[str, str]:
    """Return `(label, confidence)` for a FoxIO JA4 string."""
    if ja4 in exact_ja4:
        return exact_ja4[ja4], "exact_lab_match"
    parts = ja4.split("_")
    if len(parts) == 3:
        ja4_a, ja4_b, ja4_c = parts
        if ja4_b in ja4_b_map and ja4_c in ja4_c_map:
            return f"{ja4_b_map[ja4_b]} (stack match)", "bc_match"
        if ja4_b in ja4_b_map:
            return f"{ja4_b_map[ja4_b]} (cipher-suite JA4_b match)", "b_match"
        if ja4_c in ja4_c_map:
            return f"{ja4_c_map[ja4_c]} (extension-list JA4_c match)", "c_match"
        if ja4_a.startswith(("ts3", "t10", "t11")):
            return "Legacy SSLv3/TLS1.0/1.1 probe", "structural"
    return "unlabeled", "none"


def build_catalog(
    *,
    pcap_dir: Path,
    access_log: Path | None = None,
    patterns_path: Path | None = None,
    extra_tls_ports: set[int] | None = None,
    capture_label: str | None = None,
    salt: str = "",
) -> dict[str, Any]:
    """Scan PCAPs + optional Nginx access log offline and return an anonymized JA4/JA4H catalog."""
    ref_path = patterns_path or (REPO_ROOT / "rules" / "intel_hunting" / "ja4_agentic_patterns.json")
    exact_ja4, ja4_b_map, ja4_c_map, exact_ja4h = load_reference_db(ref_path)

    # 1. Parse optional Nginx/Apache combined access.log for per-IP HTTP User-Agents & 4xx counts
    ip_uas: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    ip_4xx: collections.Counter[str] = collections.Counter()
    ip_reqs: collections.Counter[str] = collections.Counter()
    if access_log is not None and access_log.is_file():
        for line in access_log.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = NGINX_RE.match(line.strip())
            if not m:
                continue
            ip = m.group("ip")
            ua = m.group("ua").strip()
            status = int(m.group("status"))
            ip_reqs[ip] += 1
            if 400 <= status < 500:
                ip_4xx[ip] += 1
            if ua and ua != "-":
                ip_uas[ip][ua] += 1

    # 2. Parse all libpcap captures offline (`.pcap` and Azure Network Watcher `.cap`) for TLS JA4 and HTTP JA4H
    pcaps = (
        sorted(p for p in pcap_dir.iterdir() if p.is_file() and p.suffix.lower() in {".pcap", ".cap"})
        if pcap_dir.is_dir()
        else []
    )
    ja4_flows: collections.Counter[str] = collections.Counter()
    ja4_ips: dict[str, set[str]] = collections.defaultdict(set)
    ja4_snis: dict[str, set[str]] = collections.defaultdict(set)
    ja4_pcaps: dict[str, set[str]] = collections.defaultdict(set)

    ip_ja4s: dict[str, set[str]] = collections.defaultdict(set)
    ip_tls_vers: dict[str, set[str]] = collections.defaultdict(set)

    ja4h_flows: collections.Counter[str] = collections.Counter()
    ja4h_ips: dict[str, set[str]] = collections.defaultdict(set)
    ja4h_methods: dict[str, set[str]] = collections.defaultdict(set)
    ip_ja4hs: dict[str, set[str]] = collections.defaultdict(set)

    for pcap in pcaps:
        try:
            tls_map = extract_pcap_tls_ja4(pcap, extra_ports=extra_tls_ports)
        except Exception:
            tls_map = {}
        for (src, _sp, _dst, _dp), (sni, ja4) in tls_map.items():
            if not ja4:
                continue
            ja4_flows[ja4] += 1
            ja4_ips[ja4].add(src)
            ja4_pcaps[ja4].add(pcap.name)
            if sni and not _is_ip_literal(sni):
                ja4_snis[ja4].add(_sanitize_text(sni, max_len=64))
            ip_ja4s[src].add(ja4)
            ip_tls_vers[src].add(ja4[:3])

        try:
            http_map = extract_pcap_http_ja4h(pcap)
        except Exception:
            http_map = {}
        for (src, _sp, _dst, _dp), reqs in http_map.items():
            for method, _uri, ja4h in reqs:
                if not ja4h:
                    continue
                ja4h_flows[ja4h] += 1
                ja4h_ips[ja4h].add(src)
                ja4h_methods[ja4h].add(method)
                ip_ja4hs[src].add(ja4h)

    # 3. Identify TLS cipher/protocol sweepers per source IP
    sweeper_ips = {
        ip
        for ip, jset in ip_ja4s.items()
        if len(ip_tls_vers[ip]) >= 3 or len(jset) >= 8
    }

    # 4. Detect Browser-UA vs. non-browser JA4 / stripped CLI JA4H impersonators (anonymized)
    impersonators: list[dict[str, Any]] = []
    for ip, uas in ip_uas.items():
        browser_uas = [
            _sanitize_text(u, max_len=120)
            for u in uas
            if BROWSER_UA_RE.search(u) and not HONEST_AUTO_UA_RE.search(u)
        ]
        if not browser_uas:
            continue
        bad_ja4s = {j: _is_non_browser_ja4(j) for j in sorted(ip_ja4s.get(ip, set())) if _is_non_browser_ja4(j)}
        bad_ja4hs = {h: _is_non_browser_ja4h(h) for h in sorted(ip_ja4hs.get(ip, set())) if _is_non_browser_ja4h(h)}
        if bad_ja4s or bad_ja4hs:
            impersonators.append(
                {
                    "ip_tag": _anonymize_ip(ip, salt=salt),
                    "http_reqs": ip_reqs[ip],
                    "http_4xx": ip_4xx[ip],
                    "browser_uas": browser_uas[:3],
                    "non_browser_ja4s": bad_ja4s,
                    "stripped_cli_ja4hs": bad_ja4hs,
                }
            )
    impersonators.sort(key=lambda x: (x["http_4xx"], x["http_reqs"], x["ip_tag"]), reverse=True)

    # 5. Build FoxIO-style JA4 catalog entries (anonymized — zero raw IPs exported)
    ja4_entries: list[dict[str, Any]] = []
    for ja4, flows in ja4_flows.most_common():
        ips = ja4_ips[ja4]
        sweeper_ratio = round(len(ips & sweeper_ips) / max(len(ips), 1), 2)
        label, match_conf = infer_ja4_label(
            ja4, exact_ja4=exact_ja4, ja4_b_map=ja4_b_map, ja4_c_map=ja4_c_map
        )
        assoc_uas: collections.Counter[str] = collections.Counter()
        for ip in ips:
            assoc_uas.update(ip_uas.get(ip, {}))

        if sweeper_ratio >= 0.7:
            category = "tls_cipher_or_version_sweeper"
        elif ja4.startswith(("ts3", "t10", "t11")):
            category = "legacy_tls_probe"
        elif "Chromium" in label or "Firefox" in label:
            category = "browser_like_tls"
        elif match_conf in ("exact_lab_match", "bc_match", "b_match", "c_match"):
            category = "known_cli_or_runtime_stack"
        else:
            category = "unlabeled_tls_client"

        parts = ja4.split("_")
        ja4_entries.append(
            {
                "ja4": ja4,
                "ja4_stack": _ja4_stack_key(ja4),
                "ja4_c": parts[2] if len(parts) == 3 else "",
                "flows": flows,
                "unique_source_ips": len(ips),
                "pcaps_seen": len(ja4_pcaps[ja4]),
                "category": category,
                "inferred_runtime": label,
                "match_confidence": match_conf,
                "non_browser_reason": _is_non_browser_ja4(ja4),
                "sweeper_ip_ratio": sweeper_ratio,
                "sample_snis": sorted(ja4_snis[ja4])[:5],
                "associated_http_uas": [_sanitize_text(ua, max_len=120) for ua, _ in assoc_uas.most_common(3)],
            }
        )

    # 6. Build JA4H catalog entries
    ja4h_entries: list[dict[str, Any]] = []
    for ja4h, flows in ja4h_flows.most_common():
        ips = ja4h_ips[ja4h]
        assoc_uas = collections.Counter()
        for ip in ips:
            assoc_uas.update(ip_uas.get(ip, {}))
        ja4h_entries.append(
            {
                "ja4h": ja4h,
                "flows": flows,
                "unique_source_ips": len(ips),
                "methods": sorted(ja4h_methods[ja4h]),
                "known_runtime": exact_ja4h.get(ja4h, "unlabeled"),
                "stripped_cli_reason": _is_non_browser_ja4h(ja4h),
                "associated_http_uas": [_sanitize_text(ua, max_len=120) for ua, _ in assoc_uas.most_common(3)],
            }
        )

    cat_counts = collections.Counter(e["category"] for e in ja4_entries)
    return {
        "capture_label": capture_label or pcap_dir.name,
        "pcaps_scanned": len(pcaps),
        "totals": {
            "tls_client_hellos": sum(ja4_flows.values()),
            "unique_ja4": len(ja4_entries),
            "unique_ja4_stacks": len({e["ja4_stack"] for e in ja4_entries if e["ja4_stack"]}),
            "unique_ja4_c": len({e["ja4_c"] for e in ja4_entries if e["ja4_c"]}),
            "unique_tls_source_ips": len(ip_ja4s),
            "tls_sweeper_ips": len(sweeper_ips),
            "http_ja4h_requests": sum(ja4h_flows.values()),
            "unique_ja4h": len(ja4h_entries),
            "browser_ua_impersonators": len(impersonators),
        },
        "ja4_category_breakdown": dict(cat_counts),
        "browser_ua_impersonators": impersonators[:25],
        "ja4_fingerprints": ja4_entries,
        "ja4h_fingerprints": ja4h_entries,
    }


def render_markdown(catalog: dict[str, Any]) -> str:
    """Render a concise Markdown summary of an anonymized JA4/JA4H catalog."""
    totals = catalog["totals"]
    lines = [
        f"# Local FoxIO-Style JA4 & JA4H Fingerprint Catalog (`{catalog['capture_label']}`)",
        "",
        f"- **PCAPs scanned (100% offline):** `{catalog['pcaps_scanned']}`",
        f"- **TLS ClientHellos:** `{totals['tls_client_hellos']}` across `{totals['unique_tls_source_ips']}` source IPs (`{totals['tls_sweeper_ips']}` classified as TLS cipher/version sweepers)",
        f"- **Unique `JA4` / `(JA4_b, JA4_c)` / `JA4_c`:** `{totals['unique_ja4']}` / `{totals['unique_ja4_stacks']}` / `{totals['unique_ja4_c']}`",
        f"- **HTTP `JA4H` Requests / Unique `JA4H`:** `{totals['http_ja4h_requests']}` / `{totals['unique_ja4h']}`",
        f"- **Browser-UA vs. Non-Browser `JA4`/`JA4H` Impersonators:** `{totals['browser_ua_impersonators']}`",
        "",
        "## Category Breakdown (`JA4`)",
        "| Category | Unique `JA4`s |",
        "| :--- | ---: |",
    ]
    for cat, cnt in sorted(catalog["ja4_category_breakdown"].items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"| `{cat}` | {cnt} |")

    lines += [
        "",
        "## Top 15 Recurring Non-Sweeper `JA4` Fingerprints",
        "| `JA4` | Flows | IPs | PCAPs | Inferred Runtime | Category | Sample HTTP UAs |",
        "| :--- | ---: | ---: | ---: | :--- | :--- | :--- |",
    ]
    non_sweepers = [e for e in catalog["ja4_fingerprints"] if e["category"] != "tls_cipher_or_version_sweeper"]
    for e in non_sweepers[:15]:
        uas_str = "; ".join(_md_code_cell(u, 45) for u in e["associated_http_uas"][:2]) or "-"
        lines.append(
            f"| `{e['ja4']}` | {e['flows']} | {e['unique_source_ips']} | {e['pcaps_seen']} | {e['inferred_runtime']} | `{e['category']}` | `{uas_str}` |"
        )

    lines += [
        "",
        "## Top 12 HTTP `JA4H` Fingerprints Observed",
        "| `JA4H` | Reqs | IPs | Known Runtime | Stripped CLI? | Sample HTTP UAs |",
        "| :--- | ---: | ---: | :--- | :--- | :--- |",
    ]
    for e in catalog["ja4h_fingerprints"][:12]:
        uas_str = "; ".join(_md_code_cell(u, 45) for u in e["associated_http_uas"][:2]) or "-"
        lines.append(
            f"| `{e['ja4h']}` | {e['flows']} | {e['unique_source_ips']} | {e['known_runtime']} | `{e['stripped_cli_reason'] or 'no'}` | `{uas_str}` |"
        )

    impersonators = catalog.get("browser_ua_impersonators", [])
    if impersonators:
        lines += [
            "",
            "## Top Browser-UA Stack Impersonators Observed",
            "| Source Tag | HTTP Reqs (`4xx`) | Claimed Browser UA | Non-Browser `JA4` / Stripped `JA4H` |",
            "| :--- | ---: | :--- | :--- |",
        ]
        for imp in impersonators[:10]:
            ua_disp = _md_code_cell(imp["browser_uas"][0], 55)
            ev_bits = list(imp["non_browser_ja4s"].items())[:2] + list(imp["stripped_cli_ja4hs"].items())[:2]
            ev_str = ", ".join(f"`{k[:22]}...` ({v})" for k, v in ev_bits)
            lines.append(f"| `{imp['ip_tag']}` | {imp['http_reqs']} ({imp['http_4xx']}) | `{ua_disp}` | {ev_str} |")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build an offline, anonymized FoxIO-style JA4/JA4H fingerprint catalog from PCAPs and access logs."
    )
    parser.add_argument(
        "capture_dir",
        nargs="?",
        type=Path,
        default=None,
        help="Optional sensor pull directory containing `pcap/` and optional `nginx/access.log`.",
    )
    parser.add_argument("--pcap-dir", type=Path, default=None, help="Directory of libpcap `.pcap`/`.cap` files (overrides capture_dir/pcap).")
    parser.add_argument("--access-log", type=Path, default=None, help="Optional Nginx/Apache combined access log.")
    parser.add_argument("--patterns-json", type=Path, default=None, help="Optional override for `ja4_agentic_patterns.json`.")
    parser.add_argument("--extra-tls-port", type=int, action="append", default=[], help="Additional destination TCP port(s) to inspect for TLS ClientHello.")
    parser.add_argument(
        "--salt",
        default=None,
        help="Optional HMAC-SHA256 salt for non-reversible source-IP pseudonymization (defaults to ARTEX_CATALOG_SALT env if set).",
    )
    parser.add_argument("--out-json", type=Path, default=None, help="Output JSON catalog path.")
    parser.add_argument("--out-md", type=Path, default=None, help="Output Markdown summary path.")
    args = parser.parse_args()

    if args.capture_dir is None and args.pcap_dir is None:
        parser.error("Provide either `capture_dir` or `--pcap-dir`.")

    base_dir = args.capture_dir.resolve() if args.capture_dir is not None else args.pcap_dir.resolve()
    pcap_dir = args.pcap_dir.resolve() if args.pcap_dir is not None else (base_dir / "pcap")
    access_log = args.access_log.resolve() if args.access_log is not None else (base_dir / "nginx" / "access.log")
    out_json = args.out_json or (base_dir / "local_ja4_db.json")
    out_md = args.out_md or (base_dir / "local_ja4_catalog.md")

    salt = args.salt if args.salt is not None else os.environ.get("ARTEX_CATALOG_SALT", "")
    catalog = build_catalog(
        pcap_dir=pcap_dir,
        access_log=access_log if access_log.is_file() else None,
        patterns_path=args.patterns_json,
        extra_tls_ports=set(args.extra_tls_port) if args.extra_tls_port else None,
        capture_label=base_dir.name,
        salt=salt,
    )
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
    out_md.write_text(render_markdown(catalog), encoding="utf-8")

    print(json.dumps(catalog["totals"], indent=2))
    print("Category breakdown:", catalog["ja4_category_breakdown"])
    print(f"Wrote JSON -> {out_json}")
    print(f"Wrote MD   -> {out_md}")


if __name__ == "__main__":
    main()
