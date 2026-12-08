#!/usr/bin/env python3
"""Compile official MISP Warninglists internet-scanner CIDRs into an
Elasticsearch `range` (`ip_range`) Enrich Policy bundle for ES|QL `| ENRICH`.

Fetches curated CIDR lists from `MISP/misp-warninglists` (Censys, Shodan,
Shadowserver, Driftnet, BinaryEdge, Rapid7, Onyphe, LeakIX, Infrawatch,
VisionHeight, Tenable/Mandiant/CrowdStrike ASM, etc.) — or reads local copies
strictly offline via `--offline-dir` — optionally merges org-internal
authorized scanner CIDRs (`--extra-cidrs`), validates every IPv4/IPv6 prefix
with Python `ipaddress`, and writes ready-to-load Elastic 8.14+/9.x artifacts:
  - 00_compile_manifest.json
  - 01_index_mapping.json
  - 02_scanner_cidrs_bulk.ndjson
  - 03_enrich_policy.json
  - 04_esql_scanner_triage_examples.esql (100% generic ECS)

GOLDEN SOC RULE:
  Use `scanner_org` / `scanner_category` to normalize Tier-2 recon, TLS JA4
  whiplash, and 4xx scanning queues. NEVER suppress Tier-1 exploitation alerts
  (IMDS SSRF, webshells, passive honey-routes, 4xx->2xx write pivots) purely
  on scanner CIDR enrichment.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MISP_RAW_BASE = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists"
SAFE_ELASTIC_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

# Curated Tier-1 internet census, ASM, and security-research scanners
# Tuple: (misp_list_dir, friendly_org_name, category)
CURATED_SCANNER_LISTS: list[tuple[str, str, str]] = [
    ("censys-scanning", "Censys", "internet_census"),
    ("shodan-scanning", "Shodan", "internet_census"),
    ("shadowserver", "Shadowserver", "security_research"),
    ("driftnet", "Driftnet", "internet_census"),
    ("binaryedge-scanning", "BinaryEdge", "internet_census"),
    ("rapid7-scanning", "Rapid7", "security_research"),
    ("onyphe-scanner", "Onyphe", "internet_census"),
    ("leakix-scanning", "LeakIX", "internet_census"),
    ("netlas-scanning", "Netlas", "internet_census"),
    ("criminalip-scanning", "CriminalIP", "internet_census"),
    ("fofa-scanning", "FOFA", "internet_census"),
    ("zoomeye-scanning", "ZoomEye", "internet_census"),
    ("quake-scanning", "360-Quake", "internet_census"),
    ("stretchoid-scanning", "Stretchoid", "internet_census"),
    ("bitsight-scanning", "BitSight", "commercial_asm"),
    ("crowdstrikefalconsurface-scanning", "CrowdStrike-FalconSurface", "commercial_asm"),
    ("mandiantasm-scanning", "Mandiant-ASM", "commercial_asm"),
    ("tenableasm-scanning", "Tenable-ASM", "commercial_asm"),
    ("recordedfuture-scanning", "RecordedFuture", "commercial_asm"),
    ("detectify-scanning", "Detectify", "commercial_asm"),
    ("infrawatch-scanning", "Infrawatch", "internet_census"),
    ("visionheight-scanning", "VisionHeight", "internet_census"),
    ("internetmeasurementresearch-scanning", "InternetMeasurement", "security_research"),
    ("internet-census-nt-scanning", "InternetCensus", "internet_census"),
    ("university-scanning", "Academic-Research", "security_research"),
    ("circl-security-scanning", "CIRCL", "security_research"),
    ("ipinfo-scanning", "IPinfo", "internet_census"),
    ("modat-scanner", "Modat", "internet_census"),
]


def _validate_elastic_identifier(name: str, label: str) -> str:
    if not SAFE_ELASTIC_NAME_RE.match(name):
        raise ValueError(
            f"Invalid {label} '{name}': expected lowercase alphanumeric/hyphen/underscore (1-64 chars)."
        )
    return name


def fetch_misp_list(list_name: str, *, offline_dir: Path | None = None) -> dict[str, Any]:
    if offline_dir is not None:
        for candidate in (offline_dir / list_name / "list.json", offline_dir / f"{list_name}.json"):
            if candidate.is_file():
                return json.loads(candidate.read_text(encoding="utf-8"))
        raise FileNotFoundError(f"Offline warninglist not found for {list_name} under {offline_dir}")

    url = f"{MISP_RAW_BASE}/{list_name}/list.json"
    req = urllib.request.Request(url, headers={"User-Agent": "artex-defense-enrich-compiler/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def normalize_cidr(raw: str) -> str | None:
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    try:
        net = ipaddress.ip_network(s, strict=False)
        return str(net)
    except ValueError:
        return None


def render_ecs_esql_examples(index_name: str, policy_name: str) -> str:
    return f"""// ============================================================================
// ARTEX Defense — Elastic 8.14+ / 9.x ES|QL `| ENRICH` Scanner Normalization
// Policy: `{policy_name}` (backed by `{index_name}` `ip_range` index)
// Schema: 100% Generic Elastic Common Schema (ECS)
//
// GOLDEN SOC RULE:
//   Use `scanner_org` / `scanner_category` to normalize Tier-2 recon, TLS
//   whiplash, and 4xx scanning queues. NEVER suppress Tier-1 exploitation
//   alerts (IMDS SSRF, webshells, honey-routes, 4xx->2xx write pivots) purely
//   on scanner enrichment.
//
// HOW TO USE IN KIBANA DISCOVER / ELASTIC SECURITY:
//   - Keep your Data View's auto-generated `FROM ...` line and paste starting
//     at `| WHERE ...` below.
//   - Always wrap enriched fields with `MV_CONCAT(TO_STRING(...), "/")` so
//     overlapping CIDRs across two scanner feeds never collapse to `null`.
//   - Custom/YAF NetFlow schemas can swap `user_agent.original` ->
//     `http.user_agent.original`, `destination.bytes` -> `source.bytes_Reverse`,
//     and `url.path` -> `http.request.method`.
// ============================================================================


// ============================================================================
// E1. [TRIAGE DASHBOARD] Perimeter Traffic Normalization Breakdown (ECS)
//     Tags every external `source.ip` in 1 line via `ENRICH`:
//       - `verified_scanner:<Org>` (official CIDR match)
//       - `spoofed_scanner_ua`     (non-census IP claiming Censys/Shodan/etc.)
//       - `unattributed_external`  (real analyst queue!)
// ============================================================================
FROM logs-nginx.access-*, logs-apache.access-*, logs-zeek.http-*, logs-proxy-*, logs-waf-*
| WHERE @timestamp >= NOW() - 1 hour
  AND source.ip IS NOT NULL
  AND NOT CIDR_MATCH(
      TO_IP(source.ip),
      "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
      "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"
    )
| ENRICH {policy_name} ON source.ip WITH scanner_org, scanner_category
| EVAL org_str = MV_CONCAT(TO_STRING(scanner_org), "/"),
       cat_str = MV_CONCAT(TO_STRING(scanner_category), "/"),
       ua_low = TO_LOWER(COALESCE(TO_STRING(user_agent.original), "")),
       claims_scanner_ua = ua_low RLIKE ".*(censys|shodan|shadowserver|binaryedge|driftnet|infrawatch|visionheight|onyphe|leakix|netlas|zgrab).*",
       triage_tag = CASE(
         org_str IS NOT NULL, CONCAT("verified_scanner:", org_str),
         claims_scanner_ua, "spoofed_scanner_ua",
         "unattributed_external"
       )
| STATS
    events = COUNT(*),
    unique_ips = COUNT_DISTINCT(source.ip),
    unique_ja4s = COUNT_DISTINCT(tls.ja4)
  BY triage_tag, cat_str
| SORT events DESC
| LIMIT 100


// ============================================================================
// E2. [NOISE-STRIPPED HUNT] Multi-Tool `tls.ja4` Stack Whiplash (ECS)
//     Automatically filters out verified Censys/Shodan/Shadowserver/ASM CIDRs
//     via `ENRICH ... | WHERE scanner_org IS NULL` so analysts only review
//     unattributed external TLS stack whiplash.
// ============================================================================
FROM logs-zeek.ssl-*, logs-network_traffic.flow-*, logs-suricata.eve-*, logs-netflow-*
| WHERE @timestamp >= NOW() - 24 hours
  AND source.ip IS NOT NULL
  AND destination.ip IS NOT NULL
  AND tls.ja4 IS NOT NULL
  AND NOT CIDR_MATCH(
      TO_IP(source.ip),
      "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
      "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"
    )
| ENRICH {policy_name} ON source.ip WITH scanner_org, scanner_category
| WHERE scanner_org IS NULL
| EVAL rev_b = COALESCE(TO_LONG(destination.bytes), TO_LONG(0)),
       ja4_s = TO_LOWER(TRIM(TO_STRING(tls.ja4))),
       ja4_stack = CASE(
         LENGTH(ja4_s) == 36 AND SUBSTRING(ja4_s, 11, 1) == "_" AND SUBSTRING(ja4_s, 24, 1) == "_",
         SUBSTRING(ja4_s, 12),
         ja4_s
       )
| WHERE rev_b > 0 AND ja4_s != ""
| STATS
    flows = COUNT(*),
    unique_ja4_stacks = COUNT_DISTINCT(ja4_stack),
    ja4_list = VALUES(ja4_s),
    snis = VALUES(tls.client.server_name),
    first_seen = MIN(@timestamp),
    last_seen = MAX(@timestamp)
  BY source.ip, destination.ip, destination.port, bucket = DATE_TRUNC(5 minutes, @timestamp)
| WHERE unique_ja4_stacks >= 3 AND flows >= 6
| SORT unique_ja4_stacks DESC, flows DESC
| LIMIT 100


// ============================================================================
// E3. [HIGH-SIGNAL HUNT] Spoofed Internet-Scanner User-Agent Detector (ECS)
//     Catches external attackers masquerading as Censys/Shodan/Shadowserver/
//     BinaryEdge/Infrawatch/etc. from IPs outside those orgs' published CIDRs.
// ============================================================================
FROM logs-nginx.access-*, logs-apache.access-*, logs-zeek.http-*, logs-proxy-*, logs-waf-*
| WHERE @timestamp >= NOW() - 24 hours
  AND source.ip IS NOT NULL
  AND user_agent.original IS NOT NULL
  AND NOT CIDR_MATCH(
      TO_IP(source.ip),
      "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
      "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"
    )
| EVAL ua_raw = TO_STRING(user_agent.original),
       ua_low = TO_LOWER(ua_raw),
       path_low = TO_LOWER(COALESCE(TO_STRING(url.path), TO_STRING(url.original), ""))
| WHERE ua_low RLIKE ".*(censys|shodan|shadowserver|binaryedge|driftnet|infrawatch|visionheight|onyphe|leakix|netlas).*"
| ENRICH {policy_name} ON source.ip WITH scanner_org, scanner_category
| WHERE scanner_org IS NULL
| STATS
    reqs = COUNT(*),
    distinct_paths = COUNT_DISTINCT(path_low),
    sample_paths = VALUES(path_low),
    statuses = VALUES(http.response.status_code),
    first_seen = MIN(@timestamp),
    last_seen = MAX(@timestamp)
  BY source.ip, destination.domain, ua_raw
| EVAL detection = "spoofed_internet_scanner_ua"
| SORT reqs DESC, last_seen DESC
| LIMIT 100
"""


def compile_enrich_bundle(
    *,
    out_dir: Path,
    index_name: str = "artex-scanner-cidrs",
    policy_name: str = "artex-scanner-cidr-policy",
    extra_cidrs: Path | None = None,
    offline_dir: Path | None = None,
) -> dict[str, Any]:
    _validate_elastic_identifier(index_name, "index_name")
    _validate_elastic_identifier(policy_name, "policy_name")

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    cidr_records: dict[str, dict[str, Any]] = {}
    feed_stats: list[dict[str, Any]] = []
    errors: list[str] = []

    for list_name, org, category in CURATED_SCANNER_LISTS:
        try:
            payload = fetch_misp_list(list_name, offline_dir=offline_dir)
        except (urllib.error.URLError, TimeoutError, FileNotFoundError, json.JSONDecodeError) as exc:
            errors.append(f"{list_name}: {exc}")
            continue
        ver = str(payload.get("version", "unknown"))
        raw_items = payload.get("list", [])
        added = 0
        for item in raw_items:
            cidr = normalize_cidr(str(item))
            if not cidr:
                continue
            added += 1
            if cidr not in cidr_records:
                cidr_records[cidr] = {
                    "cidr": cidr,
                    "scanner_org": org,
                    "scanner_category": category,
                    "misp_list": list_name,
                    "source_version": ver,
                    "ip_version": 6 if ":" in cidr else 4,
                }
        feed_stats.append({"list": list_name, "org": org, "category": category, "version": ver, "cidrs": added})

    if extra_cidrs is not None:
        if not extra_cidrs.is_file():
            raise FileNotFoundError(f"--extra-cidrs file not found: {extra_cidrs}")
        for line in extra_cidrs.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            cidr = normalize_cidr(parts[0])
            if not cidr:
                continue
            org = parts[1] if len(parts) > 1 and parts[1] else "Authorized-Internal-Scanner"
            cat = parts[2] if len(parts) > 2 and parts[2] else "authorized_org_scanner"
            cidr_records[cidr] = {
                "cidr": cidr,
                "scanner_org": org,
                "scanner_category": cat,
                "misp_list": "local_authorized_override",
                "source_version": datetime.now(timezone.utc).strftime("%Y%m%d"),
                "ip_version": 6 if ":" in cidr else 4,
            }

    mapping = {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "cidr": {"type": "ip_range"},
                "scanner_org": {"type": "keyword"},
                "scanner_category": {"type": "keyword"},
                "misp_list": {"type": "keyword"},
                "source_version": {"type": "keyword"},
                "ip_version": {"type": "integer"},
            }
        },
    }
    (out_dir / "01_index_mapping.json").write_text(json.dumps(mapping, indent=2) + "\n", encoding="utf-8")

    bulk_lines: list[str] = []
    for idx, rec in enumerate(sorted(cidr_records.values(), key=lambda r: (r["scanner_org"], r["cidr"])), 1):
        bulk_lines.append(json.dumps({"index": {"_index": index_name, "_id": f"cidr-{idx}"}}))
        bulk_lines.append(json.dumps(rec))
    (out_dir / "02_scanner_cidrs_bulk.ndjson").write_text("\n".join(bulk_lines) + ("\n" if bulk_lines else ""), encoding="utf-8")

    policy = {
        "range": {
            "indices": index_name,
            "match_field": "cidr",
            "enrich_fields": ["scanner_org", "scanner_category", "misp_list"],
        }
    }
    (out_dir / "03_enrich_policy.json").write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    (out_dir / "04_esql_scanner_triage_examples.esql").write_text(
        render_ecs_esql_examples(index_name, policy_name), encoding="utf-8"
    )

    manifest = {
        "compiled_utc": datetime.now(timezone.utc).isoformat(),
        "index_name": index_name,
        "policy_name": policy_name,
        "feeds_fetched": len(feed_stats),
        "feed_errors": errors,
        "unique_cidrs": len(cidr_records),
        "ipv4_cidrs": sum(1 for r in cidr_records.values() if r["ip_version"] == 4),
        "ipv6_cidrs": sum(1 for r in cidr_records.values() if r["ip_version"] == 6),
        "feeds": feed_stats,
    }
    (out_dir / "00_compile_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compile official MISP scanner CIDRs into an Elasticsearch `ip_range` Enrich Policy bundle."
    )
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for Elastic enrich bundle")
    parser.add_argument("--index-name", default="artex-scanner-cidrs", help="Elasticsearch source index name")
    parser.add_argument("--policy-name", default="artex-scanner-cidr-policy", help="Elasticsearch enrich policy name")
    parser.add_argument(
        "--extra-cidrs",
        type=Path,
        default=None,
        help="Optional local CSV (`cidr,org_name,category`) for your org's authorized internal vuln scanners",
    )
    parser.add_argument(
        "--offline-dir",
        type=Path,
        default=None,
        help="Optional local directory containing cached MISP warninglist JSON files (zero network calls).",
    )
    args = parser.parse_args()

    manifest = compile_enrich_bundle(
        out_dir=args.out_dir,
        index_name=args.index_name,
        policy_name=args.policy_name,
        extra_cidrs=args.extra_cidrs,
        offline_dir=args.offline_dir,
    )
    print(
        f"Compiled {manifest['unique_cidrs']} unique CIDRs "
        f"({manifest['ipv4_cidrs']} IPv4, {manifest['ipv6_cidrs']} IPv6) "
        f"across {manifest['feeds_fetched']}/{len(CURATED_SCANNER_LISTS)} MISP warninglists -> {args.out_dir.resolve()}"
    )
    if manifest["feed_errors"] and args.offline_dir is None:
        print("Feed errors:", manifest["feed_errors"])


if __name__ == "__main__":
    main()
