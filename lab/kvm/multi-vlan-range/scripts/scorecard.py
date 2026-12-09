#!/usr/bin/env python3
"""Automated Elastic ES|QL Detection Scorecard for the Multi-VLAN KVM Defensive Lab.

Reads the live generic ECS ES|QL query packs from `rules/queries/`
(`elastic_durable_aof_esql.esql`, `elastic_passive_flow_zero_ioc.esql`, and
`rolling_baselines_elastic_esql.esql`), auto-discovers existing data streams
and indices on the target Elasticsearch 8.x/9.x cluster (e.g., `siem01` at
`http://10.99.0.10:9200` or local `http://127.0.0.1:9200`), executes every
applicable query, and outputs a structured Markdown/JSON report with HTTP
status, latency (ms), hit counts, and top evidence summaries.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_RULES_DIR = REPO_ROOT / "rules" / "queries"


def extract_esql_queries(path: Path) -> list[tuple[str, str]]:
    """Parse numbered ES|QL queries (`1.`, `B1.`, `P1.`) from a `.esql` pack."""
    text = path.read_text(encoding="utf-8")
    blocks: list[tuple[str, str]] = []
    cur_title = ""
    cur_lines: list[str] = []
    for line in text.splitlines():
        if re.match(r"^//\s*(?:[0-9]+\.|B[0-9]+\.|P[0-9]+\.)\s+\[", line):
            if cur_lines:
                blocks.append((cur_title, "\n".join(cur_lines).strip()))
                cur_lines = []
            cur_title = line[3:].strip()
        elif line.startswith("FROM ") or cur_lines:
            if line.startswith("// ===="):
                if cur_lines:
                    blocks.append((cur_title, "\n".join(cur_lines).strip()))
                    cur_lines = []
            elif not line.startswith("//"):
                cur_lines.append(line)
    if cur_lines:
        blocks.append((cur_title, "\n".join(cur_lines).strip()))
    return blocks


def discover_existing_targets(es_url: str) -> set[str]:
    """Fetch existing data stream and index names so concrete FROM clauses skip absent integrations."""
    names: set[str] = set()
    for path, key in (("/_data_stream", "data_streams"), ("/_cat/indices?format=json", None)):
        try:
            with urllib.request.urlopen(f"{es_url.rstrip('/')}{path}", timeout=15) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                if key and isinstance(payload, dict):
                    for item in payload.get(key, []):
                        if item.get("name"):
                            names.add(str(item["name"]))
                elif isinstance(payload, list):
                    for item in payload:
                        if item.get("index"):
                            names.add(str(item["index"]))
        except Exception:
            continue
    return names


def rewrite_from_clause(
    query: str,
    *,
    suffix: str,
    existing: set[str] | None = None,
    extra_targets: list[str] | None = None,
) -> str:
    """Scope `FROM logs-...-*` targets to a suffix and filter to targets present in the cluster."""
    lines = query.splitlines()
    if not lines or not lines[0].startswith("FROM "):
        return query
    parts = [p.strip() for p in lines[0][5:].split(",")]
    if extra_targets:
        for et in extra_targets:
            if et and et not in parts:
                parts.append(et)
    if suffix and suffix != "*":
        candidates = [re.sub(r"-\*$", f"-{suffix}", p) for p in parts]
        if existing:
            matched = [c for c in candidates if c in existing]
            if matched:
                lines[0] = "FROM " + ", ".join(matched)
                return "\n".join(lines)
        lines[0] = "FROM " + ", ".join(f"{c}*" if not c.endswith("*") else c for c in candidates)
    else:
        lines[0] = "FROM " + ", ".join(parts)
    return "\n".join(lines)


def run_esql(es_url: str, query: str, *, timeout: int = 60) -> tuple[int, float, dict[str, Any] | str]:
    t0 = time.time()
    req = urllib.request.Request(
        f"{es_url.rstrip('/')}/_query",
        data=json.dumps({"query": query}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ms = (time.time() - t0) * 1000.0
            return resp.status, ms, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        ms = (time.time() - t0) * 1000.0
        return e.code, ms, e.read().decode("utf-8", errors="ignore")[:400]


def summarize_top_row(cols: list[str], vals: list[list[Any]]) -> str:
    if not vals:
        return "-"
    row = dict(zip(cols, vals[0]))
    interesting = [
        "source.ip", "ext_ip", "destination.ip", "host.name", "user_low",
        "process.parent.name", "process.name", "signal_type", "req_raw", "san_token",
        "out_internal_hosts", "raw_alert_flows", "sni_ok_flows", "ssrf_hits",
        "recent_4xx", "recent_fails", "growth_ratio", "temporal_growth", "detection",
    ]
    pieces = []
    for k in interesting:
        if k in row and row[k] not in (None, "", 0, 0.0):
            v = row[k]
            if isinstance(v, list):
                v = ",".join(str(x) for x in v[:3])
            pieces.append(f"{k}={v}")
            if len(pieces) >= 4:
                break
    return "; ".join(pieces) if pieces else str(row)[:90]


def main() -> None:
    parser = argparse.ArgumentParser(description="Run automated Elastic ES|QL detection scorecard.")
    parser.add_argument("--es-url", default="http://127.0.0.1:9200", help="Elasticsearch HTTP endpoint.")
    parser.add_argument("--rules-dir", type=Path, default=DEFAULT_RULES_DIR, help="Path to rules/queries directory.")
    parser.add_argument("--index-suffix", default="*", help="Suffix replacing trailing `-*` in FROM (e.g. `lab`).")
    parser.add_argument("--lookback", default="24 hours", help="Override `24 hours` lookback window (e.g. `7 days`).")
    parser.add_argument("--recent-anchor", default="", help="Optional ISO timestamp replacing `NOW() - 24 hours` in rolling baselines.")
    parser.add_argument(
        "--extra-process-index",
        action="append",
        default=[],
        help="Optional extra process index/stream pattern to include in Durable Q4 (e.g. `logs-m365_defender.event-*`).",
    )
    parser.add_argument("--out-md", type=Path, default=None, help="Optional Markdown report output path.")
    parser.add_argument("--out-json", type=Path, default=None, help="Optional JSON report output path.")
    args = parser.parse_args()

    packs = [
        ("Durable", args.rules_dir / "elastic_durable_aof_esql.esql", {"1.", "2.", "4.", "6."}),
        ("PassiveFlow", args.rules_dir / "elastic_passive_flow_zero_ioc.esql", {"P1.", "P2.", "P3.", "P4.", "P5.", "P6."}),
        ("Rolling30d", args.rules_dir / "rolling_baselines_elastic_esql.esql", {"B3.", "B4."}),
    ]

    existing_targets = discover_existing_targets(args.es_url)
    results: list[dict[str, Any]] = []
    for pack_name, pack_path, wanted_prefixes in packs:
        if not pack_path.is_file():
            continue
        for title, raw_q in extract_esql_queries(pack_path):
            prefix = title.split()[0] if title else ""
            if prefix not in wanted_prefixes:
                continue
            extra = args.extra_process_index if prefix == "4." else None
            q = rewrite_from_clause(raw_q, suffix=args.index_suffix, existing=existing_targets, extra_targets=extra)
            if pack_name == "Rolling30d" or prefix == "P3.":
                if args.recent_anchor:
                    q = q.replace("NOW() - 24 hours", f'"{args.recent_anchor}"::datetime')
            else:
                q = q.replace("NOW() - 24 hours", f"NOW() - {args.lookback}")

            code, ms, resp = run_esql(args.es_url, q)
            if code == 200 and isinstance(resp, dict):
                cols = [c["name"] for c in resp.get("columns", [])]
                vals = resp.get("values", [])
                results.append(
                    {
                        "pack": pack_name,
                        "id": prefix.rstrip("."),
                        "title": title,
                        "status": code,
                        "latency_ms": round(ms, 1),
                        "rows": len(vals),
                        "top_hit": summarize_top_row(cols, vals),
                    }
                )
            else:
                results.append(
                    {
                        "pack": pack_name,
                        "id": prefix.rstrip("."),
                        "title": title,
                        "status": code,
                        "latency_ms": round(ms, 1),
                        "rows": -1,
                        "top_hit": f"ERR: {str(resp)[:120]}",
                    }
                )

    ts_now = datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    md_lines = [
        f"# Elastic ES|QL Detection Scorecard (`{ts_now}`)",
        "",
        f"- **Target ES:** `{args.es_url}` | **Index Suffix:** `{args.index_suffix}` | **Lookback:** `{args.lookback}`",
        "",
        "| Pack | ID | Status | Latency | Hits | Top Evidence |",
        "| :--- | :--- | :---: | ---: | ---: | :--- |",
    ]
    for r in results:
        top_safe = str(r["top_hit"]).replace("|", "\\|")
        md_lines.append(
            f"| {r['pack']} | `{r['id']}` | `{r['status']}` | `{r['latency_ms']:.1f} ms` | `{r['rows']}` | {top_safe} |"
        )
    md_text = "\n".join(md_lines) + "\n"
    print(md_text)

    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md_text, encoding="utf-8")
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps({"generated_utc": ts_now, "results": results}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
