"""Offline unit tests for `scripts/compile_elastic_scanner_enrich.py`."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "compile_elastic_scanner_enrich.py"


def _load_compiler_mod():
    spec = importlib.util.spec_from_file_location("compile_elastic_scanner_enrich", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["compile_elastic_scanner_enrich"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_offline_scanner_enrich_compilation_and_extra_cidr_override(tmp_path: Path) -> None:
    """Offline compilation validates IPv4/IPv6 CIDRs, merges authorized overrides, and emits valid Elastic JSON + ES|QL."""
    offline_dir = tmp_path / "misp_offline"
    (offline_dir / "censys-scanning").mkdir(parents=True)
    (offline_dir / "shodan-scanning").mkdir(parents=True)

    (offline_dir / "censys-scanning" / "list.json").write_text(
        json.dumps(
            {
                "version": 20261207,
                "type": "cidr",
                "list": ["162.142.125.0/24", "2602:80d:1000::/40", "not-an-ip", "162.142.125.0/24"],
            }
        ),
        encoding="utf-8",
    )
    (offline_dir / "shodan-scanning" / "list.json").write_text(
        json.dumps({"version": 20261207, "type": "cidr", "list": ["198.51.100.42"]}),
        encoding="utf-8",
    )

    extra_csv = tmp_path / "extra_scanners.csv"
    extra_csv.write_text(
        "# comment line\n203.0.113.10,Internal-Tenable,authorized_org_scanner\n198.51.100.42/32,Internal-Override,authorized_org_scanner\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "bundle"
    res = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--out-dir",
            str(out_dir),
            "--offline-dir",
            str(offline_dir),
            "--extra-cidrs",
            str(extra_csv),
            "--index-name",
            "custom-scanner-cidrs",
            "--policy-name",
            "custom-scanner-policy",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr

    mapping = json.loads((out_dir / "01_index_mapping.json").read_text(encoding="utf-8"))
    assert mapping["mappings"]["properties"]["cidr"]["type"] == "ip_range"

    policy = json.loads((out_dir / "03_enrich_policy.json").read_text(encoding="utf-8"))
    assert policy["range"]["indices"] == "custom-scanner-cidrs"
    assert policy["range"]["match_field"] == "cidr"

    manifest = json.loads((out_dir / "00_compile_manifest.json").read_text(encoding="utf-8"))
    assert manifest["feeds_fetched"] == 2
    assert manifest["unique_cidrs"] == 4  # Censys v4, Censys v6, Shodan/Override /32, Internal-Tenable /32
    assert manifest["ipv4_cidrs"] == 3
    assert manifest["ipv6_cidrs"] == 1

    bulk_lines = (out_dir / "02_scanner_cidrs_bulk.ndjson").read_text(encoding="utf-8").splitlines()
    assert len(bulk_lines) == 8  # 4 action lines + 4 doc lines
    docs = [json.loads(bulk_lines[i]) for i in range(1, len(bulk_lines), 2)]
    by_cidr = {d["cidr"]: d for d in docs}
    assert by_cidr["198.51.100.42/32"]["scanner_org"] == "Internal-Override"
    assert by_cidr["203.0.113.10/32"]["scanner_category"] == "authorized_org_scanner"
    assert by_cidr["2602:80d:1000::/40"]["ip_version"] == 6

    esql_text = (out_dir / "04_esql_scanner_triage_examples.esql").read_text(encoding="utf-8")
    assert "| ENRICH custom-scanner-policy ON source.ip WITH scanner_org, scanner_category" in esql_text
    assert 'MV_CONCAT(TO_STRING(scanner_org), "/")' in esql_text


def test_scanner_enrich_rejects_unsafe_index_or_policy_names(tmp_path: Path) -> None:
    """Index/policy identifiers must reject ES|QL injection characters and uppercase/whitespace."""
    mod = _load_compiler_mod()
    for bad in ("BadUpper", "policy; DROP", "name with space", "../escape"):
        with pytest.raises(ValueError):
            mod.compile_enrich_bundle(out_dir=tmp_path / "x", policy_name=bad, offline_dir=tmp_path)
        with pytest.raises(ValueError):
            mod.compile_enrich_bundle(out_dir=tmp_path / "x", index_name=bad, offline_dir=tmp_path)

    # Explicitly passed nonexistent `--extra-cidrs` must fail loudly instead of silently skipping
    with pytest.raises(FileNotFoundError):
        mod.compile_enrich_bundle(
            out_dir=tmp_path / "missing_extra",
            offline_dir=tmp_path,
            extra_cidrs=tmp_path / "does_not_exist.csv",
        )
