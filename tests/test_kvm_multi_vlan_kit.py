"""Automated isolation-invariant & scorecard tests for the Multi-VLAN KVM Defensive Lab Kit."""

from __future__ import annotations

import importlib.util
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KIT_ROOT = REPO_ROOT / "lab" / "kvm" / "multi-vlan-range"
SCORECARD_PATH = KIT_ROOT / "scripts" / "scorecard.py"


def _load_scorecard_mod():
    spec = importlib.util.spec_from_file_location("kvm_lab_scorecard", SCORECARD_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["kvm_lab_scorecard"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_kvm_multi_vlan_networks_enforce_zero_forward_isolation() -> None:
    """All 4 libvirt XMLs must be valid XML with ZERO <forward> elements; range bridges have no host <ip>."""
    net_dir = KIT_ROOT / "networks"
    xmls = sorted(net_dir.glob("net-vlan*.xml"))
    assert len(xmls) == 4

    for xml_path in xmls:
        root = ET.parse(xml_path).getroot()
        assert root.tag == "network"
        assert root.find("forward") is None, f"{xml_path.name} must NOT contain <forward>!"
        name_el = root.find("name")
        assert name_el is not None and name_el.text
        if name_el.text != "artex-vlan99-mgmt":
            assert root.find("ip") is None, f"Range bridge {xml_path.name} must NOT assign a host <ip>!"


def test_fw01_nftables_enforces_drop_policy_and_vlan10_to_vlan30_block() -> None:
    """fw01-nftables.conf must default-drop input/forward and explicitly block VLAN 10 -> VLAN 30."""
    nft_text = (KIT_ROOT / "firewall" / "fw01-nftables.conf").read_text(encoding="utf-8")
    assert "type filter hook input priority 0; policy drop;" in nft_text
    assert "type filter hook forward priority 0; policy drop;" in nft_text
    assert "iifname $IF_SIM oifname $IF_INT counter drop" in nft_text
    assert "proxy_arp = 0" in nft_text


def test_scorecard_parses_all_esql_packs_and_rewrites_from_clauses() -> None:
    """scorecard.py resolves repo rules dynamically, parses all ES|QL packs, and filters absent targets cleanly."""
    mod = _load_scorecard_mod()
    assert mod.DEFAULT_RULES_DIR == REPO_ROOT / "rules" / "queries"

    durable = mod.extract_esql_queries(mod.DEFAULT_RULES_DIR / "elastic_durable_aof_esql.esql")
    passive = mod.extract_esql_queries(mod.DEFAULT_RULES_DIR / "elastic_passive_flow_zero_ioc.esql")
    rolling = mod.extract_esql_queries(mod.DEFAULT_RULES_DIR / "rolling_baselines_elastic_esql.esql")

    assert {t.split()[0] for t, _ in durable} >= {"1.", "2.", "4.", "6."}
    assert {t.split()[0] for t, _ in passive} >= {"P1.", "P2.", "P3.", "P4."}
    assert {t.split()[0] for t, _ in rolling} >= {"B3.", "B4."}

    sample_q = "FROM logs-nginx.access-*, logs-iis.access-*, logs-azure.application_gateway-*\n| LIMIT 5"
    rewritten = mod.rewrite_from_clause(
        sample_q,
        suffix="lab",
        existing={"logs-nginx.access-lab", "logs-zeek.conn-lab"},
    )
    assert rewritten.splitlines()[0] == "FROM logs-nginx.access-lab"
