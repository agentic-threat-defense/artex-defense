# ARTEX Defense (`v0.3.1`) — Agentic Threat Detection Workbench

Offline detection engineering, log triage, and behavioral hunting rules for **ARTEX** (`Autumn-27/ARTEX`), its active continuation forks (**BaaRai/ARTEX**, AntiFox, ScopeWeaver, Pojun, FORANG, Guanlan SEC), and adjacent autonomous LLM-driven offensive frameworks (**CyberStrikeAI**, **HexStrike**, **PentAGI**, **Cairn**, **Strix**, **DeepSeek Harness**), plus behavioral parent-process and server-C2 hunts for dual-use personal AI agents (e.g., **Hermes Agent**).

> [!WARNING]
> **Operational Safety (Zero Bare-Metal Exposure):** Never browse, curl, or pull raw attacker directories (`SimpleHTTP`), exposed operator consoles, or suspect C2 infrastructure from a bare-metal workstation. Use passive intelligence platforms to triage infrastructure, inspect artifacts only inside an isolated snapshotted VM, and sanitize untrusted logs offline via `./scripts/sandbox-scan.sh`. See the [Quarantine & Evidence SOP](quarantine_sop.md).

---

## Start Where You Need

| Role | Recommended Starting Point |
| :--- | :--- |
| **SOC Analysts & Shift Leads** | [Why HTTP 4xx Bursts Are Not "Blocked & Safe"](why_http_4xx_bursts_are_not_safe.md) & [AOF Incident Intake & Scoping Checklist](aof_victim_intake_checklist.md) — 5-second `4xx` triage rule, 3-tier SOC escalation matrix, Mizan Chain attack-flow diagram, and first-30-minute IR scoping checks. |
| **CISOs, SOC Leads & Defenders** | [Executive & Technical AOF Defensive Guidance](aof_defensive_guidance.md), [Initial Access & Post-Access Convergence](aof_initial_access_convergence.md), [Passive Canary Deception Playbook](aof_canary_deception_playbook.md), & [AOF Detection Capabilities & Honest Field Results](aof_detection_capabilities_demo.md) — threat mechanics, real sanitized detection outputs, passive deception economics, and tiered defensive options. |
| **Detection Engineers** | [SOC SIEM Validation Playbook](soc_siem_validation_playbook.md) & [Production Adaptation Pack](production_adaptation_pack.md) — schema validation, 7-day shadow-mode baselines, NAT/proxy tuning, and deception canaries. |
| **Threat Hunters & Network Analysts** | [JA4+ Agentic Hunting Guide](ja4_agentic_hunting_guide.md), [Non-ARTEX AOF Technical Profiles](non_artex_aof_profiles.md), & [Advanced Hunting Hypotheses](advanced_hunting_hypotheses.md) — wire-verified Go/Python/`curl` JA4/JA4H nuance, recording-proxy collapse, non-ARTEX AOF footprints, and TLS 1.3 causal loop hunting. |
| **Blue Team & Architecture** | [Edge-to-Endpoint Hardening](edge_to_endpoint_hardening.md) & [ARTEX Threat Model](artex_threat_model.md) — perimeter, identity, cloud control-plane, and operator-host controls. |
| **Purple Teams & Lab Evaluators** | [Live-Lab & Purple-Team Evaluation Guide](LAB_EVALUATION_GUIDE.md) — 2-minute offline CLI run, isolated Docker & KVM validation ranges, and 48 synthetic evaluation datasets. |
| **Incident Responders** | [Quarantine & Evidence SOP](quarantine_sop.md) — zero bare-metal exposure handling, `--network=none` Docker log/transcript sanitizers, and strictly read-only `artex-hunt host-triage`. |

---

## Drop-In Detection Rule Packs (GitHub)

All detection artifacts are maintained directly in the [`agentic-threat-defense/artex-defense`](https://github.com/agentic-threat-defense/artex-defense) repository and cross-validated in CI:

| Pack | Repository Location | Coverage |
| :--- | :--- | :--- |
| **Sigma Source Rules** | [`rules/sigma/`](../rules/sigma/) | 27 Sigma YAML rules covering edge/web, 5 IdPs, AWS/Azure/GCP cloud control planes, and Linux/Windows endpoints (incl. NemesIIS `CVE-2026-142748` `machineKey` harvest & Elastic Dec 11 Intent-ID/echo-banner sessions). |
| **Compiled & Durable SIEM / Lakehouse Queries** | [`rules/queries/`](../rules/queries/) | 8 precompiled Sigma packs (`compiled_sigma/`: Elastic ES\|QL & Lucene, Microsoft KQL/MDE/ASIM, CrowdStrike CQL, Splunk SPL, SentinelOne S1QL), 6 hand-crafted behavioral & correlation packs (`elastic_ech_eql.eql`, `elastic_ja4_ua_correlation.esql`, `elastic_passive_flow_zero_ioc.esql` [`P1`–`P6`], `microsoft_mde_kql.kql`, `crowdstrike_logscale_cql.cql`, `sentinelone_s1ql.s1ql`), 3 portable Top-5 Durable Behavioral packs (**Splunk SPL**, **Databricks SQL**, **Elastic ES\|QL**), and 3 **30-day per-entity rolling SIEM baseline packs** (`rolling_baselines_elastic_esql.esql`, `rolling_baselines_microsoft_kql.kql`, `rolling_baselines_splunk_spl.spl`). |
| **Suricata & Zeek NSM** | [`rules/network/`](../rules/network/) | 35 Suricata SIDs (`9100001`–`9100035`, incl. Go MITM header inversion, MCP JSON-RPC/AI-config probes, CyberStrikeAI C2 header pairs, NemesIIS `CVE-2026-142748`, `artex-canary-`, `CLPZ`, & Pojun/Virga/Nebula markers) + 10 Zeek behavioral notices (HTTP 4xx calibration, Go MITM header re-serialization, AI/MCP config probes, Zero-IOC IMDS DNS rebinding, agentic UAs, LLM egress, OAST callbacks, exposed consoles). |
| **YARA Signatures** | [`rules/yara/`](../rules/yara/) | Static host/artifact triage signatures for ARTEX, ScopeWeaver, BLOODALCHEMY, and localized/adjacent AOF artifacts. |
| **Tenable One / Nessus `.audit`** | [`rules/tenable/`](../rules/tenable/) | Bounded read-only host compliance packs (`8` Linux checks `ARTEX-LNX-01..08` + `6` Windows checks `ARTEX-WIN-01..06`), plus ASM/Cloud/Identity hunting guidance. |
| **Enterprise Intel & JA4+ JSON** | [`rules/intel_hunting/`](../rules/intel_hunting/) | Passive infrastructure hunt queries (Censys, Shodan, Hunt.io, FOFA, GreyNoise, URLScan, Silent Push) and machine-readable `ja4_agentic_patterns.json`. |

---

## Quick Start (100% Offline CLI)

```bash
git clone https://github.com/agentic-threat-defense/artex-defense.git
cd artex-defense

python3 -m venv .venv
.venv/bin/pip install -e ".[dev,sigma]"

# Run the offline automated test suite (parsers, Zero-IOC evasion, IdPs, IPFIX, Sigma)
.venv/bin/pytest -v -m "not live"

# Run the 48-dataset Precision/Recall evaluation harness
.venv/bin/artex-hunt eval

# Stage 1 deterministic log scan (0 LLM tokens; optional allowlists & deception canaries)
.venv/bin/artex-hunt scan tests/fixtures/sample_telemetry.jsonl \
  --scanner-ip 10.50.0.0/24 \
  --trusted-proxy-ip 10.20.0.0/24 \
  --canary-path /api/v1/internal/credential-export

# Strictly read-only Linux / offline-image host triage
.venv/bin/artex-hunt host-triage
```

---

## Scope & Provenance

- **Workbench vs. Live Production:** `artex-defense` is an offline detection-engineering workbench and single-case triage kit. In live SOC environments, deploy the compiled SIEM/XDR/network rules with per-entity rolling baselines rather than piping raw firehoses through a standalone CLI/LLM.
- **Verification & Governance:** Review the [AOF Detection Capabilities & Honest Field Results](aof_detection_capabilities_demo.md), [Real-World Uncurated Benchmark (615k Events)](real_world_benign_benchmark.md), [Blind Stress-Test Log](archive/blind_stress_test_log.md), [Adversarial Review Board](archive/ADVERSARIAL_REVIEW_BOARD.md), [Roadmap](ROADMAP.md), and [References & Acknowledgments](REFERENCES_AND_ACKNOWLEDGMENTS.md).
