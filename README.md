# artex-defense

[![CI](https://github.com/agentic-threat-defense/artex-defense/actions/workflows/ci.yml/badge.svg)](https://github.com/agentic-threat-defense/artex-defense/actions/workflows/ci.yml)
[![Docs](https://github.com/agentic-threat-defense/artex-defense/actions/workflows/docs.yml/badge.svg)](https://agentic-threat-defense.github.io/artex-defense/)
[![Release](https://img.shields.io/github/v/release/agentic-threat-defense/artex-defense?label=release)](https://github.com/agentic-threat-defense/artex-defense/releases)

**Documentation Portal:** [agentic-threat-defense.github.io/artex-defense](https://agentic-threat-defense.github.io/artex-defense/) (searchable guides, JA4+ Mermaid diagrams, SOC triage playbooks, and copy-ready SIEM/XDR queries). | **Releases:** [GitHub Releases (`v0.3.1`)](https://github.com/agentic-threat-defense/artex-defense/releases)

Offline detection engineering, log triage, and hunting rules for **ARTEX** (`Autumn-27/ARTEX`), its active continuation forks (**BaaRai/ARTEX**, AntiFox, ScopeWeaver, Pojun, FORANG, Guanlan SEC), and adjacent autonomous LLM-driven offensive tools (CyberStrikeAI, HexStrike, PentAGI, Cairn, Strix, DeepSeek Harness), plus behavioral parent-process and server-C2 hunts for dual-use personal AI agents (e.g., Hermes Agent).

Static strings from early advisories (`ArtexProbe`, realm headers, canary paths) are useful for retrohunting and passive infrastructure pivoting, but forks strip them within days. This repository pairs static retrohunt indicators with **Zero-IOC behavioral detections**—timing cadence, error-handling calibration, TLS/JA4 stack whiplash and recording-proxy TLS collapse, sub-3-hour kill-chain compression, and 30-day dormant-gap correlation—scored via Risk-Based Alerting (`risk_score` 0–100).

*Scope note: This repository is an **offline detection-engineering workbench and single-case triage kit**. In live SOC environments, deploy the compiled SIEM/XDR/network rules with per-entity rolling baselines rather than piping production firehoses through a standalone CLI/LLM. All detectors, schemas, and thresholds are derived from public reporting and synthetic/blind-tested baselines; live schema alignment and threshold tuning will be required.*

> [!WARNING]
> **Operational Safety (Zero Bare-Metal Exposure):** Never browse, curl, or pull raw attacker directories (`SimpleHTTP`), exposed operator consoles, or suspect C2 infrastructure from a bare-metal workstation. Use passive intelligence platforms (Censys, Shodan, Hunt.io, GTI, GreyNoise, URLScan.io, Silent Push, Validin, Team Cymru, FOFA) to triage infrastructure, inspect artifacts only inside an isolated snapshotted VM, and sanitize untrusted logs offline via `./scripts/sandbox-scan.sh`. See [docs/quarantine_sop.md](docs/quarantine_sop.md).

---

## Latest Release (`v0.3.1` — December 2026)

- **December 11–12 Active Threat Coverage (`NemesIIS` + Elastic 36h Telemetry + `CLPZ` + Athar PR #147–#148):**
  - **NemesIIS (`CVE-2026-142748`) + ARTEX Post-Compile `machineKey` Harvest:** Engine detector (`nemesiis_aspnet_rce_or_machinekey_harvest`), Suricata `sid:9100032`, Zeek, Sigma (`artex_nemesiis_aspnet_rce_and_machinekey_harvest.yml`), and MDE/CrowdStrike/SentinelOne/Elastic EQL rules catching classic ASP.NET pre-auth RCE probes (`%E2%80%A8Shared%20Sub%20New`) and `w3wp.exe` → `vbc.exe`/`csc.exe` → `web.config` `machineKey` harvesting (Microsoft Threat Intel, Dec 11).
  - **Elastic Dec 11 Intent-ID & Echo-Banner Session Correlation:** 3-arm FP-tuned Intent-ID regex (excludes `Users\i802668` employee profiles and `mkdtemp` `-i9939n` suffixes) + structured `===SECTION===` echo-banner correlation across `detectors.py`, Sigma (`artex_elastic_intent_id_and_echo_banner_session.yml`), ES\|QL, KQL, CQL, and S1QL.
  - **ThreatDefence `v2.16.0`/PR #125 & Athar PR #147–#148 Parity:** Added `artex-canary-` UA prefix, `zzz[-_]nonexistent` control-404 stem (`sid:9100033`), `CLPZ` (`clpzcode`, `sid:9100034`), exposed **Pojun** / **Virga C2** / **Nebula 3** markers (`sid:9100035`), **ROOFDECK** TLS issuer hunts, `ddduuuppp[.]com` / `bloonspace[.]com` C2 domains, and `QUALIFY ROW_NUMBER() <= 3` per-IP anti-starvation guards in [databricks_durable_aof_detections.sql](rules/queries/databricks_durable_aof_detections.sql).
- **SOC Operational Briefs & Desk Checklists (`v0.3.0`+):**
  - [Why HTTP 4xx Bursts Are Not "Blocked & Safe"](docs/why_http_4xx_bursts_are_not_safe.md) — 3-tier SOC triage matrix, 5-minute verification checklist, deception economics vs. autonomous auto-blocker false-positive traps, and the [Mizan Chain Autonomous Attack-Flow Diagram](docs/assets/artex_mizan_chain_attack_flow.svg).
  - [AOF Initial Access Commonalities & Post-Access Convergence](docs/aof_initial_access_convergence.md) — 25 primary sources synthesizing N-day/zero-day velocity, AI-gateway key harvesting, identity convergence, and machine-speed containment.
  - [AOF Incident Intake & Scoping Field Checklist](docs/aof_victim_intake_checklist.md) — first-30-minute IR questions, preservation guardrails, and copy-paste triage greps.
  - [AOF "Hostile Prizes" & Passive Canary Deception Playbook](docs/aof_canary_deception_playbook.md) — two-stage causal OpenAPI/MCP/AI-config canary architecture (strictly passive Tiers 1–3; zero hack-back).
  - [Non-ARTEX AOF Technical & Tactical Profiles](docs/non_artex_aof_profiles.md) — CyberStrikeAI, AntiFox, PentAGI, ScopeWeaver, VulnClaw, RedAmon, Xalgorix, CAIRN (including Zscaler ThreatLabz Dec 9 Power BI zero-day reporting), Strix, HexStrike AI, and DarkMoon.
- **Zero-IOC Encrypted Passive Flow & Fingerprinting:** Passive-Flow `P1`–`P6` ES\|QL & Databricks SQL packs (bi-directional perimeter flips, 7-byte raw-IP TLS retries, mathematical `CORR`/`REGR_SLOPE` sawtooth loops, IMDS DNS rebinding), offline FoxIO `JA4`/`JA4H` catalog builder ([scripts/build_ja4_catalog.py](scripts/build_ja4_catalog.py)), and Multi-VLAN isolated KVM defensive lab ([docs/kvm_multi_vlan_lab_guide.md](docs/kvm_multi_vlan_lab_guide.md)).

---

## Start Where You Need

- **SOC Analysts & Shift Leads:** [Why HTTP 4xx Bursts Are Not "Blocked & Safe"](docs/why_http_4xx_bursts_are_not_safe.md) & [AOF Incident Intake & Scoping Checklist](docs/aof_victim_intake_checklist.md) — 5-second `4xx` triage rule, 3-tier escalation matrix, and first-30-minute IR scoping checks.
- **See What It Catches (and Its Limits):** [AOF Detection Capabilities & Honest Field Results](docs/aof_detection_capabilities_demo.md) & [scrubbed JSON triage samples](docs/examples/aof_triage_sample_scrubbed.json) — live anonymized passive-sensor catches (TLS JA4 vs. UA spoofing, live MCP probing), real-Chromium low-and-slow pacing boundaries, and verbatim `false_positive_considerations` from optional local triage.
- **CISOs, SOC Leads & Defenders:** Executive & technical [Agentic Offensive Frameworks (AOFs) Defensive Guidance](docs/aof_defensive_guidance.md), [Initial Access & Post-Access Convergence](docs/aof_initial_access_convergence.md), and [Passive Canary Deception Playbook](docs/aof_canary_deception_playbook.md) — threat mechanics, detections by telemetry layer, tiered 0–72h / 7–30d / 30–90d defensive options, and ready-to-deploy KQL/CQL/EQL/SPL/Linux hunt snippets.
- **Detection Engineers:** 27 validated Sigma rules in [rules/sigma/](rules/sigma/), pre-compiled SIEM/XDR packs in [rules/queries/compiled_sigma/](rules/queries/compiled_sigma/) (Elastic ES|QL & Lucene, Microsoft KQL/MDE/Sentinel ASIM, CrowdStrike LogScale CQL, Splunk SPL, SentinelOne S1QL), 6 hand-crafted behavioral & correlation packs ([elastic_ech_eql.eql](rules/queries/elastic_ech_eql.eql), [elastic_ja4_ua_correlation.esql](rules/queries/elastic_ja4_ua_correlation.esql), [elastic_passive_flow_zero_ioc.esql](rules/queries/elastic_passive_flow_zero_ioc.esql), [microsoft_mde_kql.kql](rules/queries/microsoft_mde_kql.kql), [crowdstrike_logscale_cql.cql](rules/queries/crowdstrike_logscale_cql.cql), [sentinelone_s1ql.s1ql](rules/queries/sentinelone_s1ql.s1ql)), portable durable AOF packs for **Splunk SPL** ([splunk_durable_aof_detections.spl](rules/queries/splunk_durable_aof_detections.spl)), **Databricks SQL** ([databricks_durable_aof_detections.sql](rules/queries/databricks_durable_aof_detections.sql)), and **Elastic ES|QL (ECS)** ([elastic_durable_aof_esql.esql](rules/queries/elastic_durable_aof_esql.esql)), 3 **30-day per-entity rolling SIEM baseline packs** ([rolling_baselines_elastic_esql.esql](rules/queries/rolling_baselines_elastic_esql.esql), [rolling_baselines_microsoft_kql.kql](rules/queries/rolling_baselines_microsoft_kql.kql), [rolling_baselines_splunk_spl.spl](rules/queries/rolling_baselines_splunk_spl.spl)), Zeek/Suricata in [rules/network/](rules/network/), YARA in [rules/yara/](rules/yara/), and Tenable One / Nessus `.audit` + ASM/Cloud/Identity packs in [rules/tenable/](rules/tenable/).
- **Incident Responders:** Read-only Linux/offline-image operator host triage (`artex-hunt host-triage`) and `--network=none --read-only` Docker log/transcript wrappers ([scripts/sandbox-scan.sh](scripts/sandbox-scan.sh), [scripts/sandbox-analyze-tasks.sh](scripts/sandbox-analyze-tasks.sh)).
- **Tabletop & Purple Teams:** Follow the [Live-Lab & Purple-Team Evaluation Guide](docs/LAB_EVALUATION_GUIDE.md) to test against an isolated lab range, or run `artex-hunt simulate` / `artex-hunt eval` for 48 self-contained synthetic datasets (25 multi-surface agentic scenarios + 23 benign baselines).
- **Threat Hunters & Researchers:** Standalone JA4+ agentic hunting guide ([docs/ja4_agentic_hunting_guide.md](docs/ja4_agentic_hunting_guide.md) & [ja4_agentic_patterns.json](rules/intel_hunting/ja4_agentic_patterns.json)), blind out-of-distribution stress-test logs ([docs/archive/blind_stress_test_log.md](docs/archive/blind_stress_test_log.md)), threat model ([docs/artex_threat_model.md](docs/artex_threat_model.md)), and primary-source references ([docs/REFERENCES_AND_ACKNOWLEDGMENTS.md](docs/REFERENCES_AND_ACKNOWLEDGMENTS.md)).

---

## Detection Coverage

| Surface | Behavioral (Zero-IOC) Signals | Static / Forensic Signals | Rules & Parsers |
| :--- | :--- | :--- | :--- |
| **Edge Appliances** *(ASA/FTD, Citrix, PAN-OS, F5)* | Rapid & throttled VPN sprays, distributed proxy-pool probing, bimodal LLM think-act pauses | Gateway path probes, `artex-enrich/1.0`, `norma/0.4`, self-proclaimed authorized UAs | Native parsers, Sigma, Suricata |
| **Web / API / WAF** | Error-correction pivots, forced error-class & random-slug 404 calibration, Zero-IOC `500/502` heap-grooming crash loops (`web_memory_corruption_crash_loop`), cross-IP monotonic `iNNNN` Intent-ID pacing (`leaked_intent_id_sequence`), OpenAPI spec targeting, REST write-then-readback, NAT-safe JA4/JA4H stack whiplash, time-independent browser-UA stack impersonation (`browser_ua_stack_impersonation`), malformed/truncated LLM-improvised browser UA clustering (`malformed_llm_browser_ua_cluster`), single-JA4 recording-proxy collapse (`ja4_proxy_collapse_multi_ua`), cross-direction server callback on probe, operator-configurable honey-route/token canaries (`--canary-path`/`--canary-token`) | Control-404 & DIVD-2026-00014 canaries (`zzbus_i<N>`, `zz-i<N>-`, `i<N>canary`, `artex.ops@`, `artex-i<N>`), 5-language CN/KR/EN/PT-BR/RU ARTEX console titles & `/api/health` (`sid:9100008`/`9100026`/`9100027`), Ruby2Shell (`CVE-2026-132825` `sid:9100021`), `alg:none` JWT spray, cloud metadata SSRF, SAPControl SOAP (`OSExecute`/config reads), `.htaccess` PHP upload reactivation, CMS/upload webshell bypasses, GraphQL introspection & AI/MCP path discovery | `detectors.py`, Sigma, Zeek, Suricata |
| **Identity Providers** *(Okta, Entra ID, Duo, PingFederate, Google Workspace)* | Spray-then-success, 2FA push fatigue & factor tampering, mass self-service probe signups, federated multi-`client_id`/cross-RP trust probing, SP secret-guess-then-success, multi-resource fanout, & zero-`401` pre-authorized SP multi-IP replay (`idp_sp_multi_ip_replay`) | Okta `user.risk.detect` & Workflows invoke abuse, Entra `7000215`/`500121`, Duo `fraud_reported`, PingID rejections, GWS `2sv_disable` | Native 5-IdP parsers, Sigma, KQL & ES\|QL |
| **Cloud Control Plane** *(AWS, Azure, & GCP)* | Multi-service `AccessDenied` / GCP `PERMISSION_DENIED` sweeps to `GetSecretValue` / `AccessSecretVersion`, 100%-`200 OK` stolen-key multi-service enum, sub-2s cloud bursts (EC2 `userData` / SSM), external EC2 instance-role replay, single-IP multi-identity pivoting (AWS IAM/roles, Azure SPs, & GCP `*.gserviceaccount.com`), 30-day dormant-gap shared-IP correlation | Native AWS CloudTrail & GCP Cloud Audit JSON parsers, CloudWatch `FilterLogEvents` secret queries, EC2 `DryRunOperation`, GCP `CreateServiceAccountKey` / `GenerateAccessToken` / `SetIamPolicy`, Azure Kudu & `/deployments/validate`, LLM API key harvesting | `parsers.py`, `detectors.py`, Sigma, ES\|QL, KQL |
| **Endpoints & Operator Hosts** *(Windows & Linux)* | Compressed & compound shell recon bursts, wrapper-stripped multi-worker redundant recon (with Debian/Ubuntu `pam_motd` hygiene), Ruby/Puma/Unicorn/Passenger & web-parent shell spawns, LLM CLI context-budget idioms, touch-and-bail EDR sweeps, SMB/WinRM lateral fanout, on-box staging compilation, volatile SUID binaries in `/tmp`/`/var/tmp`/`/dev/shm` | `/app/artex` + `/app/keys/jwt.key`, `/tasks/<id>/i<id>/cmd-output/`, `mitmproxy-ca-cert.pem` + `HTTP_PROXY`, `strix_runs/` & `usestrix/strix-sandbox`, webroot pull-C2 loops (`zzrloop.sh`/`i<N>loop.sh`), `xcai-effort-shim.py`, `BLOODALCHEMY` & signer-scoped DLL sideloading, K8s privileged pod staging & SA token theft, `systemd` & ephemeral server tunnels (`cloudflared tunnel --url`, `devtunnel host`), NTLM relay (`Responder/Responder.py`, `Coercer`)/LDAP-Kerb enum, Chisel/Ligolo/Proxychains pivots | Sigma, YARA, Tenable `.audit`, `artex-hunt host-triage` |
| **Encrypted Network & Biflows** *(YAF IPFIX / RFC 5103, Zeek, PCAP JA4/JA4H)* | Compaction- & `NewSessionTicket`-resilient TLS 1.3 sawtooth & persistent-socket turn loops, cross-channel `TLS_IN → Action → TLS_OUT` causal coupling (`causal_tls_action_loop`, beats `>10 s` jitter & 60 s windows), wire FoxIO JA4/JA4H PCAP extraction, raw-IP TLS (`t13i`/`t12i`), custom-domain high-entropy DNS OOB callbacks, `JA4X_c` + `JA4S` clustering | Default console/proxy ports (`8787`/`8788`/`8790`/`8890`/`18899`), self-signed `Issuer O=ARTEX` certs, server-only bot C2 egress | Native YAF/IPFIX parser, Zeek, Suricata |

---

## Quick Start

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev,sigma]"

# Run the offline test suite (parsers, Zero-IOC evasion, IdPs, IPFIX, security hardening, Sigma, KVM lab)
.venv/bin/pytest -v -m "not live"

# Run the 48-dataset Precision/Recall evaluation harness
.venv/bin/artex-hunt eval

# Stage 1 deterministic scan (0 LLM tokens; optional allowlists & deception canaries)
.venv/bin/artex-hunt scan tests/fixtures/sample_telemetry.jsonl --scanner-ip 10.50.0.0/24 --trusted-proxy-ip 10.20.0.0/24 --canary-path /api/v1/internal/credential-export

# Strictly read-only host triage (live /proc & paths, or --root for a mounted forensic image)
.venv/bin/artex-hunt host-triage
```

---

<details>
<summary><strong>Architecture & Optional Components</strong> (Stage 1 DuckDB -> Local Ollama -> Hardened MCP)</summary>

1. **Stage 1 — Deterministic Engine (`DuckDB` + Python, 0 LLM tokens):**
   Offline multi-format log parsers (`parsers.py`), behavioral and artifact detectors (`detectors.py`), sub-3-hour and 30-day kill-chain correlation (`correlate_kill_chains`), and Risk-Based Alerting (`risk_score` 0–100; `alert >= 70`, `hunt >= 45`).
2. **Stage 2 — Optional Local LLM Triage Worker (`worker.py`):**
   Connects strictly to a localhost Ollama instance (`models/Modelfile.gemma4-hunter`) to triage only Stage 1 candidate windows into schema-validated JSON verdicts or draft starter rules. Prompt-injection fencing wraps all untrusted telemetry.
3. **Stage 3 — Hardened Stdio MCP Server (`artex-mcp`):**
   Exposes deterministic scanning and local LLM delegation over stdio MCP with workspace path jailing (`ARTEX_MCP_ALLOWED_ROOT`), sensitive-file blocking, file-size limits, and mandatory redaction/defanging by default.

</details>

<details>
<summary><strong>Offline Docker Sandbox, Isolated Validation Ranges & Watchtower</strong></summary>

```bash
# Re-compile Sigma rules across 8 SIEM/XDR target packs (full-pack ES|QL/Lucene/KQL/CQL/SPL + Windows-endpoint MDE/ASIM/S1QL)
.venv/bin/artex-hunt sigma-compile --export-dir rules/queries/compiled_sigma

# Offline Docker container scan & TaskID transcript analysis (--network=none, --read-only, --cap-drop=ALL)
./scripts/sandbox-scan.sh quarantine/raw_logs.jsonl quarantine/out/sanitized_candidates.json
./scripts/sandbox-analyze-tasks.sh quarantine/task_transcripts/ quarantine/out/sanitized_tasks.json

# Allowlisted public threat-intel Watchtower (HTTPS allowlist + SQLite dedup + optional local LLM gap digest)
.venv/bin/artex-hunt watchtower --with-gemma4

# Non-routed isolated Docker purple-team range (real Suricata 7, Zeek LTS, YARA, Nginx + automated assertions)
bash lab/docker-range/run-range.sh

# Real headless-Chromium Playwright wire capture & live Nginx edge mitigation proof (172.30.0.0/24, internal: true)
bash lab/docker-range/run-chromium-test.sh
bash lab/docker-range/run-mitigation-proof.sh

# Host-only isolated KVM/QEMU sensor + target lab (zero <forward> network invariant, real Linux auditd)
./lab/kvm/lab-ctl.sh check
```

</details>

<details>
<summary><strong>Documentation Index</strong></summary>

- [docs/why_http_4xx_bursts_are_not_safe.md](docs/why_http_4xx_bursts_are_not_safe.md) — Why HTTP 4xx bursts are not "blocked & safe", 3-tier SOC triage matrix, 5-minute checklist, deception economics, and [Mizan Chain Attack-Flow SVG](docs/assets/artex_mizan_chain_attack_flow.svg)
- [docs/aof_initial_access_convergence.md](docs/aof_initial_access_convergence.md) — AOF initial access vectors & post-access convergence across 25 primary sources
- [docs/aof_victim_intake_checklist.md](docs/aof_victim_intake_checklist.md) — First-30-minute AOF incident intake, scoping questions, and rapid triage greps
- [docs/aof_canary_deception_playbook.md](docs/aof_canary_deception_playbook.md) — Passive "Hostile Prizes" & two-stage OpenAPI/MCP/AI-config canary deception playbook
- [docs/non_artex_aof_profiles.md](docs/non_artex_aof_profiles.md) — Technical & tactical profiles of active non-ARTEX AOFs (CyberStrikeAI, AntiFox, PentAGI, ScopeWeaver, VulnClaw, RedAmon, Xalgorix, CAIRN, Strix, HexStrike AI, DarkMoon)
- [docs/aof_detection_capabilities_demo.md](docs/aof_detection_capabilities_demo.md) — Scrubbed AOF detection showcase, real-Chromium low-and-slow pacing matrix, and verbatim `false_positive_considerations` ([docs/examples/aof_triage_sample_scrubbed.json](docs/examples/aof_triage_sample_scrubbed.json))
- [docs/aof_defensive_guidance.md](docs/aof_defensive_guidance.md) — Executive & technical AOF/ARTEX defensive guidance, tiered action plan, and ready-to-deploy KQL/CQL/EQL/SPL/Linux hunt snippets
- [docs/LAB_EVALUATION_GUIDE.md](docs/LAB_EVALUATION_GUIDE.md) & [docs/kvm_multi_vlan_lab_guide.md](docs/kvm_multi_vlan_lab_guide.md) — Quick clone, drop-in SIEM/NSM packs, and isolated Docker / Multi-VLAN KVM lab evaluation guides
- [docs/archive/FIRST_DRAFT_DELIVERY.md](docs/archive/FIRST_DRAFT_DELIVERY.md) — Historical initial-delivery snapshot (`2026-11-21`) and verification matrix
- [docs/REFERENCES_AND_ACKNOWLEDGMENTS.md](docs/REFERENCES_AND_ACKNOWLEDGMENTS.md) — Upstream researchers, repositories, and advisories
- [docs/soc_siem_validation_playbook.md](docs/soc_siem_validation_playbook.md) — Positive-control schema checks and 7-day shadow-mode tuning
- [docs/production_adaptation_pack.md](docs/production_adaptation_pack.md) — YAF IPFIX, JA4X/JA4S, and Spark SQL query templates
- [docs/ja4_agentic_hunting_guide.md](docs/ja4_agentic_hunting_guide.md) — Standalone FoxIO JA4/JA4H/JA4X hunting guide, live-measured Go 1.22–1.24 / Python / `curl` reference tables, and anti-blocklist caveats ([rules/intel_hunting/ja4_agentic_patterns.json](rules/intel_hunting/ja4_agentic_patterns.json))
- [docs/archive/blind_stress_test_log.md](docs/archive/blind_stress_test_log.md) — Multi-round blind out-of-distribution stress-test findings
- [docs/archive/ADVERSARIAL_REVIEW_BOARD.md](docs/archive/ADVERSARIAL_REVIEW_BOARD.md) — 5-seat fresh-context Adversarial Review Board & CTO release-gate methodology
- [docs/artex_threat_model.md](docs/artex_threat_model.md) & [docs/edge_to_endpoint_hardening.md](docs/edge_to_endpoint_hardening.md) — Threat model and hardening controls
- [docs/quarantine_sop.md](docs/quarantine_sop.md) — Tier 1–3 quarantine handling and artifact OpSec
- [docs/ROADMAP.md](docs/ROADMAP.md) — Known limitations and open engineering work
- [lab/docker-range/README.md](lab/docker-range/README.md) — Non-routed isolated Docker validation range (real Suricata 7, Zeek LTS, YARA, Nginx, Playwright Chromium & mitigation proof)
- [lab/do-passive-sensor/README.md](lab/do-passive-sensor/README.md) — Disposable zero-outbound passive internet honey-sensor kit (static Nginx decoy, rotating PCAP ring, one-way pull)
- [lab/kvm/README.md](lab/kvm/README.md) — Reproducible host-only isolated KVM/QEMU Zeek & Linux Auditd lab setup
- [rules/intel_hunting/adjacent_china_nexus_edge_and_idp_hunts.md](rules/intel_hunting/adjacent_china_nexus_edge_and_idp_hunts.md) — Companion hunting templates for overlapping China-nexus edge/router/IdP campaigns (Storm-0940, Crystal Typhoon, Salt Typhoon)

</details>

---

## Primary Sources & Attribution

This workbench is a community synthesis, not standalone ground truth. It builds on primary research and open-source rule packs from **ThreatDefence** (`ThreatDefence/agentic-attack-detections`), **Theori / Xint** (`theori-io/aipt-detections`), **Athar** (`Athar-HQ/Athar`, Florian Roth & Gameel Ali, DRL 1.1), **Merlon B.V. / DIVD / NVISO** (`DIVD-2026-00014`, EUPL-1.2), **MalwareMustDie** (`MMD-072-2026`), **ARTEX Global & community kit maintainers** (`jiwoochris/artex-global`, `logsexe`, `ja1sh`, `Kshot3000`), **Andrea Palmieri** (`andpalmier`), **Will Thomas** (`@BushidoToken`), **FBI / IC3** (`FLASH-20261113-001`), **Swiss NCSC / Italy ACN (CSIRT Italia)**, **Wiz Research**, **Unit 42**, **Team Cymru**, **Okta Threat Intelligence**, **Elastic Security Labs**, **Amazon MadPot**, **Hunt.io**, **SOCRadar**, **Baldur Security**, **Arctic Wolf**, **CrowdStrike**, **Microsoft Threat Intelligence**, **GTIG / Mandiant**, **Cisco Talos**, **GreyNoise**, **SigmaHQ / pySigma**, **FoxIO (JA4+)**, and **CERT NetSA (YAF / IPFIX)**.

See [docs/REFERENCES_AND_ACKNOWLEDGMENTS.md](docs/REFERENCES_AND_ACKNOWLEDGMENTS.md) for direct links and notes on where detections here extend upstream findings.

## License & Security

Licensed under the [Apache License 2.0](LICENSE). For strict defensive-use boundaries and private vulnerability reporting, see [SECURITY.md](SECURITY.md).
