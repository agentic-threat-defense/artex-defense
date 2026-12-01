# ARTEX Defensive Research Workbench — Public Roadmap

## Completed Capabilities
- **Multi-Surface Deterministic Engine & RBA Scoring (`src/artex_defense/detectors.py`):**
  - Edge appliances (Cisco ASA/FTD, Citrix NetScaler, PAN-OS, F5 BIG-IP), Web/API/WAF, Identity Providers (Okta System Log, Microsoft Entra ID, Duo Security, PingFederate, and Google Workspace), Cloud IAM (AWS, Azure, & GCP), Endpoints (Windows & Linux), and Network/Encrypted Biflows (Zeek, Suricata, CERT NetSA YAF / `super_mediator` RFC 5103 IPFIX).
  - Risk-Based Alerting (`risk_score` 0–100; `alert` / `hunt` / `info` tiers) + IP/CIDR authorized scanner allowlisting (`--scanner-ip`) and operator-configurable passive honey-route/token canaries (`--canary-path` / `--canary-token`).
- **Zero-IOC / Post-IOC Behavioral Detections:**
  - Compaction-resilient encrypted TLS 1.3 sawtooth growing-context LLM proxy detection (`llm_sawtooth_context_flow`) and cross-channel `TLS_IN -> Action -> TLS_OUT` causal coupling (`causal_tls_action_loop`).
  - Forced error-handling & random-slug 404 calibration (`web_error_handling_calibration`), Zero-IOC `500/502` heap-grooming crash loops (`web_memory_corruption_crash_loop`), and cross-IP monotonic `iNNNN` Intent-ID pacing (`leaked_intent_id_sequence`).
  - NAT-safe `JA4`/`JA4H` client-stack whiplash (`ja4_client_stack_whiplash`), time-independent browser-UA stack impersonation (`browser_ua_stack_impersonation`), and single-JA4 recording-proxy TLS collapse (`ja4_proxy_collapse_multi_ua`).
  - Shell-wrapper-stripped redundant multi-worker recon (`multi_worker_redundant_recon`), LLM CLI context-budget idioms (`llm_cli_context_idioms`), touch-and-bail EDR evasion (`touch_and_bail_edr_evasion`), distributed proxy-pool probing (`distributed_proxy_pool_probe`), native AWS CloudTrail / GCP Cloud Audit / Entra SP detections, and bipartite entity-linked short & rolling 30-day kill-chain correlation.
- **Automated Multi-Backend Sigma, Network, YARA & Tenable Rule Packs:**
  - **21 Sigma rules** validated with 0 schema errors and compiled via `artex-hunt sigma-compile` across 8 SIEM/XDR target packs (full-pack Elastic ES|QL & Lucene, generic Microsoft KQL, CrowdStrike LogScale CQL, Splunk SPL; plus 7-rule Windows-endpoint MDE XDR, Sentinel ASIM, and SentinelOne S1QL).
  - **27 Suricata SIDs** (`9100001`–`9100027`), **7 Zeek notice types**, **3 YARA rules**, and **Tenable One `.audit`** packs (`8` Linux checks `ARTEX-LNX-01..08` + `6` Windows checks `ARTEX-WIN-01..06`).
- **Defense-in-Depth Quarantine & Real-Sensor Validation Tooling:**
  - Offline `--network=none --read-only --cap-drop=ALL` Docker wrappers (`scripts/sandbox-scan.sh`, `scripts/sandbox-analyze-tasks.sh`).
  - Read-only operator/transit & on-victim host forensic triage (`artex-hunt host-triage`, covering `/app` ARTEX containers, DIVD-2026-00014 volatile SUID binaries & webroot pull-C2 loops, and Strix `strix_runs/` / `usestrix/strix-sandbox` artifacts).
  - Non-routed isolated Docker Purple-Team range (`lab/docker-range/`, validated live against real Suricata 7, Zeek LTS, YARA, Tenable Linux `.audit` container sim, and Nginx) and reproducible host-only isolated KVM/QEMU sensor + target lab (`lab/kvm/`, validated live against real Linux kernel `auditd` and Zeek).
- **Scheduled Defensive Threat-Intel Watchtower (`artex-hunt watchtower` + `scripts/systemd/`):**
  - **57 live-verified** allowlisted HTTPS public defensive feeds (international CERTs, cloud/IdP TI, PCAP/NSM archives, defensive repos, and categorized GitHub `releases.atom` tracking including `BaaRai/ARTEX`), SQLite deduplication (`quarantine/watchtower/state.sqlite`), streaming XML size & prolog DTD guards, optional local Ollama GPU gap analysis, and `systemd` 6-hour user timer templates.
- **Validation & Adversarial Hardening:**
  - **138 automated tests** (including adversarial security hardening, native CloudTrail/GCP/IdP/IPFIX/Zeek-TSV parsers, rule-pack hygiene linters, MkDocs build-hook tests, real-world FP hygiene regressions, and Zero-IOC regressions), **42-dataset** synthetic precision/recall harness (`22` multi-surface scenarios — split into `11` Strict Zero-IOC Behavioral + `11` Static/Hybrid IOC — plus `20` benign baselines), **615,169-event** real uncurated benchmark (`docs/real_world_benign_benchmark.md` across production Nginx/Apache, enterprise Zeek `http`/`ssl`/`dns`, AWS CloudTrail, and Windows Sysmon — cutting benign alerts from `391` to `24` = `0.39 / 10k`, or `0.15 / 10k` ex-CSPM, with zero allowlists), three rounds of blind stress testing (`docs/blind_stress_test_log.md`), and real-sensor validation across Suricata 7, Zeek LTS, YARA, Tenable `.audit`, Nginx, and Linux kernel `auditd`.

---

## Ongoing & Planned Work
- [x] **Real Uncurated Background-Noise Benchmarking (Phase 1 — Web & Zeek):** Benchmarked untouched `artex-hunt scan` across **309,143** real production Nginx/Apache + enterprise Zeek (`http`/`ssl`/`dns`) events (`docs/real_world_benign_benchmark.md`), added native Zeek ASCII TSV parsing, and fixed 5 real-world FP bugs (`-98.2%` benign alert reduction -> `0.16` benign alert FPs / 10k events).
- [x] **Real Uncurated Background-Noise Benchmarking (Phase 2 — AWS CloudTrail & Windows Sysmon):** Extended the benchmark to **306,026** real AWS CloudTrail (`flaws.cloud`) + Windows Sysmon (`OTRF/Security-Datasets`) events (`615,169` events total), fixed CloudTrail `errorCode` HTTP status mapping + authoritative AWS Web Console `sessionContext` hydration hygiene (`-94` AWS Console FPs while preserving spoofed-`AKIA` detection and all `255` real attacker catches).
- [ ] **Per-Entity Rolling SIEM Baselines:** Translate stateless global Stage 1 thresholds (e.g., cloud API fanout, AWS NAT Gateway egress CIDRs, per-user SSO baselines) into 30-day rolling peer-group anomaly queries for Elastic/Sentinel/Splunk.
- [ ] **Host-Only KVM Sensor Replay Packs:** Add additional benign enterprise traffic profiles (CI runners, SPA web apps, IT inventory automation) for `lab/kvm/benign_replay.py` to test Zeek/Auditd false-positive rates on real VM captures.
- [ ] **Ongoing Passive Threat-Intel Hygiene (Operational Workflow):**
  1. Identify exposed consoles and staging directories strictly through passive intelligence platforms (e.g., Censys, Shodan, Hunt.io, GTI, GreyNoise, Team Cymru, FOFA, Validin, Silent Push, URLScan.io, or equivalent passive TI services).
  2. Never browse, download, or inspect raw attacker directories from a bare-metal host; use an isolated, snapshotted Tier 3 host-only VM (or dedicated physically air-gapped hardware for live malware samples) for any artifact inspection.
  3. Sanitize and redact any collected `TaskID` transcripts via `./scripts/sandbox-analyze-tasks.sh` before offline rule-tuning analysis.
