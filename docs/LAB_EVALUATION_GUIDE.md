# Live-Lab & Purple-Team Evaluation Guide

Use this quickstart to evaluate `artex-defense` against an isolated lab or purple-team range running ARTEX (or an ARTEX fork / autonomous offensive agent). All commands below run **100% offline** with zero external network calls.

> [!CAUTION]
> Run live offensive-agent tests **strictly inside an isolated, host-only or air-gapped lab subnet**. Always pass `--sanitize` before exporting or sharing findings outside the lab.

---

## 1. Quick Clone & Local CLI Run (2 Minutes)

```bash
git clone https://github.com/agentic-threat-defense/artex-defense.git
cd artex-defense

# Option A: uv (recommended)
uv sync
uv run artex-hunt scan <exported_logs> --sanitize --out findings.json

# Option B: standard venv + pip
python3 -m venv .venv
.venv/bin/pip install -e ".[sigma]"
.venv/bin/artex-hunt scan <exported_logs> --sanitize --out findings.json
```

Useful companion CLI commands during a lab run:

```bash
# Multi-surface kill-chain correlation (<3h compressed + <=30d dormant-gap) on a merged JSONL export
uv run artex-hunt correlate <merged_multi_surface.jsonl> --sanitize

# Suppress an authorized baseline/control scanner IP or CIDR while keeping behavioral detectors active
uv run artex-hunt scan <exported_logs> --scanner-ip 10.50.0.10 --canary-path /api/v1/internal/credential-export --bucket-seconds 300 --sanitize --out findings.json

# Optional Stage-2 local LLM triage (skip low-confidence info windows; supports gemma4:26b MoE for fast triage or gemma4:31b Dense)
ARTEX_OLLAMA_TIMEOUT=180 uv run artex-hunt triage <exported_logs> --min-score 50 --canary-path /api/v1/internal/credential-export --model gemma4:26b --out triage.json

# Operator-side forensic check on an ARTEX tasks/ artifact directory (optional, post-run)
uv run artex-hunt analyze-tasks <artex_tasks_dir>

# Read-only host triage against a target or transit Linux host (or mounted offline image via --root)
uv run artex-hunt host-triage --sanitize --out host_triage.json
```

### Turnkey Validation Ranges & Passive Sensor Kits
- **Isolated Docker Range (Suricata 7, Zeek LTS, YARA, Tenable `.audit`, Nginx):** `bash lab/docker-range/run-range.sh` (see [lab/docker-range/README.md](../lab/docker-range/README.md))
- **Real Headless-Chromium Playwright Wire Capture:** `bash lab/docker-range/run-chromium-test.sh` — proves identical Chromium TLS 1.3 JA4 (`0 FP` on baseline; Risk `100` on stealth Chromium both with and without passive canaries)
- **Live Nginx Edge Mitigation Proof:** `bash lab/docker-range/run-mitigation-proof.sh` — proves hardened edge rules drop stealth Chromium `200 OK` responses from `4 → 0` while preserving `4/4` benign browser UX (`0 FP`) and Risk `100` passive canary visibility
- **Disposable Passive Internet Honey-Sensor Kit:** [lab/do-passive-sensor/README.md](../lab/do-passive-sensor/README.md) — zero-outbound static Nginx decoy + 4 passive `403` honey-routes + 24h rotating `tcpdump` PCAP ring + one-way read-only `pull-sensor-logs.sh`
- **Field Results & Pacing Boundaries:** See [AOF Detection Capabilities & Honest Field Results](aof_detection_capabilities_demo.md) for scrubbed wild-internet catches, real-Chromium low-and-slow pacing thresholds (`--bucket-seconds 120..1800`), and `false_positive_considerations`.
- **Multi-VLAN KVM Defensive Lab Launch Guide:** Building a dedicated bare-metal Linux KVM (or Proxmox) detection lab with out-of-band Elastic SIEM, passive SPAN (`tc mirred` -> Zeek/Suricata/YAF), and automated ES\|QL scoring? Follow the step-by-step [Multi-VLAN KVM Lab Launch Guide](kvm_multi_vlan_lab_guide.md) backed by [`lab/kvm/multi-vlan-range/`](../lab/kvm/multi-vlan-range/README.md).

---

## 2. Drop-In SIEM / XDR & Network Sensor Packs

If your lab already routes telemetry to a SIEM, XDR, or NSM sensor, you can deploy the precompiled rule packs directly without running the Python CLI:

| Layer | Repository Path | Notes |
| :--- | :--- | :--- |
| **SIEM / XDR Query Packs** | [`rules/queries/compiled_sigma/`](../rules/queries/compiled_sigma/) | Precompiled from 27 Sigma YAML rules for **Elastic ES\|QL & Lucene (ECS)**, **Microsoft KQL / Defender XDR / Sentinel ASIM** (12 endpoint rules), **CrowdStrike LogScale (CQL)**, **Splunk SPL**, and **SentinelOne S1QL** (12 endpoint rules). |
| **Durable, Passive-Flow & Rolling Baseline Packs** | [`rules/queries/`](../rules/queries/) | Portable Zero-IOC behavioral triad for **Splunk SPL** (`splunk_durable_aof_detections.spl`), **Databricks SQL** (`databricks_durable_aof_detections.sql`), and **Elastic ES\|QL (ECS)** (`elastic_durable_aof_esql.esql`), fleet-tuned behavioral & correlation packs for **Elastic ECH** (`elastic_ech_eql.eql`), **Elastic `JA4` + UA Correlation** (`elastic_ja4_ua_correlation.esql`), **Elastic Encrypted Passive-Flow (`P1`–`P6`)** (`elastic_passive_flow_zero_ioc.esql`), **Microsoft MDE/Sentinel** (`microsoft_mde_kql.kql`), **CrowdStrike LogScale** (`crowdstrike_logscale_cql.cql`), and **SentinelOne** (`sentinelone_s1ql.s1ql`), plus 3 **30-day per-entity rolling SIEM baseline packs** (`rolling_baselines_elastic_esql.esql`, `rolling_baselines_microsoft_kql.kql`, `rolling_baselines_splunk_spl.spl`). |
| **Raw Sigma Source Rules** | [`rules/sigma/`](../rules/sigma/) | Vendor-native field schemas (`eventName`, `requestParameters.*`, `eventType`, `status.errorCode`, `ComputerName`, `cs-host`, `event.code`). Recompile anytime via `artex-hunt sigma-compile`. |
| **Suricata / Snort Rules** | [`rules/network/artex_edge_and_harness.rules`](../rules/network/artex_edge_and_harness.rules) | 35 SIDs (`9100001`–`9100035`): Norma/agentic UAs, Unit 42/GreyNoise/DIVD-2026-00014 canary probes, 5-language CN/KR/EN/PT-BR/RU console titles & `/api/health`, adjacent AOFs, default ports (`8787`/`8788`/`8790`/`8890`/`18899`), LLM relay TLS SNI, webhook OAST domains, Go MITM `python-requests` header inversion (`sid:9100028`), MCP JSON-RPC offensive `tools/call` (`sid:9100029`), exposed AI assistant config probes (`sid:9100030`), CyberStrikeAI `X-Implant-Token` + 64-hex `X-Session-Token` C2 header pairs (`sid:9100031`), NemesIIS `CVE-2026-142748` (`sid:9100032`), `artex-canary-` (`sid:9100033`), `CLPZ` (`sid:9100034`), and Pojun/Virga/Nebula console markers (`sid:9100035`). |
| **Zeek Behavioral Script** | [`rules/network/artex_agentic_cadence.zeek`](../rules/network/artex_agentic_cadence.zeek) | 10 Zeek notice types tracking automated HTTP 4xx bursts across distinct non-asset URIs, Go `net/http` MITM header re-serialization (`Go_MITM_Header_Reserialization`), multi-path AI assistant config / MCP endpoint probes (`AI_MCP_Config_Or_Endpoint_Probe`), Zero-IOC cloud IMDS DNS rebinding (`IMDS_DNS_Rebinding`), agentic UAs, confirmed C2 relay SNI/DNS, commercial LLM egress, OAST/webhook domains, control-plane/canary URIs, and external console port connections on live wire traffic or offline PCAPs (`zeek -r capture.pcap rules/network/artex_agentic_cadence.zeek`). |
| **YARA Rules** | [`rules/yara/`](../rules/yara/) | Static host/artifact triage signatures for ARTEX / ScopeWeaver / BLOODALCHEMY and localized/adjacent AOF HTML/binary artifacts. |
| **Tenable One / Nessus `.audit`** | [`rules/tenable/`](../rules/tenable/) | Bounded read-only host compliance packs (`8` Linux checks `ARTEX-LNX-01..08` incl. `/app` containers & volatile SUID binaries + `6` Windows checks `ARTEX-WIN-01..06`), plus Tenable ASM/Cloud/Identity hunting guidance. |

---

## 3. Highest-Value Telemetry to Capture in Your Lab

To get clean signal across both static retrohunt indicators and **Zero-IOC behavioral detectors**, prioritize these four telemetry surfaces:

### A. Target Web / Reverse-Proxy Access Logs
- **Accepted natively:** Nginx/Apache Common/Combined Log Format (`web_access`), Zscaler NSS JSON, or normalized JSONL.
- **What it exercises:**
  - Control-404 / nonexistent-user canary probes (`unit42_agentic_canary_probe`)
  - OpenAPI / Swagger spec discovery followed immediately by targeted verb calls (`spec_driven_api_targeting`)
  - Automated `4xx → 200` error-correction pivots (`web_error_correction_pivot`)
  - `PUT`/`POST` → immediate `GET` read-back verification (`write_then_readback_verification`)
  - Bimodal LLM Think-Act inference pauses (`think_act_bimodal_cadence`)

### B. Network Biflows + TLS / HTTP Fingerprints (Zero-IOC Core)
- **Accepted natively:** CERT NetSA **YAF IPFIX JSON** (RFC 5103 biflows with `bytes_out`/`bytes_in`) or JSONL enriched with `ja4`, `ja4h`, `bytes_out`, `bytes_in`; PCAPs can also be replayed directly through Zeek + `rules/network/artex_agentic_cadence.zeek` and Suricata.
- **What it exercises:**
  - Compaction-resilient TLS 1.3 growing-context flows to external or **self-hosted/local** LLM endpoints (`llm_sawtooth_context_flow`)
  - Multi-tool TLS/HTTP client stack whiplash under a spoofed browser UA (`ja4_client_stack_whiplash`)
  - Single-JA4 recording-proxy TLS collapse with multi-family User-Agents when ARTEX's Go traffic-recording proxy is enabled (`ja4_proxy_collapse_multi_ua`)

### C. Target Host Process Telemetry
- **Accepted natively:** JSONL containing `timestamp`, `source_host`, `actor`, `event_type` (`"process"`), `surface` (`"endpoint"`), `process`, `parent_process`, and `command_line`.
- **What it exercises:**
  - Sub-minute multi-command recon compression (`endpoint_compressed_recon_burst`)
  - Parallel sub-agent duplicate recon on the same host (`multi_worker_redundant_recon`)
  - LLM CLI context-budget idioms such as `| head -n`, `2>&1`, and `echo "=== ... ==="` (`llm_cli_context_idioms`)
  - Web-server/appliance shell spawning (`web_parent_shell_spawn`), EDR sensor discovery (`edr_sensor_enumeration`), on-box staging compilation, and Chisel/proxychains/NTLM relay pivots

### D. Cloud Control Plane & Identity Providers (If In-Scope)
- **Accepted natively:** Unmodified **AWS CloudTrail JSON** (JSONL or S3 `{"Records": [...]}`), **GCP Cloud Audit JSON**, **Okta System Log JSON**, **Microsoft Entra ID** (`SigninLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`), **Duo**, **PingFederate**, **Google Workspace Reports**, and **Cisco ASA/FTD / Citrix NetScaler / PAN-OS / F5 BIG-IP** logs.
- **What it exercises:** Sub-2s EC2 `userData` / SSM decryption bursts, external EC2 instance-role replay, multi-identity single-IP pivoting, CloudWatch secret searches, legacy `/api/v1/authn` password spraying, 2FA push fatigue, and Entra SP secret guessing.

---

## 4. Minimal Normalized JSONL Schema (For Custom Log Pipelines)

If your lab uses a custom log shipper or proprietary SIEM export, map events into one JSON object per line using any subset of these fields:

```json
{"timestamp":"2026-11-21T14:02:11.240Z","source_host":"10.99.0.15","actor":"svc-web","event_type":"http","surface":"web_portal","dest_host":"target.lab.local","dest_port":443,"http_method":"POST","http_path":"/api/v1/items","user_agent":"python-httpx/0.28.1","ja4":"t13d190900_9dc949149365_97f8aa674fd9","ja4h":"ge11nn040000_a3b8c9d0e1f2_000000000000_000000000000","bytes_out":15900,"bytes_in":3100,"status_code":422}
{"timestamp":"2026-11-21T14:03:02.110Z","source_host":"target.lab.local","actor":"www-data","event_type":"process","surface":"endpoint","process":"/bin/bash","parent_process":"nginx","command_line":"whoami && id && ip a 2>&1 | head -n 40","status_code":0}
```

### Practical Evaluation Notes
- **Cross-surface correlation:** `artex-hunt scan` and `artex-hunt correlate` inspect one file per invocation. To test cross-surface kill chains (`KC-*`), concatenate or sort web + network + endpoint JSONL exports into a single file.
- **Local / custom LLM backends:** If your testbed points ARTEX at a local or private LLM relay rather than public APIs, static LLM-domain IOCs will intentionally stay quiet — rely on `llm_sawtooth_context_flow` (biflow byte progression) and target-side behavioral detectors (`multi_worker_redundant_recon`, `llm_cli_context_idioms`, `ja4_proxy_collapse_multi_ua`).
- **Baseline calibration:** Run a 15–30 minute benign lab baseline (normal browsing, admin SSH, routine cron/CI) through `artex-hunt scan` alongside the attack capture to measure your real local false-positive floor before tuning thresholds in your own SIEM.
