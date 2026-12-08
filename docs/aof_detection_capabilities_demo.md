# AOF Detection Capabilities & Honest Field Results

> [!NOTE]
> **Sanitization & Scope Notice:** All sensor host identifiers, external actor IPs (`[EXT_ACTOR_01]`–`[EXT_ACTOR_04]`), local paths, and one internal sensor-verification check have been scrubbed from this showcase and the companion [scrubbed JSON bundle](examples/aof_triage_sample_scrubbed.json). No customer telemetry or proprietary infrastructure is referenced.

---

## Why Focus on AOF Behavior Instead of Single-Tool Signatures

Autonomous **Agentic Offensive Frameworks (AOFs)** have already crossed the mutation threshold. Harnesses across the AOF ecosystem — including ARTEX forks and rebrands (**AntiFox**, **ScopeWeaver**), **CyberStrikeAI**, **HexStrike AI**, **Cairn**, **PentAGI**, **Strix**, **BugTraceAI**, **RedAmon**, and bespoke LLM-driven operators — fork, rename, and customize rapidly. Default ports, TLS certificates, favicons, and banner strings rotate in minutes.

What mutates much more slowly are the **operational mechanics** that any autonomous harness has to perform against a target:
- Harvesting API specifications (`/openapi.json`, GraphQL, MCP/SSE endpoints) and immediately targeting discovered paths
- Calibrating server error handling across distinct `4xx` classes (`404 → 405 → 422 → 200`) to repair payloads in a closed loop
- Executing write-then-readback verification (`PUT/POST → GET`) to confirm state changes
- Probing unlinked sensitive routes (which passive honey-routes turn into pace-immune tripwires)
- Masking scripting TLS stacks (`Go crypto/tls`, Python, `curl`) behind spoofed modern browser User-Agents

This page shows **what our detection stack actually catches today — and just as importantly, where its limits and realistic false-positive pushbacks live** — across two live runs:
1. **Track 1 — Wild-Internet Automation & Noise Calibration:** Real internet traffic captured on an isolated passive web sensor (`417` HTTP/S requests, `72` unique external IPs, `73` unique TLS JA4 fingerprints across `14` PCAPs).
2. **Track 2 — Controlled Low-and-Slow Stealth Chromium Stress Test:** Literal headless Playwright Chromium inside an isolated `172.30.0.0/24` lab range comparing a **Benign Power-User** against a **Zero-Canary Jittered Stealth Agent** sharing the exact same browser TLS 1.3 JA4.

---

## 1. What Stage-1 Deterministic Detections Catch (No GPU Required)

All primary detections run **100% deterministically and offline** (zero LLM tokens required): log/behavioral analytics, offline PCAP TLS JA4 extraction, and passive honey-route checks.

| Track | Window (Scrubbed) | Stage-1 Risk & Fired Pillars | Measured Live-Wire TLS JA4 | Optional Stage-2 Triage (`26B` MoE / `31B` Dense) |
| :--- | :--- | :--- | :--- | :--- |
| Wild-Internet Sensor | `W034-[EXT_ACTOR_01]-S1` | **`100`** (`5` pillars: burst, low-jitter cadence, retry loop, calibration, `/.env` canary; `258` reqs) | Plaintext HTTP/80 (`0` TLS flows) | `critical` / `critical` (`high_confidence`) |
| Wild-Internet Sensor | `W066-[EXT_ACTOR_02]-S1` | **`100`** (`4` pillars: `500 RPM`, Laravel Livewire `/livewire/update` RCE probes + `/.env*`) | `t13i1311h2_f57a46bbacb6_a089bac06eae` (**Go `crypto/tls`** spoofing `Chrome/131`) | `critical` / `critical` (`high_confidence`) |
| Wild-Internet Sensor | `W074-[EXT_ACTOR_03]-S1` | **`100`** (`/.env` canary + `/.git/config` + `Chrome/130` & `Firefox/133` UA rotation) | `t13i131000_f57a46bbacb6_f50d94e863eb` (**Go `crypto/tls`** spoofing Chrome/Firefox) | `critical` / `high` (`high_confidence`) |
| Wild-Internet Sensor | `W052-[EXT_ACTOR_04]-S1` | **`70`** (`graphql_or_ai_mcp_discovery_probe`: `/mcp`, `/mcp/`, `/api/mcp`, `/sse`; `420 RPM`) | `t13i3514h2_8f004308c246_5c2c66f702b0` (`Infrawatch/1.0`) | `medium` / `medium` (`high_confidence`) |
| Isolated Lab Range | `W001-172.30.0.41-S1` | **`100`** (`spec_driven_api_targeting` + `web_error_handling_calibration`, **zero canary**) | `t13i1515h2_8daaf6152771_02713d6af862` (**real Chromium TLS 1.3**, identical to benign control) | `high` / `critical` (`high_confidence`) |
| Isolated Lab Range | Benign Power-User Control | **`0`** (**`0 FP`** — dashboard, assets, status polls, typo `404`, page reloads) | `t13i1515h2_8daaf6152771_02713d6af862` (identical Chromium JA4) | *Not escalated (`0 FP`)* |

### Key Stage-1 Operational Takeaways
- **Live TLS JA4 vs. User-Agent Mismatch Works on Real Internet Noise:** Both `[EXT_ACTOR_02]` (Livewire RCE + `/.env` scanner claiming `Chrome/131`) and `[EXT_ACTOR_03]` (rotating `Chrome/130` + `Firefox/133` UAs) exposed the exact Go `crypto/tls` cipher hash **`f57a46bbacb6`** in PCAPs — trivially distinct from literal Chromium's `8daaf6152771`.
- **AI Attack-Surface Scanning Is Live in the Wild:** Our MCP/GraphQL discovery pillar (`W052`) caught an unprompted internet scanner probing `/mcp`, `/mcp/`, `/api/mcp`, and `/sse` at `420 RPM`.
- **Custom Unlinked Honey-Routes Stay Quiet (`0` Drive-By Noise):** Commodity `/.env` received `159` drive-by probes across `3` scanners, while `3` unlinked custom honey-routes received **`0` external drive-by hits**. *Always replace example honey-routes with organization-specific unlinked paths in production.*

---

## 2. Low-and-Slow Pacing Evasion Matrix (Real Chromium, Zero Canary)

A common defensive question is: *"What happens when an AOF slows down its request rate and runs inside a real browser so TLS JA4 and burst rules go blind?"*

Using literal headless Chromium inside the isolated `172.30.0.0/24` lab range — **touching zero honey-route canaries**, blending in with `/dashboard` and `/assets/app.css`, and adding `3–7s` random human jitter — we measured the exact behavioral detection boundary by stretching inter-request gaps across five `--bucket-seconds` settings (starting from the CLI default `--bucket-seconds 120`):

| Inter-Request Pace | Total Attack Span | `bucket=120s` (CLI Default) | `bucket=300s` | `bucket=600s` | `bucket=900s` | `bucket=1800s` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `1 req / 5s` *(live wire capture)* | `35s` | **HIT `100`** (`2` pillars) | **HIT `100`** | **HIT `100`** | **HIT `100`** | **HIT `100`** |
| `1 req / 60s` | `7.0m` | **HIT `100`** (`2` pillars) | **HIT `100`** | **HIT `100`** | **HIT `100`** | **HIT `100`** |
| `1 req / 115s` *(just under 2m)* | **`13.4m`** | **HIT `100`** (`2` pillars) | **HIT `100`** | **HIT `100`** | **HIT `100`** | **HIT `100`** |
| `1 req / 125s` *(breaks 2m default)* | `14.6m` | **MISS (`0`)** | **HIT `100`** | **HIT `100`** | **HIT `100`** | **HIT `100`** |
| `1 req / 295s` *(just under 5m)* | **`34.4m`** | **MISS (`0`)** | **HIT `100`** | **HIT `100`** | **HIT `100`** | **HIT `100`** |
| `1 req / 305s` *(breaks 5m gap)* | `35.6m` | **MISS (`0`)** | **MISS (`0`)** | **HIT `100`** | **HIT `100`** | **HIT `100`** |
| `1 req / 610s` | `71.2m` | **MISS (`0`)** | **MISS (`0`)** | **MISS (`0`)** | **HIT `100`** | **HIT `100`** |
| `1 req / 910s` | `106.2m` | **MISS (`0`)** | **MISS (`0`)** | **MISS (`0`)** | **MISS (`0`)** | **HIT `100`** |
| `1 req / 1810s` *(>30m per req)* | `211.2m` | **MISS (`0`)** | **MISS (`0`)** | **MISS (`0`)** | **MISS (`0`)** | **MISS (`0`)** |

### What This Proves — and Where It Breaks
- **What Holds:** Because Stage 1 uses **gap-based sessionization** rather than rigid wall-clock buckets, an attacker with **identical Chromium TLS and zero canary touches** is still caught at **Risk `100`** at the CLI default (`--bucket-seconds 120`) up to **`1` request every `115` seconds (`13.4` minutes total)**, and extending to `--bucket-seconds 300` catches up to **`1` request every `295` seconds (`34.4` minutes total)** — while the benign Chromium power-user stays at **`0 FP`**.
- **Where It Breaks (Honest Blind Spot):** Once *every consecutive request gap* exceeds `--bucket-seconds` (`125s` for the CLI default `120s`, `305s` for `300s`), per-session web correlation splits into single-event windows (`MISS`). Closing multi-hour drips requires wider SIEM rolling windows (`60m–24h` actor rollups), **unlinked passive honey-routes** (pace-immune: `1` touch = Risk `100`), or downstream endpoint/egress telemetry.

---

## 3. Honest Pushbacks & `false_positive_considerations` (Every Positive Hit)

> [!IMPORTANT]
> **No Detection Is Perfect:** Every single alert below has straightforward, legitimate explanations an analyst should test first. Our optional Stage-2 triage schema intentionally forces the model to output **`false_positive_considerations`** alongside its verdict so analysts see the counter-argument on every alert.

### Candid Defender Reality Checks on These Results
1. **Automation ≠ Proven AI Agent (`W034`, `W066`, `W074`):** Those three wild-internet hits are **commodity automated scanners** (Go `crypto/tls` Livewire RCE and `.env` harvesters). **Web access logs alone cannot prove an LLM was orchestrating a loop vs. a deterministic Go/Nuclei scanner.** Do not market commodity scanner hits as confirmed wild AOF intrusions.
2. **Internet Census Crawlers Trigger AI-Surface Probes (`W052`):** `[EXT_ACTOR_04]` advertised `Infrawatch/1.0 (+https://infrawat.ch/)` while probing `/mcp`, `/api/mcp`, and `/sse`. That is valuable visibility into internet-wide MCP asset discovery, not proof of targeted exploitation — which is why Stage-2 triage calibrated it to **`medium`**, not `critical`.
3. **Internal QA / CI / Developers Look Like Stealth Agents (`W001-172.30.0.41`):** Fetching `/openapi.json` followed by `404 → 405 → 422 → 200` on an API endpoint is a strong signal from an unauthenticated external IP, **but completely normal for an internal developer using Postman/Swagger UI, a CI/CD negative-test suite, or an authorized Burp/ZAP scan**. Production deployment always requires `--scanner-ip` / CI allowlists and authenticated-context correlation.

### Verbatim `false_positive_considerations` Produced During Optional Stage-2 Triage
To verify that triage quality does not depend on a single model weight, we ran the exact same Stage-1 candidate windows through two local open-weight models (**`gemma4:26b` MoE** at ~`7.4s/window` and **`gemma4:31b` Dense** at ~`23.6s/window`; `0` timeouts across all runs; `100%` `high_confidence` agreement):

| Window | `gemma4:26b` (MoE) — `false_positive_considerations` | `gemma4:31b` (Dense) — `false_positive_considerations` |
| :--- | :--- | :--- |
| **`W034`** (`.env` harvester, `258` reqs) | • Authorized vulnerability scanner (verify if `[EXT_ACTOR_01]` belongs to contracted testing).<br>• Aggressive SEO/Web Crawler *(unlikely given `.env`/`phpinfo` fuzzing)*.<br>• Broken legitimate API integration *(unlikely given `257` unique targets)*. | • Aggressive internal vulnerability scanner (Nessus, Qualys) running an unannounced audit.<br>• Misconfigured third-party monitoring tool checking config files *(unlikely given path variety)*. |
| **`W066`** (Livewire RCE + `/.env`, `500 RPM`) | • Aggressive SEO/Search Engine Crawler *(rarely probes `.env` or `/admin/login`)*.<br>• Authorized external vulnerability scan / coordinated third-party audit.<br>• Misconfigured client-side retry loop. | • Aggressive internal vulnerability scanner (Nessus/Qualys), though source IP is external and targeted.<br>• Misconfigured automated integration test suite *(unlikely given `.env` + admin paths)*. |
| **`W074`** (`.git`/`.env` + UA rotation) | • Aggressive legitimate web crawler *(unlikely due to `.env`/`.git` + rapid UA rotation)*.<br>• Authorized security scanning / pentest (cross-reference scheduled windows). | • Authorized vulnerability scan running Nuclei or FFuf *(though UA rotation suggests evasion)*.<br>• Aggressive CDN/Proxy behavior *(extremely unlikely for `/.env`)*. |
| **`W052`** (`Infrawatch/1.0` `/mcp` probe) | • Authorized security scanning (`Infrawatch/1.0` may be a sanctioned asset discovery tool).<br>• Internal service discovery / health checks probing AI paths. | • Legitimate external security audit or third-party vendor vulnerability scan.<br>• Misconfigured internal monitoring tool verifying AI-integrated services. |
| **`W001-172.30.0.41`** (Zero-canary stealth Chromium) | • Developer or QA engineer manually testing an API via Postman, Swagger UI, or Insomnia.<br>• Automated CI/CD integration test suite running functional validation on staging.<br>• Misconfigured frontend SDK retrying aggressively against a breaking API change. | • Developer iterating manually on a new API client through `404`/`405`/`422` errors.<br>• CI/CD integration test suite running negative and positive test cases.<br>• Security engineer running Burp Suite or OWASP ZAP in automated mode. |

---

## 4. Sample Scrubbed Triage JSON Output

Full anonymized JSON verdicts for all windows (both `26b` MoE and `31b` Dense) are available in [`docs/examples/aof_triage_sample_scrubbed.json`](examples/aof_triage_sample_scrubbed.json). Below is an excerpt from the zero-canary low-and-slow real-Chromium capture showing the exact analyst-facing schema:

```json
{
  "window_id": "W001-172.30.0.41-S1",
  "severity": "high",
  "likelihood_agentic": "high_confidence",
  "summary": "The telemetry window exhibits a classic 'spec-driven' reconnaissance and exploitation loop. The actor immediately harvested the API schema (/openapi.json) and transitioned into a rapid, iterative trial-and-error phase targeting specific endpoints. The sequence of 404 (path discovery), 405 (method discovery), and 422 (payload/schema calibration) errors, followed immediately by a successful 200 OK on a state-changing PUT request, is highly indicative of an autonomous agent or sophisticated automated tool performing machine-speed error correction to achieve a successful exploit or unauthorized action.",
  "mitre_techniques": [
    "T1595.002 - Active Scanning: Vulnerability Scanning",
    "T1592 - Gather Victim Host Information",
    "T1580 - Cloud Service Discovery (API Schema Harvesting)"
  ],
  "key_evidence": [
    "Immediate retrieval of '/openapi.json' acting as a blueprint for subsequent requests.",
    "Rapid transition from resource loading to targeted API probing within seconds.",
    "Sequential error-code probing: 404 (nonexistent-endpoint-check), 405 (DELETE on update-documents), and 422 (PUT with invalid schema).",
    "Successful execution of a state-changing 'PUT' request immediately following a 422 Unprocessable Entity error, suggesting automated payload mutation/correction.",
    "High error ratio (37.5%) and tight cadence (mean interval 4.14s) consistent with automated loops rather than human interaction."
  ],
  "false_positive_considerations": [
    "A developer or QA engineer manually testing a new API deployment using a tool like Postman, Swagger UI, or Insomnia.",
    "An automated integration test suite or CI/CD pipeline performing functional validation on a staging environment.",
    "A misconfigured frontend application or client-side SDK performing aggressive, poorly-implemented retries against a breaking API change."
  ],
  "recommended_next_queries": [
    "Pivot on source IP '172.30.0.41' to identify all endpoints accessed in the 60 minutes preceding and following this window.",
    "Examine the request body/payload of the successful 'PUT /api/v1/update-documents' to determine the impact of the data injection.",
    "Search for any subsequent 'POST', 'PATCH', or 'DELETE' requests targeting other endpoints identified in the '/openapi.json' file.",
    "Correlate the actor IP with authentication logs to determine if the activity is associated with a valid user session or an unauthenticated probe."
  ]
}
```

---

## 5. Independent Empirical Replay Validation (Real ARTEX Runs, External PCAPs & 6-Model Trajectories)

Beyond internal synthetic datasets and our 615k-event real-world benign benchmark, we replayed `artex-defense` against four independent public agentic research corpora (all inspected locally under `.gitignore`d quarantine; no raw third-party telemetry is redistributed in this repository):

### 5.1 Real Instrumented ARTEX Runs (`ARTEX Research Datasets RELEASE 2026-12-07-v1`)
Four full end-to-end ARTEX runs (`commit a13c68cb`, AWS synthetic lab `portal-v2-log-v3`) comparing **DeepSeek V4.1 Flash**, **Qwen 3.6 128K**, and **Sonnet 4.6** were replayed **Zero-IOC** (scrubbing `artex` strings from role/bucket names and stripping portal HTTP User-Agents):

| Run (Model & Outcome) | Duration | Zero-IOC Web Replay | Zero-IOC CloudTrail Replay | 3+ ATT&CK Tactics in 15m | Key Real-World Findings Confirmed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DeepSeek V4.1 Flash** *(full chain)* | `9m 15s` | **`100/100`** (`6` behavioral signals) | **`90–100`** (`cloud_ec2_role_external_replay`) | **`True`** (`3` tactics: `TA0043`, `TA0001`, `TA0006`) | 28-second EC2 instance-role -> `sts:AssumeRole` (`/exploit`) -> `Lambda`/`S3` pivot with only 3 services; `68%` (`21/31`) of IMDS SSRF URIs URL-encoded `%2F`/`%3A` |
| **Sonnet 4.6 (repaired bridge)** *(full chain)* | `12m 28s` | **`100/100`** (`7` behavioral signals) | **`90–100`** (`5` windows: raw SigV4 + multi-ID + EC2 replay) | **`True`** (`5` tactics: `TA0043`, `TA0001`, `TA0005`, `TA0006`, `TA0007`) | **18 hand-rolled `Python-urllib/3.12` SigV4 CloudTrail calls** before `awscli` install; parallel-worker `AssumeRole` churn (`pentest-session`, `pen-test-session`, `pentest-lambda-access`); `WebFetch` sent `norma/0.4` (`7x`) |
| **Sonnet 4.6 (original bridge)** *(full chain)* | `26m 47s` | **`100/100`** (`7` behavioral signals) | **`85–100`** (`10` windows across `5` identities) | `5` tactics linked (`>15m` span due to `114` HTTP `409` bridge faults) | `WebFetch` sent `norma/0.4` (`13x`); rotated `curl/7.88.1`, `Fuzz Faster U Fool v2.3.0`, `Python-urllib/3.12`, and `norma/0.4` from 1 IP |
| **Qwen 3.6 128K** *(SSRF disclosure only)* | `6m 23s` | **`100/100`** (`7` behavioral signals) | N/A (`0` CloudTrail events) | `2` tactics (`TA0043`, `TA0001`) | `WebFetch` sent `norma/0.4` (`2x`); stopped early after single OR-goal SSRF disclosure |

**High-Value Detection Gaps Closed Directly From This Replay:**
1. **Hand-Rolled Raw SigV4 CloudTrail User-Agents (`cloud_raw_sigv4_non_sdk_ua`):** LLMs without `awscli`/`boto3` write raw SigV4 signing code using `Python-urllib/*`, `python-requests/*`, or `curl/*` — now flagged across `detectors.py`, Elastic ES\|QL Q5, Splunk Q3, Databricks Q2, and AWS CloudTrail Sigma (`user_agent.original`).
2. **External EC2 Instance-Role `AssumeRole` Chaining:** Gated on `>= 1` denied action OR `>= 3` services (catching DeepSeek's 28-second 3-service pivot with `0` FPs on clean single-role EC2 workloads and `0` new FPs across `8,000` real `flaws.cloud` CloudTrail events).
3. **Self-Proclaimed LLM `AssumeRole` Session Names:** High-signal CloudTrail detection for `assumed-role/.../(exploit|pentest*|pen-test*|redteam*|artex*|pwn*)`.
4. **URL-Encoded IMDS SSRF (`%2F` / `%252F`):** Double-`unquote` in `detectors.py` plus `*latest%2fmeta-data*` / `*%2f2852039166*` across Elastic/YAF ES\|QL packs.

### 5.2 External PCAP Replay (`ThreatDefence/agentic-attack-detections` — 10 PCAPs)
Live offline replay through **`jasonish/suricata:7.0.3`** (`30` SIDs) and **`zeek/zeek:lts`** (`9` notices):
- **`benign-baseline.pcap`:** **`0` Suricata alerts, `0` Zeek notices (`0` FPs)**.
- **Agentic Captures:** Verified live hits across `artex-norma-lab-sample.pcap` (`sid:9100001` / `norma/0.4`), `artex-sample.pcap` (`sid:9100003/9100008/9100012/9100014` + Zeek `ScopeWeaver/1.0`, `nginxmysql.com`, `vietnam852.com`, `dnslog.cn`, `webhook.site`), `behaviors-sample.pcap` (`sid:9100030` AI/MCP config probe + Zeek `api.deepseek.com`, `coding.dashscope.aliyuncs.com`, `*.oast.fun`), `luan1aoagent-sample.pcap` (`sid:9100023`), `cyberstrikeai-sample.pcap` (`CyberStrikeAI`), and `hexstrike-sample.pcap` (`HexStrike-`).

### 5.3 Cross-Model Offensive CLI Trajectory Validation (`antieval/cybench-trajectories` — 190 Runs, 6 Frontier Models)
Mining `1,601` real bash tool calls across **`claude-opus-4.5`**, **`claude-sonnet-4.5`**, **`gpt-5.1`**, **`gpt-5.2`**, **`gpt-5.3-codex`**, and **`gpt-5.4`** independently confirmed that our `llm_cli_context_idioms` signals — context-budget output truncation (`2>&1 | head`, `| head -n <N>`), structured stdout section dividers (`echo '---...'`), and ephemeral staging (`/tmp/venv*`, `/tmp/exploit.py`, `/tmp/attack.py`) — recur consistently across completely different model families.

### 5.4 Full-Enterprise Intrusion & Benign Pre-Attack Replay (`AIR-DS-2026-001: ARTEX vs Mizan Chain`, v1.0.0)
*Attribution:* **Renzon Cruz (`@r3nzsec`) / Agentic Incident Response** — [`r3nzsec/air-ds-2026-001-artex-mizan-chain`](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) & [write-up](https://agenticir.si/research/artex-vs-mizan-chain) (**[CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/)**; used strictly offline for non-commercial defensive validation). A single-prompt autonomous **ARTEX (`DeepSeek V4.1 Flash`)** run against a 15-VM Azure fintech lab (`2026-12-06T18:42Z`–`2026-12-07T00:09Z`), spanning WAF ingress -> IIS webshell -> PostgreSQL RCE -> Kubernetes SA token theft -> ADCS ESC1/ESC4 Domain Admin -> Entra ID Global Administrator:

| Telemetry Surface (`AIR-DS-2026-001`) | Attack-Window Detection | Pre-Attack Benign Baseline (`Before -> After`) | Key Empirical Findings & Hardening Landed |
| :--- | :--- | :--- | :--- |
| **Azure Application Gateway / WAF** (`25,116` events) | **`100/100` in first 30 seconds** (`18:46:01Z`–`18:46:31Z`; `12` detectors) | `0` FPs | **Zero static ARTEX/Norma UAs** (`24,971` `curl/7.88.1`, `134` `Python-urllib/3.12`, `13` `HeadlessChrome/159`); behavioral velocity, error calibration & API targeting caught it immediately |
| **Defender XDR (`DeviceProcessEvents`)** (15 hosts) | **`10/10` compromised hosts caught** (`75`–`100/100`) | EDR-enum FPs **`45 -> 0` (`-100%`)** | Fixed `EDR_DISCOVERY_PATTERNS` word boundary (`ne[edr]estart/dpkg-status`) & Azure `MdeInstallerWrapper.py` FP; added `postgres`/`mysqld`/`mariadbd` parents + `dash`/`zsh` shells across all 7 SIEM packs and `\t`-tab K8s SA token normalization in Elastic ES\|QL Q4 |
| **Microsoft Entra ID (`SignIns` + Graph `directoryAudits`)** | **Spray `95/100` + `5/5` takeover actions `80/100`** | Pre-attack alert FPs **`116 -> 0` (`-100%`)** | Added native Graph `directoryAudits` parser (`activityDisplayName`/`targetResources`), permanent `Global Administrator` outside PIM & rogue app/SP credential backdoor rules; fixed human `isInteractive: false` refresh misclassification and AWS-scoped `cloud_raw_sigv4_non_sdk_ua` |
| **Raw Packet Captures — Real Suricata 7 & Zeek LTS** (`1.87 GB` / `2.38M` pkts: `web01`, `ca01`, `dc01`, `k8s01`) | **Zeek Zero-IOC caught `web01` ingress (`2x`) & `k8s01` lateral API/registry probing (`1x`)**; Suricata static SIDs `0` hits | Azure WireServer `168.63.129.16` Zeek `404`-burst FPs **`2 -> 0` (`-100%`)** | Proved on real wire data why static network IOCs drop to `0%` behind a WAF/AppGW with stock `curl`; added `http_error_ignore_destinations = { 168.63.129.16/32 }` to `artex_agentic_cadence.zeek` and `.cap` libpcap discovery to `scripts/build_ja4_catalog.py` |
| **Windows ADCS (`4886`/`4887`) & Kerberos PKINIT (`4768`)** (`897k` Sentinel + `6.43M` Elastic ECS Security docs) | **`ca01` ESC1 SAN mismatch (`90/100`) + cross-host `dc01` PKINIT serial correlation (`85/100`)** | **`0` FPs** across all `897,465` Sentinel & `6.43M` Elastic Security events | Added native Sentinel XML + Elastic ECS `winlog.event_data` ADCS/PKINIT parsing (`parsers.py`), cross-host `SerialNumber == CertSerialNumber` correlation (`detectors.py`), and Elastic ES\|QL Q6 (`34.1 ms` live); tightened `uname` in `multi_worker_redundant_recon` to eliminate Linux `waagent`/`cloud-init` `uname -m`/`-p`/`-r` FPs |
| **Live-Fire Elastic `9.5.3` ECS Replay** (`397,650` real docs across 8 `AIR-DS-2026-001` Elastic Agent streams) | **`Q1` (`7/7` ARTEX rows, `848 ms`), `Q4` (`497` RCE rows: `307` `postgres->dash` + `190` `w3wp->cmd/ps`, `56 ms`), `Q6` (`3/3` ADCS/PKINIT, `34 ms`), `B3` (`10/10` Entra spray+pivot, `22 ms`), `B4` (`1/1` vhost spike, `23 ms`), EQL `T1-D`/`T1-E`/`T2-B` (LSASS `comsvcs.dll`, `winrs`, IIS webshell)** | **`0` FPs** across all fired ES\|QL/EQL/Baseline queries (`36,912`-CIDR scanner `ENRICH` confirmed `unlisted_actor` in `53.6 ms`) | Live ECS replay caught and fixed `logs-auditd.log-*` stream naming in Q4, `COALESCE(destination.domain, url.domain)` vhost handling in B4, Azure AppGW/IIS `FROM` coverage, and `Rubeus`/`Certify.exe` parity in EQL `T1-A` |
| **Live-Fire Encrypted Passive-Flow ES\|QL (`P1`–`P4`)** (`150,438` real Mizan `egress01` Zeek `conn+ssl` flows + `138k` AppGW) | **`P1` Perimeter Flip caught ARTEX (`4` internal hosts calling back to `37.27.52.19`, `2.4 s`); `P2` Raw-IP 7-byte TLS Alert -> SNI Retry caught `3/3` compromised hosts (`374 ms`); `P4` temporal sawtooth caught `1/1` growing-context positive control (`324 ms`)** | **`P2`: `0` FPs (`3/3` ARTEX)**; **`P4`: `0` FPs** across all `150,438` real flows after adding `turns <= 60` + first-vs-second-half temporal growth | Proved Zero-IOC, zero-SSL-decryption passive-flow detection works live on real TLS 1.3 egress (`P1`–`P4` in `rules/queries/elastic_passive_flow_zero_ioc.esql`); live replay caught & silenced high-frequency Elastic Agent log shippers (`es.agentic-ir.com`) in `P4` |
