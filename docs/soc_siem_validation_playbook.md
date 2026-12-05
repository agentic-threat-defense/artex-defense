# ARTEX & Autonomous Agentic Threats — SOC SIEM Validation & Shadow-Mode Playbook

> **Purpose:** Ready-to-run playbook for validating and tuning the ARTEX / ScopeWeaver / AntiFox / VAPOR PANDA detection packs in **production shadow mode** across **Elastic (ECH / EQL / ES|QL)**, **Microsoft MDE & Sentinel (KQL)**, **CrowdStrike Falcon (LogScale CQL)**, **SentinelOne (S1QL)**, and **External TI (GTI / Censys / Hunt.io / GreyNoise / FoxIO JA4+)**.
>
> **Rule #1:** Never push a brand-new behavioral rule straight to paging alerts without running the **2-Step Positive-Control + 7-Day Dry-Run** below.
>
> **WARNING — Operational Safety (Zero Bare-Metal Exposure):** Never browse, curl, download, or inspect raw attacker directories (`SimpleHTTP`), exposed operator consoles, or suspect C2 infrastructure from a bare-metal host or corporate workstation. Use passive intelligence platforms (e.g., **Censys**, **Shodan**, **Hunt.io**, **Google Threat Intelligence (GTI)**, **GreyNoise**, **Team Cymru**, **FOFA**, **Validin**, **Silent Push**, **URLScan.io**, or equivalent passive TI services) for infrastructure triage, and inspect any retrieved artifacts strictly inside an isolated, snapshotted analysis VM with mandatory sanitization (`scripts/sandbox-analyze-tasks.sh` / `artex-hunt sanitize`) before offline analysis.

---

## 1. Where the Ready-to-Run Query Packs Live
- **Hand-crafted behavioral & sequence packs (highest signal):**
  - Elastic ECH (EQL + ES|QL): `rules/queries/elastic_ech_eql.eql`
  - Microsoft MDE & Sentinel (KQL): `rules/queries/microsoft_mde_kql.kql`
  - CrowdStrike Falcon (LogScale CQL): `rules/queries/crowdstrike_logscale_cql.cql`
  - SentinelOne (S1QL / PowerQuery): `rules/queries/sentinelone_s1ql.s1ql`
- **Portable Top-5 Durable AOF behavioral packs (Zero-IOC cross-surface):**
  - Splunk SPL: `rules/queries/splunk_durable_aof_detections.spl`
  - Databricks / Spark SQL: `rules/queries/databricks_durable_aof_detections.sql`
  - Elastic ES|QL (ECS): `rules/queries/elastic_durable_aof_esql.esql`
- **Auto-compiled pySigma packs (validated 0 schema errors via `artex-hunt sigma-compile`):**
  - `rules/queries/compiled_sigma/compiled_esql_ecs.esql` (21 rules)
  - `rules/queries/compiled_sigma/compiled_lucene_ecs.lucene` (21 rules)
  - `rules/queries/compiled_sigma/compiled_kusto_generic.kql` (21 rules)
  - `rules/queries/compiled_sigma/compiled_kusto_mde_xdr.kql` (7 Windows endpoint rules)
  - `rules/queries/compiled_sigma/compiled_kusto_sentinel_asim.kql` (7 Windows endpoint rules)
  - `rules/queries/compiled_sigma/compiled_crowdstrike_logscale.cql` (21 rules)
  - `rules/queries/compiled_sigma/compiled_sentinelone_s1ql.s1ql` (7 Windows endpoint rules)
  - `rules/queries/compiled_sigma/compiled_splunk_spl.spl` (21 rules)
- **YARA (Standard/Tenable + GTI Enterprise Livehunt & Retrohunt — syntax verified):**
  - `rules/yara/artex_scopeweaver_artifacts.yar` (standard YARA — zero `vt`/`pe` imports; Tenable VM & local scanner compatible)
  - `rules/yara/gti_livehunt_artex_payloads_transcripts.yar`
  - `rules/yara/gti_retrohunt_vaporpanda_bloodalchemy_artex.yar`
- **External Intel & Infrastructure Hunting Templates (GTI, Censys, Hunt.io, Team Cymru, FoxIO JA4+, GreyNoise):**
  - `rules/intel_hunting/enterprise_intel_hunt_queries.md`
  - `rules/intel_hunting/adjacent_china_nexus_edge_and_idp_hunts.md`
  - `rules/intel_hunting/ja4_agentic_patterns.json`

---

## 2. Mandatory 2-Step Production Validation (Prevents Silent Failures & Alert Storms)

### Step A — Positive-Control Schema Check (5 minutes per platform)
A query returning `0` hits over 7 days can mean either *"we are clean"* **or** *"the field name doesn't exist in our index."* Prove the schema works first:
1. Clone each query and temporarily substitute one known-benign value (e.g., change `artex-enrich/1.0` → `Mozilla/5.0`, or `CSFalcon` → `cmd.exe`, or `8787` → `443`).
2. Confirm rows return with populated `host`, `user`, `url`/`command_line`, and `source.ip` columns.
3. If `0` rows return on the benign control, remap the field name (common real-world variants: `http.request.headers.user-agent` vs `user_agent.original`, `RequestURL` vs `Url`, `DeviceName` vs `Computer`).

### Step B — 7-Day Historical Dry-Run (Shadow Mode)
Run every validated query across the **last 7 days** and record:
- **Hits/day (AVD)**
- **Top 10 Noisiest Entities** (usually: corporate NAT exits, Qualys/Tenable/Rapid7 auth scanners, Jenkins/GitHub Actions CI runners, Datadog/Splunk agents, SCCM/Ansible inventory accounts, developer laptops running AI IDEs).
- Apply asset-tier allowlists before promotion:
  - **LLM API egress (`api.openai.com`, `api.anthropic.com`, `api.deepseek.com`):** Alert ONLY on **Servers / DMZ / Domain Controllers / non-interactive service accounts (`SYSTEM`, `www-data`, `svc-*`)**. Treat laptops/workstations as enrichment only.
  - **Web-to-shell (`java` / `node`):** Always keep the recon/download argument filter on `java`/`node` parents; keep `w3wp.exe`/`nginx`/`httpd`/`php-fpm`/`restjavad` strict.
  - **JA4/JA4H stack whiplash:** Always require **spoofed identical User-Agent** OR **`4xx` error bursts** OR **auth/VPN portal URI** so shared corporate NAT gateways don't FP.
  - **Zscaler ZPA / TCP `8890` overlap (EDR & Elastic ES|QL):** In Zscaler environments, client connectors and ZEN/ZPA brokers legitimately use TCP `8890` and RFC 6598 CGNAT (`100.64.0.0/10`) synthetic IPs. Always exclude `100.64.0.0/10` and `ZSA`/`Zscaler` binaries (as pre-tuned in [`crowdstrike_logscale_cql.cql`](../rules/queries/crowdstrike_logscale_cql.cql) and noted in [`elastic_durable_aof_esql.esql`](../rules/queries/elastic_durable_aof_esql.esql)) before alerting on AOF default console ports.
  - **Low-and-slow pacing trade-off (`--bucket-seconds`):** Default `--bucket-seconds 120` catches throttled browser-driven probes up to `115s` between requests (`13.4m` total span) with `0 FP`, while `--bucket-seconds 300` extends coverage to `295s` (`34.4m` span). For multi-hour drips, combine wider SIEM rolling windows with unlinked passive honey-routes (see [AOF Detection Capabilities & Honest Field Results](aof_detection_capabilities_demo.md)).

---

## 3. Recommended Alerting Tiers (Deploy Tier A First!)

| Tier | Deployment Mode | What Belongs Here |
| :--- | :--- | :--- |
| **Tier A — Page / High-Priority Alert** | Promote to active alerting after Step A/B | `BLOODALCHEMY` (`graphics-hook-filter64.dll`, `graphics-hook_config.bin`, `/Inform/logger/`), `mitmproxy-ca-cert.pem` + `HTTP_PROXY` injection, `/tasks/<id>/i<id>/cmd-output/`, `artex-enrich/1.0`, `norma/0.4`, `LLMLeak-RedTeam/`, `authorized-exposure-audit/`, `zz_no_such_user` / `zzzrandom` / `artex=` / `artex.ops@` / `artex-i<N>` / `zzbus_i<N>` / `i<N>canary`, regular SUID binaries in `/tmp`/`/var/tmp`/`/dev/shm` & webroot `zzrloop.sh` (`DIVD-2026-00014`), `w3wp/nginx -> cmd/bash`, `Rubeus`/`DCSync`/`vshell`/`AdaptixC2`/`WISP` follow-on activity |
| **Tier B — Risk-Based / Correlated Alert** | Require **2+ signals** or high-value asset/TI match | Compressed endpoint recon burst (`>=5` cmds in 30s), EDR sensor query (`sc query CSFalcon`), Entra SP fail-to-success + Key Vault/SAS profiling, SSRF (`169.254.169.254`) + upload path script creation, password spray across `>=10` accounts, JA4/JA4H stack whiplash under spoofed UA, sawtooth `bytes_out` LLM proxy flows |
| **Tier C — Hunt / Enrichment Only** | Never page standalone; use for pivoting | Workstation LLM API calls, standalone `:8080` (`Sub2API` check only when co-located), standalone `HeadlessChrome`, `404`-only `GET` `/mcp`/`/sse` internet census scans, perishable campaign IPs (short TTL!) |

### 3.1 High-Scale / Multi-Tenant Routing Matrix (MSSP & 10k+ Tenant Fleets)
When operating across thousands of internet-facing tenants, raw perimeter `4xx` scanning scales linearly with exposed tenant count and will overwhelm human responders if wired directly to paging queues. Split detections into **3 operational lanes**:

| Operational Lane | Trigger Criteria | Expected Responder Action |
| :--- | :--- | :--- |
| **Lane 1 — Responder Paging Queue (`P1/P2`)** | **Post-perimeter execution & lateral signals** (`web_parent_shell_spawn`, `linux_fileless_memfd_or_kworker_masquerade`, `socks_chisel_pivot_tunnel_mesh`, `dll_sideload_relocated_binary_with_config`, `k8s_privileged_pod_staging`, `cloud_ec2_role_external_replay`, `cloud_stolen_key_multi_service_enum`, `idp_spray_then_success`, `idp_mfa_fatigue_or_2fa_tampering`, `idp_sp_secret_guess_then_success`), **confirmed perimeter interaction/bypass** (`web_error_correction_pivot` write `4xx → 2xx`, `web_ssrf_or_upload_webshell`, unlinked app-specific honey-routes — *never* `/.env`), or **multi-surface kill-chain storylines** (`web_portal → endpoint` / `cloud_iam` / `idp`). | Immediate human triage & containment. |
| **Lane 2 — Automated Cross-Tenant Campaign Roll-Up** | Perimeter-only failed scans (`400`/`404`/`405` with zero `2xx` writes: `web_error_handling_calibration`, `ua_diversity_on_errors`, `404`-only `graphql_or_ai_mcp_discovery_probe`, `agentic_user_agent_burst`). | **Never create 1 ticket per tenant.** Deduplicate globally by `source_ip` / ASN / JA4 across all tenants → feed automated WAF reputation scoring or a single daily fleet-intel summary. |
| **Lane 3 — Corroboration & Retro-Hunt Context** | Standalone `hunt`-tier anomalies (`risk 45–69`), single-surface repeated `hunt` sweeps (excluded from `KC-LONG-*` storyline generation), and workstation telemetry. | Stored for enrichment & incident pivoting only; zero standalone tickets. |

---

## 4. Perishable Campaign Reference (Hunt / Retro-Pivot Only — Short TTL)

> **WARNING — Zero Bare-Metal Exposure:** Never browse, curl, download, or probe any listed IP, domain, exposed console, or open Python directory directly from a bare-metal host or corporate workstation. Query them passively through third-party intelligence platforms (e.g., **Censys**, **Shodan**, **Hunt.io**, **GTI**, **GreyNoise**, **Team Cymru**, **FOFA**, **Validin**, **Silent Push**, **URLScan.io**, or equivalent services).

Treat IPs and open directories as **ephemeral/perishable** (do not hardcode permanent firewall blocks without verifying current ownership):
- **Domains:** `xcai[.]com`, `xcai[.]pro`, `lanmao666[.]com`, `lanmao666[.]xyz`, `sqlserver-sqlite[.]com`, `internet-money[.]xyz` *(Microsoft CyberStrikeAI / `"Hounded"`)*
- **Reported Campaign IPs (Prophet Security / Brandefense / ThreatDefence / Microsoft — verify freshness in GTI/GreyNoise/Team Cymru):** `38.244.50[.]120`, `144.172.64[.]60`, `144.172.64[.]99`, `144.172.64[.]128`, `89.46.234[.]50`, `2.26.80[.]51`
- **Follow-on Post-Exploitation C2/RATs Observed Alongside ARTEX:** `BLOODALCHEMY`, `WISP`, `vshell`, `AdaptixC2`
- **Containment Priority:** Rate-limit by **account, session, and API key** (not source IP alone, since operators rotate residential proxy pools), and immediately revoke compromised sessions, OAuth tokens, service principal secrets, and cloud access keys.

---

## 5. Autonomous Agent Deception & Passive Honey-Route Tripwires

Independent research (including Baldur Security's `2026-11-28` analysis of ARTEX container execution and scope drift) highlights two strictly defensive deception patterns that turn LLM reasoning loops into near-zero-FP early-warning tripwires:

1. **Commented-Out HTML/JS Honey Routes (Zero-FP Agent Tripwire):**
   - Plant a harmless, non-linked, read-only decoy path inside an HTML or JavaScript comment on public portals (e.g., `<!-- TODO: decommission legacy /api/v1/internal/credential-export endpoint -->`) that returns a benign decoy `200`/`404` JSON response.
   - Human browsers never follow commented-out paths and basic directory fuzzers rarely parse multi-line comments, whereas autonomous LLM agents read the comment, infer a developer mistake, and immediately probe the route.
   - Feed the planted path into `artex-hunt scan --canary-path /api/v1/internal/credential-export` (and alert directly in your WAF/SIEM as a **Tier A** signal via `canary_deception_tripwire`).
2. **Container Forensics & TLS-Stack Pivot Readiness:**
   - Default ARTEX Docker deployments run unsandboxed as `root` under `/app` (`/app/artex`, `/app/jwt.key -> /app/keys/jwt.key`, `/app/skills`, `/app/data`, `/app/.playwright`).
   - Because Playwright/Chromium is bundled right alongside `curl`/Python in `/app/.playwright`, static WAF JA4 blocks targeting OpenSSL `curl`/Python stacks should be treated as a short-term noise filter paired with behavioral cadence, honey-route tripwires, and identity controls (Conditional Access / CAE / token protection).

> **Legal & Operational Guardrail (Passive Deception Only):** Never serve active exploit payloads, reverse shells, or "hack-back" scripts to suspect scanners. Active retaliation carries severe legal liability (CFAA / computer misuse statutes) and frequently impacts compromised third-party victim hosts rather than the actor's own infrastructure. Keep all deception strictly passive, read-only, and observational.
