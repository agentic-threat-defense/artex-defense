# ARTEX & Agentic Offensive Frameworks (AOFs): Detections and Defensive Options

> [!NOTE]
> **Distribution:** Public open-source defensive guidance — grounded exclusively in public primary-source advisories and reproducible defensive engineering.  
> **Target Audience:** CISOs, SOC Managers, Detection Engineers, Cloud/Identity Architects, and Incident Responders  
> **Framework Alignment:** MITRE ATT&CK®  
> **Companion Rule Packs:** [Sigma Rules](../rules/sigma/) · [Compiled SIEM/XDR Queries](../rules/queries/) · [Suricata & Zeek](../rules/network/) · [YARA](../rules/yara/) · [Tenable One `.audit`](../rules/tenable/) · [JA4+ Hunting Guide](ja4_agentic_hunting_guide.md)

---

## 1. Executive Summary (Leadership Brief)

* **The Shift:** Threat actors—including state-nexus groups (`Storm-0940`, `VAPOR PANDA`, `Salt Typhoon`, `Crystal Typhoon`, `Onyx Sleet`, `Pearl Sleet`) and financially motivated operators (`Storm-3358`)—have operationalized open-source **Agentic Offensive Frameworks (AOFs)** led by **ARTEX**, alongside **CyberStrikeAI**, **Cairn**, **PentAGI**, **DeepSeek Harness**, and **Strix**.
* **Cross-Sector Targeting:** Public advisories—including FBI IC3 `FLASH-20261113-001`, Microsoft Threat Intelligence, Switzerland's NCSC, and Italy's ACN / CSIRT Italia (`BL01/261123/CSIRT-ITA`)—document active exploitation across finance, government, technology, defense, payment processing, and critical infrastructure sectors.
* **Machine-Speed Compression:** Multi-agent planner/worker loops compress full intrusions (reconnaissance -> initial access -> privilege escalation -> cloud/identity persistence) from days to **under 3 hours** (and under 20 minutes to root on unpatched web/ticketing appliances, as documented in `DIVD-2026-00014`).
* **No Zero-Days Required:** Confirmed critical-infrastructure compromises in Europe demonstrate that autonomous agents routinely succeed by chaining weak/default credentials, unpatched perimeter software, exposed secrets, and minor misconfigurations at machine speed.
* **Core Defensive Takeaway:** Static IP, User-Agent, and standalone TLS (`JA4`) blocklists degrade quickly because operators rotate proxies and fork codebases. Durable resilience requires **behavioral velocity/sequence detections**, **identity & workload-credential hardening**, **rapid perimeter patching (`<=24h` for exposed criticals)**, and **automated containment** to shrink time-to-contain below the 3-hour intrusion window.

---

## 2. Threat Mechanics Driving Detection Design

* **Dual-Graph Planner/Worker Execution:** A coordinator agent decomposes high-level objectives into numbered **Intents** (`i<N>`), dispatching parallel worker agents running real system utilities (`curl`, Python, `nmap`, `impacket`, headless browsers, on-box compilers/scripts).
* **Observable Behavioral Artifacts (Durable Across Forks):**
  * **Control-404 / Calibration Probing:** Agents query guaranteed-nonexistent users/paths (`zz_no_such_user_*`, `zzq.nonexistent`, `precheck.not-a-user`) to learn error templates before enumerating real targets.
  * **Bimodal `Think -> Act` Cadence & Error-Correction Loops:** Tight bursts of programmatic requests (`4xx`/`5xx` -> immediate syntactic/parameter mutation -> `200 OK`) punctuated by regular LLM inference pauses.
  * **Leaked Monotonic Intent IDs:** Sequential `i<N>` tokens (`i0412` -> `i0415` -> `i0419`) leaking into HTTP paths, ticket fields, API tokens (`artex-i<N>`), or DNS queries (`i<N>canary*`), enabling cross-IP correlation even behind rotating proxies (Wiz Research).
  * **Recording-Proxy TLS Collapse:** Frameworks such as ARTEX (`mitmproxy` on `:8788`) and Strix (`Caido`) route diverse subprocesses through a single local interception proxy, collapsing multiple distinct HTTP `User-Agent` / `JA4H` stacks behind **one single `JA4` TLS fingerprint**.
  * **Rapid Secret-to-Cloud Pivot:** Automated credential harvesting (GitHub/CI/webroot `.env`) -> `<5 minute` cloud identity/Key Vault/SSM exploitation (`Storm-0940`, CyberStrikeAI).

---

## 3. Detections by Telemetry Layer (MITRE ATT&CK Mapped)

### 3.1 Perimeter, WAF & Network Telemetry (`T1595`, `T1190`, `T1071`, `T1572`)

* **Behavioral Web Error-Correction & Control-404 Loops (High Priority):**
  * Alert on single source IPs or ASN clusters generating rapid `400`/`401`/`403`/`404`/`500` bursts with **high path/parameter entropy** followed by an abrupt `200`/`201`/`302` pivot within 60–300 seconds.
  * Alert on explicit calibration/canary tokens in HTTP URIs, query strings, bodies, or DNS queries: `zz_no_such_user_`, `zzq.nonexistent`, `precheck.not-a-user`, `zzbus_i<N>`, `zz-i<N>-`, `i<N>canary`, `artex-i<N>`, `ARTEX_WRITE_PROBE`, `ARTEX_PERSIST_OK` (implemented in [artex_edge_and_harness.rules](../rules/network/artex_edge_and_harness.rules) and [artex_unit42_canary_and_spec_targeting.yml](../rules/sigma/artex_unit42_canary_and_spec_targeting.yml)).
* **Cross-IP Monotonic Intent-ID Correlation:**
  * Track monotonic `i<3-6 digits>` tokens across *different* source IPs hitting the same target host/app within a 15-minute window (catches proxy-pool rotation when tokens appear in probe/canary/error paths; exclude static product/catalog IDs).
* **Explicit Framework User-Agents & Exposed Operator Consoles (Low-FP Enrichment/Alert):**
  * Monitor inbound/outbound HTTP `User-Agent` for offensive ARTEX/fork strings (`norma/`, `artex-enrich/`, `Rex_Enrich`, `artex-readonly/`, `ARTEX-worker/`, `artex-selfupdate`, `artex-update-check` [`BaaRai/ARTEX`], `ArtexProbe`, `strix/`, and self-proclaimed `"authorized-security-research"` / `"authorized-exposure-audit"` strings). Do **not** alert on dual-use personal AI assistant UAs (such as `hermes-agent/`) standalone on the wire; hunt those via endpoint process-parent behavior (spawning offensive child tools) or headless-server Telegram C2 egress instead.
  * Monitor internal/egress networks for unauthorized operator consoles (`:8787`, `:8788`, `:8790`, `:8890`, `:18800`, `:18899`, `:5001–5003`, `:8081`, `:8443`, `:8888`) and `/api/health` returning `"service":"artex"` or localized HTML `<title>` headers (EN/CN/KR/PT-BR/RU) — see [enterprise_intel_hunt_queries.md](../rules/intel_hunting/enterprise_intel_hunt_queries.md).
* **JA4 / JA4H Behavioral Fingerprinting (Enrichment & Correlation — Do NOT Block Standalone):**
  * **Browser-UA Impersonation (High Signal):** Flag requests claiming `Chrome/`, `Firefox/`, or `Edg/` (excluding `HeadlessChrome`, `Playwright`, `Selenium`, webviews `; wv)`, and health probes) paired with a non-browser `JA4` (`>=26` ciphers such as Linux OpenSSL 3.0 `31`-cipher `e8f1e7e78f70`, extension count `<=8`, missing ALPN `00`, or TLS 1.2 fallback) **or** a stripped CLI `JA4H` (`<=05` headers regardless of `Accept-Language`, or `<=07` headers + `lang=0000`, excluding `OPTIONS`/`CONNECT`/`HEAD`).
  * **Raw-IP TLS (`t13i`, No SNI):** Prioritize hunting `t13i*` TLS handshakes (e.g., Python OpenSSL `t13i311000_e8f1e7e78f70_d41ae481755e`) hitting internet-facing web/VPN/API endpoints.
  * **Single-JA4 Proxy Collapse:** Alert when a single external IP presents `>=3` distinct `User-Agent`/`JA4H` profiles (e.g., `curl`, Python, spoofed Chrome) all sharing **one identical TLS `JA4`** within 10 minutes.
  * **Malformed / Truncated LLM-Improvised Browser UAs (No `JA4` Required):** Alert when a single source IP emits `>=2` distinct syntactically broken browser UAs that real browsers never generate—such as bare `Chrome`/`Chrome/120`, `Mozilla/5.0 Gecko`, `Mozilla/5.0 Chrome/124.0`, bare OS parens (`Mozilla/5.0 (X11; Linux)`), 2-part `Chrome/124.0` instead of 4-part `Chrome/124.0.0.0`, `AppleWebKit/537.36 Chrome/` missing `(KHTML, like Gecko)`, or truncated `Mozilla/5.0 (compatible; Googlebot)`—which routinely appear when autonomous agents improvise `curl -A` headers across parallel intents (`malformed_llm_browser_ua_cluster`).
  * **Chromium/Playwright Caveat:** Because headless Chromium/Playwright shares the exact TLS `JA4` of legitimate enterprise Chrome/Edge browsers, **never blocklist Chromium JA4s**—detect headless-browser agents via request cadence, missing static-asset fetches, behavioral error-retry bursts, and canary interactions. See [ja4_agentic_hunting_guide.md](ja4_agentic_hunting_guide.md).

### 3.2 Identity Provider (Entra ID / Okta) & Cloud Control Plane (`T1110`, `T1078`, `T1098.001`, `T1552`)

* **Entra ID / M365 Service Principal & Graph API Abuse (`Storm-0940` Pattern):**
  * Alert on **zero-interactive-sign-in** Service Principal / App registrations suddenly authenticating from multiple new external IPs or performing rapid Microsoft Graph enumeration -> credential addition (`Add service principal credentials` / `Update application`) -> privileged role assignment (`Global Administrator`, `Application Administrator`) within `<15 minutes`.
  * Alert on multi-tenant vendor/backup OAuth apps accessing unexpected workloads (Mail, SharePoint, Key Vault) outside baseline IP/ASN profiles.
* **IdP Self-Service Registration & MFA Fatigue (`Okta` / `Entra`):**
  * Alert on bursts of automated self-service account creation (`user.lifecycle.create`) using calibration prefixes (`zz_`, `zzq.`, `precheck.`), framework prefixes (`artex.ops@`, `artex-i<N>`), or clustered disposable-email signups correlated with immediate auth/API probing.
  * Alert on rapid cross-IP MFA push/challenge bursts (`user.risk.detect`, `MFA denied` -> replay).
* **Cloud IAM, Secret Store & Compute API Bursts (`AWS` / `Azure` / `GCP`):**
  * Alert on high-velocity permission discovery (`DryRun` bursts, `List*`/`Describe*` sweeps, `50+` API calls in `<5s`) or bulk `DescribeInstanceAttribute(userData)` / `SSM GetParameters` / `SSM SendCommand` / Azure Key Vault `SecretGet` sweeps from a single external IP pivoting across multiple identities.
  * Alert on unexpected outbound egress from servers/CI runners to public LLM APIs (`api.openai.com`, `api.anthropic.com`, `api.deepseek.com`, `openrouter.ai`, Bedrock/Vertex endpoints) from non-AI workloads.

### 3.3 Endpoint, Container & Host Telemetry (`T1059`, `T1505.003`, `T1548.001`, `T1543.002`)

* **On-Victim Machine-Speed Post-Exploitation (`DIVD-2026-00014` Pattern):**
  * **Volatile SUID Binaries (Near-Zero FP):** Alert on any regular SUID file (`chmod u+s` / `-perm -4000`) created or present under `/tmp`, `/var/tmp`, or `/dev/shm` (e.g., `/var/tmp/i95/i95rootsh`; automated in `artex-hunt host-triage` and `ARTEX-LNX-08` in [artex_aof_linux_triage.audit](../rules/tenable/artex_aof_linux_triage.audit)).
  * **Webroot Pull-C2 Loops & Incrementing Webshells:** Alert on web server / app service accounts spawning shells (`sh`, `bash`, `python3`, `ruby`, `curl`) that write `.sh`/`.jsp`/`.aspx`/`.php`/`.erb.custom` files into webroots (e.g., `zzrloop.sh`, `i<N>loop.sh`, `zzproof<N>_<hex>.txt`) or modify OAuth/SSO config files (`omniauth.rb`).
  * **Rapid On-Box Script / Compiler Churn:** Alert on high-volume ephemeral script creation/execution (`python3`, `ruby`, `bash`, `gcc`/`go build`) inside `/tmp`, `/var/tmp`, or `/dev/shm`.
  * **Suspicious Systemd & Tunnel Persistence:** Alert on custom `systemd` units invoking `/tmp`/`/var/tmp`/`/dev/shm` binaries, `ssh -R` / `RemoteForward`, `chisel`, or `ligolo-agent`.
* **Hijacked Transit / Operator-Host Triage (Shadow AOF & Compromised Cloud VMs):**
  * Flag ARTEX / fork host artifacts: `/app/artex` + `/app/keys/jwt.key`, `ghcr.io/baarai/artex` (`BaaRai/ARTEX` community continuation image), `traffic/_index/index.sqlite`, `/tasks/<id>/i<id>/cmd-output/`, `mitmproxy-ca-cert.pem` with injected `HTTP_PROXY=*:8788` + `SSL_CERT_FILE`/`NODE_EXTRA_CA_CERTS`.
  * Flag Strix operator/transit artifacts: `strix_runs/<run>/{events.jsonl,run.json}` and `ghcr.io/usestrix/strix-sandbox` container pulls/executions.
  * Flag EDR/sensor enumeration bursts (rapid sequential checks for CrowdStrike, MDE, SentinelOne, Carbon Black, Sysmon services/processes from a web or app parent).

### 3.4 Observed Threat-Actor Account, Token & Canary Naming Reference

| Category | Observed Examples (Primary-Source Verified) | Best Hunt Surface |
| :--- | :--- | :--- |
| **Control-404 / Calibration** | `zz_no_such_user_<hex>`, `zzq.nonexistent`, `precheck.not-a-user`, `zzzrandom<N>`, `zz-notexist-` | WAF, reverse proxy, IdP auth logs |
| **Created Accounts & Tokens** | `artex.ops@<domain>`, `artex-i13033`, `ARTEX_i13444_*`, `ARTEX` (console login) | Entra/Okta audit, ticketing/SaaS admin logs |
| **Intent-ID / Bus Canaries** | `zzbus_i<N>`, `zz-i<N>-*`, `i<N>canary*`, `nonexistent-i<N>`, `/_i<N>_probe_*` | HTTP access logs, app DBs, DNS logs |
| **Write / Persist Probes** | `ARTEX_WRITE_PROBE`, `ARTEX_PERSIST_OK` | Web/app logs, filesystem/EDR telemetry |
| **Disposable Signups (Pivot Only)** | `*@guerrillamailblock.com` (correlate with burst/probe behavior; do not block alone) | Self-service portal / IdP signup logs |

---

## 4. Defensive Options (Tiered Action Plan)

### 4.1 Immediate Options (0–72 Hours — Highest Risk Reduction)

* **Compress Perimeter Patching & Exposure Windows:**
  * Enforce an emergency **24-hour patch or isolation SLA** for internet-facing critical vulnerabilities (web apps, VPN/edge appliances, ticketing/ITSM portals, API gateways). If an exposed asset cannot be patched within 24 hours, **remove external access or restrict egress** immediately.
  * Audit and strip unnecessary public exposure of management interfaces (SSH, RDP, admin consoles, staging apps, OpenAPI/Swagger specs, GraphQL introspection).
* **Lock Down Workload & Multi-Tenant Identities:**
  * Enforce **Conditional Access for Workload Identities** (source-IP / trusted-location restrictions) on high-privilege Entra ID Service Principals and OAuth apps.
  * Audit and revoke unused or over-privileged third-party/multi-tenant app consents; restrict non-admin app registrations and secret/certificate additions.
  * Enforce phishing-resistant MFA (smartcard or FIDO2/passkeys) across all human administrative and VPN access.
* **Deploy Immediate Retrospective Hunts:**
  * Run 30-day lookbacks across WAF/proxy, Entra/Okta, and CloudTrail/Azure Activity logs for the observed naming patterns (Section 3.4), browser-UA vs. non-browser `JA4`/`JA4H` mismatches, and zero-interactive-sign-in SP bursts.

### 4.2 Short-Term Options (7–30 Days — Shrinking Time-to-Contain Below 3 Hours)

* **Enable Automated Containment / Attack Disruption:**
  * Manual ticket-queue triage cannot beat a 20-to-180-minute agentic kill chain. Enable automated isolation/session revocation (e.g., Defender XDR Automatic Attack Disruption, Entra Identity Protection high-risk policies, CrowdStrike/SOAR auto-containment for confirmed webshell + SUID-in-`/tmp` or SP-privilege-escalation chains).
  * Establish and track two operational KPIs (per FBI IC3 guidance): **Mean Time to Detect (MTTD)** from first anomalous probe and **Mean Time to Contain (MTTC)**—targeting `<60 minutes` on Tier-0/perimeter assets.
* **Harden Rate-Limiting & L7 Bot/WAF Controls:**
  * Apply adaptive rate-limiting and progressive step-up challenges (not static JA4 blocks) on authentication, self-service registration, password-reset, and API enumeration endpoints.
  * Normalize error responses on login/lookup APIs so control-404 probes (`zz_no_such_user_*`) cannot distinguish valid from invalid accounts.
* **Tighten Secret Hygiene & Egress Controls:**
  * Run continuous secret scanning across public/internal Git repos and CI/CD pipelines; rotate any exposed tokens, API keys, or default signing keys immediately.
  * Restrict outbound egress from DMZ/web/app servers (blocking arbitrary outbound HTTP/S, unauthorized DNS updates, and unapproved LLM API domains) to break automated exfiltration, C2 polling, and self-funding API-key abuse.
* **Audit Linux Host Hardening (Compliance Baselines):**
  * Mount `/tmp`, `/var/tmp`, and `/dev/shm` with **`noexec,nosuid,nodev`** wherever operationally feasible (directly neutralizes volatile SUID-root escalation and `/tmp` payload staging observed in `DIVD-2026-00014`).

### 4.3 Strategic & Architectural Options (30–90 Days)

* **Passive Honey-Route Deception (Strictly Defensive — Zero Hack-Back):**
  * Deploy lightweight, unlinked **canary/honey-routes** (e.g., fake administrative endpoints referenced only in `robots.txt` comments or benign HTML comments) that generate **high-fidelity SOC alerts** when autonomously crawled or probed by LLM agents (see Section 5 of [soc_siem_validation_playbook.md](soc_siem_validation_playbook.md)).
  * > [!CAUTION]
    > **Policy & Legal Guardrail:** Keep deception **strictly passive (detection/telemetry only)**. Do **not** embed offensive prompt-injection payloads or attempt unauthorized access ("hack-back") against attacker infrastructure.
* **Close Telemetry Gaps for Agentic Correlation:**
  * Ensure edge WAFs/proxies log `JA4` + `JA4H` (or full header counts + `Accept-Language` + `User-Agent` + `status_code` + normalized URI) into the SIEM so behavioral cadence and impersonation rules run at line rate without TLS-only blind spots.
  * Preserve forensic snapshots and logs **before** deleting compromised Service Principals or containers during incident response.
* **Govern Internal / Authorized AI Testing:**
  * Register authorized red-team/AppSec scanners (source IPs, maintenance windows, approved tools) in a SOC allowlist so unauthorized shadow deployments of ARTEX/Strix/CyberStrikeAI on internal cloud VMs or workstations trigger immediate investigation.

### 4.4 Automated-Containment Readiness Matrix ("Defend at Machine Speed" — `FBI / IC3 I-120526-PSA` & Countershift)

Per **FBI / IC3 `I-120526-PSA`** (2026-12-05) and the FBI **Countershift** campaign, human ticket queues cannot outpace sub-3-hour autonomous intrusions—especially once an agent lands post-compromise credentials or machine identities. Use the split below to decide which detections qualify for **pre-authorized automated containment** vs. **human-in-the-loop triage**:

| Detection Family | Lane | Auto-Containment Safe? | Recommended Machine-Speed Action (Pre-Authorized SOAR / XDR) |
| :--- | :---: | :---: | :--- |
| **Passive Honey-Route / Honey-Token Tripwire** (unlinked routes, decoy credentials) | **Lane 1** | **Yes** | Instant WAF IP block / rate-limit + revoke decoy/associated session + P1 SOC alert. |
| **Obfuscated IMDS SSRF & DNS-Rebinding (`dns.A == 169.254.169.254`)** | **Lane 1** | **Yes** | Block source IP at edge WAF + rotate host IAM instance-profile / pod credentials + snapshot workload. |
| **Fileless `/memfd:` (non-`runc`), Fake `[kworker/...]`, Volatile `/tmp` SUID `rootsh`** | **Lane 1** | **Yes** | Automated EDR host network-isolation (preserving forensic memory/disk) + P1 IR escalation. |
| **Confirmed Post-Exploit Tunnel / C2 (`frpc`/`npc`/`ligolo-agent`, ARTEX C2 domains)** | **Lane 1** | **Yes** | Automated EDR host containment + egress block on destination IP/domain. |
| **Stolen Machine Identity / Cloud Key Burst (EC2 role external replay, `<5m` Key Vault dump, multi-store local secret sweep)** | **Lane 1** | **Yes (scoped)** | Automated temporary **credential/token revocation** (STS session revoke / SP secret disable / access-key quarantine) excluding allowlisted IaC/CSPM ARNs. |
| **Web Error-Class Calibration, `JA4` Stack Whiplash, Console Ports, LLM Egress, Recon Bursts** | **Lane 2** | **No (Human / Step-Up)** | Route to LFO SOC hunt queue or progressive WAF JS/CAPTCHA step-up—**never** auto-isolate hosts or hard-block corporate NATs on Lane 2 alone. |

---

## 5. Ready-to-Deploy SIEM & EDR Hunt Snippets (Technical Appendix)

*(Full multi-tier packs live in [rules/queries/](../rules/queries/) and [rules/queries/compiled_sigma/](../rules/queries/compiled_sigma/).)*

### 5.1 Microsoft Sentinel / Defender — Browser-UA vs. Non-Browser JA4 Impersonation (KQL)

```kql
// Hunt: Browser User-Agent spoofing from non-browser OpenSSL/CLI JA4 stacks (tune table/field names to WAF/Proxy schema)
WAFLogs
| where TimeGenerated > ago(7d)
| where UserAgent matches regex @"(Chrome|Firefox|Edg)/(9[0-9]|1[0-9]{2})"
| where not(UserAgent matches regex @"(?i)(HeadlessChrome|Playwright|Selenium|Cypress|Electron/|;\s*wv\)|Googlebot|bingbot)")
| where not(RequestUri matches regex @"(?i)^/(healthz?|readyz?|livez?|metrics|status|ping)/?$")
| where JA4 matches regex @"^(t1[0-2][di]|t[0-9]{2}[di][0-9]{4}00_|t13[di](2[6-9]|[3-9][0-9])[0-9]{2}|t13[di][0-9]{2}0[0-8])"
| summarize Requests=count(), DistinctPaths=dcount(RequestUri), Error4xx=countif(HttpStatus between (400 .. 499)),
            SamplePaths=make_set(RequestUri, 10), JA4s=make_set(JA4, 5), UAs=make_set(UserAgent, 3)
            by ClientIP, Hostname
| where DistinctPaths >= 3
| sort by Requests desc
```

### 5.2 Microsoft Sentinel / Entra ID — Service Principal Secret Spray & Rapid OAuth Escalation (`Storm-0940`, KQL)

```kql
// A. Service Principal secret guessing (7000215 -> 0) or multi-resource fan-out within 15m
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(24h)
| summarize SecretFails=countif(ResultType == "7000215"), Successes=countif(ResultType == "0"),
            DistinctResources=dcount(ResourceDisplayName), Resources=make_set(ResourceDisplayName, 10)
            by ServicePrincipalName, IPAddress, bin(TimeGenerated, 15m)
| where (SecretFails >= 2 and Successes >= 1) or DistinctResources >= 5
| order by DistinctResources desc, SecretFails desc

// B. Compressed high-privilege SP / OAuth escalation burst (<= 120s)
AuditLogs
| where TimeGenerated > ago(24h)
| where Result =~ "success"
| where OperationName in ("Add service principal credentials", "Add application", "Consent to application", "Add app role assignment to service principal")
| extend ActorApp=tostring(InitiatedBy.app.displayName), ActorUser=tostring(InitiatedBy.user.userPrincipalName)
| summarize Ops=make_set(OperationName), UniqueOps=dcount(OperationName), SpanSec=datetime_diff('second', max(TimeGenerated), min(TimeGenerated))
            by ActorApp, ActorUser, bin(TimeGenerated, 5m)
| where UniqueOps >= 2 and SpanSec <= 120
```

### 5.3 Microsoft Defender for Endpoint (MDE) — Compressed Recon & EDR Sensor Enumeration (KQL)

```kql
// Compressed endpoint discovery & tri-cloud CLI burst (>= 5 unique discovery commands in 30s)
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in~ ("whoami", "whoami.exe", "id", "uname", "hostname", "hostname.exe", "ipconfig.exe", "ifconfig", "ip", "ss", "netstat", "netstat.exe", "ps", "nltest.exe", "net.exe", "net1.exe", "aws", "aws.exe", "az", "gcloud", "kubectl", "sc.exe", "tasklist.exe", "sh", "bash", "cmd.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)(?:\b(?:whoami|uname|hostname|ipconfig|ifconfig|ip\s+(?:a|addr|route)|ss\s+-|netstat|ps\s+(?:aux|-ef)|nltest|net\s+localgroup|aws\s+sts|az\s+account|gcloud\s+(?:auth|iam|secrets)|kubectl\s+get|sc\s+query|tasklist|get-service)\b|(?:^|[;&|]\s*|-c\s+[""']?)\bid(?:\s*[""']?\s*$|\s*[;&|]|\s+-[a-zA-Z])|/etc/passwd)"
| summarize CmdCount=count(), UniqueCmds=dcount(ProcessCommandLine), SampleCmds=make_set(ProcessCommandLine, 10)
            by DeviceName, AccountName, bin(Timestamp, 30s)
| where UniqueCmds >= 5
| order by UniqueCmds desc
```

### 5.4 CrowdStrike Falcon (LogScale CQL) — Web-Parent Shell Spawn & Compressed Recon Burst

```cql
// A. Web/app daemon spawning interactive shell with post-exploit/RCE args — LFO fleet hunt
//    (Full production exclusions in rules/queries/crowdstrike_logscale_cql.cql T2-C)
#event_simpleName=ProcessRollup2
| ImageFileName=/[\/\\](cmd\.exe|powershell\.exe|pwsh(\.exe)?|sh|bash)$/i
| ParentBaseFileName=/^(w3wp\.exe|nginx(\.exe)?|httpd(\.exe)?|apache[\d.]*(\.exe)?|php-fpm[\d.]*(\.exe)?|php-cgi[\d.]*(\.exe)?|restjavad|tomcat[\d.]*(\.exe)?|sqlservr\.exe|puma|unicorn(_rails)?|passenger|java(\.exe)?|node(\.exe)?|bun(\.exe)?|deno(\.exe)?|php(\.exe)?|ruby(\.exe)?)$/i
| (CommandLine=/(?i)(\bwhoami\b|\bnltest\b|\bsc(\.exe)?\s+query\b|\binvoke-webrequest\b|-enc(?:odedcommand)?\s|\bbase64\b|\/dev\/tcp\/|\b(?:nc|ncat|socat)\s|\b(?:curl|wget)\s)/
   OR CommandLine=/(?:^|[;&|]\s*|-c\s+["']?)\bid(?:\s*["']?\s*$|\s*[;&|]|\s+-[a-zA-Z])/)
| groupBy([ParentBaseFileName, ImageFileName, CommandLine],
          function=[count(as=hits), count(field=ComputerName, distinct=true, as=hosts), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// B. Compressed recon burst (>= 5 unique discovery/cloud commands within 30s — binary pre-filtered)
#event_simpleName=ProcessRollup2
| ImageFileName=/[\/\\](whoami(\.exe)?|id|ipconfig\.exe|ifconfig|ip|ss|netstat(\.exe)?|nltest\.exe|net1?\.exe|aws(\.exe)?|az|gcloud|kubectl|sc\.exe|tasklist\.exe|sh|bash|cmd\.exe|powershell\.exe|pwsh(\.exe)?)$/i
| (CommandLine=/(?i)(\b(whoami|ipconfig|ifconfig|ip\s+(?:a|addr|route)|ss\s+-|netstat|nltest|net\s+localgroup|aws\s+sts|az\s+account|gcloud\s+(?:auth|iam|secrets)|kubectl\s+get|sc\s+query|tasklist|get-service)\b|\/etc\/passwd)/
   OR CommandLine=/(?:^|[;&|]\s*|-c\s+["']?)\bid(?:\s*["']?\s*$|\s*[;&|]|\s+-[a-zA-Z])/)
| bucket(span=30s, field=[aid, ComputerName], function=[count(as=cmd_count), count(field=CommandLine, distinct=true, as=unique_cmds), collect([CommandLine], limit=10)])
| unique_cmds >= 5
| sort(unique_cmds, order=desc)
```

### 5.5 Elastic Security (EQL) — Compressed Recon -> EDR Enumeration Sequence & Explicit Agentic Artifacts

```eql
// A. Compressed discovery immediately followed by EDR sensor enumeration (<= 30s)
sequence by host.name with maxspan=30s
  [process where event.type == "start" and
   process.command_line : ("*whoami*", "*uname*", "*hostname*", "*nltest*", "*ipconfig*", "*ifconfig*", "*ip addr*", "*ss -*", "*/etc/passwd*", "*aws sts*", "*az account*", "*gcloud auth*")]
  [process where event.type == "start" and
   process.command_line : ("*sc query*", "*Get-Service*", "*tasklist*", "*systemctl status*", "*pgrep*") and
   process.command_line : ("*CSFalcon*", "*falcon-sensor*", "*SentinelAgent*", "*WinDefend*", "*CbDefense*", "*Sysmon*")]

// B. Explicit ARTEX / fork User-Agents, Intent-ID probe paths, and staging artifacts
any where
  file.path : ("*\\ProgramData\\artx5v\\*", "*artex_config.json*", "*artex.yaml*", "*mitmproxy-ca-cert.pem*", "*/tasks/*/i*/cmd-output/*", "*/strix_runs/*/events.jsonl") or
  url.original regex~ ".*/_i[0-9]{2,6}_probe.*" or
  user_agent.original : ("*norma/*", "*artex-enrich/*", "*artex-readonly/*", "*ARTEX-worker/*", "*artex-selfupdate*", "*ArtexProbe*", "*authorized-security-research/*", "*authorized-exposure-audit*", "*strix/*")
```

### 5.6 Splunk SPL — ARTEX / Agentic Calibration, Account & Intent-ID Markers

```spl
index=waf OR index=proxy OR index=idp
| where match(_raw, "(?i)(zz_no_such_user_|zzq\\.nonexistent|precheck\\.not-a-user|zzbus_i\\d{1,8}|zz-i\\d{2,8}-|(?<![a-z0-9])i\\d{2,8}canary|artex\\.ops@|artex[-_]i\\d{2,8}\\b|ARTEX_WRITE_PROBE|ARTEX_PERSIST_OK)")
| stats count earliest(_time) AS first_seen latest(_time) AS last_seen values(uri_path) AS paths values(user) AS actors by src_ip, dest_host
| sort - count
```

### 5.7 Linux Host / Compliance Baseline Check — Volatile SUID Binaries (`DIVD-2026-00014`)

```sh
# Near-zero-FP baseline check: regular SUID files staged in volatile temp directories should return empty
find /tmp /var/tmp /dev/shm -xdev -maxdepth 4 -type f -perm -4000 2>/dev/null
```

### 5.8 AWS CloudTrail — Hand-Rolled SigV4 (`Python-urllib`), EC2 Role `AssumeRole` Chaining & Self-Named Offensive Sessions

Real instrumented ARTEX runs (`RELEASE 2026-12-07-v1`, Dec 2026) demonstrated three durable CloudTrail indicators that fire **even when an autonomous agent completes a full AWS compromise in <30 seconds with minimal `AccessDenied` noise**:

1. **Hand-Rolled Raw SigV4 User-Agents:** When `awscli` or `boto3` is absent, frontier LLMs synthesize raw AWS SigV4 signing scripts using `Python-urllib/*`, `python-requests/*`, or `curl/*` (excluding `libcurl/`/`pycurl/`). Legitimate enterprise AWS automation almost exclusively uses official SDKs/CLIs or AWS Console sessions.
2. **External EC2 Instance-Role `AssumeRole` Chaining:** Stolen IMDS credentials (`assumed-role/<role>/i-<hex>`) replayed from an external IP calling `sts:AssumeRole` combined with `>= 1` `AccessDenied` or `>= 3` AWS services within 15 minutes (or spawning multiple parallel worker sessions for the same target role from one IP).
3. **Self-Proclaimed Offensive `AssumeRole` Session Names:** Autonomous agents frequently self-name STS sessions `/exploit`, `/pentest*`, `/pen-test*`, `/redteam*`, `/artex*`, or `/pwn*`.

All three checks are embedded natively in `detectors.py`, `rules/queries/elastic_durable_aof_esql.esql` (Q5), `rules/queries/splunk_durable_aof_detections.spl` (Q3), `rules/queries/databricks_durable_aof_detections.sql` (Q2), and `rules/sigma/artex_aws_cyberstrikeai_userdata_ssm_and_ec2_role.yml`.

---

## 6. Primary-Source References

See [REFERENCES_AND_ACKNOWLEDGMENTS.md](REFERENCES_AND_ACKNOWLEDGMENTS.md) for the complete bibliography and license attributions. Key primary sources cited in this guidance:

* **FBI / IC3 (`FLASH-20261113-001` & `I-120526-PSA`):** *Threat Overview of ARTEX Autonomous Penetration Testing Framework* (`https://www.ic3.gov/CSA/2026/261113.pdf`) and *Cyber Actors Use Super Intelligence to Automate Attacks Against US Government and Private Sector* (`2026-12-05`, `https://www.ic3.gov/PSA/2026/PSA261205`)
* **Microsoft Threat Intelligence (`2026-11-25`):** *What defenders need to know about ARTEX* (`https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/`)
* **Merlon B.V., DIVD & NVISO (`DIVD-2026-00014`, `2026-11-24`, [EUPL-1.2](https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12)):** *Project Fazant Forensics Report v1.5* (`https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf`)
* **Wiz Research (`2026-11-25`):** *Inside Agentic Offensive Frameworks: Intent IDs* (`https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn`)
* **Italy ACN / CSIRT Italia (`2026-11-23`):** Bulletin `BL01/261123/CSIRT-ITA` (*Impiego di agenti di IA in campagne di compromissione automatizzate*) & **Swiss NCSC / BACS (`2026-11`)** Critical-Infrastructure AI-Agent Advisories
* **Public Empirical Validation Corpora (`2026-12`):** *ARTEX Behavioral Research Datasets (`RELEASE 2026-12-07-v1`)*, `ThreatDefence/agentic-attack-detections` PCAP suite, and `antieval/cybench-trajectories` (6 frontier models)
* **Elastic Security Labs, Unit 42, Okta Threat Intelligence, SOCRadar (`2026-11-30`), Baldur Security (`2026-11-28`), Athar (`Athar-HQ/Athar`, DRL 1.1)**
