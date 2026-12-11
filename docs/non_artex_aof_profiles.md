# Technical and Tactical Profiles of Active Non-ARTEX Agentic Offensive Frameworks (AOFs)

**Date:** December 10, 2026  
**Distribution:** Public (Apache 2.0) — synthesized exclusively from open-source technical repositories, primary vendor advisories, and public internet-exposure telemetry.

---

## 1. Scope & Purpose

This open-source defensive reference provides a peer-reviewed technical and tactical profile of active **Agentic Offensive Frameworks (AOFs)** beyond ARTEX—anchored by a concise ARTEX baseline—to inform Cyber Threat Intelligence (CTI) analysts and network defenders. It synthesizes findings from public open-source repositories, point-in-time internet-exposure telemetry (Censys ARC live export as of `2026-12-09`, anchored alongside verified November 2026 Censys, Shodan/GitGuardian, and Spectrum Security baselines), and primary public advisories (Microsoft, Google Threat Intelligence Group/Mandiant, Arctic Wolf Labs, Wiz CIRT, Sophos, SOCRadar, Palo Alto Networks Unit 42, Prophet Security, ThreatNG, Endor Labs, Mallory, Cloud Security Alliance, ReversingLabs, CISA, and FBI IC3).

It details each framework's operational mechanics, verified ports/repositories, network and cloud footprints, public threat-actor reporting (explicitly distinguishing confirmed public attributions from unattributed dual-use deployments), MITRE ATT&CK mappings, and multi-plane detection strategies covering network evasion blind spots. This reference supports threat hunting, detection engineering, and network defense, and does not constitute corroboration of specific active intrusions.

---

## 2. Executive Landscape & Exposure Census (Hosting Concentration Caveat)

Point-in-time live tracker data exported from Censys ARC (`aof.censys.com/data/hist.json`, `2026-12-09`) recorded **`4,454` active hosts (`4,977` exposed consoles)** across **19 AOF families**—comprising **`3,333` ARTEX hosts (`74.8%`)** and **`1,121` non-ARTEX hosts (`25.2%`)**. Because live tracker exports are not statically archived, defenders should anchor these figures against verified November 2026 OSINT baselines:
- **Censys (Nov 4, 2026):** `1,465` exposed ARTEX hosts, yet **~44% (`650`) resided in just two identically configured hosting blocks** (including `493` hosts in PEG Tech `AS54600` sharing identical port layouts across 13 `/24` networks), leaving `815` distinct-looking deployments.
- **GitGuardian / Shodan (Nov 7–9, 2026):** `1,428` ARTEX services, `419` PentAGI services, `43` ScopeWeaver, `41` CAIRN, `27` RedAmon, `13` Strix, and `6` Xalgorix.
- **Spectrum Security (Nov 18, 2026):** `2,335` exposed offensive AI consoles across `2,022` IPs—noting `436` ARTEX consoles inside a single hosting network, **`116` cloned PentAGI instances** sharing one configuration, and **`179` renamed ARTEX consoles** missed by title-only queries.

**Critical Analytic Caveat:** Exposed console counts are *exposure indicators*, not 1:1 counts of unique threat actors, and cross-platform scan totals (Censys vs. Shodan vs. Spectrum) should never be plotted as a single continuous trend line. Even so, two operational realities clearly break static IOC defense:
1. **Ultra-Short Burner Infrastructure:** **AntiFox** (`0d` median life in Dec 9 live export) and **PentAGI** (`2d` median life) rotate cloud VPS hosts within hours.
2. **Convergence on Model Context Protocol (MCP), Knowledge Graphs & Local/Proxy LLMs:** Modern AOFs standardize tool execution over **MCP** and persist state in **Neo4j / PostgreSQL + `pgvector`**, while increasingly routing inference through co-located LLM proxies (`CLIProxyAPI`, `New API`, `xcai[.]pro`) or fully local models (`Ollama`/`llama.cpp`).

```mermaid
flowchart LR
    OP["Operator / Natural-Language Goal"] --> PLAN["LLM Planner & State Graph\n(LangGraph / Neo4j / pgvector)"]
    PLAN --> MCP["Tool Harness / MCP Bridge\n(nmap, nuclei, sqlmap, curl, cloud CLIs)"]
    MCP --> TGT["Enterprise Perimeter & Cloud Targets\n(Web / Edge / AD / AWS-Azure-K8s)"]
    TGT -- "HTTP 4xx / stdout / AccessDenied\n(Machine-Speed Feedback Loop)" --> PLAN
    TGT -- "Initial Foothold Handoff" --> C2["Traditional Post-Ex C2\n(vshell / Cobalt Strike / Adaptix / Viper)"]
```

### ARTEX Baseline Reference (`~75%` of Tracked Deployments)
- **Architecture & Lineage:** Released July 26, 2026 by `Autumn-27` (AGPL) and pulled closed-source ~Oct 8, 2026; ThreatBook subsequently marketed commercial *ARTEX Pro* via `RedAgents.ai`. Built in Go + Next.js + PostgreSQL with a Planner–Worker loop atop the **Norma** runtime, an **Asset Graph** synced with `ScopeSentry`, and an **Exploration Graph**. Workers execute tools inside Docker containers dropping privileges from `root` to `uid 10001` under `/exec-home` while routing traffic through built-in `mitmproxy`. ReversingLabs tracked 184 operator binaries across 11 fork families (`ARTEX MX`, `ARTEX v2`, `Pojun`, `FORANG`, `ScopeWeaver`, `AntiFox`, `LUCK`, `Guanlan SEC`, `Hounded`, `BaaRai`).
- **Confirmed Hunting Pivots (Censys):** Default console port `8787/tcp` (with `8790` and `443` common); because 179+ renamed consoles evade title queries, pivot on historical `mitmproxy` banners, short-lived Python `SimpleHTTP` servers on high ports preceding deployment, co-located open directories (32 observed, e.g., `GodPotato` on `110.42.215[.]163:18080`), and self-hosted LLM proxies (`CLIProxyAPI` on 19 hosts; `New API` on 18 hosts; `xcai[.]pro`).
- **Notable Counter-Exploitation Vulnerability:** Endor Labs disclosed `GHSA-9fqx-7xv3-gj58` — an indirect prompt-injection RCE in ARTEX's `WebFetch` tool (`extract: true`) allowing untrusted target HTML comments to break `UNTRUSTED_OUTPUT` nonce markers, execute shell commands as `uid 10001`, and expose `list_task_credentials` (patched in BaaRai v0.7.1; unpatched forks remain vulnerable).

### Summary Census Table (Non-ARTEX Priority Tiers — `2026-12-09` Live Export + Nov OSINT Baselines)

| Priority | Framework | Dec 9 Live Export (Peak) | Median Life | Verified Ports / Architecture | Public Threat-Actor & Exposure Reporting |
|---|---|---:|---:|---|---|
| **Tier 1** | **CyberStrikeAI** | **463** (1,316) | 16d | Go + MCP (`5001–5003`, `8082`; `8080` in MSFT/Brandefense) | ThreatBook OSS pulled Nov 26–27; Wiz CIRT live cloud intrusion (`csai-` prefixes, 50 hosts' Anthropic keys) |
| **Tier 1** | **AntiFox** | **333** (333) | **0d** | ARTEX 0.1.1 AGPL fork (v2.0; 482★ / 252 forks) | Arctic Wolf / Prophet / CSA: Alibaba Cloud ops; IIS webshell SQL theft & AWS `Boto3` IAM enumeration |
| **Tier 1** | **PentAGI** | **136** (724) | **2d** | Go + React + Docker + pgvector/Neo4j (`8443`, `8666`, `8765`) | 419 Shodan services (233 default cert); 116 cloned instances (Spectrum); co-located w/ CS & Adaptix C2 |
| **Tier 2** | **ScopeWeaver** | **62** (263) | 13d | Go + Next.js + PostgreSQL (`8787`) | GTIG (via CSA) & Censys: EN/KR localized ARTEX rebrand; 43 Shodan services (Nov 9) |
| **Tier 2** | **VulnClaw** | **41** (78) | 7d | Python 3.14 + Node 24 CLI/REPL & Web UI (`127.0.0.1:7788`) | Mallory tracked since Nov 3, 2026 co-located on a cybercrime actor's exposed web server |
| **Tier 2** | **RedAmon** | **40** (52) | 20d | Neo4j + Kali Docker (`3000`, `443`) | 27 Shodan services (Nov 9); co-located with ARTEX in Censys telemetry; no formal APT attribution |
| **Tier 2** | **Xalgorix** | **27** (27) | 23d | Go binary + Web UI (`9137`) + `gitleaks`/`trufflehog` | 6 Shodan services (Nov 9), surging to Dec 9 peak; no formal APT attribution |
| **Tier 2** | **CAIRN** | **26** (128) | 19d | Multi-agent harness (`oritera/Cairn`; port `8000` no auth) | Zscaler ThreatLabz (Dec 9): CN-nexus 50+ orgs (`DeepSeek-Flash-Cyber` + Power BI 0-day + `SNOWLIGHT`/`VSHELL`); Unit 42 (25 ops); Sophos (CN-nexus universities & Strix+Hermes) |
| **Watchlist** | **Strix** | **9** (18) | 6d | Multi-agent web validator (`usestrix/strix`; viewer `8080`) | SOCRadar / Sophos / Gambit: Strix + Cairn + Hermes across retailers & 26 payment providers (737k cards) |
| **Watchlist** | **HexStrike AI** | **3** (5) | 41d | MCP server (`0x4m4/hexstrike-ai`; 150+ tools, **no auth**) | Co-located on ARTEX hosts (Censys); local `stdio` usage hides true operator footprint |
| **Watchlist** | **DarkMoon** | *0 Shodan FP* | — | ~50 agents + FastAPI Dashboard (`8000`) + Privacy Gateway | Supports **fully local Ollama/`llama.cpp` inference** (zero external LLM API traffic when local!) |

---

## 3. Individual Framework Technical & Tactical Profiles

### 3.1 CyberStrikeAI (`463` Active Hosts | Peak `1,316` | Median Life `16d`)
- **Summary & Lineage:** Accumulated 7,800+ GitHub stars, 3,500 public deployments, and 100+ integrated tools before ThreatBook acquired it on September 30, 2026, launched commercial *RedAgents* on October 16, and permanently deleted the open-source repository on November 26–27, 2026. ThreatNG warns that unofficial community mirrors introduce trojanized supply-chain risks to internal red teams.
- **Two Distinct Codebases in Public Tracking:** Analysts must distinguish the **Go-based MCP platform** (ThreatNG: HTTP/stdio/SSE transports, four-port footprint `5001`, `5002`, `5003`, `8082`, TLS `CN=CyberStrikeAI`, `/CyberStrikeAI/` paths — alongside `8080` WebShell/ECDSA certs reported by Microsoft & Brandefense) from `CyberStrikeus/CyberStrike` (indexed by GitGuardian as a coding-agent harness wrapping Claude Code, Codex, or Hermes).
- **Tools & Cloud Intrusion Indicators (Wiz CIRT & Elastic):** Integrates `nmap`, `nuclei`, `sqlmap`, `ffuf`, `hackbrowser`, and cloud CLIs. In a confirmed live cloud intrusion documented by **Wiz CIRT**, the operator created Kubernetes pods, IAM roles, and runners prefixed with **`csai-`** (`csai-escape`, `csai-pentest-role`, `csai-probe`), stole Anthropic API keys from 50 hosts, and **mined employees' local AI coding-assistant session histories (`.claude`, `.grok`, `.agents`) for production SSO credentials**. Elastic separately documented 56 AWS EC2 `userData` calls in 141 ms and a 14-day dormant pause.
- **MITRE ATT&CK Mapping:** `T1595` (Active Scanning), `T1190` (Exploit Public-Facing Application), `T1552.001` (Credentials in Files / AI Session Histories), `T1613` (Container & Resource Discovery), `T1078.004` (Cloud Accounts).

---

### 3.2 AntiFox (`333` Active Hosts | All-Time Peak | Median Life `0d`)
- **Summary & Status:** Self-hosted, Chinese-language AGPL fork of ARTEX 0.1.1 (`AntiFox-AI/antifox`, reaching v2.0 with 482 GitHub stars and 252 forks as of Nov 11, 2026). Characterized by **sub-day burner infrastructure (`0d` median life)** operating primarily from Alibaba Cloud infrastructure (`47[.]79[.]4[.]33`, `8[.]208[.]101[.]210`).
- **Operational Mechanics & Causal Boundary (Arctic Wolf / Prophet Security / CSA):** AntiFox-linked intrusions featured **both** IIS web-server exploitation (`w3wp.exe` spawning `cmd.exe`, `powershell.exe`, `where.exe`, `whoami.exe`, `icacls.exe`, dropping `pwn*.aspx` shells, staging copied configs/logs as `cfg*.txt`, `wc*.txt`, `el*.txt`, and reading `web.config` SQL credentials via PowerShell Event ID 4104 or in-process `.NET System.Web.Configuration.WebConfigurationManager`) **and** automated AWS IAM enumeration (`Boto3/1.43.125`, `Botocore/1.43.125`) sweeping 18+ services including Bedrock and Secrets Manager over ~30-minute bursts where heavy `AccessDenied` noise masks successful `ListSecrets → GetSecretValue` or `GetCallerIdentity → ListBuckets` calls. **Causal Caveat:** Prophet Security notes Arctic Wolf did *not* establish that IIS `web.config` scraping was the source of the AWS credentials; in some incidents ingress began via IIS while in others actors started with valid AWS credentials obtained through unknown means.
- **Public Threat-Actor Reporting:** Tracked by Arctic Wolf Labs and CSA across Alibaba Cloud-staged IIS and AWS intrusions. *(Uncorroborated overlaps with Storm-0940, Vapor Panda, or Azure IAM are excluded pending primary telemetry.)*
- **MITRE ATT&CK Mapping:** `T1190` (Exploit Public-Facing Application), `T1505.003` (Web Shell), `T1552.001` (Credentials in Files), `T1580` (Cloud Infrastructure Discovery), `T1555.006` (Cloud Secrets Management Stores), `T1530` (Data from Cloud Storage).

---

### 3.3 PentAGI (`136` Active Hosts | Peak `724` | Median Life `2d`)
- **Summary & Status:** Open-source (`vxcontrol/pentagi`, 33.6k stars as of Oct 22, 2026), self-hosted multi-agent platform written in Go with React UI, **PostgreSQL + `pgvector`**, optional **Neo4j**, and ephemeral Docker execution sandboxes.
- **Operational Mechanics:** Employs specialized agent roles (including a human-mimicking *reflector agent* documented by Elastic that nudges hesitant workers to execute tools rather than respond in prose) to run containerized `nmap`, `metasploit`, `sqlmap`, `nuclei`, and custom exploit scripts.
- **Network & Infrastructure Footprints:** Confirmed default ports **`8443`, `8666`, `8765`**; default self-signed TLS certificate matched `233/419` Shodan hosts (GitGuardian). Spectrum Security observed `116` cloned instances under a single configuration, while Shadowserver noted that **1 of just 2 PentAGI IPs on its honeypots generated the single highest attack volume recorded**. Censys documented PentAGI co-located with ARTEX, Cobalt Strike (`50050`), and Adaptix C2 (`4321`) on `1.14.104[.]208`. *(Verify specific internal sub-agent names and CA string directly against target build versions.)*
- **MITRE ATT&CK Mapping:** `T1595.002` (Vulnerability Scanning), `T1059.004` (Unix Shell), `T1190` (Exploit Public-Facing Application), `T1046` (Network Service Discovery), `T1105` (Ingress Tool Transfer).

---

### 3.4 ScopeWeaver (`62` Active Hosts | Peak `263` | Median Life `13d`)
- **Summary & Status:** Self-hosted Go + Next.js + PostgreSQL exploration console (`cskwork/scopeweaver`; default port **`8787`**), identified by Google Threat Intelligence Group (via CSA) and Censys as an English/Korean-localized ARTEX derivative (`43` Shodan services on Nov 9; `62` active hosts in Dec 9 live export).
- **Operational Mechanics & Footprints:** Drives containerized recon/web suites (`nmap`, `httpx`, `nuclei`, `subfinder`, `curl`) over port `8787` web consoles and external LLM agent hooks. *(Verify exact `scopeweaver` User-Agent and `stdio`/HTTP MCP adapter mechanics directly against the deployed commit, as forks strip default UA strings rapidly.)*
- **Public Threat-Actor Reporting:** Tracked by Censys ARC, GTIG/CSA, and Shadowserver; no exclusive nation-state attribution in public reporting.
- **MITRE ATT&CK Mapping:** `T1595` (Active Scanning), `T1590` (Gather Victim Network Information), `T1190` (Exploit Public-Facing Application), `T1071.001` (Web Protocols).

---

### 3.5 VulnClaw (`41` Active Hosts | Peak `78` | Median Life `7d`)
- **Summary & Architecture Correction:** The **#6 largest exposed AOF fleet** (`Netw0rkNoob/VulnClaw`, also referenced under `Unclecheng-li/VulnClaw`). Rather than a generic Docker `/mcp`/`/sse` appliance, VulnClaw is a **Python (`3.14.4`) + Node.js (`v24.14.1`) CLI/REPL and local Web UI workbench** (`vulnclaw web`, defaulting to `127.0.0.1:7788`) bundled with `fetch` and `memory` MCP servers, optional Burp Suite (`burp-mcp`) integration, and SARIF local code scanning.
- **Operational Mechanics:** Uses a model-led solve loop (not fixed phase templates) enforcing a 48-message / 32K-token hot context window, cold-memory JSONL shards (`memory_search`), deterministic `[context digest v1]` compaction at 70% context utilization, an evidence-level anti-hallucination gate (`AgentState.evidence`), and deterministic Markdown replay reports.
- **Public Threat-Actor Reporting (Updated):** **Mallory** has tracked VulnClaw since **November 3, 2026** deployed on an exposed web server alongside a cybercrime actor's other tooling—confirming real-world malicious operational overlap rather than purely benign use.
- **MITRE ATT&CK Mapping:** `T1595.002` (Vulnerability Scanning), `T1190` (Exploit Public-Facing Application), `T1059` (Command and Scripting Interpreter).

---

### 3.6 RedAmon (`40` Active Hosts | Peak `52` | Median Life `20d`)
- **Summary & Status:** Self-hosted AI red-teaming platform (`samugit83/redamon`; default ports **`3000`, `443`**; `27` Shodan services on Nov 9) combining **Neo4j** attack-surface graphs with isolated **Kali Linux Docker containers** (`nmap`, `nuclei`, `subfinder`, `ffuf`, `sqlmap`, `metasploit`, `hydra`, `curl`). *(Verify LangGraph ReAct / CypherFix remediation-PR modules directly against the upstream repo; note that DarkMoon Pro separately implements automated remediation PRs.)*
- **Network & Threat Reporting:** Persistent `20d` median host life; co-located with ARTEX on operator hosts in Censys telemetry; no formal APT attribution in public reporting.
- **MITRE ATT&CK Mapping:** `T1595` (Active Scanning), `T1046` (Network Service Discovery), `T1190` (Exploit Public-Facing Application), `T1110` (Brute Force).

---

### 3.7 Xalgorix (`27` Active Hosts | All-Time Peak | Median Life `23d`)
- **Summary & Status:** Self-hosted Go autonomous pentest engine (`xalgorix/xalgorix`; default port **`9137`**; grew from `6` Shodan services on Nov 9 to `27` active hosts on Dec 9). Integrates 70+ recon/exploitation tools (`nmap`, `httpx`, `nuclei`, `ffuf`, `sqlmap`, `dalfox`, `katana`, `subfinder`) plus a built-in **`gitleaks`/`trufflehog` secret-mining checklist**, supporting both cloud LLMs and local Ollama models. *(Verify exact phase-count verifier claims against the live upstream release.)*
- **Public Threat-Actor Reporting:** Tracked by Censys ARC and Shadowserver; no formal APT attribution in public reporting.
- **MITRE ATT&CK Mapping:** `T1595.003` (Wordlist Scanning), `T1190` (Exploit Public-Facing Application), `T1552.001` (Secret Mining via `gitleaks`/`trufflehog`), `T1552.005` (Cloud IMDS SSRF).

---

### 3.8 CAIRN (`26` Active Hosts | Peak `128` | Median Life `19d`) & Strix (`9` Active Hosts | Median Life `6d`)
- **Summary & Exposure:** **CAIRN** (`oritera/Cairn`) exposes **port `8000` without authentication by default** (41 Shodan services on Nov 9); **Strix** (`usestrix/strix`) exposes a results viewer on **port `8080`** (13 Shodan services on Nov 9). Operators frequently chain CAIRN + Strix + Hermes together.
- **Expanded Public Threat-Actor Reporting (Zscaler ThreatLabz, Unit 42, Sophos, SOCRadar):**
  - **Zscaler ThreatLabz (Dec 9, 2026):** Documented an unidentified **China-nexus actor** weaponizing **Cairn** + **Claude Code** + an unreleased/specialized **`DeepSeek-Flash-Cyber`** model (Sep–Nov 2026) against **50+ organizations globally** (heavy focus on Taiwan, Southeast Asia, and East Asia across government, aviation, semiconductors, telecoms, civil society/religion, and crypto — dual espionage & financial motive). Cairn used human-injected hints + low-noise Chinese prompts, bypassed Cloudflare/CDNs via FOFA/CT/favicon direct-to-origin pivots routed over compromised home routers and Tor, **discovered and exploited a Microsoft Power BI Report Server zero-day** (leaking the ASP.NET `machineKey` to forge `__VIEWSTATE` RCE) alongside MSSQL stored-procedure execution, and deployed **`SNOWLIGHT`** (Linux dropper historically linked to PRC clusters such as UNC5174) plus **`VSHELL`**.
  - **Palo Alto Networks Unit 42 (via GitGuardian):** Tracked **25 autonomous operations** on a customized Cairn fork targeting at least **19 organizations** between August and September 2026.
  - **Sophos Counter Threat Unit & Gambit:** Documented a months-long financially motivated campaign pairing **Strix + Cairn + Hermes** against hundreds of online retailers; a **Chinese-nexus actor** using Cairn against **East Asian universities** (Sept 2026, discovering an undocumented path-traversal flaw in an open-source AI medical-imaging application); and a Dec 8, 2026 SQL Server post-exploitation case from `204[.]194[.]55[.]189` leaving **`agent_` prefix marker files** on compromised hosts.
  - **SOCRadar:** Documented Strix deployed on shared Cairn infrastructure (`108[.]61[.]198[.]194`, Nov 17–25, 2026) stealing **737,793 payment cards** across 26 affiliate/payment providers.
- **Footprints & MITRE ATT&CK:** Unauthenticated ports `8000`/`8080`, direct-to-origin CDN bypass probes, anomalous Power BI / ASP.NET `__VIEWSTATE` POSTs, `SNOWLIGHT` / `VSHELL` callbacks, `agent_` host marker files, compressed web/SQLi/DB dump bursts (verify `cairn-agent` CN and `strix/` UA against target builds). `T1595.002`, `T1190`, `T1059`, `T1213`, `T1041`.

---

### 3.9 Emerging & Evasion Watchlist: HexStrike AI & DarkMoon
- **HexStrike AI (`0x4m4/hexstrike-ai` | `3` Exposed Hosts | Median Life `41d`):** High-capability **MCP server exposing 150+ offensive tools with NO authentication by default** (`nmap`, `sqlmap`, `nuclei`, `ffuf`, `hydra`, `gobuster`). Co-located on ARTEX hosts in Censys telemetry; most operators run it locally via `stdio`, leaving zero exposed console. *(Verify secondary GTIG/Mandiant IR attribution directly against primary advisories before citing in formal products.)*
- **DarkMoon (`ASCIT31/Dark-Moon` | `0` Shodan Fingerprint):** Orchestrates ~50 specialist agents (Web, API, Cloud, AD, K8s, CI/CD, OWASP LLM Top 10) across 140+ compiled tools and promotes *Possible Attack Path* hypotheses to *Evidence-Backed* strictly on deterministic server records without an LLM call. **Two Critical Corrections:** (1) Its "`0` exposed" census entry reflects the absence of a public Shodan signature, *not* the absence of a web API—DarkMoon ships a **FastAPI Dashboard API on port `8000`** (`POST /api/v1/auth/login` issuing short-lived JWTs); and (2) **Local Inference Evasion:** DarkMoon's Privacy Gateway (`HOST_001`/`IP_001` tokenization) exposes outbound Sawtooth TLS / LLM API DNS **ONLY when configured against cloud LLM APIs**—when run with **fully local inference (`Ollama` / `llama.cpp`)**, DarkMoon generates **zero external LLM API traffic** and completely evades outbound LLM network heuristics.

---

## 4. Non-AOF Reclassifications & Co-Located Ecosystem Infrastructure

| Item | Recommended Classification | Verified Technical Rationale |
|---|---|---|
| **ARTEX + `vshell` / CS / Adaptix** | **AOF → Traditional C2 Handoff** | Censys confirmed **`155/1,465` (`10.6%`)** of ARTEX hosts co-host post-exploitation/tunneling tools including **`vshell`**, **Cobalt Strike (`50050`)**, **Adaptix C2 (`4321`)**, **FRP**, **NPS**, **Gophish**, and **ARL** (same handoff role applies to **Viper**; cite internal telemetry if referencing Viper counts). |
| **DeepSeek Harness & LLM Proxies** | **LLM Wrapper / Co-Located Proxy** | Not a standalone AOF. Importantly, Censys documented self-hosted LLM proxy relays co-located on ARTEX hosts—**`CLIProxyAPI` (19 hosts)**, **`New API` (18 hosts)**, and third-party reseller **`xcai[.]pro`**—meaning direct `api.deepseek.com` DNS monitoring misses proxied inference. |
| **LUCK (`自助资产控制台`)** | **ARTEX Fork / Operator Rebrand** | Tracked by ReversingLabs among 11 post-Oct 2026 ARTEX fork families; disguises offensive panels as IT asset consoles. Hunt via confirmed ARTEX ports (`8787`/`8790`/`443`) and `mitmproxy`/open-dir pivots *(back any port `8788` or favicon claims with internal telemetry)*. |
| **Sparrow / PentestGPT / AutoAttacker** | **Unverified / Academic Baseline** | `Sparrow Framework` is uncorroborated as an AOF (likely FamousSparrow/CopperDragon or CISA `Sparrow.ps1`); PentestGPT (USENIX '24) and AutoAttacker are foundational academic baselines rather than major active internet fleets. |

---

## 5. Multi-Plane Behavioral Detection Matrix & Evasion Blind Spots

Because burner hosts (`0d`–`2d`), residential proxy rotation, and local inference defeat static IOCs, defenders must combine **network starting hypotheses** with **endpoint, cloud, and identity controls**. *(Note: Quantitative thresholds below—e.g., `CORR >= 0.75`, `REGR_SLOPE > 0`, `8–60 turns`, `>=50%` missing `Accept-Language`, `15m` OAST window—are field-tuned starting hypotheses requiring local baseline calibration against authorized DevSecOps scanners, not universal vendor constants.)*

| Behavioral Invariant (Starting Hypothesis) | Primary Coverage | Known Evasion / Blind Spot | Compensating Control |
|---|---|---|---|
| **1. Bi-Directional Perimeter Flip** (Inbound SYN probe → causal outbound callback) | All AOFs + `vshell`/CS/Adaptix/FRP handoff | Separate C2 callback IP | Pair with outbound non-standard port & `memfd`/tunnel host telemetry |
| **2. Inbound-Triggered OAST Egress** (`15m` correlation to `oast.*`/`interact.sh`) | All AOFs + SSRF/RCE verification | Self-hosted custom OAST domain | Combine with DNS entropy/NRD hunting & egress allowlisting |
| **3. Zero-IOC Cloud IMDS DNS Rebinding & SSRF** (Non-cloud FQDN → `169.254.169.254`) | AntiFox, ARTEX, CyberStrikeAI, Xalgorix | IPv6 / decimal IP bypassing URL parser | Enforce **IMDSv2 (`hop-limit=1`)** + **socket connection-time IP validation** |
| **4. Browser-UA + Non-Browser JA4 & Missing `Accept-Language`** | Containerized multi-tool AOFs | **Per-request residential/ISP proxy rotation** scatters single-IP JA4 & 4xx counts | **Aggregate by target endpoint** (sign-up, reset, OAuth, OpenAPI) + step/prefix markers (`pentest`, `probe`, `csai-`, `agent_`) |
| **5. Agentic Web Loop & Spec/MCP Recon** (OpenAPI, `/.claude/`, `/mcp`, 4xx bursts) | ARTEX, CyberStrikeAI, RedAmon, VulnClaw, Xalgorix | Unauthenticated demo/staging APIs | Strip prod specs; deploy **Two-Stage OpenAPI/MCP Canary Traps** & HTTP tarpits |
| **6. Sawtooth Outbound TLS + Direct LLM API DNS** | Cloud-LLM AOF loops (incl. DarkMoon cloud mode) | **Local `Ollama`/`llama.cpp`** & co-located relays (`CLIProxyAPI`, `New API`, `xcai[.]pro`) | Monitor local GPU/container inference, proxy relays, & **protect developer `.claude`/`.grok`/`.agents` session dirs** |

### Analyst End-to-End Defense Checklist (Closing Network Blind Spots)
1. **Cloud Control-Plane & Identity Correlation (Wiz / Arctic Wolf):** Alert on EC2/ECS task creds used from external IPs, unusual `sts:GetCallerIdentity` from unfamiliar ASNs, `AccessDenied` bursts mixed with any single secret read within 30 minutes, and newly created IAM roles/pods carrying automated prefixes (`csai-`).
2. **Endpoint + Application-Log Fusion:** Monitor `w3wp.exe` for child shells *and* in-process `.NET WebConfigurationManager` SQL/cloud sockets, correlate `w3wp.exe` writes (`pwn*.aspx`, `cfg*.txt`, `wc*.txt`, `el*.txt`) with IIS HTTP `200` GETs, hunt `agent_` post-ex marker files, and audit hosts for trojanized AOF forks.
3. **Treat Developer AI Infrastructure & Session Histories as Tier-1 Credentials:** Vault LLM API keys, rotate exposed keys within hours, and restrict/monitor access to local AI coding-assistant session directories (`.claude`, `.grok`, `.agents`) that adversaries mine for production SSO tokens.
4. **Exposure-Driven Dynamic Blocking & Deception:** Replace static IP lists with webhook-driven exposure feeds (e.g., Censys ARC) that block burner hosts upon activation and auto-evict on takedown—paired with zero-privilege canary credentials and bounded Stage-B tarpits that exhaust autonomous agent context budgets.

---

## 6. Primary Open-Source References
- **Censys:** *ARTEX: Agentic Asbestos* (`https://censys.com/blog/artex-agentic-asbestos/`), Preemptive Blocking (`https://censys.com/blog/the-ultimate-guide-to-network-security-and-preemptive-blocking-with-censys/`), & Live AOF Tracker (`https://aof.censys.com/`, Dec 9 export)
- **Wiz Research / CIRT:** *Agentic Attacks in the Wild: ARTEX & Offensive AI Frameworks* (`https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks`)
- **Sophos Counter Threat Unit:** *Agentic AI framework drives web application attack* (`https://www.sophos.com/en-us/blog/agentic-ai-framework-drives-web-application-attack`)
- **Cloud Security Alliance (CSA):** *ARTEX and Its Forks* & *ARTEX Counter-Exploitation and Deception as Defense* (`https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/`)
- **Prophet Security & Arctic Wolf:** *AntiFox AI Attacks on AWS & IIS* (`https://www.prophetsecurity.ai/blog/antifox-ai-attacks`)
- **Zscaler ThreatLabz (Dec 9, 2026):** *China-Nexus Threat Actor Weaponizes Cairn In Large-Scale AI-Assisted Attack* (`https://www.zscaler.com/blogs/security-research`)
- **CrowdStrike Intelligence (Dec 10, 2026):** *New Details on VAPOR PANDA's Global ARTEX Campaign* (`https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/`) — expanded global tracking to ~290 organizations across nearly 60 countries (>357,900 LLM API calls, Falcon-sensor gap hunting, and `BLOODALCHEMY` deployment)
- **GitGuardian & Spectrum Security:** *Beyond ARTEX: 45 AI Pentesting Tools* (`https://blog.gitguardian.com/ai-pentesting-tools-beyond-artex/`) & *Hunting ARTEX and Other Agentic Tools* (`https://www.spectrum.security/blog/offensive-ai-tools-in-the-wild`)
- **Endor Labs, ThreatNG, Mallory & ThreatBook:** Endor Labs `GHSA-9fqx-7xv3-gj58` (`https://www.endorlabs.com/learn/aartex-ai-pentest-agent-prompt-injection-rce-ghsa-9fqx-7xv3-gj58`), ThreatNG CyberStrikeAI (`https://www.threatngsecurity.com/glossary/cyberstrikeai`), Mallory VulnClaw (`https://mallory.ai/malware/01a1a206-62ac-733d-8141-3f82168dfac7`), ThreatBook OSS Discontinuation (`https://threatbook.io/press-releases/threatbook-discontinues-cyberstrikeai-open-source-version`)
- **Verified Repositories:** `vxcontrol/pentagi`, `cskwork/scopeweaver`, `Netw0rkNoob/VulnClaw`, `samugit83/redamon`, `xalgorix/xalgorix`, `oritera/Cairn`, `usestrix/strix`, `0x4m4/hexstrike-ai`, `ASCIT31/Dark-Moon`
