# Technical & Tactical Profiles of Active Non-ARTEX Agentic Offensive Frameworks (AOFs)

> **Handling:** TLP:CLEAR — Synthesized exclusively from open-source technical repositories, public vendor advisories, and public internet-exposure telemetry (`2026-12-09`). Do not treat static IOCs or exposure counts as ground truth; always validate against primary sources and your own telemetry baselines.

---

## 1. Executive Landscape (`2026-12-09` Internet Exposure Census)

Public internet-exposure telemetry (**Censys ARC AI Attack Console Tracker**, `https://aof.censys.com/`, snapshot `2026-12-09`) tracks **`4,454` active hosts (`4,977` exposed consoles)** across **19 AOF families**. While **ARTEX** remains the largest fleet (`3,333` active hosts / `74.8%`), non-ARTEX frameworks now account for **`1,121` active hosts (`25.2%`)** and exhibit three operational realities confirmed across Censys ARC and Recorded Future Insikt Group reporting:

1. **Rapid Infrastructure Churn:** Recorded Future observed roughly **~40% turnover** of active ARTEX and CyberStrikeAI hosts over a single three-week period (Nov 2026). Censys ARC lifecycle telemetry shows **AntiFox** (`333` active hosts) operating at a **`0`-day median host life** and **PentAGI** (`136` active hosts) at a **`2`-day median host life**. Static IP blocklists rot within hours.
2. **Convergence on Model Context Protocol (MCP) & Knowledge Graphs:** Second-generation AOFs (**CyberStrikeAI**, **VulnClaw**, **RedAmon**, **Darkmoon**, **HexStrike AI**, **PentAGI**) standardize offensive tool invocation over **MCP** and maintain persistent attack-surface state in **Neo4j** and **PostgreSQL + `pgvector`**.
3. **AOF-to-Traditional-C2 Handoffs:** Roughly **~10% of exposed ARTEX consoles** co-host traditional post-exploitation C2 frameworks (**`vshell`**, **Cobalt Strike**, **Adaptix C2**, **Viper**) — using the AOF for machine-speed initial access before handing off persistence to conventional C2.

```mermaid
flowchart LR
    OP["Operator Natural-Language Goal"] --> PLAN["LLM Planner & State Graph (LangGraph / Neo4j / pgvector)"]
    PLAN --> MCP["Tool Harness / MCP Bridge (nmap, nuclei, sqlmap, curl, cloud CLIs)"]
    MCP --> TGT["Enterprise Perimeter & Cloud Targets (Web / Edge / AD / K8s / IMDS)"]
    TGT -- "HTTP 4xx / stdout / AccessDenied Feedback" --> PLAN
    TGT -- "Post-Foothold C2 Handoff" --> C2["Traditional C2 (vshell / Cobalt Strike / Adaptix / Viper)"]
```

### Summary Census Table (Non-ARTEX Priority Tiers — `2026-12-09`)

| Priority | Framework | Active Hosts (Peak) | Median Host Life | Primary Architecture | Public Threat-Actor Reporting |
| :--- | :--- | ---: | ---: | :--- | :--- |
| **Tier 1** | **CyberStrikeAI** | **463** (1,316) | 16d | Go + React + MCP (100+ tools) | Weaponized against FortiGate, AWS EKS/K8s; OSS discontinued by ThreatBook (Nov 2026) |
| **Tier 1** | **AntiFox** | **333** (333) | **0d** | Cloud-focused ARTEX fork | Active IIS webshell → AWS/Azure IAM & Secrets Manager sweeps (Arctic Wolf Labs) |
| **Tier 1** | **PentAGI** | **136** (724) | **2d** | Go + React + Docker + `pgvector`/Neo4j | Tracked in exposed-console campaigns & FBI/CISA AOF advisories |
| **Tier 2** | **ScopeWeaver** | **62** (263) | 13d | Go + Next.js + PostgreSQL + MCP adapters | Exposed self-hosted consoles; ARTEX-adjacent ecosystem |
| **Tier 2** | **VulnClaw** | **41** (78) | 7d | Docker Web/CLI/TUI + MCP (`fetch`/`memory`) | Exposed consoles (#6 globally); no formal APT attribution yet |
| **Tier 2** | **RedAmon** | **40** (52) | 20d | LangGraph ReAct + Neo4j + Kali Docker | Dual-use red-team fleet; no formal APT attribution yet |
| **Tier 2** | **Xalgorix** | **27** (27) | 23d | Go binary + Web UI (22-phase verifier) | Growing fleet; no formal APT attribution yet |
| **Tier 2** | **CAIRN** | **26** (128) | 19d | Multi-agent harness (`oritera/Cairn`) | Observed paired with Strix/Hermes in web/DB exploitation (Sophos/SOCRadar) |
| **Watchlist** | **Strix** | **9** (18) | 6d | Multi-agent web/vuln validator | Observed paired with Cairn/Hermes in financially motivated data theft (Sophos) |
| **Watchlist** | **HexStrike AI** | **3** (5) | 41d | MCP bridge driving 150+ Kali tools | Tracked by Google GTIG/Mandiant in active IR engagements (often run locally via `stdio`) |
| **Watchlist** | **Darkmoon** | *0 exposed* | — | ~50 MCP agents + local Privacy Gateway | Self-hosted/local; tokenizes target identifiers before calling external LLM APIs |

---

## 2. Individual Framework Technical & Tactical Profiles

### 2.1 CyberStrikeAI (`463` Active Hosts | Peak `1,316` | Median Life `16d`)
- **Summary & Status:** Go-based AI-native autonomous penetration testing platform with a React/Semi Design console integrating 100+ security utilities via MCP. Acquired by ThreatBook in September 2026; following widespread weaponization, ThreatBook discontinued the open-source GitHub repository in late November 2026 while retaining a closed-source enterprise edition (*RedAgents*). Pre-takedown forks and self-hosted consoles remain active online.
- **Operational Mechanics & Toolchain:** Goal-driven recursive planner invoking `nmap`, `nuclei`, `sqlmap`, `ffuf`, `hackbrowser`, AWS/Azure/GCP cloud audit modules, CVE lookup plugins, and Shodan/Censys/VirusTotal connectors.
- **Network Footprints:** Multi-port console/agent layouts (`8080`/`8082` web/API + `5001`/`5002`/`5003` internal agent channels); `cyberstrikeai` X.509 CN / HTTP User-Agent markers on default builds; `X-Implant-Token` + 64-hex `X-Session-Token` pairs.
- **Public Reporting & ATT&CK:** Documented by Microsoft, Mandiant, Elastic Security Labs, ThreatBook, and Team Cymru in intrusions targeting internet-facing edge appliances (including FortiGate) and pivoting rapidly into AWS EKS / EC2 `userData` / SSM (`T1595`, `T1190`, `T1552.005`, `T1613`, `T1078.004`).

### 2.2 AntiFox (`333` Active Hosts | All-Time Peak | Median Life `0d`)
- **Summary & Status:** Cloud-optimized ARTEX fork documented by Arctic Wolf Labs (late 2026). Characterized by single-day/sub-day burner VPS staging (`0d` median host life).
- **Operational Mechanics & Toolchain:** Exploits internet-facing IIS/web applications (`w3wp.exe` → ASPX webshell), parses `web.config`/`.env` files for static cloud credentials, and executes high-speed `boto3`/AWS CLI/Azure CLI sweeps across `Secrets Manager`, `S3`, `Lambda`, `Bedrock`, `ECR`, and `CloudWatch Logs`, calibrating around `AccessDenied` responses to locate valid secret paths within minutes.
- **Network Footprints:** Wildcard dynamic DNS (`antifox.<token>.nip.io`), ephemeral cloud VPS staging, raw-IP TLS retries, and dense cloud API `AccessDenied` bursts (`T1190`, `T1505.003`, `T1552.001`, `T1580`, `T1555.006`, `T1530`).

### 2.3 PentAGI (`136` Active Hosts | Peak `724` | Median Life `2d`)
- **Summary & Status:** Open-source (`vxcontrol/pentagi`) Go + React multi-agent pentesting platform using PostgreSQL + `pgvector` episodic memory, optional Neo4j + Graphiti attack-surface graphs, and ephemeral Docker sandboxes per task (`nmap`, `metasploit`, `sqlmap`, `nuclei`, `curl`, headless scrapers).
- **Network Footprints & Reporting:** Self-signed `PentAGI CA` issuer CN, short `2d` median host life, multi-tool JA4 client whiplash from a single container IP; referenced in CISA, FBI IC3, and Censys ARC exposure advisories (`T1595.002`, `T1059.004`, `T1190`, `T1046`, `T1105`).

### 2.4 ScopeWeaver (`62` Active Hosts | Peak `263` | Median Life `13d`)
- **Summary & Status:** Go + embedded Next.js + PostgreSQL exploration console (`cskwork/scopeweaver`) exposing `stdio` and HTTP/MCP agent adapters so external coding/security agents can drive target scopes (`nmap`, `httpx`, `nuclei`, `subfinder`, `curl`).
- **Footprints & Reporting:** `scopeweaver` HTTP User-Agent/console markers; tracked as an exposed self-hosted console fleet without formal state-actor attribution (`T1595`, `T1590`, `T1190`, `T1071.001`).

### 2.5 VulnClaw (`41` Active Hosts | Peak `78` | Median Life `7d`)
- **Summary & Status:** Unified Docker CLI/TUI/Web pentesting workbench (`Netw0rkNoob/VulnClaw`) bundling default MCP servers (`fetch`, `memory`) alongside `npx`/`uvx` tool runners persisted via `/data`. Currently the #6 largest exposed AOF fleet globally; no formal APT attribution yet (`T1595.002`, `T1190`, `T1059`).

### 2.6 RedAmon (`40` Active Hosts | Peak `52` | Median Life `20d`)
- **Summary & Status:** Self-hosted AI red-team platform (`samugit83/redamon`) orchestrated with LangGraph ReAct loops, Neo4j attack-surface graphs, Kali Linux Docker sandboxes (`nmap`, `nuclei`, `subfinder`, `ffuf`, `sqlmap`, `metasploit`, `hydra`), and an automated remediation agent (*CypherFix*). Strongly dual-use; no formal APT attribution yet (`T1595`, `T1046`, `T1190`, `T1110`).

### 2.7 Xalgorix (`27` Active Hosts | All-Time Peak | Median Life `23d`)
- **Summary & Status:** Go binary + web UI (`xalgorix/xalgorix`) executing a deterministic 22-phase web/API exploit verification routine across 70+ utilities (`nmap`, `httpx`, `nuclei`, `ffuf`, `sqlmap`, `dalfox`, `katana`, `subfinder`) with independent verification loops and Ollama/cloud LLM backends (`T1595.003`, `T1190`, `T1078`, `T1552.005`).

### 2.8 CAIRN (`26` Active Hosts | Peak `128`) & Strix (`9` Active Hosts | Median Life `6d`)
- **Summary & Status:** **CAIRN** (`oritera/Cairn`, default `Cairn Platform` cert / `cairn-agent`) and **Strix** (`usestrix/strix`, `strix/` UA) are frequently paired together (alongside Hermes) in automated web/database exploitation campaigns documented by Sophos and SOCRadar (`T1595.002`, `T1190`, `T1213`, `T1041`).

### 2.9 Emerging & Evasion Watchlist: HexStrike AI & Darkmoon
- **HexStrike AI (`3` Exposed Consoles):** MCP bridge driving 150+ offensive tools from Claude/GPT/Copilot — tracked by Google GTIG/Mandiant in active IR engagements despite low console exposure because operators commonly run MCP locally via `stdio`.
- **Darkmoon (`ASCIT31/Dark-Moon`, `0` Exposed Consoles):** ~50 domain-specialist MCP agents (Web, API, Cloud, AD, K8s, CI/CD, OWASP LLM Top 10; 80–140 tools) featuring a **local Privacy Gateway** that tokenizes target identifiers before calling external LLM APIs. Local network telemetry still exposes **Sawtooth outbound TLS (`P4`)**, **direct LLM API DNS**, and **multi-tool JA4/HTTP anomalies**.

---

## 3. Scope Hygiene — Common Non-AOF Reclassifications

| Item | Recommended Classification | Rationale |
| :--- | :--- | :--- |
| **ARTEX + `vshell`** | **AOF → Traditional C2 Handoff** | ~10% of exposed ARTEX consoles co-host `vshell` (Go RAT/C2), Cobalt Strike, or Adaptix C2. Same applies to **Viper** (`19` hosts). Detect via `P1` Bi-Directional Perimeter Flip. |
| **DeepSeek Harness** | **Generic LLM Wrapper** | Generic model client wrapper, not a standalone AOF; cover via ECH-proof `api.deepseek.com` DNS & Sawtooth TLS (`P4`). |
| **Rebranded IT/EASM Console Titles** | **Cosmetic Console Fork** | Post-Oct 2026 ARTEX/ScopeSentry/ARL deployments frequently swap HTML `<title>` strings to mundane asset-management labels while keeping shared Go routes, ports (`8787`/`8788`), and favicons. |
| **PentestGPT / AutoAttacker** | **Foundational / Academic Baseline** | Pioneering 2024 academic frameworks rather than major exposed operator console fleets today. |

---

## 4. Framework-Agnostic Behavioral Detection Mapping

Every framework above collapses into the same six Zero-IOC behavioral invariants implemented across this repository's Elastic ES\|QL ([`rules/queries/elastic_passive_flow_zero_ioc.esql`](../rules/queries/elastic_passive_flow_zero_ioc.esql)), Zeek ([`rules/network/artex_agentic_cadence.zeek`](../rules/network/artex_agentic_cadence.zeek)), and durable HTTP/Cloud/ADCS packs:

1. **Bi-Directional Perimeter Flip (`P1`)** — catches the AOF → `vshell`/Cobalt Strike/Adaptix handoff even on `0`-day burner IPs.
2. **Raw-IP TLS Fatal Alert → SNI Retry (`P2`)** — catches encrypted staging fallbacks with zero decryption.
3. **Inbound-Triggered OAST Egress (`P5`)** — correlates `<12+ char>.oast.*`/`interact.sh` egress with prior 15m inbound external flows, silencing Burp Suite workstation noise.
4. **Zero-IOC Cloud IMDS DNS Rebinding (`P6`) & IMDS SSRF-in-Parameter (`Q1`)** — catches custom attacker rebinding domains and decimal/hex IMDS bypasses (`2852039166`).
5. **Cross-Flow Browser-UA + Non-Browser JA4 & Missing `Accept-Language`** — catches multi-tool container stacks even behind reverse proxies/WAFs (using `X-Forwarded-For` to unmask true external actors).
6. **Sawtooth Outbound TLS (`P4`) + ECH-Proof Direct LLM API DNS** — catches autonomous reasoning loops even behind TLS 1.3 ECH or Darkmoon's Privacy Gateway.
