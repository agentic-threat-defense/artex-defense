# Autonomous Offensive Frameworks (AOFs): Initial Access Commonalities & Post-Access Convergence

**Date:** December 10, 2026  
**Distribution:** Public (Apache 2.0) — synthesized strictly from 25 verified primary public deep links (zero aggregators).

---

## Key Judgment — Are AOFs Relying on Stolen Credentials?

**Stolen credentials are a core pillar — especially in targeted espionage campaigns (e.g., Storm-0940 / UNC7228, Salt/Crystal Typhoon, VAPOR PANDA) and immediately post-foothold — but against cold external targets, AOFs lean equally heavily on automated N-day edge/web exploitation and on-the-fly credential harvesting (exposed configs, AI gateways, CI/CD secrets, and cloud IMDS SSRF).** [1,2,4,6,8]

Most AOFs introduce no novel exploitation primitives; their advantage is *"capability compression"* [13] — turning ordinary hygiene gaps and modest LLM budgets (even ~$27 in the BabidiGhost campaign [9]) into machine-speed intrusions. *(Hybrid intrusions also occur, such as DIVD Project Fazant, where two Zammad zero-days preceded post-root autonomous AI scripting [3].)*

### Headline Empirical Benchmarks
- **Perimeter-to-Admin Compression (`42 Min – ~4.2 Hrs`):** Okta logged a 42-minute live ARTEX breach exfiltrating 57,000 customer records [7]; Storm-0940 reached cloud admin in `< 3` hours [1]; in a **controlled Azure lab benchmark (not a live production breach)**, Agentic IR's *Mizan Chain* (`AIR-DS-2026-001`) reached Entra Global Admin in `4h 14m` [11]; FBI Countershift 01 cites 15-min post-disclosure scanning, 29-min average lateral movement, and 72-min fastest-quartile data theft [2].
- **Machine-Speed Secret Pivoting (`56 Calls / 141 ms`):** CyberStrikeAI ran 56 AWS EC2 `userData` calls in 141 ms (with 78 Low/Medium alerts firing across the 16-day, 4-account, 8-identity intrusion) [5]; Storm-0940 peaked at 2,900 failed sign-ins/min (151k+ total) [1,19]; Microsoft observed `< 5 min` GitHub-to-Key-Vault exfil [1].
- **Churn, Tempo & Defender Strain (`+63% IR Hours`):** Unit 42 reports `>30%` YoY IR growth and `+63%` IR hours per case (~2/3 AI-driven) [12]; Recorded Future documented ~40% 3-week host churn [14]; Shadowserver noted 1 of just 2 PentAGI IPs generated the single highest honeypot attack volume recorded [17].

---

## 1. Stolen Credentials: Pre-Supplied vs. Self-Harvested Mid-Intrusion

- **Pre-Supplied Credentials & Live Session Handoff:** In targeted campaigns (Storm-0940 / UNC7228, Salt Typhoon, Crystal Typhoon, CrowdStrike-tracked VAPOR PANDA [1,19,22,23]), operators seed AOFs with leaked PATs, infostealer logs, or VPN/SSO combos — or use **ARTEX's session-recording browser extension** (human solves CAPTCHA/MFA once, feeding live tokens to autonomous workers [18]). *(Huntress also observed operators blending manual edits, fixed scripts, and automated sweeps within one 14-hour ConnectWise window [19].)* Operators then abuse non-interactive Service Principals & multi-tenant Graph API apps (ConnectWise Cloud Backup across 2,250+ M365 tenants [1,19]).
- **Self-Harvested Credentials, AI Gateways & Hybrid Chains:** Against cold targets, AOFs manufacture credentials mid-intrusion: **AntiFox**-linked intrusions featured both IIS `w3wp.exe` webshell theft of `web.config` SQL credentials (`cfg*.txt`/`wc*.txt`/`el*.txt`) and separate AWS IAM enumeration probing Bedrock & Secrets Manager [4]; Amazon MadPot captured 34 days of ARTEX targeting exposed AI gateways (`LiteLLM`, `Dify`, `Langflow`, `RAGFlow`) & grading keys `L1→L3` [8]; Perplexity logged decimal/hex IMDS SSRF [6]; and **Project Fazant** chained two Zammad zero-days before 990 post-root AI scripts [3].

---

## 2. Four-Pillar Initial Access Matrix Across Active AOF Families

| Access Pillar | Observed AOFs & Clusters | Verified Real-World TTPs & Primary Case Evidence | MITRE ATT&CK | Durable Defensive Signal |
|---|---|---|---|---|
| **1. N-Day Edge & Middleware RCE / LFI** *(#1 Cold Entry)* | ARTEX, AntiFox, CyberStrikeAI, PentAGI, BabidiGhost, UAT-10147, Storm-3358 | Automated PoC chaining against edge appliances, CyberPanel (`CVE-2024-51567`, 24 hosts) & PHP-CGI (`CVE-2024-4577`, 18 hosts) in Talos UAT-10147 (`656,857` targets) [21], IIS (`w3wp.exe` → `pwn*.aspx`) [4], Metabase (`CVE-2023-38646`, BabidiGhost: 1,093 hosts for ~$27 AI cost, 1.2M records) [9], & emerging AI-discovered runtime bugs such as Java4Shell (`CVE-2026-114938` — HotSpot JVM AVX-512 Base64 heap OOB write; no confirmed ITW exploitation as of late Nov 2026, flagged by Italy ACN for rapid weaponization risk) [9]. *Hybrid exception:* DIVD Project Fazant exploited two Zammad **zero-days** (`CVE-2026-102489/90`, Sep 21, 2026) before post-root AI scripting [3]. | `T1190`, `T1505.003`, `T1189` | **≤24-hr edge patch SLA** (Swiss NCSC) [9]; 4xx burst + missing `Accept-Language` + non-browser JA4/UA split + `w3wp.exe` socket alerts |
| **2. Self-Harvested Creds (Configs, AI Gateways & IMDS)** *(Cred Factory)* | ARTEX, AntiFox, CyberStrikeAI, Strix, Autonomous Agents | Scrapes `/.env`, `/.git/config`, `web.config` (`cfg*.txt`/`wc*.txt`/`el*.txt`) [4], `/.claude/`, `/actuator/env`. Exploits exposed AI gateways (`LiteLLM` default `sk-1234` / `CVE-2026-40217` RCE / `isCliRequest`, `One API`, `Dify`, `Langflow CVE-2025-3248`, `RAGFlow CVE-2026-28797`, unauth `Ollama 0.0.0.0:11434`; up to $740k loss) [8,24] & obfuscated IMDS SSRF (decimal `2852039166`, hex, DNS rebinding) [6]. | `T1552.001`, `T1552.005`, `T1528` | **IMDSv2 hop-limit = 1** + socket connection-time egress IP validation [6]; Passive DNS IMDS rebinding hunt; zero-priv IAM/AI canaries |
| **3. Pre-Stolen, Session Hijack & IdP Abuse** *(Cred & IdP)* | ARTEX, Storm-0940 / UNC7228, Salt/Crystal Typhoon | Seeded PATs/VPN/SSO combos; ARTEX browser-extension post-MFA session capture [18]; 20–60 min sprays (~1s gap, UA rotation, 151k failed sign-ins) [1,19]; forged `{"alg":"none"}` JWTs across 60+ SSO routes in 2 min & Playwright ADFS/B2C [1,12,16]; Okta/Auth0 `user.lifecycle.create` bursts (`mail[.]tm` on 80% of disposable-email hosts) [7]. | `T1078`, `T1110`, `T1556` | Phishing-resistant MFA; sub-minute Graph API / `AppRoleAssignment` & forged-JWT alerts; active session revocation; disable SAML admin auto-linking [1,2,7] |
| **4. Stateful API & Multi-Step Logic Chains** *(AI-Native)* | ARTEX, Cairn, Strix, ScopeWeaver, RedAmon, HexStrike | Fetches `/openapi.json`, `/swagger`, JS source maps (`/packs/js/main-*.js.map`, `/env.js`) [12,16], or `/mcp` (~150 tools exposed by HexStrike) [18]; chains demo-env management APIs → K8s secrets [6] or IDOR/BOLA payment-card theft (Strix on shared Cairn IP `108[.]61[.]198[.]194`: 737,793 cards across 26 providers) [9]. | `T1190`, `T1595.002`, `T1098` | Remove public OpenAPI/Swagger/source maps in prod; isolate demo/dev creds; deploy **Inline Two-Stage OpenAPI/MCP Canary Traps** |

### Analytic Caveats, Attribution Hygiene & Supply-Chain Warning
- **Console Presence ≠ Continuous Autonomy or Unique Actor Attribution:** Microsoft, Elastic, and Brandefense (8,311 candidate consoles over 30d) warn that fingerprinting an AOF console on an IP does not prove continuous LLM autonomy or justify blanket-blocking shared cloud panels. Microsoft documented an operator replacing CyberStrikeAI with modified ARTEX (*"Hounded"*) on the same IP, warning shared ARTEX usage does *not* link unrelated operations to Storm-0940 [1,18,20]. Perplexity notes agent logs can exaggerate compromise (Perplexity's public post described an autonomous AI agent generically; Cairn attribution is external) [6].
- **Segregate Unconfirmed Press Claims from Verified Telemetry:** Keep confirmed CSIRT/vendor telemetry strictly separate from unconfirmed press accounts citing anonymous officials.
- **Trojanized AOF & Self-Testing Risk (Blue / Purple Teams):** ReversingLabs (184 operator binaries across 11 ARTEX fork families; 3,147 hosting IPs) and CSA warn backdoored/trojanized ARTEX forks and public container images are actively circulating [4,21]. Café Security Research's `v0.3.30` teardown also shows default setups expose LLM keys/DB passwords in every agent shell environment and enforce target scope only in internal logs — requiring network-level egress allowlists for authorized testing [8].

---

## 3. Closing Three Late-2026 Detection Blind Spots & IOC Decay Reality

1. **Cloud Alert Fragmentation & `AccessDenied` Masking:** Elastic's 16-day CyberStrikeAI breach fired **78 Low/Medium CloudTrail alerts** across 4 AWS accounts & 8 IAM identities (plus a 14-day pause); AntiFox hides 1–2 valid `GetSecretValue`/`ListBuckets` calls inside `AccessDenied` bursts across 18+ services [4,5]. **Fix:** Aggregate Low/Med events per `sourceIPAddress` over 30 days & alert on denied-discovery bursts paired with any secret read within 30 min (plus AWS `FilterLogEvents limit=1000` [16]).
2. **Sub-Minute Federation, Polymorphic Scripts & Fast IOC Decay:** Unit 42 found **chain-of-thought comments inside shell scripts (>50% of campaigns)**, 40–100 unique Base64 payloads/session (zero reuse), & on-target C compilation [12]; ReversingLabs found all ARTEX forks use `blackrock` randomized port sweeps [21]; `RuoJi6/ARTEX` stripped `Basic realm="ARTEX"` 4 days after disclosure [10]; and Café Security Research's `v0.3.30` teardown shows newer builds copy target headers / send ordinary browser UAs and automatically rewrite around WAF 403/404s [8]. **Fix:** Frame static UA signatures primarily for legacy retro-hunts; prioritize sub-minute Graph/JWT/SP correlation & behavioral telemetry.
3. **In-Process Web Execution (`w3wp.exe`) & Linux `ZQAgent`:** Parent-child allowlisting misses ASPX shells calling `.NET WebConfigurationManager` inside `w3wp.exe` with **zero child shells** [4], while NVISO Labs (`FOG0003`) observed ARTEX planting **`ZQAgent`** (staged at `/tmp/zqa/systemd-timesyncd` or `/usr/lib/systemd/`, RAM-only `/memfd:a (deleted)` spoofing `dbus-daemon`, `Device event journal daemon` systemd unit + `@reboot` cron) [20]. **Fix:** Pair process rules with `w3wp.exe` socket alerts, web-drop → HTTP-200 correlation, PowerShell 4104 Base64 decoding, socket-time SSRF checks, & Linux `/proc/*/exe` sweeps [4,6,20].

---

## 4. Framework Mechanics, Universal Post-Access Convergence & FBI Countershift 01

Elastic Security Labs' comparative audit of five active frameworks (ARTEX, CyberStrikeAI, Cairn, PentAGI, HexStrike) confirms that all issue automated tool bursts every **2–25 seconds** without hardcoded authorization enforcement and converge post-foothold on credential sweeping, OAST proof, and C2/tunnel handoff [16,18,24]. After the Oct 8 upstream repo takedown triggered a "hydra effect" of forks (Cloudflare), ThreatBook (微步在线) commercialized *ARTEX Pro* and withdrew open-source CyberStrikeAI on Nov 26 [1,14,22]. Check Point (10 exposed DBs: ~36B tokens at $700–$1,500 API cost) and Sophos CTU (16 concurrent tasks, ~100 targets, staged AdaptixC2) confirm agents systematically sweep forgotten dev/staging hosts and abandoned subdomains [25].

### Durable Behavior-First Detections (Zero-IOC Layer)
1. **Bi-Directional Perimeter Flip:** Inbound scanner IP suddenly receiving outbound C2/tunnel callbacks (`vshell`/`ZQAgent`/`Adaptix C2`/`frpc`/`npc`; note Sophos CTU assessed staged AdaptixC2 may be manually deployed by operators) from the targeted internal host [1,13,16,20,25].
2. **Inbound-Triggered OAST Egress & Leaked Intent IDs:** External recon → internal DNS/TLS callbacks (`oast.*`/`nip.io` within 15m) and distributed proxy stitching via Wiz-documented sequential `iNNNN` Intent IDs & legacy control-404/UA retro-hunt markers (`/zzz-nonexistent-xyz123`, `norma/0.4`) [12,16].
3. **Passive DNS IMDS Rebinding:** Any external hostname resolving to `169.254.169.254` / `100.100.100.200`.
4. **Sawtooth TLS, Proxy-Collapse JA4 & Endpoint Aggregation:** Multi-turn cloud-LLM API growth and Browser-UA / non-browser JA4 splits (noting ARTEX's traffic recorder collapses tools to Go JA4 except Node 20 & plain-HTTP `curl` `Proxy-Connection` [10]; aggregate by target endpoint against residential proxy rotation).
5. **Inline Two-Stage Canaries & Zero-Priv Keys:** Explicit `Deny *` IAM/AI keys & sub-25ms inline OpenAPI/MCP traps (CSA: shadow honeypots cut CVE-Bench compromises `20/40→0/40`; avoid CFAA-risk counter-exploitation) [8].

### CISA Alert, BOD 26-04 & FBI Countershift 01 Containment [2,23]
Pair CISA's Nov 30 / Dec 8 AOF Alert & **non-mandatory target BOD 26-04 triage windows** (`0–2h` scoping, `2–24h` volatile evidence preservation before patching, `6–24h` stealth containment supporting the binding 3-calendar-day top remediation tier, compliance deadline Dec 7, 2026) with FBI *Countershift 01*'s six requirements:
1. **Pre-Authorize Standing Containment:** Pre-approve automatic & single-approval actions (deactivate IAM/AI keys, quarantine EC2 ENIs, restart CloudTrail, block public S3) with named rollback owners.
2. **Kill Active Sessions & Non-Human Tokens:** Revoke active hijacked sessions, OAuth refresh tokens, MFA factors, exposed `web.config`/env secrets, and attacker-added recovery methods.
3. **Preserve Enterprise App Registrations:** **Do NOT delete** compromised apps initially (destroys logs); disable connections, strip consent grants, record App ID + SP Object ID, retain Entra/Purview/Graph telemetry **≥90 days**.
4. **Pre-Agree Vendor Degraded Modes:** Document with SaaS/backup vendors how to isolate portals/integrations without halting core ops (plus Italy ACN human step-up for bulk exports/priv changes [9]).
5. **Benchmark 5 Response Milestones:** (1) Warning arrived → (2) Right owner → (3) Decision → (4) Applied across all exposed/shadow IT → (5) Verified via functional test.
6. **Gate Internal AI/MCP Tools:** Require human-in-the-loop approval before internal agents parsing untrusted external content can alter security configs or records.

---

## 5. Primary Vendor, CSIRT, and Research References (25 Primary Sources — Zero Aggregators)

1. **Microsoft Threat Intelligence (2026-11-25 & 12-01):** `https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/` | `https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/`
2. **FBI / IC3 (2026-11-13, 12-05, 12-08):** `https://www.ic3.gov/CSA/2026/261113.pdf` | `https://www.ic3.gov/PSA/2026/PSA261205` | `https://www.fbi.gov/file-repository/261208-defend-at-machine-speed-01-decide-before-the-warning-arrives.pdf`
3. **DIVD CSIRT & Merlon B.V. (2026-11-24):** `https://csirt.divd.nl/cases/DIVD-2026-00014/` | `https://csirt.divd.nl/cases/DIVD-2026-00015/` | `https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf`
4. **Arctic Wolf Labs, CSA, Prophet & Mimic (2026-11 & 12-02):** `https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/` | `https://labs.cloudsecurityalliance.org/research/csa-research-note-antifox-agentic-cloud-intrusions-20261112/` | `https://www.prophetsecurity.ai/blog/antifox-ai-attacks` | `https://mimic.com/blog/artex-what-it-is-how-to-respond`
5. **Elastic Security Labs (2026-11):** `https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion`
6. **Perplexity Security (2026-12):** `https://www.perplexity.ai/hub/blog/how-perplexity-defended-against-an-autonomous-ai-attacker`
7. **Okta Threat Intelligence & Prophet Security (2026-11 & 12-01):** `https://www.okta.com/blog/threat-intelligence/how-attackers-use-agentic-offensive-frameworks/` | `https://www.prophetsecurity.ai/blog/artex-ai-attacks`
8. **Amazon Threat Intel (MadPot), CSA & Café Security Research (2026-11 & 12-07):** `https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/` | `https://labs.cloudsecurityalliance.org/research/csa-research-note-self-funding-agents-ai-gateway-key-harvest/` | `https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/` | `https://research.cafesecurity.com/artex/teardown/`
9. **SOCRadar, Swiss NCSC, Italy ACN & Calif (2026-11):** `https://ioc.socradar.io/reports/ai-agents-compromised-payment-processors-737-793-cards-breached-edb22ab6315b` | `https://socradar.io/blog/babidighost-ai-augmented-cybercrime/` | `https://socradar.io/blog/babidighost-metabase-takeovers/` | `https://www.bacs.admin.ch/en/26-ki-agenten-1-en` | `https://www.acn.gov.it/portale/w/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate` | `https://calif.io/java4shell`
10. **Andrea Palmieri (`andpalmier`, 2026-11-08 & 11-13):** `https://andpalmier.com/posts/artex-source-behind-iocs/` | `https://andpalmier.com/posts/agentic-frameworks-beyond-artex/`
11. **Renzon Cruz / Agentic IR — Controlled Lab Benchmark (`AIR-DS-2026-001`, 2026-12-08):** `https://agenticir.si/research/artex-vs-mizan-chain` | `https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain`
12. **Wiz Research & Palo Alto Unit 42 (2026-11-24 & 11-25):** `https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn` | `https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/` | `https://unit42.paloaltonetworks.com/incident-response-tipping-point/`
13. **Team Cymru (2026-11):** `https://www.team-cymru.com/gate/ai-threat-intelligence-offensive-ai-infrastructure`
14. **Recorded Future Insikt Group (2026-12):** `https://www.recordedfuture.com/blog/ai-assisted-attack-infrastructure`
15. **Censys ARC (2026-12-09):** `https://aof.censys.com/`
16. **Sysdig TRT, CISA & ThreatDefence (2024–2026):** `https://www.sysdig.com/blog/unc5174-chinese-threat-actor-vshell` | `https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a` | `https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting` | `https://github.com/ThreatDefence/agentic-attack-detections`
17. **Shadowserver Foundation (2026-12):** `https://www.shadowserver.org/news/agentic-ai-attack-frameworks-in-the-wild-what-our-scans-and-honeypots-show/`
18. **Elastic Security Labs (2026-12):** `https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex`
19. **Huntress (2026-10 & 11):** `https://www.huntress.com/threat-library/threat-actors/storm-0940` | `https://www.huntress.com/blog/connectwise-attack-ai`
20. **Brandefense (Odin #60) & NVISO Labs (2026-11-23 & 11-24):** `https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/` | `https://brandefense.io/wp-content/uploads/odin-research/60/Odin-Report-60-Public-Edition-v1.1.pdf`
21. **Cisco Talos & ReversingLabs (2026-11):** `https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/` | `https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks`
22. **Google GTIG & Cloudflare (2026-11):** `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold` | `https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/`
23. **CISA & CriticalStart (2026-11 & 12-08):** `https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks` | `https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk` | `https://www.criticalstart.com/resources/artex-agentic-ai-pentest-framework`
24. **Zenity Labs (2026-06 & 2026):** `https://labs.zenity.io/post/bring-your-own-agent-hijacking-exposed-ai-backends-to-power-offensive-operations` | `https://zenity.io/blog/real-world-ai-infrastructure-attacks-honeypots`
25. **Sophos CTU & Check Point Research (2026-11-05 & 12-02):** `https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign` | `https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/`
