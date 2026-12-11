# Agentic Offensive Framework (AOF) Incident Intake & Scoping Checklist

**Date:** 2026-12-10 | **Distribution:** Public (Apache 2.0) | **Audience:** Incident Responders, SOC Leads, & Forensic Triage Analysts

> **Why standard intake checklists miss AOF intrusions:** Agentic Offensive Frameworks (ARTEX, CyberStrikeAI, Cairn, AntiFox, PentAGI, HexStrike, Strix) collapse recon-to-domain/tenant takeover into **minutes to <4 hours**, hide inside routine low-severity cloud discovery or high-volume `4xx` waves, and re-enter partially remediated environments within hours. Use this checklist during the **first 30 minutes** of any suspected AOF intake.

---

## 1. Immediate Evidence Preservation (Do BEFORE Deleting or Blocking)
*Aligned with FBI IC3 (`FLASH-20261113-001` / `PSA261205`) & CISA Nov 30 AOF Alert operational guidance:*

- [ ] **Do NOT delete rogue Enterprise Apps / OAuth apps / service principals** — **disable** them and revoke active sessions/refresh tokens while retaining ≥90 days of Entra/Okta/CloudTrail audit logs.
- [ ] **Capture volatile host & edge telemetry first** (process tree, `/proc/*/exe` for RAM-only `/memfd:a` implants like `ZQAgent`, raw WAF/reverse-proxy request bodies, and `systemd` user/system units).
- [ ] **Preserve non-interactive sign-in & service-principal logs** (`Entra` `7000215`/`7000222`, `AppRoleAssignment`, `Add service principal credentials`) — interactive-only dashboards miss machine-identity takeovers.

---

## 2. Perimeter, Edge & AI-Stack Exposure Questions
Ask the affected environment owner **explicitly beyond standard VPN/firewall CVEs**:

1. **Exposed AI Gateways & Agent Builders:** Are any instances of `LiteLLM`, `One API`, `New API`, `Dify`, `Langflow`, `RAGFlow`, `Open WebUI`, or unauthenticated `Ollama` (`0.0.0.0:11434`) internet-reachable or running default master keys (e.g., `sk-1234`)?
2. **Forgotten Dev/Staging & Direct-to-Origin Bypass:** Are any staging subdomains, abandoned APIs, or origin IPs behind Cloudflare/CDNs directly reachable over TCP `80`/`443`? *(Zscaler ThreatLabz Dec 9 Cairn & Sophos CTU Dec 2 ARTEX campaigns both relied heavily on direct-to-origin & staging pivots.)*
3. **High-Velocity N-Day & Runtime Exposure:**
   - **Web / App Edge:** Ivanti EPMM, Fortinet FortiWeb/FortiGate, PAN-OS, Citrix NetScaler, CyberPanel (`CVE-2024-51567`), PHP-CGI (`CVE-2024-4577`), Metabase (`CVE-2023-38646`), Microsoft Power BI Report Server / SSRS (`__VIEWSTATE` / ASP.NET `machineKey`), or Zammad.
   - **Java / OpenJDK Runtime:** OpenJDK `≥17.0.6` on x86-64 AVX-512 hosts (Keycloak, Jira, Confluence, Artifactory, Jenkins, PingFederate) — check for malformed Base64 `Authorization` `400`/`401`/`500` probes or unexplained `hs_err_pid*.log` crashes (`Java4Shell` `CVE-2026-114938`).
4. **Publicly Readable Frontend / CI Artifacts:** Are JS source maps (`/packs/js/main-*.js.map`), `/env.js`, `/assets/config.json`, `/openapi.json`, `/swagger`, or static non-expiring CI/CD tokens exposed?

---

## 3. Identity, SaaS & Developer-Workstation Questions
5. **Disposable-Email Self-Service Signups:** Any spike in account registrations using API-driven disposable email domains (`mail[.]tm`, `maxxspace[.]com`, `uberip[.]com`, `fldubai[.]com`) or attack-type + 10-digit UNIX timestamp usernames?
6. **Unsigned JWT / SSO Route Probing:** Any burst of `401`/`403` across SSO/OAuth routes (`client_id`, `redirect_uri`, PKCE, DPoP, ROPC) or tokens carrying `eyJhbGciOiJub25lIn0.` (`{"alg":"none"}`)?
7. **AI Coding-Assistant History Exposure:** Were developer workstations or build runners breached where `.claude/`, `.grok/`, `.agents/`, `.cursor/mcp.json`, or shell histories could contain production SSO/cloud tokens?
8. **EDR Coverage Gaps:** Do any Windows/Linux servers lack endpoint sensors? *(CrowdStrike observed VAPOR PANDA's ARTEX agents explicitly scanning for hosts without Falcon sensors before deploying `BLOODALCHEMY`.)*

---

## 4. Host, Web-Process & Cloud Post-Access Checks
9. **In-Process Web Execution & Webshells:** Check IIS (`w3wp.exe`), Nginx, Apache, PHP-FPM, Java, and Node for newly dropped `.aspx`/`.php`/`.jsp` webshells, `web.config` reads (`cfg*.txt`/`wc*.txt`), or `≥10` distinct shell/downloader commands (`curl`, `wget`, `nc`) within 5 minutes.
10. **Linux RAM-Only Persistence & Tunnels:** Check `/proc/*/exe` for `(deleted)` / `/memfd:` binaries, spoofed `dbus-daemon` or `systemd-timesyncd` units (`RestartSec=30`), `@reboot` cron jobs, `loginctl` user lingering, and unauthorized `vshell`, `SNOWLIGHT`, `ZQAgent`, `AdaptixC2`, `frpc`, `npc`, `chisel`, or `cloudflared` tunnels.
11. **Cloud Control-Plane Tempo & Metadata:** Check AWS CloudTrail / Azure Activity / GCP Audit for:
    - Sub-second authorized discovery bursts (e.g., `ec2:DescribeInstanceAttribute(userData)`, `GetCallerIdentity`, `SSM SendCommand`),
    - `AccessDenied` / `PERMISSION_DENIED` waves followed by `GetSecretValue`, `Key Vault` reads, or `AssumeRole`,
    - Cloud IMDS (`169.254.169.254` / `2852039166`) SSRF or DNS rebinding lookups.
12. **Database Escalation:** Check MSSQL (`xp_cmdshell`, linked servers) and MySQL (`general_log` tampering, UDF creation) for command execution.

---

## 5. Rapid Copy-Paste Triage Greps (Linux / Web / Proxy Logs)

```bash
# 1. Control-404 calibration, unsigned JWTs, AI-config/MCP sweeps, & sourcemaps in web/proxy logs
grep -Ei 'zzz-nonexistent|notexist-xyz|zz-notexist|eyJhbGciOiJub25lIn0\.|isCliRequest|/\.claude/|/mcp(\.json)?|/packs/js/main.*\.js\.map|mail\.tm' /var/log/nginx/*.log /var/log/httpd/*access* 2>/dev/null | head -n 50

# 2. RAM-only memfd execution, suspicious systemd units, and unexpected tunnels on Linux hosts
ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E 'memfd:|/tmp/|/dev/shm/|\(deleted\)'
grep -rnE 'RestartSec=30|vshell|frpc|chisel|cloudflared|devtunnel' /etc/systemd/system/ /var/spool/cron/ 2>/dev/null

# 3. Java4Shell probe / JVM crash check
find /var/log /opt /srv /tmp -maxdepth 4 -name 'hs_err_pid*.log' -mtime -14 2>/dev/null
```

---

## 6. Containment Verification (Before Declaring All-Clear)
- [ ] **Revoke identities & sessions — never IP-block alone** (residential proxies rotate exit IPs per request; AOFs return from fresh IPs within minutes).
- [ ] **Rotate ALL secrets touched or co-located on compromised hosts** (cloud IAM keys, LLM/AI-gateway API keys, CI/CD static tokens, DB superuser passwords, ASP.NET `machineKey`).
- [ ] **Audit adjacent staging subdomains & unmonitored hosts** before closing the incident.
