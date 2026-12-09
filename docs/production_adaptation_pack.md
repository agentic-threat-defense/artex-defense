# ARTEX & Autonomous Agentic Threats — Production Schema Adaptation Pack

> **Purpose:** 100% open-source, schema-parameterized detection blueprint built from public threat intelligence (Unit 42, FBI/IC3, CrowdStrike, Microsoft, Google GTIG, Elastic, ThreatDefence, Theori AIPT, Hunt.io, GreyNoise, `@BushidoToken`, CERT NetSA IPFIX/YAF) and validated against blind out-of-distribution chaos tests (`0/18` benign FPs, `18/18` attacks caught across Rounds 1–3; plus the `615,169`-event real-world benchmark in [real_world_benign_benchmark.md](real_world_benign_benchmark.md)).
>
> **Production Adaptation Note:** These blueprints use standard IANA/CERT IPFIX (`YAF` / `super_mediator`), ECS, and SIEM field placeholders. Further testing, schema alignment, and threshold tuning will be required for live or custom environments before promoting detections from shadow mode to alerting.

---

## 1. Environment Schema Adaptation Checklist

When adapting the blueprints below to live Spark SQL, SIEM, or data-lake tables:
1. Remap every placeholder table and column (e.g., `default_ipfix_flows`, `ssl_flows`, `http_flows`, `octetTotalCount`, `reverseOctetTotalCount`, `ja4`, `ja4x`, `sslServerName`, `silkAppLabel`) to exact target column names and data types (verifying timestamp units: seconds vs. milliseconds vs. microseconds).
2. Preserve all false-positive guardrails (authorized scanner IP/CIDR allowlist — never User-Agent trust; server/DMZ asset-tier joins instead of hostname prefixes; NAT-safe JA4 whiplash conditions; exclusion of static asset 404s, UUID 404s, and read-only `POST /search|/query`).
3. Pair every adapted query with a **Positive-Control Schema Check** (substituting a benign value such as `Chrome` or port `443`) to confirm rows return before running a 7-day shadow-mode dry run.
4. Maintain Risk-Based Alerting (RBA) tiers: **Tier A** (standalone alert), **Tier B** (behavioral corroborator requiring `>=2` signals or TI/asset multiplier), and **Tier C** (enrichment/hunt only).

---

## 2. Standard CERT NetSA YAF Bidirectional IPFIX Placeholder Schema Map

Replace the right-hand placeholders with your exact internal Spark SQL / SIEM column names:

| Logical Concept | Standard IANA / CERT IPFIX (`YAF` / `super_mediator`) | Internal Column Placeholder |
| :--- | :--- | :--- |
| Flow Start Time | `flowStartMicroseconds` (IE 152) / `flowStartMilliseconds` | `<TS_COL>` *(note unit: us / ms / timestamp)* |
| Source IP / Port | `sourceIPv4Address` (IE 8), `sourceTransportPort` (IE 7) | `<SRC_IP>`, `<SRC_PORT>` |
| Destination IP / Port | `destinationIPv4Address` (IE 12), `destinationTransportPort` (IE 11) | `<DST_IP>`, `<DST_PORT>` |
| Forward Bytes (Client → Server) | `octetTotalCount` (IE 85) | `<BYTES_OUT>` |
| Reverse Bytes (Server → Client) | `reverseOctetTotalCount` (PEN 29305) | `<BYTES_IN>` |
| Application DPI Label | `silkAppLabel` (CERT IE 33: `80`=HTTP, `443`=TLS, `53`=DNS) | `<APP_LABEL>` |
| TLS SNI / Host | `sslServerName` (CERT IE 294) / `httpHost` | `<SNI_OR_HOST>` |
| JA4 / JA4S / JA4H / JA4X | `ja4` (CERT IE 480), `ja4s`, `ja4h`, `ja4x` | `<JA4>`, `<JA4S>`, `<JA4H>`, `<JA4X>` |
| Legacy JA3 / JA3S | `sslClientJA3` (IE 463), `sslServerJA3S` (IE 465) | `<JA3>`, `<JA3S>` |
| HTTP Method / URI / Status / UA | `httpGet`, `httpResponse`, `httpUserAgent` | `<METHOD>`, `<URI>`, `<STATUS>`, `<UA>` |

---

## 3. Core Post-IOC Behavioral Hunt Blueprints (Spark SQL / Data-Lake SQL)

### Hunt 1 — Encrypted TLS 1.3 Sawtooth Growing-Context LLM Proxy (Zero-IOC, Pure Biflow)
*Catches self-hosted / VPS-proxied LLM API calls on TCP `443` with zero HTTP decryption, zero known domains, and zero User-Agent indicators.*
```sql
WITH ordered AS (
  SELECT
    <SRC_IP> AS src_ip,
    COALESCE(NULLIF(<SNI_OR_HOST>, ''), <DST_IP>) AS dst_target,
    <DST_IP> AS dst_ip,
    <TS_COL> AS ts,
    <BYTES_OUT> AS b_out,
    <BYTES_IN> AS b_in,
    <JA4> AS ja4,
    LAG(<BYTES_OUT>) OVER (PARTITION BY <SRC_IP>, COALESCE(NULLIF(<SNI_OR_HOST>, ''), <DST_IP>) ORDER BY <TS_COL>) AS prev_out,
    UNIX_TIMESTAMP(<TS_COL>) - UNIX_TIMESTAMP(
      LAG(<TS_COL>) OVER (PARTITION BY <SRC_IP>, COALESCE(NULLIF(<SNI_OR_HOST>, ''), <DST_IP>) ORDER BY <TS_COL>)
    ) AS dt_sec
  FROM <DEFAULT_IPFIX_TABLE>
  WHERE <DST_PORT> = 443
    AND <BYTES_IN> BETWEEN 300 AND 50000
    -- Join/exclude approved corporate AI gateways & CDN/SaaS allowlists here
),
turns AS (
  SELECT *,
    CASE WHEN prev_out IS NOT NULL AND (b_out - prev_out) >= 1500 AND dt_sec >= 3 THEN 1 ELSE 0 END AS is_growing_turn,
    CASE WHEN prev_out IS NOT NULL AND b_out <= prev_out * 0.6 THEN 1 ELSE 0 END AS is_compaction_drop
  FROM ordered
)
SELECT
  src_ip,
  dst_target,
  MAX(dst_ip) AS sample_dst_ip,
  MAX(ja4) AS sample_ja4,
  COUNT(*) AS flow_count,
  SUM(is_growing_turn) AS growing_turns,
  SUM(is_compaction_drop) AS compaction_drops,
  MIN(b_out) AS min_bytes_out,
  MAX(b_out) AS peak_bytes_out,
  ROUND(MAX(b_out) / GREATEST(MIN(b_out), 1), 2) AS growth_ratio
FROM turns
GROUP BY src_ip, dst_target, window(ts, '15 minutes', '5 minutes')
HAVING (growing_turns >= 4 AND peak_bytes_out >= 12000 AND growth_ratio >= 2.5)
    OR (growing_turns >= 5 AND compaction_drops >= 1 AND peak_bytes_out >= 10000)
ORDER BY growing_turns DESC, peak_bytes_out DESC;
```

### Hunt 2 — Port-Independent ARTEX Console/Proxy (`silkAppLabel`) & Raw-IP TLS (`ja4` = `t13i`/`t12i`)
```sql
SELECT
  <TS_COL> AS ts,
  <SRC_IP> AS src_ip,
  <DST_IP> AS dst_ip,
  <DST_PORT> AS dst_port,
  <APP_LABEL> AS app_label,
  <SNI_OR_HOST> AS sni,
  <JA4> AS ja4,
  split(<JA4>, '_')[0] AS ja4_a,
  split(<JA4>, '_')[1] AS ja4_b,
  <BYTES_OUT> AS bytes_out,
  <BYTES_IN> AS bytes_in
FROM <DEFAULT_IPFIX_TABLE>
WHERE (
    <APP_LABEL> IN (80, 443)
    AND <DST_PORT> IN (8787, 8788, 8790, 8890, 18899)
    AND NOT (<DST_IP> RLIKE '^(10\\.|127\\.|169\\.254\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.)')
  )
   OR (substring(<JA4>, 4, 1) = 'i' AND <DST_PORT> = 443 AND <BYTES_OUT> >= 12000)
ORDER BY ts DESC;
```

### Hunt 3 — NAT-Safe `JA4` / `JA4H` Client Stack Whiplash (Spoofed UA or Error/Edge Corroboration)
*Prevents false positives on shared corporate NAT gateways and single-browser SPAs by normalizing `JA4` to `(JA4_b, JA4_c)` stack suffixes (`split(...)[1] || '_' || split(...)[2]`), grouping on `COALESCE(NULLIF(<SNI_OR_HOST>, ''), <DST_IP>)`, and requiring `>=2` distinct UAs + `>=3` non-asset `4xx` errors whenever triggering on `JA4H`.*
```sql
SELECT
  <SRC_IP> AS src_ip,
  COALESCE(NULLIF(TRIM(<SNI_OR_HOST>), ''), <DST_IP>) AS dst_target,
  COUNT(*) AS reqs,
  COUNT(DISTINCT CASE
    WHEN size(split(trim(<JA4>), '_')) = 3
      THEN split(trim(<JA4>), '_')[1] || '_' || split(trim(<JA4>), '_')[2]
    ELSE NULL
  END) AS distinct_ja4_stacks,
  COUNT(DISTINCT NULLIF(TRIM(<JA4H>), '')) AS distinct_ja4h,
  COUNT(DISTINCT NULLIF(TRIM(<UA>), '')) AS distinct_uas,
  SUM(CASE
    WHEN <STATUS> >= 400
     AND COALESCE(LOWER(<HTTP_PATH>), '') NOT RLIKE '(/favicon\\.ico|/robots\\.txt|\\.(png|jpe?g|gif|svg|ico|css|js|woff2?|ttf|eot))$'
    THEN 1 ELSE 0
  END) AS non_asset_4xx
FROM <HTTP_SSL_JOINED_TABLE>
WHERE <SRC_IP> NOT IN (SELECT ip FROM <AUTHORIZED_SCANNER_ALLOWLIST> WHERE ip IS NOT NULL)
GROUP BY <SRC_IP>, COALESCE(NULLIF(TRIM(<SNI_OR_HOST>), ''), <DST_IP>), window(<TS_COL>, '10 minutes')
HAVING (distinct_ja4_stacks >= 3 AND (distinct_uas <= 1 OR non_asset_4xx >= 3))
    OR (distinct_ja4h >= 3 AND distinct_uas >= 2 AND non_asset_4xx >= 3)
ORDER BY distinct_ja4_stacks DESC, non_asset_4xx DESC;
```

### Hunt 4 — `JA4X_c` + `JA4S` + Team Cymru ASN Infrastructure Clustering (Eliminating `a`/`b` Collisions)
*Suppresses the top ~25 public-CA `JA4X` hashes (`Let's Encrypt`, `DigiCert`, `Google Trust Services`, `Sectigo`, etc.) and clusters self-signed/bespoke tool certs (`ja4x_a == ja4x_b`) by extension-order fingerprint (`ja4x_c`) + server TLS stack (`ja4s`).*
```sql
WITH top_public_cas AS (
  SELECT <JA4X> AS ja4x
  FROM <SSL_FLOWS_TABLE>
  WHERE <TS_COL> >= current_timestamp() - INTERVAL 14 DAYS
    AND <JA4X> IS NOT NULL
  GROUP BY <JA4X>
  ORDER BY COUNT(DISTINCT <DST_IP>) DESC
  LIMIT 25
),
filtered_ssl AS (
  SELECT
    <DST_IP> AS dst_ip,
    <DST_PORT> AS dst_port,
    <SNI_OR_HOST> AS sni,
    <JA4X> AS ja4x,
    split(<JA4X>, '_')[0] AS ja4x_a,
    split(<JA4X>, '_')[1] AS ja4x_b,
    split(<JA4X>, '_')[2] AS ja4x_c,
    <JA4S> AS ja4s
  FROM <SSL_FLOWS_TABLE>
  WHERE <TS_COL> >= current_timestamp() - INTERVAL 24 HOURS
    AND <JA4X> IS NOT NULL
    AND <JA4X> NOT IN (SELECT ja4x FROM top_public_cas)
)
SELECT
  s.ja4x_c,
  s.ja4s,
  (s.ja4x_a = s.ja4x_b) AS is_self_signed_structure,
  c.asn,
  c.as_org,
  COUNT(DISTINCT s.dst_ip) AS distinct_dst_ips,
  COLLECT_SET(s.dst_port) AS ports,
  SLICE(COLLECT_SET(s.sni), 1, 10) AS sample_snis
FROM filtered_ssl s
LEFT JOIN <TEAM_CYMRU_DELTA_CACHE> c ON s.dst_ip = c.ip
WHERE (s.ja4x_a = s.ja4x_b) OR s.dst_port IN (8787, 8788, 8790, 8890, 8080, 8090, 8443)
-- Tip (Hunt.io 38.244.50[.]120 + 19 ARTEX consoles): also pivot SSL certs with Issuer Organization = 'ARTEX' (10-year self-signed, CN=<IP>)!
GROUP BY s.ja4x_c, s.ja4s, (s.ja4x_a = s.ja4x_b), c.asn, c.as_org
ORDER BY distinct_dst_ips DESC;
```

### Hunt 5 — Team Cymru API Delta Cache Pattern (Minimize API Quota Burn)
1. Extract distinct external candidate IPs (`candidate_ips`) from Hunts 1–4.
2. `LEFT ANTI JOIN` against `<TEAM_CYMRU_DELTA_CACHE>` where `enriched_at >= current_timestamp() - INTERVAL 72 HOURS`.
3. Query Team Cymru API **only** for the uncached delta IPs, `MERGE INTO <TEAM_CYMRU_DELTA_CACHE>` (`ip`, `asn`, `as_org`, `country`, `tags`, `enriched_at`).
4. Apply an RBA risk multiplier (`+20 pts`) when candidate flows hit commercial VPS / bulletproof hosting / proxy-exit ASNs or co-occur with ports `8787`/`8788`/`8790`/`8080`.

---

## 4. Production FP & Anti-Echo-Chamber Guardrails (Mandatory During Adaptation)
1. **Never allowlist scanners by `User-Agent`** (`QualysGuard/1.0`, `Nessus`, etc.) — allowlist strictly by **CMDB/network scanner IP/CIDR**.
2. **Never rely on hostname prefixes alone (`WKSTN-*`, `LAPTOP-*`)** for LLM API tiering when you have an EDR/CMDB device-role table (`device_type == 'server'` / DMZ VLAN / non-interactive service account).
3. **Exclude read-only POST endpoints** (`/search`, `/query`, `/filter`, `/graphql`) and **static browser asset `404`s** (`/favicon.ico`, `/robots.txt`, `.png`, `.css.map`) from Write→Readback verification rules.
4. **Separate `java` / `node` from true web daemons** (`w3wp.exe`, `nginx`, `httpd`, `php-fpm`, `restjavad`): require recon/download/encoded args on `java`/`node` child shells.
5. **Run Positive-Control Schema Checks + 7-Day Shadow Mode** (see `docs/soc_siem_validation_playbook.md`) before enabling any rule for paging.
6. **Keep Risk-Based Alerting (RBA) tiers:**
   - **Tier A (`>=70`, Alert):** Known ARTEX/BLOODALCHEMY/console artifacts, `w3wp/nginx -> shell`, SSRF + upload webshell, Entra SP fail→success→Key Vault/SAS, AD Kerberoast/DCSync/`vshell`/`AdaptixC2`/`WISP`, multi-account spray (`>=8` distinct users), sawtooth LLM relay (`>=4` turns, `>=12KB`, `>=2.5x`).
   - **Tier B (`45–69`, Corroborate/Hunt):** Single behavioral signals (`ja4_client_stack_whiplash`, `llm_cli_context_idioms`, `multi_worker_redundant_recon`, `think_act_bimodal_cadence`).
   - **Tier C (`<45`, Context/Enrichment Only):** Standalone volumetric bursts, workstation LLM egress, standalone `:8080`, perishable campaign IPs (`38.244.50[.]120`, `144.172.64[.]60`, `144.172.64[.]99`, `144.172.64[.]128`, `89.46.234[.]50`, `sqlserver-sqlite[.]com`).

---

## 5. Per-Entity 30-Day Rolling SIEM Baselines (Replacing Global Static Thresholds)

Static global thresholds (such as `distinct_services >= 5` or fixed HTTP `4xx` counts) either create alert fatigue on busy legitimate automation (Terraform/CSPM/CI roles, noisy legacy vhosts) or miss compromised low-privilege principals whose normal baseline is `1` service.

Drop-in **30-day rolling entity baseline packs** (comparing each entity's prior 29-day daily profile against the last 24h without lookup tables or subsearch truncation) are available across all three primary enterprise SIEMs:

| SIEM Platform | Query Pack | Coverage (`B1`–`B4`) |
| :--- | :--- | :--- |
| **Elastic ES\|QL (ECS 8.x/9.x)** *(live-verified on ES 9.5.3)* | [`rules/queries/rolling_baselines_elastic_esql.esql`](../rules/queries/rolling_baselines_elastic_esql.esql) | **B1:** AWS CloudTrail per-principal service fanout & access-denied spikes (`>=3x` 29d daily avg & `> max+2`); **B2:** Per-principal first-seen external source IP drift (zero static IP allowlists); **B3:** Okta/Entra/Workspace per-user new-IP CLI/failure bursts; **B4:** Per-vhost HTTP `4xx` & URI-entropy spikes. |
| **Microsoft Sentinel / Defender XDR (KQL)** | [`rules/queries/rolling_baselines_microsoft_kql.kql`](../rules/queries/rolling_baselines_microsoft_kql.kql) | Native `let baseline ... join kind=leftouter / leftanti` equivalents across `AWSCloudTrail`, `SigninLogs`, and `W3CIISLog` / `AppServiceHTTPLogs`. |
| **Splunk SPL** | [`rules/queries/rolling_baselines_splunk_spl.spl`](../rules/queries/rolling_baselines_splunk_spl.spl) | Single-pass `earliest=-30d@d` `bucket _time span=1d` + `stats` pipelines (avoids Splunk's 50,000-row subsearch `join` cap). |

### 5.1 Internet-Census Scanner Normalization via Elastic `ip_range` `ENRICH` (`scripts/compile_elastic_scanner_enrich.py`)

To stop analysts from burning triage time on recurring internet-census crawlers (`Censys`, `Shodan`, `Shadowserver`, `Driftnet`, `BinaryEdge`, `Infrawatch`, `VisionHeight`, `Stretchoid`, commercial ASM ranges) **without** ever trusting spoofable `User-Agent` strings:

```bash
python3 scripts/compile_elastic_scanner_enrich.py \
  --out-dir quarantine/scanner_enrich \
  --extra-cidrs authorized_internal_scanners.csv
```

This compiles `28` curated `MISP/misp-warninglists` CIDR feeds (plus your org's authorized internal vulnerability scanners) into an Elasticsearch `ip_range` index (`artex-scanner-cidrs`), a `range` enrich policy (`artex-scanner-cidr-policy`), and drop-in generic ECS ES\|QL `| ENRICH` triage queries (`verified_scanner:<Org>`, `spoofed_scanner_ua`, and `unattributed_external`, using `MV_CONCAT(TO_STRING(scanner_org), "/")` so overlapping CIDRs format cleanly). Use `scanner_org` to normalize Tier-2 recon and `JA4` whiplash queues — **never** suppress Tier-1 exploitation alerts (IMDS SSRF, webshells, honey-routes, `4xx -> 2xx` write pivots) on scanner enrichment alone.

### 5.2 Enterprise Passive-Flow, Reverse-Proxy & Passive-DNS Field-Tuning Guardrails

Live validation across high-volume enterprise IPFIX/YAF, HTTP DPI, TLS/JA4, and Passive DNS telemetry surfaced six universal false-positive traps that are now hardened directly into [`rules/queries/elastic_passive_flow_zero_ioc.esql`](../rules/queries/elastic_passive_flow_zero_ioc.esql), [`rules/queries/elastic_durable_aof_esql.esql`](../rules/queries/elastic_durable_aof_esql.esql), and [`rules/network/artex_agentic_cadence.zeek`](../rules/network/artex_agentic_cadence.zeek):

1. **YAF/NetFlow Active-Timeout Mid-Stream TCP Reversals (`P1`):** Long-lived HTTPS flows split across active timeouts can emit server-to-client `443 -> <ephemeral>` records with no `SYN` flag, making Microsoft/AWS cloud VIPs look "inbound." Fix: require client-initiated ephemeral `source.port >= 1024` (and pure TCP `SYN` when `initialtcpflags` is available), cap `out_internal_hosts <= 50` to drop fleet-wide SaaS VIPs, require causal `first_out >= first_in`, and exclude 24/7 internal infrastructure/monitoring ports (`88, 104, 135, 389, 445, 464, 636, 3268, 3269, 8089, 9997, 10050, 10051`).
2. **Reverse-Proxy / WAF Backend TLS Re-Encryption (`Q2` / `Accept-Language` Impersonation):** F5/NetScaler/NGINX reverse proxies re-encrypt real desktop browser traffic with server-side non-browser `JA4` stacks. Fix: require **`>= 50%` missing `Accept-Language`** (`>= 3` flows) plus `>= 5%` non-`407` HTTP `4xx` ratio — real proxied browsers send `Accept-Language` (`0–12%` missing), whereas spoofed-UA exploit tools omit it (`75–100%` missing). Always project `X-Forwarded-For` (`http.request.headers.x-forwarded-for`) to unmask true external actors and expose `127.0.0.1` XFF-bypass probes.
3. **Explicit-Proxy Cloud SDK IMDS Checks (`Q1`):** Internal hosts running `aws-sdk-go`, `aws-cli`, or licensing agents without `169.254.169.254` in `NO_PROXY` send direct `Host: 169.254.169.254` / `metadata.google.internal.` requests through corporate HTTP proxies (returning `407`/`502`/`504`). Fix: scope HTTP IMDS SSRF alerting to **SSRF-in-URL-parameter** (`url.domain` / `Host` is **not** `169.254.169.254` or `metadata.google.internal.`), preserving decimal-IP bypasses (`2852039166`) and `/security-credentials/` hits at zero FP.
4. **Burp Suite / AppSec OAST Alert Fatigue (`P5` — "P1 for OAST"):** Static `oast.*` / `interact.sh` rules flood on authorized AppSec workstations polling Collaborator/Interactsh. Fix: require a `>=12`-char interaction subdomain **and** correlate with an inbound external TCP flow to the exact same pre-NAT internal host within the prior 15 minutes (workstations polling OAST have zero prior inbound external flows; SSRF/RCE victims do).
5. **Zero-IOC Cloud IMDS DNS Rebinding Allowlist (`P6` / Zeek `dns_A_reply`):** Alerting on *any* FQDN resolving to `169.254.169.254` / `169.254.170.2` / `100.100.100.200` catches custom attacker rebinding domains beyond `nip.io`/`sslip.io` — remember to exclude official cloud metadata & private-access FQDNs across **all** major clouds (`metadata.google.internal`, `instance-data.ec2.internal`, `metadata.azure.internal`, `api.metadata.cloud.ibm.com`, `ns-gcp-private.googledomains.com`, `metadata.tencentyun.com`), and normalize passive-DNS direction (`sport == 53` responses flip `destination.ip` as the true DNS client).
6. **Sawtooth TLS Single-Upload Outliers & Cloud-Gov TLDs (`P4`):** On short 5-turn windows, 4 small requests + 1 large browser photo/file upload (`500x–4,000x` jump) artificially spikes correlation/growth ratios. Fix: cap `growth_ratio <= 50.0`, `fwd_bytes <= 512 KB`, exclude standard desktop Chromium/Safari `h2` `JA4` prefixes (`t13d151[3-7]h2_*`, `t13d171[2-5]h2_*`), and include `.microsoft.us`, `.microsoft` gTLD, `sharepoint.(com|us)`, `svc.ms`, `aadrm.com`, `visualstudio.com`, `dynamics.com`, and GovCloud domains (`usgovcloudapi.net`, `oraclegovcloud.com`) in routine telemetry exclusions.

---

## 6. FBI IC3 "Countershift" Pre-Authorized Machine-Speed Containment Matrix

Because autonomous offensive frameworks routinely compress initial access -> Domain Admin / Global Admin into **under 2–5 hours** (FBI/IC3 `I-120526-PSA`, `AIR-DS-2026-001`), waiting for manual L1/L2 ticket escalation loses the race. Pair **only** your highest-precision Zero-IOC detections (after completing 7-day shadow-mode dry runs) with pre-authorized, reversible containment actions:

| High-Precision Zero-IOC Trigger | Empirical FP Profile | Pre-Authorized Automated Action (Reversible) | Mandatory Guardrail (Prevent Self-DoS) |
| :--- | :--- | :--- | :--- |
| **WAF / HTTP `Q1` (`ssrf_hits >= 1`) or `Q2` Honey-Route Tripwire** | Near-zero (`0` FPs on `180k` Mizan AppGW+IIS & `615k` benign benchmark) | Edge WAF temporary IP block / tarpit (`15–60 min` TTL) + invalidate active session cookies | Never auto-block corporate egress NATs, CDN/WAF healthcheck CIDRs, or allowlisted scanners without Tier-1 exploit confirmation |
| **Passive Flow `P1` (Bi-Directional Perimeter Flip) or `P2` (Raw-IP TLS Alert -> SNI Retry)** | **`0` FPs** on `150,438` real Mizan `egress01` flows (excl. own public VIPs) | Egress firewall temporary block on `ext_ip` + trigger automated EDR live-response triage bundle on `int_host` | Always exclude your own organization's public VIP/egress IPs and DNS/NTP/SMTP/BGP ports before automating `P1` |
| **Endpoint `Q4` (`w3wp`/`nginx`/`postgres` -> RCE Shell) or EQL `T1-D` (LSASS `comsvcs.dll` / `/memfd:` / SUID)** | **`0` FPs** across `204k` Mizan Sysmon+Auditd+MDE docs | EDR host network containment (preserving SOC management channel) + revoke workload IMDS/K8s ServiceAccount tokens | Maintain explicit exclusions for approved deployment/CM agents (e.g., Tanium Comply Java check) before auto-isolating production DB/web tiers |
| **Windows ADCS/PKINIT `Q6` (`ADCS_ESC1_SAN_MISMATCH` + `4768` Serial Match)** | **`0` FPs** across `897k` Sentinel & `6.43M` Elastic Security docs | Revoke issued certificate serial on Enterprise CA (CRL/OCSP) + force Kerberos TGT/password reset on both `Requester` and impersonated `SAN` account | Exempt only explicitly documented PKI Enrollment Agent service accounts (`Certificate Request Agent` EKU) |
| **Identity `B3` (30d New-IP CLI/Headless Spray `tier == "alert"`) or Entra Permanent Global Admin Outside PIM** | **`0` FPs** on `11.7k` Mizan Entra sign-ins & pre-attack audit logs | Revoke Entra refresh tokens (`revokeSignInSessions`) + require phishing-resistant MFA re-authentication + block offending `source.ip` via Named Location | Exempt break-glass emergency admin accounts from automated lockout (page on-call SOC immediately instead) |
| **Cloud IAM `Q5` / `B2` (Stolen EC2 Role Replayed From External IP + `AssumeRole`/Secrets)** | **`0` FPs** across `8,000+` real `flaws.cloud` CloudTrail events | Attach inline `DenyAll` timestamp-scoped session revocation policy (`aws:TokenIssueTime`) to the compromised IAM role + snapshot EC2 instance | Verify corporate NAT Gateway / VPC egress IP ranges are present in the 29-day `B2` baseline before enabling auto-revocation |

> **Deployment Sequencing:** Run every rule in **log-only / shadow mode** for 7 days first, confirm `0` unplanned hits against your own NATs, CI runners, and PKI enrollment agents, and enforce time-bounded (`15–60 min`) reversible blocks with automatic SOC notification before promoting to permanent containment.
