# Real-World Uncurated Log Benchmark (615,169 Events)

> [!NOTE]
> **Purpose:** Break synthetic benchmark circularity (`simulator.py` ↔ `detectors.py`) by running `artex-hunt scan` **untouched with zero allowlists** (`--scanner-ip` / `--trusted-proxy-ip` unset) against **615,169 real, uncurated production web, enterprise Zeek, AWS CloudTrail, and Windows Sysmon events**, auditing every alert manually, fixing real false-positive bugs uncovered in the wild, and reporting both what improved and what noise still remains.

---

## 1. Public Datasets Evaluated (Reproducible Offline)

All 9 corpora are reputable, public, uncurated real-world logs downloaded into gitignored `quarantine/benign_bench/` and scanned completely offline:

| Phase | Corpus | Public Source | Telemetry Type | Parsed Events | Ground-Truth Nature |
| :--- | :--- | :--- | :--- | ---: | :--- |
| **Phase 1** | **`nginx_logs.log`** | [elastic/examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/nginx_logs) | Production Nginx Combined Log | 51,462 | Production APT/package mirror + web downloads (`Debian APT-HTTP/1.3`, `304`/`404` retries behind NATs) |
| **Phase 1** | **`apache_logs.log`** | [elastic/examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/apache_logs) | Production Apache Combined Log | 9,999 | Production public blog/presentations (`semicomplete.com`: real browsers, RSS/search crawlers, plus opportunistic FCKeditor scans) |
| **Phase 1** | **`zeek_ssl.log`** | [brimdata/zed-sample-data](https://github.com/brimdata/zed-sample-data/tree/main/zeek-default) | Zeek ASCII TSV (`ssl.log`) | 49,474 | Real WRCCDC mixed red-vs-blue enterprise TLS capture |
| **Phase 1** | **`zeek_dns.log`** | [brimdata/zed-sample-data](https://github.com/brimdata/zed-sample-data/tree/main/zeek-default) | Zeek ASCII TSV (`dns.log`) | 53,615 | Real WRCCDC mixed red-vs-blue enterprise DNS capture |
| **Phase 1** | **`zeek_http.log`** | [brimdata/zed-sample-data](https://github.com/brimdata/zed-sample-data/tree/main/zeek-default) | Zeek ASCII TSV (`http.log`) | 144,593 | Real WRCCDC mixed red-vs-blue enterprise HTTP capture (Shellshock, WordPress exploitation, Go `:8080` C2 beacons) |
| **Phase 2** | **`flaws_cloudtrail00.json`** | [summitroute / flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/) | Native AWS CloudTrail JSON | 100,000 | Real AWS account setup (`root`/`piper` Web Console, SecurityMonkey/CloudSploit/AWS Config CSPM) + public `flaws.cloud` multi-identity credential attacks |
| **Phase 2** | **`flaws_cloudtrail05.json`** | [summitroute / flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/) | Native AWS CloudTrail JSON | 100,000 | Real AWS background traffic + stolen `Level6`/`backup` `CreateKeyPair`/`RunInstances` abuse |
| **Phase 2** | **`flaws_cloudtrail10.json`** | [summitroute / flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/) | Native AWS CloudTrail JSON | 100,000 | Real AWS background traffic + stolen `Level6`/`backup` `CreateKeyPair`/`RunInstances` abuse |
| **Phase 2** | **`empire_mimikatz_logonpasswords`** | [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Windows Sysmon / Winlogbeat JSONL | 6,026 | Real Windows domain endpoint background telemetry (Sysmon + Security logs around an in-memory LSASS test) |
| **Total** | **9 Real Corpora** | | **Web, Zeek, CloudTrail, Windows Sysmon** | **615,169** | **Zero custom allowlists applied** |

---

## 2. Empirical Results: Before vs. After Real-World Hardening

*(Zero custom allowlists; `alert` tier = `risk_score >= 70`, `hunt` = `45–69`, `info` = `<45`.)*

| Corpus | Events | Before Alerts (`>=70`) | After Alerts (`>=70`) | Audited Breakdown of Remaining Alerts | Benign Alert FPs / 10k |
| :--- | ---: | ---: | ---: | :--- | ---: |
| **`nginx_logs.log`** | 51,462 | 216 | **0** | **0 alerts** *(`176` hunt / `175` info = low-tier missing APT repo package retries)* | **0.00** |
| **`apache_logs.log`** | 9,999 | 12 | **0** | **0 alerts** *(`1` hunt = `MJ12bot`; `12` info incl. real FCKeditor exploit scanner; `0` human browsers)* | **0.00** |
| **`zeek_ssl.log`** | 49,474 | 14 | **1** | **1 / 1 real TP** (`10.164.94.120` 18-host RDP/RPC lateral fanout); **0 benign FPs** | **0.00** |
| **`zeek_dns.log`** | 53,615 | 31 | **0** | **0 alerts**, **0 hunt** *(`51` info-only DNS burst windows)* | **0.00** |
| **`zeek_http.log`** | 144,593 | 15 | **14** | **9 / 14 real WRCCDC TPs** (`10.164.94.120` Shellshock/18-UA scanner, `10.128.0.19` WP exploit, 6× Go `:8080` `/command` C2, `10.128.0.207` port scan); **5 benign `POST`/autocomplete FPs** | **0.35** |
| **`flaws_cloudtrail00.json`** | 100,000 | 344 | **250** | **231 / 250 real `flaws.cloud` attacker windows** (`128` multi-identity pivots + `75` `user/backup` + `20` `user/Level6` + `8` EC2 metadata role replays); **19 benign/admin** (`9` SecurityMonkey CSPM, `4` CloudSploit CSPM, `2` AWS Config, `2` `root` IAM setup, `1` `piper` `CreateAccessKey`, `1` owner setup testing all levels; **-94 AWS Console FPs eliminated**) | **1.90** *(0.40 ex-CSPM)* |
| **`flaws_cloudtrail05.json`** | 100,000 | 8 | **8** | **8 / 8 real attackers** (`Level6` & `backup` `CreateKeyPair` + `RunInstances`); **0 benign FPs** | **0.00** |
| **`flaws_cloudtrail10.json`** | 100,000 | 6 | **6** | **6 / 6 real attackers** (`Level6` & `backup` `CreateKeyPair` + `RunInstances`); **0 benign FPs** | **0.00** |
| **`empire_mimikatz_logonpasswords`** | 6,026 | 0 | **0** | **0 benign FPs** across 6,026 real Windows Sysmon/Security events *(note: in-memory LSASS `ProcessAccess` EID 10 is out of scope for CLI command-line rules and requires EDR/Sysmon EID 10 rules)* | **0.00** |
| **Combined Total (Phase 1 + 2)** | **615,169** | **646** (`391` benign + `255` TP) | **279** (`24` benign + `255` TP) | **-93.9% benign alert reduction** (`391 → 24`, or **`9` ex-CSPM = -97.7%**) while retaining **255 / 255 real TPs** (138 / 138 automated tests at Phase 2 completion) | **0.39** *(0.15 ex-CSPM)* |

---

## 3. Nine Real-World Issues Uncovered & Fixed

### Phase 1 — Web & Zeek (6 Fixes)
1. **Public `.py` / `.sh` Downloads Flagged as Webshells (`apache_logs.log`: 11/12 alerts):** Scoped plain `GET /files/*.py`/`.sh`/`.pl` downloads away from server-executed webshells (`.php`, `.jsp`, `.aspx`, `.phtml`, `.cgi`, `.htaccess`, or mutating `POST`/`PUT`/CMS upload/exec-query invocations).
2. **Blog Article Slug Matching `/debug` (`apache_logs.log`: 1/12 alerts):** Added path-segment boundaries to `SENSITIVE_WEB_PIVOT_RE` so `/blog/geekery/debugging-java-performance.html` no longer matches `/debug`.
3. **Browser Static-Asset Page Loads Triggering Cadence Detectors (`apache_logs.log`: 66 `machine_speed_burst` + 29 `think_act_bimodal_cadence`):** Excluded `STATIC_ASSET_PATH_RE` assets before computing `web_portal` HTTP cadence metrics.
4. **Corporate NAT Minor-Patch Drift Triggering `ua_diversity_on_errors` (`nginx_logs.log`: 19 windows / 18 alerts):** Normalized `error_uas` to client product families (`>=3` distinct product families OR `>=5` raw UA mutations across `>=2` distinct non-asset error endpoints).
5. **`think_act_bimodal_cadence` Firing on Raw DNS/TLS Handshakes & 200-OK Crawlers (`zeek_ssl.log`: 13 alerts, `zeek_dns.log`: 31 alerts, `nginx_logs.log`: 217 windows):** Scoped `think_act_bimodal_cadence` strictly to `web_portal` HTTP (`>=3` non-asset targets + `>=5%` error ratio or mutating non-readonly write) and `endpoint` timelines (`>=2` targets), removing it from raw DNS/TLS handshake logs.
6. **Missing Native Zeek ASCII TSV Parser (`zeek_*.log`: 0 events initially):** Added native `parse_zeek_tsv_log()` (`#separator \x09`, `#fields`, `http`/`ssl`/`dns`/`conn`/`notice`, Unix-epoch float timestamps) with auto-detection in `detect_log_format()`.

### Phase 2 — AWS CloudTrail (3 Fixes)
7. **Every CloudTrail `errorCode` Mapped to `403 AccessDenied` (`flaws_cloudtrail00.json`: 108 alerts):** `_normalize_cloudtrail_record()` previously mapped benign `NoSuchEntityException`, `ReplicationConfigurationNotFoundError`, `NoSuchBucketPolicy`, and `Client.InvalidParameterValue` to `status_code=403`, inflating `cloud_access_denied_apis`. Fixed to map authn → `401`, authz (`AccessDenied`/`UnauthorizedOperation`) → `403`, `*NotFound*`/`NoSuch*` → `404`, conflicts → `409`, and validation/other errors → `400`.
8. **AWS Web Console Dashboard Hydration Triggering Programmatic API-Key Rules (`flaws_cloudtrail00.json`: 48 `subsecond_cloud_api_burst` + 25 `cloud_stolen_key_multi_service_enum` alerts):** Opening EC2/IAM/S3 Web Console tabs fires 10–15 parallel `Describe*`/`List*` calls in 1.00s across 5 services. Fixed using **authoritative `sessionContext` + non-`AKIA` key verification** alongside `CLOUD_CONSOLE_UI_UA_RE` (so an attacker spoofing `User-Agent: console.amazonaws.com` on a stolen static `AKIA` key **still alerts**!).
9. **AWS Console Multi-Backend UAs Triggering `ua_diversity_on_errors` (`flaws_cloudtrail00.json`: 2 alerts):** Collapsed authoritative AWS Console backend UAs (`console.amazonaws.com`, `console.ec2.amazonaws.com`, `[S3Console/0.4]`, `aws-internal/3`) into a single normalized family `aws_console`.

All 9 fixes are locked with permanent regression tests (including the spoofed-`AKIA` anti-evasion test) in [tests/test_real_world_fp_hygiene.py](../tests/test_real_world_fp_hygiene.py).

---

## 4. Honest Residual Noise & Production Guidance

This benchmark intentionally ran with **zero allowlists** and **stateless single-file windows**. Three realistic residual noise classes remain and should be tuned in live SOC deployments:

1. **Un-Allowlisted Cloud CSPM / AWS Config Scanners (`flaws_cloudtrail00.json`: 15 of 19 benign CloudTrail alerts):** `SecurityMonkey` (9), `CloudSploit` (4), and `AWSConfig-Describe` (2) legitimately perform high-velocity multi-service AWS inventory sweeps. **Do not hardcode third-party CSPM role names as global bypasses**; allowlist your own verified CSPM/AWS Config role ARNs per environment.
2. **Interactive Web/ERP `POST` Bursts (`zeek_http.log`: 5 benign alerts / 144,593 events = `0.35 / 10k`):** High-volume interactive ERP users (`Dolibarr`) and IE telemetry `POST` endpoints can pair `think_act_bimodal_cadence` + `machine_speed_burst`. Gate `think_act_bimodal_cadence` behind per-entity rolling baselines in live SIEMs.
3. **Low-Tier Cadence Chatter (`info` / `hunt` tiers):** Missing package mirrors (`nginx_logs.log`) and aggressive web crawlers (`MJ12bot`, `Ezooms`, `msnbot`, `YandexBot`) still generate `info` (`20–25`) and occasional `hunt` (`45`) windows. Keep `info`/`hunt` tiers out of paging queues and apply `--scanner-ip` / CDN/mirror allowlists in production.
4. **Zero-FP Standouts Across All 615,169 Events:** `malformed_llm_browser_ua_cluster`, `browser_ua_stack_impersonation`, `leaked_intent_id_sequence`, `web_memory_corruption_crash_loop`, `write_then_readback_verification`, and `spec_driven_api_targeting` produced **0 false positives across all 615,169 real events**.
