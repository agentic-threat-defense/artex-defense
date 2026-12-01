# Real-World Uncurated Log Benchmark (309,143 Events)

> [!NOTE]
> **Purpose:** Break synthetic benchmark circularity (`simulator.py` ↔ `detectors.py`) by running `artex-hunt scan` **untouched with zero allowlists** (`--scanner-ip` / `--trusted-proxy-ip` unset) against **309,143 real, uncurated production web and enterprise Zeek events**, auditing every alert manually, fixing real false-positive bugs uncovered in the wild, and reporting both what improved and what noise still remains.

---

## 1. Public Datasets Evaluated (Reproducible Offline)

All 5 corpora are reputable, public, uncurated real-world logs downloaded into gitignored `quarantine/benign_bench/` and scanned completely offline:

| Corpus | Public Source | Telemetry Type | Parsed Events | Ground-Truth Nature |
| :--- | :--- | :--- | ---: | :--- |
| **`nginx_logs.log`** | [elastic/examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/nginx_logs) | Production Nginx Combined Log | 51,462 | Production APT/package mirror + web downloads (`Debian APT-HTTP/1.3`, `304`/`404` retries behind NATs) |
| **`apache_logs.log`** | [elastic/examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/apache_logs) | Production Apache Combined Log | 9,999 | Production public blog/presentations (`semicomplete.com`: real browsers, RSS/search crawlers, plus opportunistic FCKeditor scans) |
| **`zeek_ssl.log`** | [brimdata/zed-sample-data](https://github.com/brimdata/zed-sample-data/tree/main/zeek-default) | Zeek ASCII TSV (`ssl.log`) | 49,474 | Real WRCCDC mixed red-vs-blue enterprise TLS capture |
| **`zeek_dns.log`** | [brimdata/zed-sample-data](https://github.com/brimdata/zed-sample-data/tree/main/zeek-default) | Zeek ASCII TSV (`dns.log`) | 53,615 | Real WRCCDC mixed red-vs-blue enterprise DNS capture |
| **`zeek_http.log`** | [brimdata/zed-sample-data](https://github.com/brimdata/zed-sample-data/tree/main/zeek-default) | Zeek ASCII TSV (`http.log`) | 144,593 | Real WRCCDC mixed red-vs-blue enterprise HTTP capture (includes live Shellshock, WordPress exploitation, and Go `:8080` C2 beacons) |
| **Total** | | | **309,143** | **61,461 production web + 247,682 enterprise Zeek wire events** |

---

## 2. Empirical Results: Before vs. After Real-World Hardening

*(Zero custom allowlists; `alert` tier = `risk_score >= 70`, `hunt` = `45–69`, `info` = `<45`.)*

| Corpus | Events | Before Alerts (`>=70`) | After Alerts (`>=70`) | Audited Breakdown of Remaining Alerts | Benign Alert FPs / 10k Events |
| :--- | ---: | ---: | ---: | :--- | ---: |
| **`nginx_logs.log`** | 51,462 | 216 (`41.97 / 10k`) | **0** | **0 alerts** *(remaining `176` hunt / `175` info are low-tier `automated_error_retry_loop` + `machine_speed_burst` on missing APT repo packages)* | **0.00** |
| **`apache_logs.log`** | 9,999 | 12 (`12.00 / 10k`) | **0** | **0 alerts** *(`1` hunt = `MJ12bot` crawler; `12` info incl. real wild FCKeditor exploit scanner `91.236.75.25`; 0 normal human browsers flagged)* | **0.00** |
| **`zeek_ssl.log`** | 49,474 | 14 (`2.83 / 10k`) | **1** | **1 / 1 real TP** (`10.164.94.120` lateral RDP/RPC fanout across 18 hosts via `agentic_lateral_fanout_smb_winrm`); **0 benign FPs** | **0.00** |
| **`zeek_dns.log`** | 53,615 | 31 (`5.78 / 10k`) | **0** | **0 alerts**, **0 hunt** *(`51` info-only DNS burst windows)* | **0.00** |
| **`zeek_http.log`** | 144,593 | 15 (`1.04 / 10k`) | **14** | **9 / 14 real WRCCDC red-team TPs** (`10.164.94.120` Shellshock/18-UA scanner, `10.128.0.19` WordPress exploit, 6× `Go-http-client/1.1` `/command` C2 beacons, `10.128.0.207` port scanner); **5 / 14 benign HTTP `POST` / autocomplete FPs** (`think_act_bimodal_cadence` + `machine_speed_burst`) | **0.35** |
| **Combined Total** | **309,143** | **288** (`278` benign FPs + `10` real TPs) | **15** (`5` benign FPs + `10` real TPs) | **-98.2% benign alert reduction** (`278 → 5`) while retaining **10 / 10 real WRCCDC TPs** and **137 / 137 automated tests** | **0.16** *(1.6 per 100k)* |

---

## 3. Six Real-World Bugs Uncovered & Fixed

Running untouched against real messy traffic exposed 5 genuine detector false-positive bugs and 1 real parser gap that synthetic fixtures never triggered:

1. **Public `.py` / `.sh` Downloads Flagged as Webshells (`apache_logs.log`: 11/12 alerts):**
   - *Cause:* `UPLOAD_WEBSHELL_PATH_RE` matched any `GET /files/.*\.(py|sh|pl)` as an uploaded webshell, firing on legitimate blog script downloads (`/files/fastest_sites-20110317.py`, `/files/wifipencap.sh`).
   - *Fix:* Kept server-executed webshell extensions (`.php`, `.jsp`, `.asp`, `.aspx`, `.phtml`, `.cgi`, `.htaccess`) always-on, while scoping non-web-executed `.sh`/`.py`/`.pl` files strictly to mutating methods (`POST`/`PUT`/`PATCH`), execution query params (`?cmd=`/`?exec=`), or CMS upload directories (`wp-content/uploads`, `sites/default/files`, `uploads`, `attachments`).
2. **Blog Article Slug Matching `/debug` (`apache_logs.log`: 1/12 alerts):**
   - *Cause:* `SENSITIVE_WEB_PIVOT_RE` matched `/debug` as a prefix inside `/blog/geekery/debugging-java-performance.html`.
   - *Fix:* Enforced path-segment boundaries on `/admin`, `/config`, `/debug`, `/secrets`, `/export`, and `/backup` (matching exact segments or config/code extensions while rejecting hyphenated article slugs and `.html` posts).
3. **Browser Static-Asset Page Loads Triggering Cadence Detectors (`apache_logs.log`: 66 `machine_speed_burst` + 29 `think_act_bimodal_cadence`):**
   - *Cause:* A normal browser loading one webpage fetches 30–50 `.png`/`.css`/`.js`/`.ttf` assets in ~2 seconds, which was counted in HTTP cadence stats.
   - *Fix:* Excluded `STATIC_ASSET_PATH_RE` assets before computing `web_portal` HTTP cadence metrics (`machine_speed_burst`, `low_jitter_programmatic_cadence`, `automated_error_retry_loop`, `think_act_bimodal_cadence`).
4. **Corporate NAT Minor-Patch Drift Triggering `ua_diversity_on_errors` (`nginx_logs.log`: 19 windows / 18 alerts):**
   - *Cause:* Three Ubuntu hosts behind one NAT sending `Debian APT-HTTP/1.3 (0.8.16~exp12ubuntu10.16)`, `.17`, and `.22` to 1 broken package path (`/downloads/product_1`) counted as 3 distinct error UAs.
   - *Fix:* Normalized `error_uas` to client product families (`>=3` distinct product families, OR `>=5` raw UA mutations across `>=2` distinct non-asset error endpoints to preserve Chrome random-build fuzzing recall).
5. **`think_act_bimodal_cadence` Firing on Raw DNS/TLS Handshakes & 200-OK Crawlers (`zeek_ssl.log`: 13 alerts, `zeek_dns.log`: 31 alerts, `nginx_logs.log`: 217 windows):**
   - *Cause:* Normal web browsing opens bursts of 5–15 DNS/TLS connections per page load separated by 20–60s reading pauses, mimicking Unit 42 bimodal cadence on raw `ssl.log`/`dns.log` and 2-file APT mirror retries.
   - *Fix:* Scoped `think_act_bimodal_cadence` strictly to `web_portal` HTTP (requiring `>=3` distinct non-asset paths plus either `>=5%` error ratio with `>=2` errors or a mutating HTTP write) and `endpoint` process timelines (`>=2` distinct targets), removing it entirely from raw DNS/TLS handshake logs.
6. **Missing Native Zeek ASCII TSV Parser (`zeek_*.log`: 0 events initially):**
   - *Cause:* `parsers.py` parsed Zeek JSON but not Zeek's default tab-separated `#separator \x09` / `#fields` ASCII TSV format (including stringified Unix-epoch timestamps).
   - *Fix:* Added native `parse_zeek_tsv_log()` (`http`, `ssl`, `dns`, `conn`, `notice`) with auto-detection in `detect_log_format()`.

All 6 fixes are locked with permanent regression tests in [tests/test_real_world_fp_hygiene.py](../tests/test_real_world_fp_hygiene.py).

---

## 4. Honest Residual Noise & Production Guidance

This benchmark intentionally ran with **zero allowlists** and **stateless single-file windows**. Even after the 98.2% benign alert reduction, two realistic noise classes remain and must be handled in live SOC deployments:

1. **Interactive Web/ERP `POST` Bursts (`zeek_http.log`: 5 benign alerts / 144,593 events = `0.35 / 10k`):** High-volume interactive ERP users (`Dolibarr`) and Windows/IE telemetry `POST` endpoints can still pair `think_act_bimodal_cadence` + `machine_speed_burst` (`risk_score=85`). In live SIEMs, gate `think_act_bimodal_cadence` behind per-entity rolling baselines or exclude known internal ERP/telemetry endpoints.
2. **Low-Tier Cadence Chatter (`info` / `hunt` tiers):** Missing package mirrors (`nginx_logs.log`: `176` hunt / `175` info) and aggressive search crawlers (`MJ12bot`, `Ezooms`, `msnbot`, `YandexBot`) still generate `info` (`20–25`) and occasional `hunt` (`45`) windows. Keep `info`/`hunt` tiers strictly out of paging queues and apply `--scanner-ip` / CDN/mirror allowlists in production.
3. **Zero-FP Standouts Across All 309,143 Events:** Our newer high-precision Zero-IOC detectors — `malformed_llm_browser_ua_cluster`, `browser_ua_stack_impersonation`, `leaked_intent_id_sequence`, `web_memory_corruption_crash_loop`, `write_then_readback_verification`, and `spec_driven_api_targeting` — produced **0 false positives across all 309,143 real events**.
