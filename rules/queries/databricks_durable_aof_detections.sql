-- =============================================================================
-- ARTEX Defense — Top 5 Durable AOF Detections (Databricks SQL / Spark SQL)
-- =============================================================================
-- Focus: Browser-agnostic, Playwright-resilient behavioral detections validated
-- across 615,169 real-world uncurated logs (Web/Zeek/CloudTrail/Sysmon) and
-- Zero-IOC synthetic/Chromium regressions.
--
-- Table / Schema Note: Replace `security.web_http_logs`,
-- `security.aws_cloudtrail`, and `security.endpoint_process_events` with your
-- Unity Catalog / Lakehouse table names during Week 3 IRAD validation.
-- =============================================================================


-- -----------------------------------------------------------------------------
-- 1. Stateless Honey-Route / Canary Tripwire (Playwright-Proof, Near-Zero FP)
--    Replace placeholder decoy paths with your private org-specific unlinked
--    routes. Keep strictly passive (alert / WAF rate-limit / block; zero
--    hack-back or active prompt-injection payloads).
-- -----------------------------------------------------------------------------
SELECT
  src_ip,
  dest_host,
  COUNT(*) AS hit_count,
  MIN(event_ts) AS first_seen,
  MAX(event_ts) AS last_seen,
  COLLECT_SET(uri_path) AS canary_paths,
  COLLECT_SET(user_agent) AS user_agents,
  COLLECT_SET(ja4) AS ja4_hashes,
  'critical' AS severity,
  'aof_canary_tripwire' AS detection
FROM security.web_http_logs
WHERE event_ts >= CURRENT_TIMESTAMP() - INTERVAL 24 HOURS
  AND (
    LOWER(uri_path) RLIKE '^/(api/v1/internal/credential-export|admin/debug-token-dump|internal/sso-key-backup|notexist-xyz)(/|$)'
    OR LOWER(CONCAT_WS(' ', COALESCE(uri_path, ''), COALESCE(query_string, ''), COALESCE(user_agent, ''))) RLIKE
      '(zz_no_such_user_|zzq\\.nonexistent|precheck\\.not-a-user|zzbus_i[0-9]{1,8}|zz-i[0-9]{2,8}-|(?<![a-z0-9])i[0-9]{2,8}canary|artex\\.ops@|artex[-_]i[0-9]{2,8}\\b|artex_write_probe|artex_persist_ok|latest(/|%2f)meta-data|latest(/|%2f)api(/|%2f)token|(/|%2f)28520391(66|70))'
  )
GROUP BY src_ip, dest_host
ORDER BY hit_count DESC;


-- -----------------------------------------------------------------------------
-- 2. AWS CloudTrail Multi-Identity Single-IP Pivot & External EC2 Role Replay
--    Validated against 300,000 real flaws.cloud CloudTrail events (caught 128+
--    multi-identity pivots and external EC2 metadata role replays).
-- -----------------------------------------------------------------------------
WITH ct_norm AS (
  SELECT
    event_ts,
    DATE_TRUNC('MINUTE', event_ts) - MAKE_INTERVAL(0, 0, 0, 0, 0, MINUTE(event_ts) % 15, 0) AS window_15m,
    source_ip_address AS src_ip,
    COALESCE(user_identity_arn, session_issuer_arn, user_identity_principal_id) AS principal_arn,
    event_source,
    event_name,
    CASE
      WHEN LOWER(COALESCE(user_identity_arn, '')) RLIKE ':assumed-role/[^/]+/i-[0-9a-f]{8,17}$' THEN 1
      ELSE 0
    END AS is_ec2_role,
    CASE
      WHEN LOWER(event_name) IN (
        'getsecretvalue', 'getparameter', 'getparameters', 'getparametersbypath',
        'filterlogevents', 'sendcommand', 'describeinstanceattribute',
        'createaccesskey', 'attachrolepolicy', 'attachuserpolicy',
        'putrolepolicy', 'updateassumerolepolicy', 'createkeypair', 'runinstances'
      ) THEN 1
      ELSE 0
    END AS is_sensitive_api,
    CASE
      WHEN LOWER(event_name) = 'assumerole' THEN 1
      ELSE 0
    END AS is_ec2_assumerole,
    CASE
      WHEN LOWER(COALESCE(error_code, '')) RLIKE '(client\\.dryrunoperation|accessdenied|unauthorizedoperation|forbidden|permissiondenied|notauthorized)' THEN 1
      ELSE 0
    END AS is_authz_denied,
    CASE
      WHEN COALESCE(user_agent, '') RLIKE '(?i)(^|\\[|\\s)(Python-urllib/|python-requests/|curl/)\\d' THEN 1
      ELSE 0
    END AS is_raw_sigv4_ua,
    CASE
      WHEN COALESCE(user_identity_arn, '') RLIKE '(?i)assumed-role/[^/]+/(exploit|pentest|pen-test|redteam|red-team|artex|pwn)([-_a-z0-9]*)$' THEN 1
      ELSE 0
    END AS is_offensive_sess
  FROM security.aws_cloudtrail
  WHERE event_ts >= CURRENT_TIMESTAMP() - INTERVAL 24 HOURS
    AND source_ip_address IS NOT NULL
    AND NOT (source_ip_address RLIKE '(?i)^(10\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.|127\\.|AWS Internal|.*\\.amazonaws\\.com$)')
)
SELECT
  window_15m,
  src_ip,
  COUNT(DISTINCT principal_arn) AS distinct_identities,
  SLICE(COLLECT_SET(principal_arn), 1, 10) AS sample_identities,
  SUM(is_ec2_role * is_sensitive_api) AS ec2_role_sensitive_calls,
  SUM(is_ec2_role * is_ec2_assumerole) AS ec2_role_assumerole_calls,
  SUM(is_authz_denied) AS authz_denials,
  SUM(is_raw_sigv4_ua) AS raw_sigv4_calls,
  SUM(is_offensive_sess) AS offensive_sess_calls,
  COUNT(DISTINCT event_source) AS distinct_services,
  COUNT(*) AS total_calls,
  CASE
    WHEN COUNT(DISTINCT principal_arn) >= 3 AND SUM(is_ec2_role * is_sensitive_api) >= 1
      THEN 'cloud_multi_identity_and_ec2_role_replay'
    WHEN SUM(is_raw_sigv4_ua) >= 1 OR SUM(is_offensive_sess) >= 1
      THEN 'cloud_raw_sigv4_or_offensive_role_session'
    WHEN COUNT(DISTINCT principal_arn) >= 3
      THEN 'cloud_multi_identity_from_single_ip'
    ELSE 'cloud_ec2_role_external_replay'
  END AS detection
FROM ct_norm
GROUP BY window_15m, src_ip
HAVING COUNT(DISTINCT principal_arn) >= 3
    OR SUM(is_ec2_role * is_sensitive_api) >= 1
    OR (SUM(is_ec2_role * is_ec2_assumerole) >= 1 AND (SUM(is_authz_denied) >= 1 OR COUNT(DISTINCT event_source) >= 3))
    OR SUM(is_raw_sigv4_ua) >= 1
    OR SUM(is_offensive_sess) >= 1
ORDER BY distinct_identities DESC, ec2_role_sensitive_calls DESC, raw_sigv4_calls DESC;


-- -----------------------------------------------------------------------------
-- 3. AWS CloudTrail Stolen-Key Multi-Service & Sub-2s Burst (Console Hygiene)
--    Excludes authoritative interactive AWS Web Console sessions
--    (`session_creation_date IS NOT NULL` AND non-AKIA key AND console UA) so
--    spoofed `User-Agent: console.amazonaws.com` on a stolen static AKIA key
--    STILL alerts. Counts only true authz denials (never NoSuch* / NotFound).
-- -----------------------------------------------------------------------------
WITH ct_prog AS (
  SELECT
    event_ts,
    DATE_TRUNC('MINUTE', event_ts) - MAKE_INTERVAL(0, 0, 0, 0, 0, MINUTE(event_ts) % 2, 0) AS window_2m,
    source_ip_address AS src_ip,
    COALESCE(user_identity_arn, user_identity_principal_id) AS principal_arn,
    event_source,
    event_name,
    user_agent,
    CASE
      WHEN LOWER(COALESCE(error_code, '')) RLIKE '(client\\.dryrunoperation|accessdenied|unauthorizedoperation|forbidden|permissiondenied|notauthorized)' THEN 1
      ELSE 0
    END AS is_authz_denied,
    CASE
      WHEN LOWER(event_source) IN (
        'iam.amazonaws.com', 'sts.amazonaws.com', 'secretsmanager.amazonaws.com',
        'ssm.amazonaws.com', 'kms.amazonaws.com', 'ec2.amazonaws.com',
        's3.amazonaws.com', 'lambda.amazonaws.com', 'cloudtrail.amazonaws.com'
      ) THEN 1
      ELSE 0
    END AS is_high_val_svc
  FROM security.aws_cloudtrail
  WHERE event_ts >= CURRENT_TIMESTAMP() - INTERVAL 24 HOURS
    AND NOT (
      LOWER(event_name) = 'consolelogin'
      OR (
        LOWER(COALESCE(user_agent, '')) RLIKE '(console\\.[a-z0-9.-]*amazonaws\\.com|signin\\.amazonaws\\.com|s3console|aws-internal/|coral/(jakarta|netty)|awsconsole|aws console)'
        AND session_creation_date IS NOT NULL
        AND NOT COALESCE(user_identity_access_key_id, '') LIKE 'AKIA%'
      )
    )
    AND NOT LOWER(COALESCE(source_ip_address, '')) RLIKE '^(aws internal|.*\\.amazonaws\\.com)$'
    -- Replace/extend with your verified per-environment IaC / CSPM role ARNs
    AND NOT LOWER(COALESCE(user_identity_arn, '')) RLIKE '(terraform|atlantis|spacelift|github-actions|gitlab-ci|cloudformation|aws-config|awsconfig-describe|cloudcustodian|securitymonkey|cloudsploit|datadog|wiz|orca|prisma|cspm)'
)
SELECT
  window_2m,
  src_ip,
  principal_arn,
  COUNT(*) AS api_calls,
  COUNT(DISTINCT event_source) AS distinct_services,
  SUM(is_high_val_svc) AS high_val_calls,
  COUNT(DISTINCT CASE WHEN is_authz_denied = 1 THEN event_name END) AS distinct_denied_apis,
  GREATEST(1, UNIX_TIMESTAMP(MAX(event_ts)) - UNIX_TIMESTAMP(MIN(event_ts))) AS span_sec,
  COLLECT_SET(event_source) AS services,
  'cloud_stolen_key_burst_or_denied_sweep' AS detection
FROM ct_prog
GROUP BY window_2m, src_ip, principal_arn
HAVING (COUNT(DISTINCT event_source) >= 5 AND SUM(is_high_val_svc) >= 1)
    OR (COUNT(*) >= 10 AND (UNIX_TIMESTAMP(MAX(event_ts)) - UNIX_TIMESTAMP(MIN(event_ts))) <= 2)
    OR COUNT(DISTINCT CASE WHEN is_authz_denied = 1 THEN event_name END) >= 5
ORDER BY distinct_services DESC, distinct_denied_apis DESC, api_calls DESC;


-- -----------------------------------------------------------------------------
-- 4. Endpoint Volatile SUID Binaries & Web-Parent Shell Spawn (Linux & Windows)
--    Catches DIVD-2026-00014 volatile SUID staging (`/tmp`, `/var/tmp`,
--    `/dev/shm`) and web/app worker shell execution independently of browser TLS.
-- -----------------------------------------------------------------------------
SELECT
  host_name,
  user_name,
  CASE
    WHEN LOWER(command_line) RLIKE '(chmod\\s+[^;|&]*(u\\+s|\\+s|\\b[467][0-7]{3}\\b)[^;|&]*(/tmp/|/var/tmp/|/dev/shm/)|(/tmp/|/var/tmp/|/dev/shm/)[^\\s]+rootsh)'
      THEN 'endpoint_volatile_suid_staging'
    ELSE 'endpoint_web_parent_shell_spawn'
  END AS detection,
  COUNT(*) AS hit_count,
  MIN(event_ts) AS first_seen,
  MAX(event_ts) AS last_seen,
  SLICE(COLLECT_SET(parent_process_name), 1, 5) AS parents,
  SLICE(COLLECT_SET(process_name), 1, 5) AS processes,
  SLICE(COLLECT_SET(command_line), 1, 5) AS sample_commands
FROM security.endpoint_process_events
WHERE event_ts >= CURRENT_TIMESTAMP() - INTERVAL 24 HOURS
  AND (
    LOWER(COALESCE(command_line, '')) RLIKE '(chmod\\s+[^;|&]*(u\\+s|\\+s|\\b[467][0-7]{3}\\b)[^;|&]*(/tmp/|/var/tmp/|/dev/shm/)|(/tmp/|/var/tmp/|/dev/shm/)[^\\s]+rootsh)'
    OR (
      LOWER(COALESCE(parent_process_name, '')) RLIKE '(^|[/\\\\])(nginx(\\.exe)?|apache[0-9.]*(\\.exe)?|httpd(\\.exe)?|tomcat[0-9.]*(\\.exe)?|w3wp\\.exe|restjavad|sqlservr\\.exe|postgres|mysqld|mariadbd|php-fpm[0-9.]*(\\.exe)?|php-cgi[0-9.]*(\\.exe)?|puma|unicorn(_rails)?|passenger|ruby(\\.exe)?|node(\\.exe)?|bun(\\.exe)?|deno(\\.exe)?|php(\\.exe)?|java(\\.exe)?)$'
      AND LOWER(COALESCE(process_name, '')) RLIKE '(^|[/\\\\])(sh|bash|dash|ash|zsh|python3?|perl|ruby|curl|wget|nc|ncat|cmd\\.exe|powershell\\.exe|pwsh(\\.exe)?)$'
      AND NOT LOWER(COALESCE(command_line, '')) RLIKE '(--version|--help|logrotate|certbot|healthcheck)'
    )
  )
GROUP BY host_name, user_name, detection
ORDER BY hit_count DESC;


-- -----------------------------------------------------------------------------
-- 5. Web Error-Class Calibration + Supporting JA4 / UA Impersonation Enrichment
--    Catches forced error-class probing (400/404/405/415/422/500) even over
--    literal Playwright/Chromium, enriched with supporting JA4/UA stack mismatch
--    signals (JA4/UA alone stays supporting `hunt`, never standalone alert).
--    Normalizes JA4 to `(JA4_b, JA4_c)` stack keys (chars 12+) and UAs to
--    bounded client families so NAT/browser-version churn does not inflate counts.
-- -----------------------------------------------------------------------------
WITH web_non_asset AS (
  SELECT
    DATE_TRUNC('MINUTE', event_ts) - MAKE_INTERVAL(0, 0, 0, 0, 0, MINUTE(event_ts) % 5, 0) AS window_5m,
    src_ip,
    uri_path,
    TRY_CAST(status_code AS INT) AS status_int,
    COALESCE(user_agent, '') AS ua,
    CASE
      WHEN COALESCE(TRIM(user_agent), '') = '' THEN NULL
      WHEN user_agent ILIKE '%curl/%'          THEN 'curl'
      WHEN user_agent ILIKE '%python%'         THEN 'python'
      WHEN user_agent ILIKE '%httpx%'          THEN 'httpx'
      WHEN user_agent ILIKE '%Go-http%'        THEN 'go'
      WHEN user_agent ILIKE '%Nuclei%'         THEN 'nuclei'
      WHEN user_agent ILIKE '%Firefox/%'       THEN 'firefox'
      WHEN user_agent ILIKE '%Chrome/%' OR user_agent ILIKE '%Edg/%' OR user_agent ILIKE '%Safari/%' THEN 'browser'
      ELSE 'other'
    END AS ua_family,
    TRIM(COALESCE(ja4, '')) AS ja4_clean,
    CASE
      WHEN LENGTH(TRIM(COALESCE(ja4, ''))) = 36
       AND SUBSTR(TRIM(COALESCE(ja4, '')), 11, 1) = '_'
       AND SUBSTR(TRIM(COALESCE(ja4, '')), 24, 1) = '_'
      THEN SUBSTR(TRIM(COALESCE(ja4, '')), 12)
      ELSE NULL
    END AS ja4_stack,
    CASE
      WHEN COALESCE(user_agent, '') RLIKE '(?i)(Chrome/|Firefox/|Safari/|Edg/)'
       AND NOT COALESCE(user_agent, '') RLIKE '(?i)(HeadlessChrome|Electron/|Playwright|Selenium|Cypress|;\\s*wv\\)|Googlebot|bingbot)'
       AND TRIM(COALESCE(ja4, '')) RLIKE '^(t1[0-2][di]|t[0-9]{2}[di][0-9]{4}00_|t13[di](2[6-9]|[3-9][0-9])[0-9]{2}|t13[di][0-9]{2}0[0-8])'
      THEN 1 ELSE 0
    END AS ua_stack_lie
  FROM security.web_http_logs
  WHERE event_ts >= CURRENT_TIMESTAMP() - INTERVAL 24 HOURS
    AND NOT LOWER(COALESCE(uri_path, '')) RLIKE '(/favicon\\.ico|/robots\\.txt|\\.(png|jpe?g|gif|svg|ico|css|css\\.map|js|woff2?|ttf|eot))$'
)
SELECT
  window_5m,
  src_ip,
  COUNT(*) AS total_reqs,
  SUM(CASE WHEN status_int >= 400 THEN 1 ELSE 0 END) AS err_reqs,
  COUNT(DISTINCT CASE WHEN status_int >= 400 THEN status_int END) AS distinct_err_codes,
  COUNT(DISTINCT CASE WHEN status_int >= 400 THEN uri_path END) AS distinct_err_paths,
  COUNT(DISTINCT CASE WHEN status_int >= 400 AND ua_family IS NOT NULL AND ua_family <> 'other' THEN ua_family END) AS distinct_err_ua_families,
  COUNT(DISTINCT ja4_stack) AS distinct_ja4_stacks,
  SUM(ua_stack_lie) AS stack_impersonation_hits,
  CASE
    WHEN COUNT(DISTINCT CASE WHEN status_int >= 400 THEN status_int END) >= 3
      OR (SUM(ua_stack_lie) >= 1 AND SUM(CASE WHEN status_int >= 400 THEN 1 ELSE 0 END) >= 3)
      OR (COUNT(DISTINCT CASE WHEN status_int >= 400 AND ua_family IS NOT NULL AND ua_family <> 'other' THEN ua_family END) >= 3
          AND COUNT(DISTINCT CASE WHEN status_int >= 400 THEN uri_path END) >= 2)
    THEN 'alert'
    ELSE 'hunt'
  END AS tier
FROM web_non_asset
GROUP BY window_5m, src_ip
HAVING (COUNT(DISTINCT CASE WHEN status_int >= 400 THEN status_int END) >= 3
        AND SUM(CASE WHEN status_int >= 400 THEN 1 ELSE 0 END) >= 3
        AND COUNT(DISTINCT CASE WHEN status_int >= 400 THEN uri_path END) >= 2)
    OR (SUM(CASE WHEN status_int IN (405, 415, 422, 500) THEN 1 ELSE 0 END) >= 1
        AND COUNT(DISTINCT CASE WHEN status_int >= 400 THEN status_int END) >= 2
        AND SUM(CASE WHEN status_int >= 400 THEN 1 ELSE 0 END) >= 3
        AND COUNT(DISTINCT CASE WHEN status_int >= 400 THEN uri_path END) >= 2)
    OR (SUM(ua_stack_lie) >= 1
        AND SUM(CASE WHEN status_int >= 400 THEN 1 ELSE 0 END) >= 3
        AND COUNT(DISTINCT CASE WHEN status_int >= 400 THEN uri_path END) >= 2)
ORDER BY distinct_err_codes DESC, stack_impersonation_hits DESC, err_reqs DESC;


-- ----------------------------------------------------------------------------
-- 6. [DURABLE / ANTI-STARVATION] Multi-AOF Dec 2026 Edge/HTTP Canaries, CLPZ,
--    NemesIIS (CVE-2026-142748), & Browser-UA Missing Accept-Language Pivots
--    Uses `QUALIFY ROW_NUMBER() OVER (PARTITION BY src_ip ...) <= 3` so one
--    loud scanner can never evict quieter surgical AOFs from LIMIT 100.
-- ----------------------------------------------------------------------------
WITH edge_norm AS (
  SELECT
    DATE_TRUNC('MINUTE', event_ts)
      - MAKE_INTERVAL(0, 0, 0, 0, 0, MINUTE(event_ts) % 15, 0) AS win_15m,
    src_ip,
    dst_ip,
    COALESCE(http_host, '')                                     AS vhost,
    COALESCE(http_uri, '')                                      AS uri,
    COALESCE(user_agent, '')                                    AS ua,
    COALESCE(accept_language, '')                               AS accept_lang,
    CAST(status_code AS INT)                                    AS status_int,
    (
      LOWER(COALESCE(user_agent, '')) RLIKE '(norma/[0-9]|artex-(canary|probe|enrich|worker|audit|pentest|auth-pentest|verify|spawn|agent|judge|i[0-9]+-canary)|clpz-(prof|esc2|idor|diag|limpeza|estado)|clpz-[a-z0-9_-]+-web/|nemesiis-(poc|go))'
      OR LOWER(COALESCE(http_uri, '')) RLIKE '(zzz[-_]nonexistent|notexist-xyz|zz_no_such_user_|artex_write_probe|/clpz-probe|clpzhost=|__clpz_(missing|negative)_|%e2%80%a8.{0,260}shared(%20|\\+)sub(%20|\\+)new|netfx4-aspnet_webadmin)'
    )                                                           AS is_aof_or_nemesiis_ioc,
    (
      COALESCE(user_agent, '') RLIKE '(?i)(Chrome/|Firefox/|Edg/)'
      AND NOT COALESCE(user_agent, '') RLIKE '(?i)(HeadlessChrome|Electron/|Playwright|Selenium|Cypress|;\\s*wv\\)|Googlebot|bingbot)'
      AND TRIM(COALESCE(accept_language, '')) = ''
    )                                                           AS is_nolang_browser_spoof
  FROM <WEB_HTTP_TABLE>
  WHERE event_ts >= CURRENT_TIMESTAMP() - INTERVAL 24 HOURS
    AND NOT LOWER(COALESCE(http_uri, '')) RLIKE '^(/|/favicon\\.ico|/robots\\.txt|.*\\.(png|jpe?g|gif|svg|ico|css|js|woff2?|map))(\\?|$)'
)
SELECT
  win_15m,
  src_ip,
  dst_ip,
  COUNT(*)                                                      AS reqs,
  SUM(CASE WHEN is_aof_or_nemesiis_ioc THEN 1 ELSE 0 END)       AS ioc_hits,
  SUM(CASE WHEN is_nolang_browser_spoof THEN 1 ELSE 0 END)      AS nolang_spoof_hits,
  SUM(CASE WHEN status_int BETWEEN 400 AND 499 THEN 1 ELSE 0 END) AS http_4xx,
  SUM(CASE WHEN status_int BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS http_2xx,
  COUNT(DISTINCT SPLIT(uri, '\\?')[0])                          AS distinct_paths,
  SLICE(COLLECT_SET(vhost), 1, 5)                               AS vhosts,
  SLICE(COLLECT_SET(ua), 1, 3)                                  AS sample_uas,
  SLICE(COLLECT_SET(uri), 1, 8)                                 AS sample_uris
FROM edge_norm
WHERE is_aof_or_nemesiis_ioc OR is_nolang_browser_spoof
GROUP BY 1, 2, 3
HAVING ioc_hits >= 1
    OR (nolang_spoof_hits >= 3 AND http_4xx >= 3 AND distinct_paths >= 3)
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY src_ip
  ORDER BY SUM(CASE WHEN is_aof_or_nemesiis_ioc THEN 1 ELSE 0 END) DESC,
           SUM(CASE WHEN status_int BETWEEN 200 AND 299 THEN 1 ELSE 0 END) DESC,
           SUM(CASE WHEN status_int BETWEEN 400 AND 499 THEN 1 ELSE 0 END) DESC,
           win_15m DESC
) <= 3
ORDER BY ioc_hits DESC, http_2xx DESC, http_4xx DESC
LIMIT 100;

-- ----------------------------------------------------------------------------
-- 7. [STATIC IOC / RETROHUNT] Known AOF C2 & Malicious LLM Relay Domain Egress
--    (Updated Dec 2026: adds ddduuuppp, sqlserver-sqlite, and bloonspace)
-- ----------------------------------------------------------------------------
SELECT
  src_ip,
  dst_ip,
  dst_port,
  LOWER(TRIM(COALESCE(tls_sni, dns_qname, '')))                 AS indicator_domain,
  COUNT(*)                                                      AS events,
  MIN(event_ts)                                                 AS first_seen,
  MAX(event_ts)                                                 AS last_seen
FROM <NETFLOW_TLS_OR_DNS_TABLE>
WHERE event_ts >= CURRENT_TIMESTAMP() - INTERVAL 24 HOURS
  AND LOWER(REGEXP_REPLACE(TRIM(COALESCE(tls_sni, dns_qname, '')), '\\.$', ''))
      RLIKE '(^|\\.)(xcai\\.(com|pro)|lanmao666\\.(com|xyz)|artex\\.lol|nginxmysql\\.com|vietnam852\\.com|zhzy999\\.net|sqlserver-sqlite\\.com|ddduuuppp\\.com|bloonspace\\.com|artex\\.noog2infra\\.site|artex\\.ok7777\\.eu\\.cc|artex\\.tokena2b\\.top|internet-money\\.xyz)$'
GROUP BY 1, 2, 3, 4
ORDER BY events DESC
LIMIT 100;
