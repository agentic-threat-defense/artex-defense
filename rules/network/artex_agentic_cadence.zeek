# ============================================================================
# ARTEX / Autonomous Agentic Offensive Framework — Starter Zeek 6/7 Script
# Detects:
#   - High-confidence ARTEX/BLOODALCHEMY C2 & LLM relay SNI/DNS (NEVER allowlisted)
#   - Commercial LLM API egress (TLS SNI & DNS for ECH coverage) from non-approved server/DMZ hosts
#   - Webhook/OAST exfiltration & IMDS wildcard-DNS evasion (TLS SNI & DNS)
#   - ARTEX/BLOODALCHEMY control-plane & canary HTTP URIs (bounded suppression key)
#   - ARTEX/Norma/self-proclaimed-authorized User-Agents (HTTP/1.x + HTTP/2, bounded suppression key)
#   - Go net/http MITM recorder re-serialization of non-Go clients (python-requests / Chrome / Playwright / Firefox)
#   - HTTP 4xx rapid error bursts across distinct non-asset URIs
#   - External TCP connections to default ARTEX console ports (8787/8788/8790/8890/18899; Zscaler 8890 tunable)
# ============================================================================

@load base/frameworks/notice
@load base/frameworks/sumstats
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/utils/site

module ArtexDefense;

export {
    redef enum Notice::Type += {
        Malicious_LLM_Relay_C2,
        Agentic_Default_Port,
        Anomalous_LLM_API_Egress,
        Webhook_Exfil_Traffic,
        Agentic_Harness_UserAgent,
        Agentic_HTTP_Error_Burst,
        Agentic_ControlPlane_Or_Canary_URI,
        Go_MITM_Header_Reserialization,
        AI_MCP_Config_Or_Endpoint_Probe,
        IMDS_DNS_Rebinding,
    };

    # Optional CyberStrikeAI ports (5001/tcp, 5002/tcp, 5003/tcp, 8082/tcp) can be appended via redef after baselining dev/proxy apps
    const agentic_ports: set[port] = { 8787/tcp, 8788/tcp, 8790/tcp, 8890/tcp, 18899/tcp } &redef;

    # High-confidence ARTEX / BLOODALCHEMY relay & C2 domains — NEVER suppressed by approved_llm_sources
    const malicious_llm_relay_suffixes: pattern =
        /(^|\.)(xcai\.com|xcai\.pro|lanmao666\.com|lanmao666\.xyz|artex\.lol|nginxmysql\.com|vietnam852\.com|zhzy999\.net|sqlserver-sqlite\.com|ddduuuppp\.com|bloonspace\.com|artex\.noog2infra\.site|artex\.ok7777\.eu\.cc|artex\.tokena2b\.top|internet-money\.xyz)\.?$/i &redef;

    # Commercial LLM APIs (scoped via approved_llm_sources so Server/DMZ tiers alert while workstations are quiet)
    const commercial_llm_api_suffixes: pattern =
        /(^|\.)(api\.anthropic\.com|api\.openai\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|api\.moonshot\.cn|api\.moonshot\.ai|api\.siliconflow\.cn|openrouter\.ai|generativelanguage\.googleapis\.com|api\.groq\.com|api\.together\.xyz|api\.fireworks\.ai|dashscope\.aliyuncs\.com|ark\.cn-beijing\.volces\.com)\.?$/i &redef;

    const webhook_exfil_suffixes: pattern =
        /(^|\.)(webhook\.site|oast\.(live|fun|me|pro|site|online)|interact\.sh|dnslog\.cn)\.?$/i &redef;

    # IMDS-only wildcard IP-reflecting DNS (zero dev k3s/Rancher FPs while catching 169-254-* / a9fea9fe SSRF evasion)
    const imds_wildcard_dns_pattern: pattern =
        /(^|[.\-])(169[.\-]254[.\-](169[.\-]254|170[.\-]2)|a9fea9fe)\.(sslip\.io|nip\.io|xip\.io|traefik\.me)\.?$/i &redef;

    # High-confidence ARTEX / BLOODALCHEMY / RedAmon / Xalgorix / Pentest Swarm AI control-plane & canary URIs
    const controlplane_uri_pattern: pattern =
        /(\/Inform\/logger\/|\/api\/exploration\/|\/api\/sync\/scopesentry|\/function\/(tasks|findings|traffic|llm-records|workspace)($|[\/?&#])|[?&]artex=|\/_i[0-9]{2,6}_probe|(^|[\/_\-])i[0-9]{2,6}-probe($|[\/?&#])|zz_no_such_user|zzq\.nonexistent|zzz[-_]nonexistent|precheck\.not-a-user|zzzrandom|zz-no-such-key|zz-notexist-|\/notexist-xyz($|[\/?&#])|\/clpz-probe|[?&]clpzhost=|__clpz_(missing|negative)_|netfx4-aspnet_webadmin|zzbus_i[0-9]{1,8}|zz-i[0-9]{2,8}-|artex\.ops@|artex_control_marker|ARTEX_WRITE_PROBE|ARTEX_PERSIST_OK|rEdAm0n1337XsS|redamon-poc\.invalid|xalgorix-(nonexistent|missing|xxe)-|evil\.pentestswarm\.invalid)/i &redef;

    # Tightened to avoid FP hits on benign strings ("normal", "smartex") or standalone QA HeadlessChrome
    const agentic_ua_pattern: pattern =
        /(norma\/[0-9]|norma-agent|artex-enrich\/|rex_enrich|artex-readonly\/|ARTEX-worker\/|artex-auth-pentest|artex-authorized-pentest|artex-canary-|(^|[^a-zA-Z0-9_])artex-(agent($|[^a-zA-Z0-9_])|judge-[a-zA-Z0-9_-]+)|artex-selfupdate|artex-update-check|ArtExVerify\/|ArtEx\/1\.0|Mozilla\/5\.0 \(ARTEX\)|security-testing; authorized|LLMLeak-RedTeam\/|authorized-security-research\/|authorized-exposure-audit\/|authori[sz]ed[-_ ;\/]+(scan|audit|pentest|exposure|security|recon|research)|vulnerability-disclosure-policy-review|recon-audit|Fuzz Faster U Fool|ArtexProbe|artex-probe|ScopeWeaver|CyberStrikeAI|HexStrike-|strix\/|clpz-(prof|esc2|idor|diag|limpeza|estado)|clpz-[a-z0-9_-]+-web\/|nemesiis-(poc|go)|RedAmon-AISurfaceRecon\/|Nuclei)/i &redef;

    const static_asset_uri_pattern: pattern =
        /(\/favicon\.ico|\.(png|jpe?g|gif|svg|ico|webp|avif|css|m?js|map|woff2?|ttf|eot|otf|webmanifest)(\?|$))/i &redef;

    # Verified official cloud IMDS FQDNs legitimately resolving to 169.254.169.254 / 100.100.100.200
    const legitimate_cloud_imds_fqdns: pattern =
        /^(metadata|metadata\.google\.internal|instance-data|instance-data\.ec2\.internal|metadata\.azure\.internal|api\.metadata\.cloud\.ibm\.com|.*\.metadata\.cloud\.ibm\.com|ns-gcp-private\.googledomains\.com|metadata\.tencentyun\.com)\.?$/i &redef;

    # Cloud IMDS target IPs watched for Zero-IOC DNS rebinding
    const cloud_imds_ips: set[addr] = { 169.254.169.254, 169.254.170.2, 100.100.100.200 } &redef;

    # AI coding-assistant config files & MCP/model discovery URIs (require >=2 distinct URIs in 60s to avoid single-doc repo FPs)
    const ai_mcp_probe_uri_pattern: pattern =
        /(^|\/)(\.claude($|\/)|\.claude\/settings(\.local)?\.json|claude_desktop_config\.json|\.cursor\/mcp\.json|\.cursorrules|\.windsurfrules|\.mcp\.json|mcp\.json|claude\.md|agents\.md|\.github\/copilot-instructions\.md|\.codex\/config\.toml|\.well-known\/(agent|mcp)\.json|\.well-known\/mcp($|\/|\?)|mcp($|\/|\?)|mcp-rest\/|sse($|\/|\?)|v1\/(models|assistants|chat\/completions|embeddings)|api\/(tags|ps)|gradio_api)/i &redef;

    # Populate with corporate user-workstation & approved AI gateway subnets so commercial LLM alerts focus on Server/DMZ
    const approved_llm_sources: set[subnet] = {} &redef;
    # Populate with Zscaler Cloud Enforcement Node (ZEN) subnets to suppress benign ZSATunnel TCP/8890 traffic
    const zscaler_zen_subnets: set[subnet] = {} &redef;
    # Separate allowlist for authorized web/vuln scanners exempt from HTTP 4xx burst notices
    const http_error_ignore_sources: set[subnet] = {} &redef;
    # Cloud host-fabric metadata endpoints (e.g., Azure WireServer 168.63.129.16) that return 404 bursts to VM agents
    # Do NOT add 169.254.169.254 here — IMDS path probing bursts are valuable attacker signals.
    const http_error_ignore_destinations: set[subnet] = { 168.63.129.16/32 } &redef;
    # Populate with internal Go reverse/forward proxies (Caddy, Traefik, Go httputil) that legitimately re-serialize headers
    const trusted_go_reverse_proxies: set[subnet] = {} &redef;
    # Ignore purely internal RFC1918/Site::local_nets traffic on ports 8787-8890/18899 (e.g., internal RStudio Server)
    const ignore_internal_default_ports: bool = T &redef;
    const error_burst_threshold: double = 20.0 &redef;
    const error_burst_unique_uris: count = 5 &redef;
    const error_burst_window: interval = 60sec &redef;
}

event zeek_init()
    {
    local r_cnt = SumStats::Reducer($stream="artex.http_4xx_errors", $apply=set(SumStats::SUM));
    local r_uri = SumStats::Reducer($stream="artex.http_4xx_uris", $apply=set(SumStats::UNIQUE));
    SumStats::create([$name="artex-http-error-burst",
                      $epoch=error_burst_window,
                      $reducers=set(r_cnt, r_uri),
                      $threshold_val(key: SumStats::Key, result: SumStats::Result) =
                          {
                          if ( "artex.http_4xx_errors" !in result )
                              return 0.0;
                          return result["artex.http_4xx_errors"]$sum;
                          },
                      $threshold=error_burst_threshold,
                      $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
                          {
                          local uniq: count = 0;
                          if ( "artex.http_4xx_uris" in result )
                              uniq = result["artex.http_4xx_uris"]$unique;
                          if ( uniq < error_burst_unique_uris )
                              return;
                          NOTICE([$note=Agentic_HTTP_Error_Burst,
                                  $src=key$host,
                                  $msg=fmt("Rapid HTTP 4xx error burst from %s (%.0f errors across %d distinct URIs in %s)", key$host, result["artex.http_4xx_errors"]$sum, uniq, error_burst_window),
                                  $identifier=fmt("%s|http_err_burst", key$host),
                                  $suppress_for=15mins]);
                          }]);

    local r_mcp_uri = SumStats::Reducer($stream="artex.ai_mcp_probe_uris", $apply=set(SumStats::UNIQUE));
    SumStats::create([$name="artex-ai-mcp-probe-burst",
                      $epoch=60sec,
                      $reducers=set(r_mcp_uri),
                      $threshold_val(key: SumStats::Key, result: SumStats::Result) =
                          {
                          if ( "artex.ai_mcp_probe_uris" !in result )
                              return 0.0;
                          return result["artex.ai_mcp_probe_uris"]$unique + 0.0;
                          },
                      $threshold=2.0,
                      $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
                          {
                          local uniq_mcp: count = result["artex.ai_mcp_probe_uris"]$unique;
                          NOTICE([$note=AI_MCP_Config_Or_Endpoint_Probe,
                                  $src=key$host,
                                  $msg=fmt("Multi-path AI assistant config / MCP endpoint probe from %s (%d distinct URIs in 60s)", key$host, uniq_mcp),
                                  $identifier=fmt("%s|ai_mcp_probe", key$host),
                                  $suppress_for=15mins]);
                          }]);
    }

event http_reply(c: connection, version: string, code: count, reason: string)
    {
    # Count client-side 4xx errors only (exclude 5xx upstream outages, cloud host fabric, and benign static assets)
    if ( code >= 400 && code < 500 && ! (c$id$orig_h in http_error_ignore_sources) && ! (c$id$resp_h in http_error_ignore_destinations) )
        {
        local uri = "";
        if ( c?$http && c$http?$uri )
            {
            uri = c$http$uri;
            if ( static_asset_uri_pattern in uri )
                return;
            }
        SumStats::observe("artex.http_4xx_errors", [$host=c$id$orig_h], [$num=1]);
        if ( |uri| > 0 )
            SumStats::observe("artex.http_4xx_uris", [$host=c$id$orig_h], [$str=uri]);
        }
    }

event connection_established(c: connection)
    {
    if ( c$id$resp_p in agentic_ports )
        {
        if ( ignore_internal_default_ports && Site::is_local_addr(c$id$resp_h) )
            return;
        if ( c$id$resp_p == 8890/tcp && c$id$resp_h in zscaler_zen_subnets )
            return;
        NOTICE([$note=Agentic_Default_Port,
                $conn=c,
                $msg=fmt("External connection to ARTEX/agentic default console port %s", c$id$resp_p),
                $identifier=fmt("%s|%s|%s", c$id$orig_h, c$id$resp_h, c$id$resp_p),
                $suppress_for=15mins]);
        }
    }

event ssl_extension_server_name(c: connection, is_orig: bool, names: string_vec)
    {
    if ( ! is_orig )
        return;
    for ( i in names )
        {
        local sni = names[i];
        if ( malicious_llm_relay_suffixes in sni )
            {
            NOTICE([$note=Malicious_LLM_Relay_C2,
                    $conn=c,
                    $msg=fmt("Host %s connected to confirmed ARTEX/BLOODALCHEMY relay/C2 SNI %s", c$id$orig_h, sni),
                    $identifier=fmt("%s|c2|%s", c$id$orig_h, sni),
                    $suppress_for=15mins]);
            }
        else if ( webhook_exfil_suffixes in sni || imds_wildcard_dns_pattern in sni )
            {
            NOTICE([$note=Webhook_Exfil_Traffic,
                    $conn=c,
                    $msg=fmt("Host %s connected to webhook/OAST or IMDS wildcard-DNS domain %s", c$id$orig_h, sni),
                    $identifier=fmt("%s|oast|%s", c$id$orig_h, sni),
                    $suppress_for=15mins]);
            }
        else if ( commercial_llm_api_suffixes in sni && ! (c$id$orig_h in approved_llm_sources) )
            {
            NOTICE([$note=Anomalous_LLM_API_Egress,
                    $conn=c,
                    $msg=fmt("Unapproved host %s connected to commercial LLM API SNI %s", c$id$orig_h, sni),
                    $identifier=fmt("%s|llm|%s", c$id$orig_h, sni),
                    $suppress_for=30mins]);
            }
        }
    }

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
    {
    if ( malicious_llm_relay_suffixes in query )
        {
        NOTICE([$note=Malicious_LLM_Relay_C2,
                $conn=c,
                $msg=fmt("Host %s resolved confirmed ARTEX/BLOODALCHEMY relay/C2 domain %s", c$id$orig_h, query),
                $identifier=fmt("%s|dns_c2|%s", c$id$orig_h, query),
                $suppress_for=15mins]);
        }
    else if ( webhook_exfil_suffixes in query || imds_wildcard_dns_pattern in query )
        {
        NOTICE([$note=Webhook_Exfil_Traffic,
                $conn=c,
                $msg=fmt("Host %s resolved webhook/OAST or IMDS wildcard-DNS domain %s", c$id$orig_h, query),
                $identifier=fmt("%s|dns_oast|%s", c$id$orig_h, query),
                $suppress_for=15mins]);
        }
    else if ( commercial_llm_api_suffixes in query && ! (c$id$orig_h in approved_llm_sources) )
        {
        # Catches commercial LLM API lookups even when TLS 1.3 ECH conceals the SNI
        NOTICE([$note=Anomalous_LLM_API_Egress,
                $conn=c,
                $msg=fmt("Unapproved host %s resolved commercial LLM API domain %s", c$id$orig_h, query),
                $identifier=fmt("%s|dns_llm|%s", c$id$orig_h, query),
                $suppress_for=30mins]);
        }
    }

event dns_A_reply(c: connection, msg: dns_msg, ans: dns_answer, a: addr)
    {
    # Zero-IOC Cloud IMDS DNS rebinding: ANY non-official cloud FQDN resolving to 169.254.169.254 / 169.254.170.2 / 100.100.100.200
    if ( a in cloud_imds_ips && |ans$query| > 0 && ! (legitimate_cloud_imds_fqdns in ans$query) )
        {
        NOTICE([$note=IMDS_DNS_Rebinding,
                $conn=c,
                $msg=fmt("Zero-IOC Cloud IMDS DNS rebinding: %s resolved to %s (client %s)", ans$query, a, c$id$orig_h),
                $identifier=fmt("%s|imds_rebind|%s", c$id$orig_h, a),
                $suppress_for=15mins]);
        }
    }

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
    {
    if ( controlplane_uri_pattern in original_URI || controlplane_uri_pattern in unescaped_URI )
        {
        # Bounded suppression key (never embed attacker-controlled URI into $identifier)
        NOTICE([$note=Agentic_ControlPlane_Or_Canary_URI,
                $conn=c,
                $msg=fmt("ARTEX/BLOODALCHEMY control-plane or canary HTTP URI from %s: %s", c$id$orig_h, original_URI),
                $identifier=fmt("%s|artex_uri", c$id$orig_h),
                $suppress_for=15mins]);
        }
    if ( ! (c$id$orig_h in http_error_ignore_sources) && (ai_mcp_probe_uri_pattern in original_URI || ai_mcp_probe_uri_pattern in unescaped_URI) )
        {
        local norm_mcp_uri = to_lower(split_string(unescaped_URI, /\?/)[0]);
        SumStats::observe("artex.ai_mcp_probe_uris", [$host=c$id$orig_h], [$str=norm_mcp_uri]);
        }
    }

event http_header(c: connection, is_orig: bool, name: string, value: string)
    {
    if ( ! is_orig )
        return;
    if ( to_upper(name) == "USER-AGENT" && agentic_ua_pattern in value )
        {
        # Bounded suppression key (never embed raw attacker-controlled UA value into $identifier)
        NOTICE([$note=Agentic_Harness_UserAgent,
                $conn=c,
                $msg=fmt("Suspicious agentic/harness User-Agent from %s: %s", c$id$orig_h, value),
                $identifier=fmt("%s|agentic_ua", c$id$orig_h),
                $suppress_for=15mins]);
        }
    }

# Detect Go net/http MITM recorder re-serialization (e.g., ARTEX go-mitm recorder) of non-Go HTTP clients.
# Go's net/http Request.write() emits:
#   1) Host, 2) User-Agent, 3) optional Connection: close and/or Content-Length/Transfer-Encoding,
#   4) all remaining headers strictly sorted lexicographically via Header.WriteSubset().
# Native python-requests always puts Accept-Encoding BEFORE Accept: */*; native Chrome/Playwright/Firefox
# never emit Host -> User-Agent -> strictly alphabetical headers (e.g., Accept < Accept-Encoding < Accept-Language < Sec-*).
event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list)
    {
    if ( ! is_orig )
        return;

    # Check ARTEX custom probe/replay-nonce headers & CyberStrikeAI implant/session token pair (never log raw token values)
    local has_artex_hdr = F;
    local artex_hdr_name = "";
    local has_implant_tok = F;
    local has_session_hex64 = F;
    for ( hidx in hlist )
        {
        local hname = to_upper(hlist[hidx]$name);
        local hval = hlist[hidx]$value;
        if ( hname == "X-ARTX-KEY" || hname == "X-ARTEX-REPLAY-NONCE" )
            {
            has_artex_hdr = T;
            artex_hdr_name = hname;
            }
        else if ( hname == "X-IMPLANT-TOKEN" && |hval| > 0 )
            has_implant_tok = T;
        else if ( hname == "X-SESSION-TOKEN" && /^[0-9a-fA-F]{64}$/ in hval )
            has_session_hex64 = T;
        }
    if ( has_artex_hdr )
        NOTICE([$note=Agentic_ControlPlane_Or_Canary_URI,
                $conn=c,
                $msg=fmt("ARTEX custom HTTP request header (%s) observed from %s", artex_hdr_name, c$id$orig_h),
                $identifier=fmt("%s|artex_hdr|%s", c$id$orig_h, artex_hdr_name),
                $suppress_for=15mins]);
    if ( has_implant_tok && has_session_hex64 )
        NOTICE([$note=Agentic_ControlPlane_Or_Canary_URI,
                $conn=c,
                $msg=fmt("CyberStrikeAI X-Implant-Token + 64-hex X-Session-Token header pair observed from %s", c$id$orig_h),
                $identifier=fmt("%s|cyberstrike_hdr_pair", c$id$orig_h),
                $suppress_for=15mins]);

    if ( c$id$orig_h in trusted_go_reverse_proxies )
        return;
    local n = |hlist|;
    if ( n < 4 )
        return;
    if ( 1 !in hlist || 2 !in hlist )
        return;
    # Go net/http puts Host first and User-Agent second
    if ( hlist[1]$name != "HOST" || hlist[2]$name != "USER-AGENT" )
        return;

    local ua = hlist[2]$value;
    local is_py_req = /^python-requests\//i in ua;
    local is_browser = /(Chrome\/|HeadlessChrome\/|Firefox\/|Edg\/)/i in ua;
    if ( ! is_py_req && ! is_browser )
        return;

    # Skip Go's fixed-position framing headers emitted before Header.WriteSubset():
    # Go net/http Request.write() writes Content-Length/Transfer-Encoding and Connection: close
    # (in either order across Go versions/transports) immediately after User-Agent.
    local idx: count = 3;
    while ( idx <= n && idx in hlist &&
            (hlist[idx]$name == "CONTENT-LENGTH" ||
             hlist[idx]$name == "TRANSFER-ENCODING" ||
             (hlist[idx]$name == "CONNECTION" && to_lower(hlist[idx]$value) == "close")) )
        ++idx;

    local prev_key = "";
    local rem_count: count = 0;
    local accept_pos: count = 0;
    local accept_enc_pos: count = 0;
    local accept_val = "";
    local accept_enc_val = "";
    local has_sec_fetch = F;

    while ( idx <= n )
        {
        if ( idx !in hlist )
            {
            ++idx;
            next;
            }
        local key = hlist[idx]$original_name;
        local uname = hlist[idx]$name;
        local val = hlist[idx]$value;
        if ( |prev_key| > 0 && key < prev_key )
            return;
        prev_key = key;
        ++rem_count;

        if ( uname == "ACCEPT" && accept_pos == 0 )
            {
            accept_pos = idx;
            accept_val = val;
            }
        else if ( uname == "ACCEPT-ENCODING" && accept_enc_pos == 0 )
            {
            accept_enc_pos = idx;
            accept_enc_val = val;
            }
        else if ( /^SEC-(FETCH|CH-UA)/ in uname )
            {
            has_sec_fetch = T;
            }
        ++idx;
        }

    # Case A: python-requests (default UA OR spoofed browser UA) flipped by Go WriteSubset
    # Require exact Accept: */* and anchored Accept-Encoding: gzip, deflate[, br|zstd] so Go crawlers
    # mimicking Chrome's full Accept: text/html,...,*/*;q=0.8 header do not match Case A.
    if ( (is_py_req || is_browser) && accept_pos > 0 && accept_enc_pos > accept_pos &&
         /^[[:space:]]*\*\/\*[[:space:]]*$/ in accept_val &&
         /^[[:space:]]*gzip,[[:space:]]*deflate([[:space:]]*,[[:space:]]*(br|zstd)){0,2}[[:space:]]*$/i in accept_enc_val )
        {
        NOTICE([$note=Go_MITM_Header_Reserialization,
                $conn=c,
                $msg=fmt("python-requests or spoofed-UA HTTP headers re-serialized in Go net/http alphabetical order from %s (possible ARTEX go-mitm recorder): %s", c$id$orig_h, ua),
                $identifier=fmt("%s|go_mitm_pyreq", c$id$orig_h),
                $suppress_for=15mins]);
        return;
        }

    # Case B: Browser / Playwright UA with Host #1, User-Agent #2, >=3 strictly Go-sorted remaining headers,
    # and Fetch Metadata / Client-Hints (Sec-Fetch-* or Sec-Ch-Ua*) to exclude commodity Go crawlers
    # that only spoof User-Agent + Accept-Language.
    if ( is_browser && rem_count >= 3 && accept_enc_pos > 0 && has_sec_fetch )
        {
        NOTICE([$note=Go_MITM_Header_Reserialization,
                $conn=c,
                $msg=fmt("Browser/Playwright HTTP headers re-serialized in Go net/http alphabetical order from %s (possible ARTEX go-mitm recorder): %s", c$id$orig_h, ua),
                $identifier=fmt("%s|go_mitm_browser", c$id$orig_h),
                $suppress_for=15mins]);
        }
    }
