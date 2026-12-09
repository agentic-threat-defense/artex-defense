"""Permanent rule-pack hygiene regression tests across YARA, Suricata, Zeek, SIEM templates, and Intel Hunting."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_ROOT = REPO_ROOT / "rules"


def test_yara_rules_enforce_filesize_bounds_and_avoid_fp_traps() -> None:
    yara_files = sorted((RULES_ROOT / "yara").glob("*.yar"))
    assert len(yara_files) == 3

    for yf in yara_files:
        text = yf.read_text(encoding="utf-8")
        assert "filesize <" in text, f"{yf.name} missing upper filesize bound"
        assert '$name_artex = "artex"' not in text, f"{yf.name} re-introduced bare 'artex' substring trap"
        assert '$name_luck = "LUCK"' not in text, f"{yf.name} re-introduced bare 'LUCK' substring trap"
        assert "or $name_bloodalchemy" not in text, f"{yf.name} matches vendor name BLOODALCHEMY unconditionally"
        assert "FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A" in text, f"{yf.name} missing stripped-Go buildinfo anchor"
        assert "0xBEBAFECA" in text, f"{yf.name} missing Universal/Fat Mach-O magic"
        assert "CyberStrikeAI" in text and "adaptixc2" in text and "wisp-c2" in text, f"{yf.name} missing CyberStrikeAI/C2 anchors"
        assert "ARTEX_WRITE_PROBE" in text and "E3 80 90 41 52 54 45 58" in text, f"{yf.name} missing Nov 2026 canary/audit anchors"
        assert "0x46445025" in text and "$doc_html" in text, f"{yf.name} missing PDF/HTML CTI report FP guard"
        assert (
            "mitmproxy-ca-cert.pem" in text
            and "traffic/_index/index.sqlite" in text
            and "$mitm_ca and $traffic_idx" in text
        ), f"{yf.name} missing fork-resilient mitmproxy CA + SQLite index pair"

    livehunt = (RULES_ROOT / "yara" / "gti_livehunt_artex_payloads_transcripts.yar").read_text(encoding="utf-8")
    assert "uint16(0) == 0x5A4D" in livehunt, "Livehunt BLOODALCHEMY branch must be PE-gated"
    assert "xcai.pro" in livehunt
    assert "any of ($ba_dll, $ba_cfg, $ba_uri)" not in livehunt, "Livehunt Branch 1 must not match standalone /Inform/logger/"
    assert "any of ($mod_artex, $mod_norma, $art_yaml, $art_json)" not in livehunt, "Standalone artex.yaml/artex_config.json FPs on CTI reports"

    retrohunt = (RULES_ROOT / "yara" / "gti_retrohunt_vaporpanda_bloodalchemy_artex.yar").read_text(encoding="utf-8")
    assert "pe.is_pe" in retrohunt
    assert "xcai.pro" in retrohunt
    assert "filesize > 1KB and filesize < 35MB and (" not in retrohunt, "Global filesize > 1KB drops <1KB configs"
    assert "($ba_uri and any of ($ba_reg, $ba_path1, $ba_dll_br))" not in retrohunt, "Path A must not pair /Inform/logger/ with Internet Settings alone"
    assert "any of ($mod_artex, $mod_norma, $art_path1, $art_cfg1, $art_cfg2)" not in retrohunt, "Standalone artex.yaml/artex_config.json FPs on CTI reports"


def test_suricata_rules_have_valid_classtypes_buffers_sids_and_no_fp_traps() -> None:
    suricata_path = RULES_ROOT / "network" / "artex_edge_and_harness.rules"
    text = suricata_path.read_text(encoding="utf-8")
    rule_lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert len(rule_lines) >= 12

    # Stock Suricata classification.config never defines `classtype:exfiltration;`
    assert "classtype:exfiltration;" not in text
    # Avoid matching "normal" in User-Agents
    assert "|norma)" not in text
    # Avoid deprecated `threshold:type threshold` (use `detection_filter:`) and never use `detection_filter: count 1`
    # (which silently drops Match #1; single-event rate limiting must use `threshold:type limit`)
    assert "threshold:type threshold" not in text
    assert "detection_filter:track by_src, count 1," not in text

    seen_sids: set[str] = set()
    for ln in rule_lines:
        assert "flow:" in ln, f"Suricata rule missing flow: {ln[:80]}"
        sid_m = re.search(r"\bsid:(\d+);", ln)
        assert sid_m is not None, f"Suricata rule missing sid: {ln[:80]}"
        sid = sid_m.group(1)
        assert sid not in seen_sids, f"Duplicate Suricata sid:{sid}"
        seen_sids.add(sid)

        # Every HTTP rule with PCRE must specify an explicit HTTP sticky buffer
        if ln.startswith("alert http ") and "pcre:" in ln:
            assert any(
                buf in ln
                for buf in ("http.uri;", "http.user_agent;", "http.header;", "http.request_body;", "http.response_body;")
            ), f"HTTP PCRE rule missing sticky buffer: {ln[:80]}"

        # Unescaped semicolons inside pcre:"..." or content:"..." break Suricata's option parser
        for kw in ("pcre", "content"):
            for m in re.finditer(rf'{kw}:"((?:[^"\\]|\\.)*)"', ln):
                assert ";" not in m.group(1), f"Unescaped ';' inside Suricata {kw}: {ln[:100]}"

    # Hardened SID coverage and FP boundary assertions
    assert {"9100016", "9100017", "9100018", "9100019", "9100020", "9100021"}.issubset(seen_sids), (
        "Missing POST-body canary (9100016), IMDS wildcard DNS (9100017), SOAP OSExecute (9100018), "
        "SAPControl read (9100019), .htaccess PHP reactivation (9100020), or Ruby2Shell CVE-2026-132825 (9100021)"
    )
    sid21_line = next(ln for ln in rule_lines if "sid:9100021;" in ln)
    assert "charset=" in sid21_line and r"\xdf{4,}" in sid21_line, (
        "sid:9100021 must require BOTH legacy charset header AND >=4 consecutive 0xDF bytes (0 FP on German 'Straße')"
    )
    sid09_line = next(ln for ln in rule_lines if "sid:9100009;" in ln)
    assert r"_i\d{2,6}_probe" in sid09_line and r"i\d{2,6}-probe" in sid09_line, (
        "sid:9100009 must include Bitrise ARTEX task-iteration probe patterns (_i<N>_probe / i<N>-probe)"
    )
    assert r"O=ARTEX(?:,|$)" in text, "sid:9100013 must enforce exact RDN boundary on O=ARTEX"
    assert "oast\\.(?:live|fun|me|pro|site|online)" in text, "sid:9100011 must include full Interactsh oast.* TLDs"
    assert "[8787,8788,8790,8890,18899]" in text, "sid:9100002 must include MCP port 18899"
    assert 'content:!"X-Zscaler"' in text, "sid:9100002 must guard against Zscaler proxy headers"
    # Verify sid:9100015 JWT alg:none regex matches key-reordered/mixed-case/spaced Base64URL headers without FP on RS256/HS256
    sid15_line = next(ln for ln in rule_lines if "sid:9100015;" in ln)
    sid15_pcre = re.search(r'pcre:"/(.+)/"', sid15_line)
    assert sid15_pcre is not None, "sid:9100015 must use case-sensitive PCRE (no /i flag on Base64)"
    jwt_re = re.compile(sid15_pcre.group(1))
    import base64

    def _b64u(raw: str) -> str:
        return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")

    for bad_hdr in (
        '{"alg":"none"}',
        '{"alg":"None"}',
        '{"alg":"NONE"}',
        '{"alg": "none"}',
        '{"typ":"JWT","alg":"none"}',
        '{"typ": "JWT", "alg": "none"}',
        '{"alg":"none","typ":"JWT"}',
        '{"kid":"1","alg":"none"}',
    ):
        assert jwt_re.search(f"Authorization: Bearer {_b64u(bad_hdr)}.eyJzdWIiOiIxIn0."), f"Missed JWT: {bad_hdr}"
    for good_hdr in (
        '{"alg":"HS256","typ":"JWT"}',
        '{"alg":"RS256","typ":"JWT"}',
        '{"typ":"JWT","alg":"RS256","kid":"none"}',
    ):
        assert not jwt_re.search(f"Authorization: Bearer {_b64u(good_hdr)}.eyJzdWIiOiIxIn0.sig"), f"FP JWT: {good_hdr}"


def test_zeek_script_decouples_c2_relays_and_bounds_notice_identifiers() -> None:
    zeek_path = RULES_ROOT / "network" / "artex_agentic_cadence.zeek"
    text = zeek_path.read_text(encoding="utf-8")

    assert "Malicious_LLM_Relay_C2" in text
    assert "malicious_llm_relay_suffixes" in text
    assert "commercial_llm_api_suffixes" in text
    # Must never embed raw attacker-controlled UA value directly in $identifier
    assert "$identifier=cat(c$id$orig_h, value)" not in text
    # Must guard HTTP 4xx burst against 5xx server outages and static assets
    assert "code < 500" in text
    assert "static_asset_uri_pattern" in text
    assert "artex.http_4xx_uris" in text
    assert 'to_upper(name) == "USER-AGENT"' in text, "HTTP/2 header names may be lowercase"
    assert "zscaler_zen_subnets" in text and "18899/tcp" in text
    assert "imds_wildcard_dns_pattern" in text
    assert "Agentic_ControlPlane_Or_Canary_URI" in text
    assert "workspace" in text, "Zeek controlplane_uri_pattern must cover /function/workspace"
    assert "commercial_llm_api_suffixes in query" in text, "DNS commercial LLM check covers TLS 1.3 ECH"
    assert "Go_MITM_Header_Reserialization" in text, "Zeek script must detect Go net/http MITM header re-serialization"
    assert "trusted_go_reverse_proxies" in text, "Zeek Go MITM header check must expose trusted_go_reverse_proxies allowlist"
    assert "event http_all_headers(" in text, "Zeek Go MITM check must inspect full ordered http_all_headers list"
    assert '$identifier=fmt("%s|go_mitm_pyreq"' in text and '$identifier=fmt("%s|go_mitm_browser"' in text
    assert "(is_py_req || is_browser)" in text and "gzip,[[:space:]]*deflate" in text
    assert "/^[[:space:]]*\\*\\/\\*[[:space:]]*$/ in accept_val" in text, (
        "Case A must anchor Accept: */* so Go crawlers sending Chrome text/html,...,*/*;q=0.8 do not FP"
    )
    assert "has_sec_fetch" in text and "/^SEC-(FETCH|CH-UA)/ in uname" in text, (
        "Case B must require Sec-Fetch-*/Sec-Ch-Ua* rather than bare Accept-Language to avoid Go crawler FPs"
    )
    assert "\\s" not in text, "Zeek uses Flex/POSIX regexes; use [[:space:]] instead of PCRE \\s"
    assert 'hlist[idx]$name == "CONTENT-LENGTH"' in text and "while ( idx <= n && idx in hlist &&" in text, (
        "Zeek Go MITM check must skip Content-Length/Transfer-Encoding and Connection: close in any order"
    )

    suri = (RULES_ROOT / "network" / "artex_edge_and_harness.rules").read_text(encoding="utf-8")
    assert "sid:9100028;" in suri, "Suricata pack must include sid:9100028 python-requests Go MITM header inversion rule"
    assert 'content:"Accept: */*|0d 0a|"; content:"Accept-Encoding: gzip, deflate"; distance:0;' in suri
    assert "sid:9100029;" in suri and 'content:"tools/call";' in suri, "Suricata pack must include sid:9100029 MCP JSON-RPC offensive tool call"
    assert "sid:9100030;" in suri and ".claude" in suri, "Suricata pack must include sid:9100030 exposed AI assistant config probe"
    assert "AI_MCP_Config_Or_Endpoint_Probe" in text and "artex.ai_mcp_probe_uris" in text


def _tier1_query_code(text: str) -> str:
    t1_block = text.split("TIER 2 —", 1)[0]
    return "\n".join(ln for ln in t1_block.splitlines() if not ln.lstrip().startswith("//"))


def test_handwritten_siem_queries_pass_syntax_and_fp_linter() -> None:
    cql = (RULES_ROOT / "queries" / "crowdstrike_logscale_cql.cql").read_text(encoding="utf-8")
    assert "TIER 1" in cql and "TIER 2" in cql, "CrowdStrike CQL must separate Tier 1 triage from Tier 2 hunts"
    assert "RemotePort IN [" not in cql, "Invalid LogScale CQL `IN [...]` syntax"
    assert "ComputerName!=/" not in cql, "Invalid LogScale CQL `!= /regex/` syntax"
    assert "in(RemotePort, values=[8787, 8788, 8790, 8890, 18899])" in cql
    assert 'in(#event_simpleName, values=["DnsRequest", "DnsLookup"])' in cql
    assert 'in(#event_simpleName, values=["PeFileWritten", "NewExecutableWritten", "ElfFileWritten", "FileWritten"])' in cql
    assert "ContextBaseFileName=/^(ZSA|Zscaler)/i" in cql, "CrowdStrike CQL must exclude Zscaler Client Connector on TCP 8890"
    assert '"100.64.0.0/10"' in cql, "CrowdStrike CQL T2-A must exclude RFC 6598 CGNAT (Zscaler ZPA synthetic IPs)"
    assert "collect([ContextProcessId]" in cql and "collect([TargetProcessId]" in cql, (
        "CrowdStrike CQL must expose ContextProcessId/TargetProcessId for ProcessRollup2 pivots"
    )
    assert "VanDyke\\s+Software[\\/\\\\]VShell" in cql, "CrowdStrike CQL T1-B must exclude commercial VanDyke Software VShell"
    assert "\\bbloodhound\\b" not in _tier1_query_code(cql), (
        "CrowdStrike CQL T1-B must not match bare English word bloodhound; scope to collector CLI/binary"
    )
    assert "get-service" not in _tier1_query_code(cql).lower() and "// T2-H." in cql, (
        "Routine EDR health checks (Get-Service WinDefend / systemctl status falcon-sensor) belong in Tier 2 LFO T2-H"
    )
    assert "(?<oast_root>" in cql, "CrowdStrike CQL T2-B must roll up random OAST nonces by base oast_root"
    assert "(?<target_root>" in cql, "CrowdStrike CQL T2-E must roll up wildcard DNS subdomains by target_root"
    assert 'aid_master_main.csv' in cql and 'values=["2", "3", "Server", "Domain Controller"]' in cql, (
        "CrowdStrike CQL T2-E1/T2-F must scope Server/DC hosts via Falcon aid_master_main.csv ProductType (2=DC, 3=Server)"
    )
    assert "Tanium\\s*Client[\\/\\\\]extensions[\\/\\\\]comply" in cql, (
        "CrowdStrike CQL T2-C/T2-D2 must exclude Tanium Comply CIS audit runtime_support temp scripts"
    )
    assert "unique_bins >= 4 AND anchor_hits >= 1" in cql, (
        "CrowdStrike CQL T2-D1 must drop passive ps/uname/hostname noise and require >= 1 identity/AD/cloud anchor"
    )
    assert "metadata\\.google\\.internal" in cql, "CrowdStrike CQL Query T2-C must exclude routine GCP metadata checks"
    assert "sort(hits, order=asc)" in cql, "CrowdStrike CQL hunts must use LFO ascending sort to avoid 200-row cap"
    assert "not ComputerName=/" in cql
    assert "(?<!" not in cql, "LogScale CQL uses RE2 and does not support lookbehinds (?<!)"
    assert "puma|unicorn|unicorn_rails|passenger" in cql and "ruby(\\.exe)?" in cql, "CQL T2-C must cover Ruby2Shell parents"
    assert "cloudflared(\\.exe)?\\s+tunnel" in cql and "devtunnel(\\.exe)?\\s+host" in cql, "CQL T2-F must cover server ephemeral tunnels"
    assert "gcloud(\\.exe)?\\s+(?:auth|iam|secrets)" in cql, "CQL T2-D1 must include GCP CLI recon"
    cql_code = "\n".join(ln for ln in cql.splitlines() if not ln.lstrip().startswith("//"))
    assert "[^\\r\\n]*" not in cql_code, "LogScale CQL queries must avoid unbounded [^\\r\\n]* wildcards that trigger excessive backtracking"
    assert "recon_hits >= 3" in cql, "CQL T2-D2 must count >= 3 distinct chained recon categories via O(n) case blocks"
    assert "responder[\\/\\\\]responder\\.py" in cql, "CQL T1-B must scope Responder.py to tool folder"
    cql_t1 = _tier1_query_code(cql)
    assert "webhook" not in cql_t1.lower() and "8890" not in cql_t1, "Tier 1 CQL must not mix noisy ports/webhook.site with C2 domains"

    eql = (RULES_ROOT / "queries" / "elastic_ech_eql.eql").read_text(encoding="utf-8")
    assert "TIER 1" in eql and "TIER 2" in eql, "Elastic EQL must separate Tier 1 triage from Tier 2 hunts"
    assert 'RLIKE "(?i)' not in eql, "ES|QL Lucene Automaton RLIKE does not support (?i) flag"
    assert "(?<!" not in eql, "Elastic EQL/ES|QL does not support lookbehinds (?<!)"
    assert 'url.path : ("*/Inform/logger/*", "*?artex=*"' not in eql, "ECS url.path excludes query strings"
    assert "BY aws.cloudtrail.user_identity.arn, source.ip, event.action" not in eql, "Grouping by event.action forces COUNT_DISTINCT=1"
    assert 'event.category == "network"' in eql and "destination.ip != null" in eql
    assert "url.full :" in eql and "TO_LOWER(file.name) IN" in eql
    assert "process.name == null or not (destination.port == 8890 and process.name" in eql
    assert '"puma", "unicorn", "unicorn_rails", "passenger"' in eql and '"ruby", "ruby.exe"' in eql
    assert "FROM logs-gcp.audit-*" in eql and "accesssecretversion" in eql and "@gcp-sa-" in eql
    assert "*tunnel*--url*" in eql and "*/Responder/Responder.py*" in eql
    assert '"*/_i*_probe*"' not in eql, "Broad wildcard */_i*_probe* FPs on /_internal_probe; use EQL regex~"
    assert "url.original regex~" in eql and "($|" not in eql, "Elastic EQL/ES|QL Lucene DFA does not support PCRE $ anchor"
    eql_t1 = _tier1_query_code(eql)
    assert "webhook.site" not in eql_t1 and "8890" not in eql_t1

    kql = (RULES_ROOT / "queries" / "microsoft_mde_kql.kql").read_text(encoding="utf-8")
    assert "TIER 1" in kql and "TIER 2" in kql, "MDE KQL must separate Tier 1 triage from Tier 2 hunts"
    assert 'ResultType in ("500121", "50074")' not in kql, "Entra 50074 is normal MFA challenge, not failure"
    assert 'ResultType == "500121"' in kql
    assert "(?<!" not in kql, "KQL uses RE2 and does not support lookbehinds (?<!)"
    assert 'RemotePort == 8890 and (InitiatingProcessFileName startswith "ZSA" or InitiatingProcessFileName startswith "Zscaler")' in kql
    assert 'ProcessCommandLine has "metadata.google.internal"' in kql
    assert '";", "&&"' not in kql, "KQL has_any() only matches alphanumeric terms, never pure punctuation"
    assert r'matches regex @"[;|&`]|\$\("' in kql
    assert 'DeviceType =~ "Server"' in kql, "MDE KQL server LLM hunt must use DeviceInfo server role"
    assert "union isfuzzy=true DeviceImageLoadEvents, DeviceFileEvents" in kql
    assert "/etc/passwd" in kql
    assert '"puma", "unicorn", "unicorn_rails", "passenger"' in kql and '"ruby.exe", "ruby"' in kql
    assert "DistinctPrefixes >= 3" in kql and "ipv6_is_in_range" in kql and "not(ipv4_is_private(IPAddress))" not in kql, (
        "Sentinel KQL T2-I must handle IPv6 explicitly (not(ipv4_is_private) drops IPv6 via bool(null))"
    )
    assert "GCPAuditLogs" in kql and "RequestMetadata.callerIp" in kql and "Status.code" in kql and "AccessSecretVersion" in kql and "@gcp-sa-" in kql, (
        "Sentinel KQL T2-J must extract CallerIp/StatusCode from dynamic RequestMetadata/Status columns"
    )
    assert "MICROSOFT.KEYVAULT" in kql and "SecretList" in kql and "SecretGet" in kql and "identity_claim_appid_g" in kql, (
        "Sentinel KQL T2-K must cover <5m Azure Key Vault enumeration/exfiltration"
    )
    assert 'tostring(column_ifexists("identity_claim_appid_g", ""))' in kql and 'tostring(column_ifexists("identity_claim_oid_g", ""))' in kql, (
        "Sentinel KQL T2-K must cast _g guid columns with tostring() before coalesce() with _s string columns"
    )
    assert "CloudAppEvents" in kql and "ActionType" in kql and "ActionDisplayName" not in kql, (
        "Defender XDR CloudAppEvents T2-L must use native ActionType column (not non-existent ActionDisplayName)"
    )
    assert "not(ipv4_is_private(CallerIPAddress))" not in kql, "T2-K must handle IPv6 explicitly"
    assert "gcloud\\s+(?:auth|iam|secrets)" in kql
    kql_t1 = _tier1_query_code(kql)
    assert "webhook" not in kql_t1.lower() and "8890" not in kql_t1

    s1ql = (RULES_ROOT / "queries" / "sentinelone_s1ql.s1ql").read_text(encoding="utf-8")
    assert "TIER 1" in s1ql and "TIER 2" in s1ql, "SentinelOne S1QL must separate Tier 1 triage from Tier 2 hunts"
    assert "| bucket 30s" not in s1ql, "Invalid S1QL PowerQuery syntax; use timebucket()"
    assert "timebucket(" in s1ql
    assert "tgt.process.cmdline" in s1ql
    assert "module.path contains:anycase" in s1ql
    assert "/etc/passwd" in s1ql
    assert "src.process.parent.name" not in s1ql, "Inverted S1QL 2.0 parent/child lineage"
    assert 'dst.port.number == 8890 AND (src.process.name startsWith:anycase "ZSA" OR src.process.name startsWith:anycase "Zscaler")' in s1ql
    assert 'tgt.process.cmdline contains:anycase "metadata.google.internal"' in s1ql
    assert '"puma", "unicorn", "unicorn_rails", "passenger"' in s1ql and '"ruby", "ruby.exe"' in s1ql
    assert 'endpoint.type == "server"' in s1ql and "cloudflared" in s1ql and "devtunnel" in s1ql
    assert "gcloud\\\\s+(?:auth|iam|secrets)" in s1ql and "_i\\\\d{2,6}_probe" in s1ql
    s1ql_t1 = _tier1_query_code(s1ql)
    assert "webhook" not in s1ql_t1.lower() and "8890" not in s1ql_t1


def test_passive_intel_hunt_queries_use_current_platform_syntax() -> None:
    md = (RULES_ROOT / "intel_hunting" / "enterprise_intel_hunt_queries.md").read_text(encoding="utf-8")
    assert "CONTAINS '" not in md and 'CONTAINS "' not in md, "HuntSQL uses LIKE/ILIKE, not CONTAINS"
    assert "services.http.response." not in md, "Update legacy Censys Search 2.0 paths to CenQL host.services"
    assert "host.services:(" in md, "CenQL multi-field service predicates must be scoped inside host.services:(...)"
    assert "18899" in md and "CyberStrikeAI" in md and "adaptixc2" in md
    assert 'content:"mitmproxy-ca-cert.pem" content:"traffic/_index/index.sqlite"' in md, "Include GTI fork-resilient proxy pair"
    assert "/function/workspace" in md, "Include Next.js i18n /function/workspace console route"
    assert "Athar-HQ/Athar" in md and "-576220750" in md and "자율 침투 테스트 콘솔" in md, (
        "Include DRL 1.1-attributed Athar ARTEX favicon hash and Korean/English console pivots"
    )
    assert "-1349384020" in md and "PentAGI CA" in md and "1166126950" in md and "-757437337" in md, (
        "Include multi-framework AOF favicon/cert cheat sheet from Athar-HQ/Athar"
    )
    assert "raw_data.web.useragents:*norma/0.*" not in md, "GNQL slashes must be quoted"
    assert "raw_data.web.paths:*artex=*" not in md, "GNQL '=' must be quoted"
    assert 'raw_data.http.useragent:"*artex-enrich/*"' in md, "Include native GNQL v3 raw_data.http.useragent field"
    assert 'raw_data.http.path:"*artex=*"' in md, "Include native GNQL v3 raw_data.http.path field"
    assert "1_CRITICAL_IMDS_SSRF" in md and "is_workstation" in md, "Splunk wildcard-DNS hunt must separate dev workstations from server SSRF"

    adj = (RULES_ROOT / "intel_hunting" / "adjacent_china_nexus_edge_and_idp_hunts.md").read_text(encoding="utf-8")
    assert "$left.ServicePrincipalId == $right.TargetSPId" in adj, "Sentinel SP hunt must join on ServicePrincipalId first"
    assert "PriorEvents >= 5000 and EventsLastHour >= 200" in adj, "ASA syslog silence hunt must exclude low-volume standby HA peers"
    assert 'AuthenticationProtocol == "deviceCode"' in adj
    assert "isnull(RegTime)" in adj and "isempty(RegTime)" not in adj, "KQL datetime columns require isnull(), not isempty()"
    assert "/api/v1/totp/user-backup-code/" in adj
    assert "opt/panlogs/tmp/device_telemetry" in adj
    assert 'or RequestURL contains "/global-protect/portal/css/bootstrap.min.css"' not in adj, "Stock GlobalProtect CSS FPs if matched standalone"
    assert 'has ".."' not in adj and 'has ";"' not in adj, "KQL has/has_any cannot match pure punctuation"


def test_sigma_rules_avoid_known_critical_fp_and_drift_regressions() -> None:
    # Unique UUIDs across all Sigma rules
    uuids: set[str] = set()
    for path in sorted((RULES_ROOT / "sigma").glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        uid = str(doc.get("id", ""))
        assert uid and uid not in uuids, f"Duplicate or empty Sigma UUID in {path.name}"
        uuids.add(uid)

    # vshell must not bare-substring match Visual Studio DevShell
    post_ad = (RULES_ROOT / "sigma" / "artex_post_exploit_ad_and_followon_c2.yml").read_text(encoding="utf-8")
    assert "- 'vshell'\n" not in post_ad
    assert "VsDevShell" in post_ad
    assert "wisp-c2" in post_ad

    # Malicious C2 relays must never be suppressed by workstation filter
    llm_rule = (RULES_ROOT / "sigma" / "artex_llm_api_egress.yml").read_text(encoding="utf-8")
    assert "selection_malicious_relay" in llm_rule
    assert "or selection_malicious_relay" in llm_rule

    # No synthetic Action left in webserver or Duo/Ping/GWS Sigma rules
    idp_rule = (RULES_ROOT / "sigma" / "artex_idp_duo_ping_gws_2fa_abuse.yml").read_text(encoding="utf-8")
    assert "Action|contains:" not in idp_rule
    unit42_rule = (RULES_ROOT / "sigma" / "artex_unit42_canary_and_spec_targeting.yml").read_text(encoding="utf-8")
    assert "Action|contains:" not in unit42_rule
    assert "- 'nonexistent-i'\n" not in unit42_rule
    assert "- 'artex='\n" not in unit42_rule

    # Web error-correction must exclude .env.example templates
    web_err = (RULES_ROOT / "sigma" / "artex_web_error_correction_burst.yml").read_text(encoding="utf-8")
    assert "/.env.example" in web_err

    # Webhook rule must not match toast.live / coast.live via contains
    webhook = (RULES_ROOT / "sigma" / "artex_webhook_exfil_and_norma_harness.yml").read_text(encoding="utf-8")
    assert "cs-host|contains:" not in webhook
    assert ".oast.live" in webhook

    # Linux staging compiler rule must exclude package managers (pip/dpkg/apt/cargo)
    linux_pivot = (RULES_ROOT / "sigma" / "artex_linux_staging_compiler_and_proxychains_pivot.yml").read_text(
        encoding="utf-8"
    )
    assert "filter_legit_builds" in linux_pivot
    assert "'/pip'" in linux_pivot and "'/dpkg'" in linux_pivot

    # Verify compiled packs preserve literal `?artex=` (not unescaped `?` wildcard) and segment-bounded /function/workspace
    console_sigma = (RULES_ROOT / "sigma" / "artex_console_and_operator_host_forensics.yml").read_text(encoding="utf-8")
    assert "'/function/workspace'" in console_sigma and "c-uri|endswith:" in console_sigma, (
        "Console Sigma rule must segment-bound /function/workspace via endswith + delimiter-suffixed contains"
    )
    compiled_kql = (RULES_ROOT / "queries" / "compiled_sigma" / "compiled_kusto_generic.kql").read_text(encoding="utf-8")
    assert 'UrlOriginal endswith "/function/workspace"' in compiled_kql, "Recompile Sigma packs after bounding /function/workspace"
    assert 'UrlOriginal contains "/function/workspace"' not in compiled_kql, "Unbounded contains /function/workspace FPs on /function/workspace_docs"
    assert 'UrlOriginal contains "artex="' not in compiled_kql
    assert 'UrlOriginal contains "?artex="' in compiled_kql

    compiled_spl = (RULES_ROOT / "queries" / "compiled_sigma" / "compiled_splunk_spl.spl").read_text(encoding="utf-8")
    assert '"**artex=*"' not in compiled_spl

    compiled_cql = (RULES_ROOT / "queries" / "compiled_sigma" / "compiled_crowdstrike_logscale.cql").read_text(
        encoding="utf-8"
    )
    assert "/.artex=/i" not in compiled_cql
    assert r"/\?artex=/i" in compiled_cql
    assert r"ParentBaseFileName=/\/dpkg$/i" not in compiled_cql
    assert r"ParentBaseFileName=/\/pip$/i" not in compiled_cql
    assert "ParentBaseFileName=/^dpkg$/i" in compiled_cql
    assert "ParentBaseFileName=/^pip$/i" in compiled_cql


def test_ja4_agentic_patterns_json_schema_and_blocklist_safety_guard() -> None:
    """Ensure standalone JA4+ hunting guide, JSON reference, and DuckDB SQL query enforce FoxIO syntax & safety."""
    import json
    import duckdb

    guide = (REPO_ROOT / "docs" / "ja4_agentic_hunting_guide.md").read_text(encoding="utf-8")
    assert "DO NOT BLOCK ON STATIC JA4" in guide
    assert "e7c285222651" in guide and "ge11nn030000_cd680697de12_000000000000_000000000000" in guide
    assert ";\\\\s*wv\\\\)" in guide, "Splunk double-quoted regex must escape backslashes"

    jpath = RULES_ROOT / "intel_hunting" / "ja4_agentic_patterns.json"
    data = json.loads(jpath.read_text(encoding="utf-8"))
    assert "DO NOT BLOCK" in data["operational_warning"]
    refs = data["runtime_reference_fingerprints"]
    assert len(refs) == 21
    ja4_re = re.compile(r"^t\d{2}[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")
    ja4h_re = re.compile(r"^[a-z]{2}\d{2}[cn][rn]\d{2}[a-z0-9]{4}_[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}$")
    for item in refs:
        assert item["blocklist_safe"] is False, f"Static runtime fingerprint {item['id']} must set blocklist_safe=false"
        if item["fingerprint_type"] == "ja4":
            assert ja4_re.match(item["value"]), f"Invalid FoxIO JA4 format: {item['value']}"
        elif item["fingerprint_type"] == "ja4h":
            assert ja4h_re.match(item["value"]), f"Invalid FoxIO JA4H format: {item['value']}"
        else:
            raise AssertionError(f"Unexpected fingerprint_type: {item['fingerprint_type']}")
    patterns = data["structural_hunting_patterns"]
    assert len(patterns) >= 6
    for pat in patterns:
        for rx in pat.get("ja4_regex_any", []):
            re.compile(rx)
        for key in ("ja4_regex", "ja4h_regex"):
            if key in pat:
                re.compile(pat[key])

    # Execute Section 4.2 DuckDB SQL verbatim to verify Proxy-Collapse precedence, empty UA exclusion, and NULL http_path handling
    m_sql = re.search(r"```sql\n(.*?)\n```", guide, re.DOTALL)
    assert m_sql, "Expected SQL block in Section 4.2 of ja4_agentic_hunting_guide.md"
    con = duckdb.connect(":memory:")
    con.execute(
        "CREATE TABLE web_tls_telemetry (ts TIMESTAMP, source_host VARCHAR, dest_host VARCHAR, ja4 VARCHAR, ja4h VARCHAR, user_agent VARCHAR, status_code INTEGER, http_path VARCHAR)"
    )
    # 1. Proxy-ON case (1 JA4, 3 distinct JA4Hs, 3 UA families, 3x 404 with NULL path on one) -> MUST classify as JA4_PROXY_COLLAPSE
    con.executemany(
        "INSERT INTO web_tls_telemetry VALUES (NOW(), ?, ?, ?, ?, ?, ?, ?)",
        [
            ("10.0.0.10", "app.local", "t13d1311h2_f57a46bbacb6_e7c285222651", "ge11nn030000_fe444ad14866_000000000000_000000000000", "curl/8.5.0", 404, "/api/1"),
            ("10.0.0.10", "app.local", "t13d1311h2_f57a46bbacb6_e7c285222651", "ge11nn050000_be0d0b335e46_000000000000_000000000000", "python-httpx/0.28.1", 403, "/api/2"),
            ("10.0.0.10", "app.local", "t13d1311h2_f57a46bbacb6_e7c285222651", "ge11nn09enus_5e81b34521f1_000000000000_000000000000", "Mozilla/5.0 Chrome/131.0.0.0", 403, None),
            # 2. 2 UAs + 1 empty UA string -> must NOT count '' as a 3rd UA family!
            ("10.0.0.20", "app.local", "t13d1311h2_f57a46bbacb6_e7c285222651", "ge11nn030000_fe444ad14866_000000000000_000000000000", "curl/8.5.0", 404, "/a"),
            ("10.0.0.20", "app.local", "t13d1311h2_f57a46bbacb6_e7c285222651", "ge11nn050000_be0d0b335e46_000000000000_000000000000", "python-httpx/0.28.1", 404, "/b"),
            ("10.0.0.20", "app.local", "t13d1311h2_f57a46bbacb6_e7c285222651", "", "", 404, "/c"),
        ],
    )
    rows = con.execute(m_sql.group(1)).fetchall()
    assert len(rows) == 1 and rows[0][0] == "10.0.0.10" and "JA4_PROXY_COLLAPSE" in rows[0][-1], f"Unexpected SQL rows: {rows}"


def test_tenable_one_audit_files_syntax_and_safety_hygiene() -> None:
    """Validate Tenable One Linux/Windows .audit syntax, unique descriptions, bounded paths, and YARA compatibility."""
    import subprocess

    tenable_dir = RULES_ROOT / "tenable"
    linux_audit = (tenable_dir / "artex_aof_linux_triage.audit").read_text(encoding="utf-8")
    win_audit = (tenable_dir / "artex_aof_windows_triage.audit").read_text(encoding="utf-8")
    readme = (tenable_dir / "README.md").read_text(encoding="utf-8")

    # 1. Structural wrappers & balanced <custom_item> tags
    assert '<check_type:"Unix">' in linux_audit and linux_audit.strip().endswith("</check_type>")
    assert '<check_type:"Windows" version:"2">' in win_audit
    assert "<group_policy:" in win_audit and "</group_policy>" in win_audit and win_audit.strip().endswith("</check_type>")

    for name, text in (("linux", linux_audit), ("windows", win_audit)):
        opens = text.count("<custom_item>")
        closes = text.count("</custom_item>")
        assert opens >= 6 and opens == closes, f"Unbalanced <custom_item> in {name} audit ({opens} vs {closes})"
        descs = re.findall(r'description\s*:\s*"([^"]+)"', text)
        assert len(descs) == opens, f"Missing description in {name} audit"
        assert len(set(descs)) == len(descs), f"Duplicate description (Tenable plugin ID collision) in {name} audit"

    # 2. Linux safety: bounded find scopes (-xdev), no unbounded `find / `, case-insensitive awk, valid POSIX /bin/sh syntax
    assert "find / " not in linux_audit, "Linux .audit must never run unbounded full-disk `find /`"
    assert "-xdev" in linux_audit
    assert "tolower($0)" in linux_audit, "ARTEX-LNX-03 must use POSIX case-insensitive tolower($0) matching"
    expected_lnx06_hex = "|".join(f"{p:04X}" for p in (8787, 8788, 8790, 8890, 18899))
    expected_lnx07_hex = "|".join(f"{p:04X}" for p in (11434, 4000, 3000, 8081))
    assert "/proc/net/tcp" in linux_audit and expected_lnx06_hex in linux_audit and expected_lnx07_hex in linux_audit, (
        "ARTEX-LNX-06/07 must include exact /proc/net/tcp hex port fallbacks for minimal Linux hosts"
    )
    cmds = re.findall(r'^\s*cmd\s*:\s*"((?:[^"\\]|\\.)*)"\s*$', linux_audit, re.MULTILINE)
    assert len(cmds) == linux_audit.count("<custom_item>")
    for idx, raw_cmd in enumerate(cmds, 1):
        # Unescape Tenable .audit double-quoted string escapes (`\"` -> `"`, `\\` -> `\`)
        unescaped = raw_cmd.replace(r"\\", "\\").replace(r'\"', '"')
        proc = subprocess.run(["/bin/sh", "-n", "-c", unescaped], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"Linux .audit check #{idx} failed /bin/sh -n: {proc.stderr}\nCMD: {unescaped}"

    # 3. Windows safety: only_show_cmd_output must be NO (YES skips pass/fail evaluation), null-safe PowerShell arrays, self-PID guard
    assert "only_show_cmd_output : NO" in win_audit
    assert "only_show_cmd_output : YES" not in win_audit
    assert "check_type           : CHECK_REGEX" in win_audit
    assert "$_.ProcessId -ne $PID" in win_audit, "Windows process check must exclude the audit PowerShell PID"
    assert win_audit.count("Where-Object { $_ }") == win_audit.count("<custom_item>"), (
        "Every Windows AUDIT_POWERSHELL check must null-filter $hits to avoid PowerShell @() += $null false failures"
    )
    assert "Get-ChildItem -Path 'C:\\'" not in win_audit and "Get-ChildItem C:\\ -Recurse" not in win_audit

    # 4. Tenable VM Malware Scan YARA compatibility: local YARA file must have zero `import "..."` modules
    local_yara = (RULES_ROOT / "yara" / "artex_scopeweaver_artifacts.yar").read_text(encoding="utf-8")
    assert 'import "' not in local_yara, "artex_scopeweaver_artifacts.yar must stay module-free for Tenable VM Malware Scan"
    assert "artex_aof_linux_triage.audit" in readme and "artex_aof_windows_triage.audit" in readme
    assert "Tenable ASM" in readme and "Tenable Cloud Security" in readme and "Tenable Identity Exposure" in readme
    assert "ARTEX-LNX-08:" in linux_audit and "-perm -4000" in linux_audit


def test_athar_v050_redirect_stub_and_opx_indicators_present() -> None:
    """Verify Athar v0.5.0 OPX & ARTEX redirect-stub detections stay HTML-scoped and DRL-attributed."""
    suri = (RULES_ROOT / "network" / "artex_edge_and_harness.rules").read_text(encoding="utf-8")
    assert "sid:9100022;" in suri
    assert 'content:"url=/function/tasks/";' in suri
    assert 'content:"<title>artex</title>";' in suri

    yara = (RULES_ROOT / "yara" / "artex_scopeweaver_artifacts.yar").read_text(encoding="utf-8")
    assert "$title_artex_exact" in yara and "$redir_tasks" in yara
    assert "filesize < 64KB and (($title_artex_exact and $redir_tasks) or any of ($title_luan1ao, $title_pentestcode, $title_xalgorix, $title_aida, $title_bugtraceai, $title_decepticon, $title_mergen, $title_nyxstrike, $title_openkritt))" in yara

    intel = (RULES_ROOT / "intel_hunting" / "enterprise_intel_hunt_queries.md").read_text(encoding="utf-8")
    assert "376abrpuqh_at.css" in intel and "18800" in intel
    assert "url=/function/tasks/" in intel and "huntio" in intel

    # Athar PR #64, #68 (PT/RU titles), #86 (6 high-confidence AOFs) + /api/health SID
    for sid in ("sid:9100023;", "sid:9100024;", "sid:9100025;", "sid:9100026;", "sid:9100027;"):
        assert sid in suri, f"Missing expected Suricata {sid}"
    assert "http.content_type; content:\"json\";" in suri
    assert 'content:"<title>PentestCode</title>";' in suri
    for label, phrase in (
        ("$title_luan1ao", "<title>鸾鸟渗透智能体 · Agent Workbench</title>"),
        ("$title_xalgorix", "<title>Xalgorix — Security Scanner</title>"),
        ("$console_pt", "Console de teste de penetração autônomo"),
        ("$console_ru", "Консоль автономного пентеста"),
        ("$title_decepticon", "<title>Decepticon — Autonomous Red Team Platform</title>"),
        ("$title_mergen", "<title>MERGEN — Arsenal</title>"),
        ("$title_openkritt", "<title>open·kritt</title>"),
    ):
        expected_hex = " ".join(f"{b:02X}" for b in phrase.encode("utf-8"))
        assert expected_hex in yara, f"YARA {label} UTF-8 hex mismatch"
    assert all(tok in yara for tok in ("$title_pentestcode", "$title_aida", "$title_bugtraceai", "$title_nyxstrike"))
    assert all(
        tok in intel
        for tok in (
            "LuaN1aoAgent",
            "PentestCode",
            "Xalgorix",
            "RedAgents",
            "4096",
            "9137",
            "/api/health",
            '"service":"artex"',
            "Console de teste de penetração autônomo",
            "Консоль автономного пентеста",
            "AIDA",
            "BugTraceAI-WEB",
            "Decepticon",
            "Mergen MCP",
            "NyxStrike",
            "open-kritt",
            "cyber-harness",
            "RedCell",
        )
    )


def test_elastic_durable_top5_esql_pack_passes_hygiene() -> None:
    """Verify generic ECS Top-5 Durable ES|QL pack obeys Lucene Automaton & cross-cluster cast rules."""
    import re

    esql_raw = (RULES_ROOT / "queries" / "elastic_durable_aof_esql.esql").read_text(encoding="utf-8")
    esql_code = "\n".join(ln for ln in esql_raw.splitlines() if not ln.lstrip().startswith("//"))
    assert 'RLIKE "(?i)' not in esql_code, "ES|QL Lucene Automaton RLIKE does not support (?i)"
    assert "(?:" not in esql_code, "ES|QL Lucene Automaton RLIKE does not support non-capturing (?:...) groups"
    assert "(?<!" not in esql_code and "(?=" not in esql_code, "ES|QL RLIKE does not support lookarounds"
    # Lucene RegExp treats unescaped &, <, > as intersection/numeric-interval operators and rejects empty |)
    for rlike_pat in re.findall(r'RLIKE\s+"((?:\\.|[^"\\])*)"', esql_code):
        for bad_op in ("|&", "<&", ">&", "&&", "|)", '\\"'):
            assert bad_op not in rlike_pat, f"Unsafe Lucene RegExp construct {bad_op!r} inside RLIKE: {rlike_pat}"
    assert '"*\\\\?artex=*"' in esql_code, "ES|QL LIKE must escape literal ? as \\? so ?artex= does not match partex="
    assert "TO_STRING(destination.port)" in esql_code, "NetFlow port IN() must cast via TO_STRING() for cross-cluster safety"
    assert "TO_IP(destination.ip)" in esql_code, "NetFlow CIDR_MATCH must cast via TO_IP() for cross-cluster safety"
    assert "TO_INTEGER(http.response.status_code)" in esql_code, "HTTP status must cast via TO_INTEGER()"
    assert "COALESCE(TO_STRING(" in esql_code and "COALESCE(TO_LONG(" in esql_code, (
        "Cross-cluster COALESCE() calls must cast fields inside COALESCE() to avoid type-mismatch errors"
    )
    assert '"100.64.0.0/10"' in esql_code and '"::1/128"' in esql_code, (
        "NetFlow rule must exclude RFC 6598 CGNAT (100.64.0.0/10) and non-routable IPv6 CIDRs"
    )
    assert "DATE_TRUNC(" in esql_code
    for marker in (
        "1. [WEB / HTTP]",
        "2. [WEB / HTTP]",
        "3. [NETFLOW / NETWORK]",
        "4. [ENDPOINT]",
        "5. [CLOUD IAM]",
    ):
        assert marker in esql_raw, f"Missing Top-5 durable ES|QL section: {marker}"
    assert "tanium" in esql_code.lower() and "metadata.google.internal" in esql_code
    assert "aws.cloudtrail.user_identity.session_context.creation_date IS NOT NULL" in esql_code
    assert 'NOT (key_id LIKE "AKIA*")' in esql_code and "console" in esql_code
    assert "COALESCE(TO_STRING(aws.cloudtrail.error_code), TO_STRING(error.code)" in esql_code, (
        "ES|QL Query 5 must check both aws.cloudtrail.error_code and error.code"
    )
    assert "console\\\\.[a-z0-9.\\\\-]*amazonaws\\\\.com" in esql_code, (
        "ES|QL Query 5 must escape hyphen inside Lucene char class and match console.<svc>.amazonaws.com"
    )
    assert "is_aws_internal_src" in esql_code and "cloudsploit" in esql_code
    assert "(php-fpm|php-cgi|apache|tomcat)[0-9.]+(\\\\.exe)?" in esql_code


def test_repo_wide_query_and_doc_semantic_hygiene() -> None:
    """Permanent repo-wide linter guarding against recurring SIEM query & doc bugs.

    Catches across ALL handwritten SIEM packs (`rules/queries/*`), intel JSON, Python
    engine (`detectors.py`), and public markdown docs (`docs/*.md`, `README.md`):
      1. Full `JA4` or `JA4_a_JA4_b` stack counting instead of `(JA4_b, JA4_c)` normalization.
      2. Coupled `JA4H` regexes (`0[0-5]0000_`) or missing `HEAD` (`he`) exclusion.
      3. Browser-UA impersonation falsely flagging raw-IP `|t13i)` or unbounded `LEFT(user_agent, N)`.
      4. Splunk `bucket _time` truncating `_time` before `min(_time)`/`max(_time)`.
      5. KQL `coalesce(tostring(...))` empty-string trap & naive IPv6 `split(IPAddress, ":")[2]`.
      6. ES|QL Lucene Automaton `RLIKE` traps (literal `$`, unescaped `[a-z0-9.-]` / `[-_/]` / `[/?&#]`,
         and mixed-type `COALESCE(TO_LONG(...), 0)`).
      7. SQL `LIKE '%_%_%'` single-char wildcard trap.
      8. Runtime-parent parity (`php-cgi`, `bun`, `deno`, versioned `apache`/`tomcat`) & doc rule counts.
    """
    import re
    from artex_defense.detectors import _is_non_browser_ja4h, _ja4_stack_key

    docs_root = REPO_ROOT / "docs"
    query_files = sorted((RULES_ROOT / "queries").glob("*.*"))
    public_docs = [REPO_ROOT / "README.md"] + sorted(
        p for p in docs_root.glob("*.md") if p.is_file()
    )

    # 1. Python engine unit guards: (JA4_b, JA4_c) stack collapse + JA4H HEAD/Accept-Language rules
    go_variants = {
        _ja4_stack_key("t13d1311h2_f57a46bbacb6_e7c285222651"),
        _ja4_stack_key("t13i1310h2_f57a46bbacb6_e7c285222651"),
        _ja4_stack_key("t13d131000_f57a46bbacb6_e7c285222651"),
    }
    assert go_variants == {"f57a46bbacb6_e7c285222651"}, "Go SNI/ALPN JA4_a variants must collapse to 1 stack"
    assert _is_non_browser_ja4h("ge11nn04enus_fe444ad14866_000000000000_000000000000"), (
        "<=5-header CLI spoofing Accept-Language: en-US must still trigger JA4H impersonation"
    )
    assert _is_non_browser_ja4h("po11nn060000_a9e6c43a0296_000000000000_000000000000"), (
        "6-header CLI missing Accept-Language must trigger JA4H impersonation"
    )
    assert _is_non_browser_ja4h("he11nn030000_cd680697de12_000000000000_000000000000") == "", (
        "HEAD probes (he*) must be excluded from stripped-CLI JA4H impersonation"
    )
    assert _is_non_browser_ja4h("ge11nn09enus_5e81b34521f1_000000000000_000000000000") == ""
    assert _is_non_browser_ja4h("ge11cr060000_bbb_111") == "", (
        "6-header SPA request carrying Cookie+Referer (cr) must not false-positive as stripped CLI"
    )
    assert _is_non_browser_ja4h("ge11nn120000_5e81b34521f1_000000000000_000000000000") == ""

    # 2. Repo-wide forbidden anti-patterns across all handwritten queries & public docs
    for path in query_files + public_docs + [RULES_ROOT / "intel_hunting" / "ja4_agentic_patterns.json"]:
        text = path.read_text(encoding="utf-8")
        assert "|t13i)" not in text, f"{path.name}: Browser-UA JA4 regex must not flag raw-IP real browsers (|t13i)"
        assert "LEFT(user_agent," not in text, f"{path.name}: Do not use unbounded LEFT(user_agent, N) for UA families"
        assert "LIKE '%_%_%'" not in text, f"{path.name}: SQL LIKE '_' is a wildcard; check LENGTH() & SUBSTR() instead"
        assert "split(<JA4>, '_')[0] || '_' || split(<JA4>, '_')[1]" not in text, (
            f"{path.name}: Group by (JA4_b, JA4_c) [1]||[2], not JA4_a_JA4_b [0]||[1]"
        )
        assert "(?!op|co)[" not in text, f"{path.name}: JA4H negative lookahead must also exclude HEAD (?!op|co|he)"
        assert "0[0-5]0000_" not in text, (
            f"{path.name}: Decouple JA4H header count from lang=0000 so spoofed Accept-Language cannot bypass"
        )

    # 3. Splunk SPL specific guards (bucket _time truncation + JA4 stack normalization)
    spl = (RULES_ROOT / "queries" / "splunk_durable_aof_detections.spl").read_text(encoding="utf-8")
    assert "dc(ja4) as distinct_ja4" not in spl, "Splunk Q5 must normalize JA4 to (JA4_b, JA4_c) via substr(ja4, 12)"
    assert "substr(ja4_clean, 12)" in spl
    assert "| eval raw_ts=_time" in spl and "min(raw_ts)" in spl and "max(raw_ts)" in spl, (
        "Splunk Q3 must capture raw_ts before `bucket _time` so `last_ts - first_ts` is not zeroed"
    )

    # 4. Databricks SQL specific guards
    dbx = (RULES_ROOT / "queries" / "databricks_durable_aof_detections.sql").read_text(encoding="utf-8")
    assert "COUNT(DISTINCT CASE WHEN ja4 <> '' THEN ja4 END)" not in dbx
    assert "SUBSTR(TRIM(COALESCE(ja4, '')), 12)" in dbx

    # 5. KQL specific guards (coalesce(tostring(...)) empty-string bug + naive IPv6 split)
    for kql_path in sorted((RULES_ROOT / "queries").glob("*.kql")):
        kql = kql_path.read_text(encoding="utf-8")
        assert not re.search(r"coalesce\s*\(\s*tostring\s*\(", kql), (
            f"{kql_path.name}: KQL coalesce() ignores only null, not ''; wrap tostring() with nullif(..., '')"
        )
        assert 'split(IPAddress, ":")[2]' not in kql, (
            f"{kql_path.name}: Use parse_ipv6_mask(IPAddress, 48) instead of naive ':' splitting"
        )

    # 6. ES|QL Lucene Automaton RLIKE guards across BOTH elastic_durable_aof_esql.esql and elastic_ech_eql.eql
    for es_path in (
        RULES_ROOT / "queries" / "elastic_durable_aof_esql.esql",
        RULES_ROOT / "queries" / "elastic_ech_eql.eql",
    ):
        es_text = es_path.read_text(encoding="utf-8")
        for pat in re.findall(r'RLIKE\s+"((?:\\.|[^"\\])*)"', es_text):
            assert not pat.endswith("$"), f"{es_path.name}: Literal '$' inside Lucene RLIKE causes 0% recall: {pat}"
            assert "[a-z0-9.-]" not in pat, f"{es_path.name}: Escape '-' in Lucene char class: {pat}"
            assert "[-_/]" not in pat, f"{es_path.name}: Escape '-' in Lucene char class: {pat}"
            assert "[/?&#]" not in pat, f"{es_path.name}: Escape '&' in Lucene char class: {pat}"
        assert not re.search(r"COALESCE\s*\(\s*TO_LONG\([^)]+\)\s*,\s*0\s*\)", es_text), (
            f"{es_path.name}: Use TO_LONG(0) inside COALESCE(TO_LONG(...), TO_LONG(0)) for Elastic 9.5+ strict typing"
        )

    # 7. Runtime-parent parity across all 7 endpoint query packs
    for fname in (
        "elastic_durable_aof_esql.esql",
        "elastic_ech_eql.eql",
        "splunk_durable_aof_detections.spl",
        "databricks_durable_aof_detections.sql",
        "microsoft_mde_kql.kql",
        "sentinelone_s1ql.s1ql",
        "crowdstrike_logscale_cql.cql",
    ):
        txt = (RULES_ROOT / "queries" / fname).read_text(encoding="utf-8").lower()
        for tok in ("php-cgi", "bun", "deno", "tomcat"):
            assert tok in txt, f"{fname}: Missing runtime-parent parity token {tok!r}"

    # 8. Suricata SID count & Zeek notice count consistency across core portal docs
    suri_sids = len(
        re.findall(
            r"\bsid:910\d+;",
            (RULES_ROOT / "network" / "artex_edge_and_harness.rules").read_text(encoding="utf-8"),
        )
    )
    zeek_notices = len(
        re.findall(
            r"^\s+[A-Z][A-Za-z0-9_]+,\s*$",
            (RULES_ROOT / "network" / "artex_agentic_cadence.zeek").read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    )
    for doc_name in ("index.md", "ROADMAP.md", "LAB_EVALUATION_GUIDE.md"):
        dtxt = (docs_root / doc_name).read_text(encoding="utf-8")
        assert str(suri_sids) in dtxt, f"docs/{doc_name}: Suricata SID count out of sync (expected {suri_sids})"
        assert re.search(rf"\b{zeek_notices}\s+Zeek\b", dtxt), (
            f"docs/{doc_name}: Zeek notice count out of sync (expected '{zeek_notices} Zeek')"
        )

    # 9. Post-compromise EDR parity across SentinelOne, MDE KQL, CrowdStrike LogScale CQL, and Elastic EQL/ES|QL
    #    (Fileless /memfd:, [kworker/ masquerading, volatile /tmp SUID, FRP/NPS tunnels, LSASS/SAM dump, & machine-identity harvest)
    for edr_file in (
        "sentinelone_s1ql.s1ql",
        "microsoft_mde_kql.kql",
        "crowdstrike_logscale_cql.cql",
        "elastic_ech_eql.eql",
    ):
        edr_txt = (
            (RULES_ROOT / "queries" / edr_file)
            .read_text(encoding="utf-8")
            .lower()
            .replace("\\\\.", ".")
            .replace("\\/", "/")
            .replace("\\.", ".")
        )
        for required_tok in (
            "/memfd:",
            "runc_cloned",
            "[kworker/",
            "frpc",
            "rootsh",
            "comsvcs.dll",
            "vaultcmd",
            "kubernetes.io/serviceaccount/token",
            "ca.crt",
            "oauth2/token",
            "security-credentials",
            "i-120526-psa",
            "accesstokens.json",
            "pgpass",
            "/etc/shadow",
            "5985",
            "stricthostkeychecking=no",
            "authorized_keys",
            "nsenter",
            "docker.sock",
            "schtasks",
            "ta0006_credentialaccess",
            "ta0007_discovery",
            "ta0008_lateral_c2",
            "claude_desktop_config.json",
            "kali-mcp",
            "artex-auth-pentest",
        ):
            assert required_tok in edr_txt, f"{edr_file}: Missing post-compromise parity token {required_tok!r}"

    # 10. FBI / IC3 I-120526-PSA & Countershift automated-containment matrix present in defensive guidance
    guidance = (docs_root / "aof_defensive_guidance.md").read_text(encoding="utf-8")
    assert "I-120526-PSA" in guidance and "Countershift" in guidance and "Lane 1" in guidance and "Lane 2" in guidance


def test_elastic_passive_flow_zero_ioc_and_field_hardenings() -> None:
    """Verify P1-P6 Zero-IOC ES|QL pack, Q1 explicit-proxy IMDS guard, and Zeek IMDS DNS rebinding hygiene."""
    pf_raw = (RULES_ROOT / "queries" / "elastic_passive_flow_zero_ioc.esql").read_text(encoding="utf-8")
    pf_code = "\n".join(ln for ln in pf_raw.splitlines() if not ln.lstrip().startswith("//"))

    assert 'RLIKE "(?i)' not in pf_code and "(?:" not in pf_code and "(?<!" not in pf_code
    for rlike_pat in re.findall(r'RLIKE\s+"((?:\\.|[^"\\])*)"', pf_code):
        for bad_op in ("|&", "<&", ">&", "&&", "|)", '\\"'):
            assert bad_op not in rlike_pat, f"Unsafe Lucene RegExp construct {bad_op!r} inside P1-P6 RLIKE: {rlike_pat}"

    for marker in ("P1. [PASSIVE FLOW]", "P2. [ENCRYPTED TLS]", "P3. [PASSIVE FLOW", "P4. [ENCRYPTED TLS", "P5. [PASSIVE FLOW", "P6. [PASSIVE DNS]"):
        assert marker in pf_raw, f"Missing passive-flow ES|QL section: {marker}"

    # P1 field-tuned invariants: mid-stream reversal guard, fleet cap, causal first_out >= first_in, infra ports
    assert "sport_num >= 1024" in pf_code
    assert "out_internal_hosts <= 50" in pf_code
    assert "first_out >= first_in" in pf_code
    assert '"10050", "10051"' in pf_code

    # P4 field-tuned invariants: single-upload outlier cap, optional Chromium h2 exclusion, Microsoft GCC TLDs
    assert "growth_ratio <= 50.0" in pf_code
    assert "fwd_b <= 524288" in pf_code
    assert "t13d(151[3-7]|171[2-5]|131[1-3])h2_" in pf_raw
    assert r"microsoft\\.(com|us)" in pf_code and r"sharepoint\\.(com|us)" in pf_code and r"usgovcloudapi\\.net" in pf_code

    # P5 & P6 invariants: Burp-proof inbound-triggered OAST (incl. multi-label prefix) & multi-cloud IMDS DNS allowlist
    assert "inbound_triggered_oast_egress" in pf_code and "oast_events >= 1" in pf_code and "inbound_events >= 1" in pf_code
    assert r"(.*\\.)?[a-z0-9_\\-]{12,}" in pf_code, "P5 must match prefixed multi-label OAST subdomains (e.g., ssrf.<id>.oast.live)"
    assert "zero_ioc_imds_dns_rebinding" in pf_code
    for cloud_imds in (r"api\\.metadata\\.cloud\\.ibm\\.com", r"ns\\-gcp\\-private\\.googledomains\\.com", r"metadata\\.google\\.internal"):
        assert cloud_imds in pf_code, f"P6 missing verified cloud IMDS allowlist entry: {cloud_imds}"

    # Q1 explicit-proxy IMDS SDK guard + /.claude /mcp /sse recon
    q1 = (RULES_ROOT / "queries" / "elastic_durable_aof_esql.esql").read_text(encoding="utf-8")
    assert "is_direct_proxy_imds" in q1 and "status_num != 407" in q1 and "/.claude/*" in q1

    # Zeek IMDS DNS rebinding + bare /.claude/ probe
    zeek = (RULES_ROOT / "network" / "artex_agentic_cadence.zeek").read_text(encoding="utf-8")
    assert "IMDS_DNS_Rebinding" in zeek and "event dns_A_reply(" in zeek
    assert "api\\.metadata\\.cloud\\.ibm\\.com" in zeek and "ns-gcp-private\\.googledomains\\.com" in zeek
    assert r"\.claude($|\/)" in zeek

