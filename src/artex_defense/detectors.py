"""Stage 1 deterministic multi-surface behavioral & artifact detectors + cross-surface correlator."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import duckdb

from .parsers import parse_auto
from .schemas import CadenceStats, CandidateWindow, KillChainStoryline, SurfaceType

# Known ARTEX / ScopeWeaver / BLOODALCHEMY / agentic framework indicators (defensive reference set)
KNOWN_ARTIFACT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("artex_staging_path", re.compile(r"programdata[/\\]+artx5v", re.IGNORECASE)),
    (
        "artex_cmd_output_spill",
        re.compile(r"/tasks/[0-9]+/i[0-9]+/cmd-output/", re.IGNORECASE),
    ),
    (
        "artex_host_forensics",
        re.compile(
            r"(mitmproxy-ca-cert\.pem|traffic/_index/index\.sqlite|artex_token=|"
            r"artex-selfupdate|【ARTEX 平台管控·非目标防御】|/artex/jwt\.key)",
            re.IGNORECASE,
        ),
    ),
    (
        "artex_console_route",
        re.compile(
            r"(/api/exploration/|/api/intercept/|/api/sync/scopesentry|"
            r"/api/llm/profiles|/api/llm/records|/api/update/stream|"
            r"/function/(?:tasks|findings|traffic|llm-records|workspace)(?=$|[\s/?&#])|"
            r"/system/(?:intercept|llm|mcp|skills))",
            re.IGNORECASE,
        ),
    ),
    (
        "artex_config_artifact",
        re.compile(r"\b(artex_config\.json|artex\.yaml|xcai-effort-shim\.py)\b", re.IGNORECASE),
    ),
    (
        "bloodalchemy_artifact",
        re.compile(
            r"(graphics-hook-filter64\.dll|graphics-hook_config\.bin|/Inform/logger/)",
            re.IGNORECASE,
        ),
    ),
    (
        "artex_family_keyword",
        re.compile(
            r"\b(artex|artex-enrich|artex-readonly|artex-worker|artex-audit|artex-pentest|artex-auth-pentest|"
            r"artex-verify|artex-spawn|artex-agent|artex-judge-[a-z0-9_-]+|artex-i\d+-canary|artex-canary-[a-z0-9]{4,16}|"
            r"artexprobe|artex-probe|scopeweaver|antifox|pojun|forang|sco-fix2|guanlan\s*sec|"
            r"bloodalchemy|artex\s*mx|agent\s+security\s+workbench|tomicdd/artex|congdonglinux/artex|"
            r"cyberstrikeai|pentagi|hexstrike|cairn|xalgorix|pentestcode|luan1aoagent|nyxstrike|bugtraceai|"
            r"clpz-(?:prof|esc2|idor|diag|limpeza|estado)|clpz-[a-z0-9_-]+-web|virga\s+c2|"
            r"reaper-agent|strix-agent|shannon-agent|"
            r"agent-zero|carbonato|exploit_agent|openbullet)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "norma_harness",
        re.compile(r"\bnorma/\d+\.\d+|\bnorma[-_/]?agent\b|x-norma-|\bnorma\b.*harness", re.IGNORECASE),
    ),
    (
        "unit42_canary_probe",
        re.compile(
            r"(zz_no_such_user|zzq\.nonexistent|zzz[-_]nonexistent|precheck\.not-a-user|zzzrandom\d+|"
            r"nonexistent-i\d+|zz-no-such-key|zz-notexist-|artex_control_marker|"
            r"artex_write_probe|artex-probe-\d+|artex-canary-[a-z0-9]{4,16}|artex_persist_ok|x-artx-key|"
            r"illegal_redirect_uri_enhanced|rEdAm0n1337XsS|redamon-poc\.invalid|"
            r"xalgorix-(?:nonexistent|missing|xxe)-|evil\.pentestswarm\.invalid|"
            r"/clpz-probe|clpzhost=|__clpz_(?:missing|negative)_|isclirequest|"
            r"zzbus_i\d{1,8}|zz-i\d{2,8}-[a-z0-9_-]+|(?<![a-z0-9])i\d{2,8}canary[a-z0-9_-]*|"
            r"artex\.ops@|artex[-_]i\d{2,8}(?=$|[^a-z0-9])|"
            r"/_i\d{2,6}_probe(?:_[a-z0-9_-]+)?(?=$|[\s/?&#])|"
            r"(?:^|[\s/\\_-])i\d{2,6}-probe(?=$|[\s/?&#])|[?&]artex=)",
            re.IGNORECASE,
        ),
    ),
    ("python_open_staging", re.compile(r"(simplehttp/|directory listing for /|taskid=)", re.IGNORECASE)),
]

KNOWN_LLM_API_DOMAINS: tuple[str, ...] = (
    "api.anthropic.com",
    "api.openai.com",
    "api.deepseek.com",
    "open.bigmodel.cn",
    "api.x.ai",
    "api.moonshot.cn",
    "api.moonshot.ai",
    "generativelanguage.googleapis.com",
    "dashscope.aliyuncs.com",
    "dashscope-intl.aliyuncs.com",
    "openrouter.ai",
    "api.groq.com",
    "api.mistral.ai",
    "api.together.xyz",
    "api.minimax.chat",
    "api.z.ai",
    "ark.cn-beijing.volces.com",
    "api.cohere.com",
    "api.fireworks.ai",
    "api.perplexity.ai",
    "api.cerebras.ai",
    "api.siliconflow.cn",
)

# High-confidence ARTEX-linked LLM relay / campaign C2 domains (alert even from workstations)
MALICIOUS_LLM_RELAY_DOMAINS: tuple[str, ...] = (
    "xcai.com",
    "xcai.pro",
    "lanmao666.com",
    "lanmao666.xyz",
    "artex.lol",
    "artex.noog2infra.site",
    "artex.ok7777.eu.cc",
    "artex.tokena2b.top",
    "nginxmysql.com",
    "sqlserver-sqlite.com",
    "ddduuuppp.com",
    "bloonspace.com",
    "zhzy999.net",
    "vietnam852.com",
    "internet-money.xyz",
)

# NemesIIS (CVE-2026-142748, Microsoft Dec 2026): pre-auth classic ASP.NET RCE + ARTEX post-compile machineKey harvest
NEMESIIS_HTTP_RE = re.compile(
    r"(?:(?:%e2%80%a8|\u2028).{0,260}(?:shared(?:\s|%20)+sub(?:\s|%20)+new|httpcontext\.current\.response|wscript\.shell)|"
    r"/\([xs]\([^)]*\)\)/.{0,300}netfx4-aspnet_webadmin|"
    r"\bnemesiis-(?:poc|go)\b)",
    re.IGNORECASE | re.DOTALL,
)
NEMESIIS_COMPILER_EXE_RE = re.compile(r"(?:^|[\\/])(?:vbc|csc)\.exe$", re.IGNORECASE)
NEMESIIS_MACHINEKEY_CMD_RE = re.compile(
    r"(?:machinekey|decryptionkey|validationkey).{0,160}web\.config|"
    r"web\.config.{0,160}(?:machinekey|decryptionkey|validationkey|connectionstrings)",
    re.IGNORECASE,
)

# Elastic Security Labs (2026-12-11): 3-arm FP-tuned Intent-ID regex (excludes Users\i802668 & mkdtemp -i9939n)
# plus structured parser echo-banner regex (`echo ===SECTION===;` repeated >=3 times).
ELASTIC_INTENT_ID_RE = re.compile(
    r"(?:^|[ /\\=\"':;(])i[0-9]{4,7}[a-z_][a-z0-9_]{0,15}(?:[^a-z0-9_]|$)|"
    r"(?:artex|pentest|probe|canary)[-_]?i[0-9]{4,7}(?:[^a-z0-9]|$)|"
    r"(?:temp|tmp|programdata|var|opt|shm|run|html|www|wp-content)[/\\]i[0-9]{4,7}(?:[/\\]|$)",
    re.IGNORECASE,
)
ELASTIC_ECHO_BANNER_RE = re.compile(
    r"(?:echo[^a-z0-9\r\n]{0,3}={3}[^=\r\n]{1,80}={3}[^a-z0-9\r\n;]{0,3};.*){3}",
    re.IGNORECASE,
)

# Standard corporate workstation prefixes suppressed from standalone commercial LLM API alerts
WORKSTATION_HOST_PREFIXES: tuple[str, ...] = (
    "laptop-",
    "wkstn-",
    "dev-ai-gw-",
    "macbook-",
    "desktop-",
)

def _is_valid_ip_address(value: str) -> bool:
    """Return True if value parses cleanly as an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _is_known_llm_api_dest(dest: str) -> bool:
    """Return True if dest matches a known commercial LLM API domain."""
    low = dest.strip().rstrip(".").lower()
    if not low:
        return False
    return any(low == d or low.endswith(f".{d}") for d in KNOWN_LLM_API_DOMAINS)


def _is_allowlisted_host_or_ip(
    source_host: str,
    allowlist: list[str] | set[str] | tuple[str, ...] | None,
) -> bool:
    """Return True if source_host matches an operator-supplied IP, CIDR, exact hostname, or glob pattern."""
    if not allowlist or not source_host:
        return False
    cleaned = source_host.strip()
    low = cleaned.lower()
    try:
        src_ip = ipaddress.ip_address(cleaned)
    except ValueError:
        src_ip = None
    for entry in allowlist:
        token = entry.strip()
        if not token:
            continue
        if src_ip is not None:
            try:
                if src_ip in ipaddress.ip_network(token, strict=False):
                    return True
                continue
            except ValueError:
                pass
        if fnmatch.fnmatchcase(low, token.lower()):
            return True
    return False


def _is_allowlisted_scanner_ip(
    source_host: str,
    authorized_scanner_ips: list[str] | set[str] | tuple[str, ...] | None,
) -> bool:
    """Return True if source_host matches an operator-supplied authorized scanner IP or CIDR."""
    return _is_allowlisted_host_or_ip(source_host, authorized_scanner_ips)

# Risk-Based Alerting (RBA) weights per detection reason (alert >= 70, hunt >= 45, info < 45)
REASON_RISK_WEIGHTS: dict[str, int] = {
    "malicious_llm_relay_c2": 95,
    "artex_console_or_host_forensics": 95,
    "post_exploit_ad_or_followon_c2": 95,
    "adcs_esc1_san_mismatch": 90,
    "adcs_pkinit_cert_impersonation": 85,
    "idp_spray_then_success": 95,
    "idp_mfa_fatigue_or_2fa_tampering": 90,
    "idp_sp_secret_guess_then_success": 90,
    "idp_sp_multi_ip_replay": 85,
    "agentic_server_callback_on_probe": 90,
    "k8s_privileged_pod_staging": 90,
    "linux_fileless_memfd_or_kworker_masquerade": 90,
    "post_exploit_persistence_or_container_escape": 85,
    "mcp_offensive_tool_or_config_abuse": 85,
    "dll_sideload_relocated_binary_with_config": 90,
    "cloud_ec2_role_external_replay": 90,
    "cloud_raw_sigv4_non_sdk_ua": 85,
    "cloud_multi_identity_from_single_ip": 90,
    "known_artex_artifact": 90,
    "web_ssrf_or_upload_webshell": 85,
    "cloud_ec2_userdata_or_ssm_burst": 85,
    "ad_ntlm_relay_or_ldap_kerb_enum": 85,
    "socks_chisel_pivot_tunnel_mesh": 85,
    "dns_oob_callback_after_probe": 85,
    "config_and_secret_file_harvest_burst": 85,
    "jwt_alg_none_spray": 85,
    "cloud_sp_fail_to_vault_pivot": 85,
    "web_parent_shell_spawn": 85,
    "idp_sp_multi_resource_fanout": 80,
    "idp_probe_registration_or_workflow_abuse": 80,
    "idp_federated_trust_probe": 80,
    "agentic_lateral_fanout_smb_winrm": 80,
    "cloud_stolen_key_multi_service_enum": 80,
    "llm_api_key_harvesting": 80,
    "unit42_agentic_canary_probe": 80,
    "edr_sensor_enumeration": 80,
    "cloud_iam_privilege_burst": 80,
    "cloud_secret_search_or_dryrun_burst": 80,
    "web_error_correction_pivot": 80,
    "web_memory_corruption_crash_loop": 80,
    "nemesiis_aspnet_rce_or_machinekey_harvest": 85,
    "elastic_intent_id_or_echo_banner_session": 75,
    "on_box_compiler_in_staging_path": 75,
    "webhook_exfil_egress": 75,
    "agentic_default_port": 75,
    "agentic_user_agent_burst": 60,
    "edge_vpn_rapid_spray": 75,
    "edge_appliance_path_probe": 75,
    "endpoint_compressed_recon_burst": 75,
    "spec_driven_api_targeting": 75,
    "distributed_proxy_pool_probe": 75,
    "leaked_intent_id_sequence": 75,
    "multi_account_credential_spray": 75,
    "llm_sawtooth_context_flow": 70,
    "canary_deception_tripwire": 100,
    "causal_tls_action_loop": 75,
    "encrypted_tls_agent_turn_loop": 65,
    "browser_ua_stack_impersonation": 65,
    "malformed_llm_browser_ua_cluster": 60,
    "web_error_handling_calibration": 70,
    "graphql_or_ai_mcp_discovery_probe": 60,
    "ai_mcp_live_surface_engagement": 20,
    "ja4_client_stack_whiplash": 60,
    "ja4_proxy_collapse_multi_ua": 60,
    "touch_and_bail_edr_evasion": 70,
    "multi_worker_redundant_recon": 65,
    "think_act_bimodal_cadence": 65,
    "ua_diversity_on_errors": 65,
    "llm_api_egress": 65,
    "llm_cli_context_idioms": 60,
    "write_then_readback_verification": 60,
    "ai_agent_spawns_offensive_tool": 55,
    "automated_error_retry_loop": 25,
    "machine_speed_burst": 20,
    "low_jitter_programmatic_cadence": 20,
}


def compute_risk_score(reasons: list[str]) -> tuple[int, str]:
    """Compute Risk-Based Alerting (RBA) score (0-100) and tier (`alert`, `hunt`, `info`)."""
    score = min(100, sum(REASON_RISK_WEIGHTS.get(r, 30) for r in reasons))
    if score >= 70:
        return score, "alert"
    if score >= 45:
        return score, "hunt"
    return score, "info"


# Pure statistical/cadence helper modifiers that amplify confidence but do not constitute
# standalone MITRE ATT&CK tactics for 3-tactics-in-15m kill-chain compression.
NON_TACTIC_MODIFIER_REASONS: frozenset[str] = frozenset(
    {
        "automated_error_retry_loop",
        "machine_speed_burst",
        "low_jitter_programmatic_cadence",
        "think_act_bimodal_cadence",
        "agentic_user_agent_burst",
        "ua_diversity_on_errors",
    }
)

# Canonical MITRE ATT&CK tactic mapping for machine-speed "3+ tactics in 15 minutes" kill-chain compression
MITRE_TACTIC_BY_REASON: dict[str, tuple[str, ...]] = {
    "spec_driven_api_targeting": ("TA0043:Reconnaissance",),
    "graphql_or_ai_mcp_discovery_probe": ("TA0043:Reconnaissance",),
    "ai_mcp_live_surface_engagement": ("TA0043:Reconnaissance",),
    "edge_appliance_path_probe": ("TA0043:Reconnaissance",),
    "unit42_agentic_canary_probe": ("TA0043:Reconnaissance",),
    "idp_federated_trust_probe": ("TA0043:Reconnaissance",),
    "web_error_handling_calibration": ("TA0043:Reconnaissance",),
    "leaked_intent_id_sequence": ("TA0043:Reconnaissance",),
    "web_error_correction_pivot": ("TA0001:Initial Access",),
    "web_ssrf_or_upload_webshell": ("TA0001:Initial Access",),
    "web_memory_corruption_crash_loop": ("TA0001:Initial Access",),
    "nemesiis_aspnet_rce_or_machinekey_harvest": ("TA0001:Initial Access", "TA0006:Credential Access"),
    "elastic_intent_id_or_echo_banner_session": ("TA0002:Execution",),
    "edge_vpn_rapid_spray": ("TA0001:Initial Access",),
    "jwt_alg_none_spray": ("TA0001:Initial Access",),
    "canary_deception_tripwire": ("TA0001:Initial Access",),
    "idp_spray_then_success": ("TA0001:Initial Access", "TA0006:Credential Access"),
    "web_parent_shell_spawn": ("TA0002:Execution",),
    "write_then_readback_verification": ("TA0002:Execution",),
    "known_artex_artifact": ("TA0002:Execution",),
    "ai_agent_spawns_offensive_tool": ("TA0002:Execution",),
    "post_exploit_persistence_or_container_escape": ("TA0003:Persistence", "TA0004:Privilege Escalation"),
    "mcp_offensive_tool_or_config_abuse": ("TA0002:Execution", "TA0003:Persistence"),
    "idp_probe_registration_or_workflow_abuse": ("TA0003:Persistence",),
    "k8s_privileged_pod_staging": ("TA0004:Privilege Escalation",),
    "cloud_iam_privilege_burst": ("TA0004:Privilege Escalation",),
    "linux_fileless_memfd_or_kworker_masquerade": ("TA0005:Defense Evasion",),
    "dll_sideload_relocated_binary_with_config": ("TA0005:Defense Evasion",),
    "edr_sensor_enumeration": ("TA0005:Defense Evasion",),
    "touch_and_bail_edr_evasion": ("TA0005:Defense Evasion",),
    "browser_ua_stack_impersonation": ("TA0005:Defense Evasion",),
    "ja4_client_stack_whiplash": ("TA0005:Defense Evasion",),
    "ja4_proxy_collapse_multi_ua": ("TA0005:Defense Evasion",),
    "on_box_compiler_in_staging_path": ("TA0005:Defense Evasion",),
    "distributed_proxy_pool_probe": ("TA0005:Defense Evasion",),
    "malformed_llm_browser_ua_cluster": ("TA0005:Defense Evasion",),
    "config_and_secret_file_harvest_burst": ("TA0006:Credential Access",),
    "cloud_secret_search_or_dryrun_burst": ("TA0006:Credential Access",),
    "cloud_sp_fail_to_vault_pivot": ("TA0006:Credential Access",),
    "llm_api_key_harvesting": ("TA0006:Credential Access",),
    "idp_mfa_fatigue_or_2fa_tampering": ("TA0006:Credential Access",),
    "idp_sp_secret_guess_then_success": ("TA0006:Credential Access",),
    "idp_sp_multi_ip_replay": ("TA0006:Credential Access",),
    "multi_account_credential_spray": ("TA0006:Credential Access",),
    "post_exploit_ad_or_followon_c2": ("TA0006:Credential Access", "TA0011:Command and Control"),
    "adcs_esc1_san_mismatch": ("TA0004:Privilege Escalation", "TA0006:Credential Access"),
    "adcs_pkinit_cert_impersonation": ("TA0006:Credential Access", "TA0008:Lateral Movement"),
    "ad_ntlm_relay_or_ldap_kerb_enum": ("TA0006:Credential Access",),
    "cloud_ec2_userdata_or_ssm_burst": ("TA0006:Credential Access",),
    "cloud_ec2_role_external_replay": ("TA0006:Credential Access",),
    "cloud_raw_sigv4_non_sdk_ua": ("TA0005:Defense Evasion", "TA0006:Credential Access"),
    "endpoint_compressed_recon_burst": ("TA0007:Discovery",),
    "multi_worker_redundant_recon": ("TA0007:Discovery",),
    "llm_cli_context_idioms": ("TA0007:Discovery",),
    "cloud_stolen_key_multi_service_enum": ("TA0007:Discovery",),
    "cloud_multi_identity_from_single_ip": ("TA0007:Discovery",),
    "agentic_lateral_fanout_smb_winrm": ("TA0008:Lateral Movement",),
    "idp_sp_multi_resource_fanout": ("TA0008:Lateral Movement",),
    "malicious_llm_relay_c2": ("TA0011:Command and Control",),
    "llm_api_egress": ("TA0011:Command and Control",),
    "socks_chisel_pivot_tunnel_mesh": ("TA0011:Command and Control",),
    "agentic_server_callback_on_probe": ("TA0011:Command and Control",),
    "dns_oob_callback_after_probe": ("TA0011:Command and Control",),
    "causal_tls_action_loop": ("TA0011:Command and Control",),
    "llm_sawtooth_context_flow": ("TA0011:Command and Control",),
    "encrypted_tls_agent_turn_loop": ("TA0011:Command and Control",),
    "artex_console_or_host_forensics": ("TA0011:Command and Control",),
    "agentic_default_port": ("TA0011:Command and Control",),
    "webhook_exfil_egress": ("TA0010:Exfiltration",),
}


def _reasons_to_mitre_tactics(reasons: list[str]) -> list[str]:
    tactics: set[str] = set()
    for reason in reasons:
        for tac in MITRE_TACTIC_BY_REASON.get(reason, ()):
            tactics.add(tac)
    return sorted(tactics)

SELF_HOSTED_LLM_PATH_RE = re.compile(
    r"(/v1/chat/completions|/v1/messages|/v1/responses|/api/chat|/api/generate)$",
    re.IGNORECASE,
)

OAST_ALWAYS_ALERT_DOMAINS: tuple[str, ...] = (
    "oast.live",
    "oast.fun",
    "oast.me",
    "interact.sh",
    "dnslog.cn",
)
DEV_WEBHOOK_DEBUG_DOMAINS: tuple[str, ...] = (
    "webhook.site",
    "requestbin",
)
WEBHOOK_EXFIL_DOMAINS: tuple[str, ...] = OAST_ALWAYS_ALERT_DOMAINS + DEV_WEBHOOK_DEBUG_DOMAINS

INTERACTIVE_DEV_BROWSER_PROC_RE = re.compile(
    r"^(?:chrome|msedge|firefox|brave|safari|opera|vivaldi|arc|postman|insomnia|code|code-insiders)(?:\.exe)?$",
    re.IGNORECASE,
)
HEADLESS_BROWSER_FLAG_RE = re.compile(
    r"(?:--headless|--dump-dom|--remote-debugging-(?:port|pipe))",
    re.IGNORECASE,
)

# Expected recon/probing reasons suppressed for operator-allowlisted scanner IPs/CIDRs (`--scanner-ip`).
# High-severity exploitation, C2, webshell, SSRF, and canary-tripwire reasons are NEVER suppressed so a
# compromised scanner appliance still alerts immediately.
AUTHORIZED_SCANNER_SUPPRESSED_REASONS: frozenset[str] = frozenset(
    {
        "spec_driven_api_targeting",
        "unit42_agentic_canary_probe",
        "web_error_handling_calibration",
        "graphql_or_ai_mcp_discovery_probe",
        "ai_mcp_live_surface_engagement",
        "edge_appliance_path_probe",
        "ua_diversity_on_errors",
        "agentic_user_agent_burst",
        "ja4_client_stack_whiplash",
        "ja4_proxy_collapse_multi_ua",
        "malformed_llm_browser_ua_cluster",
        "think_act_bimodal_cadence",
        "multi_worker_redundant_recon",
        "browser_ua_stack_impersonation",
    }
)

# Server-only C2/exfil bot APIs (e.g. Hermes Agent Telegram C2 — suppressed on user workstations)
SERVER_ONLY_BOT_C2_DOMAINS: tuple[str, ...] = (
    "api.telegram.org",
)

KNOWN_AGENTIC_PORTS: set[int] = {8787, 8788, 8790, 8890}

AGENTIC_USER_AGENTS: tuple[str, ...] = (
    "norma/",
    "artex-enrich/",
    "rex_enrich",
    "artex-readonly/",
    "artex-worker/",
    "artex-audit/",
    "artex-pentest/",
    "artex-verify/",
    "artex-spawn/",
    "artex-selfupdate",
    "artex-update-check",
    "artex-i",
    "artex/1.0",
    "artexverify/",
    "mozilla/5.0 (artex)",
    "mozilla/5.0 artex",
    "artex-authorized-pentest",
    "artex-auth-pentest",
    "security-testing; authorized",
    "llmleak-redteam/",
    "authorized-security-research/",
    "authorized-exposure-audit/",
    "authorised-scan",
    "vulnerability-disclosure-policy-review",
    "recon-audit",
    "spa-api-recon",
    "reconprobe/",
    "azure-toolkit/1.0",
    "hexstrike-",
    "cyberstrikeai-",
    "strix/",
    "shannon/",
    "openbullet/",
    "qwen-code/",
    "kimi-cli/",
    "opencode/",
    # Note: Dual-use personal AI assistant UAs (e.g. `hermes-agent/`) are excluded from
    # standalone HTTP UA alerts (kept in endpoint AI_AGENT_PARENT_RE & server-only Telegram C2).
    "redamon-aisurfacerecon/",
    "fuzz faster u fool",
    "artexprobe",
    "artex-probe",
    "headlesschrome",
    "nuclei",
    "norma-agent",
    "artex/",
    "scopeweaver",
    "python-httpx",
    "go-http-client",
)

# High-confidence explicit framework UAs that warrant immediate flagging even on a single hit
EXPLICIT_FRAMEWORK_UAS: tuple[str, ...] = (
    "norma/",
    "artex-enrich/",
    "rex_enrich",
    "artex-readonly/",
    "artex-worker/",
    "artex-audit/",
    "artex-pentest/",
    "artex-verify/",
    "artex-spawn/",
    "artex-selfupdate",
    "artex-update-check",
    "artex/1.0",
    "artexverify/",
    "mozilla/5.0 (artex)",
    "artex-authorized-pentest",
    "artex-auth-pentest",
    "llmleak-redteam/",
    "authorized-security-research/",
    "authorized-exposure-audit/",
    "authorised-scan",
    "vulnerability-disclosure-policy-review",
    "spa-api-recon",
    "reconprobe/",
    "hexstrike-",
    "cyberstrikeai-",
    "strix/",
    "shannon/",
    "openbullet/",
    "qwen-code/",
    "kimi-cli/",
    "opencode/",
    # Note: Dual-use personal AI assistant UAs (e.g. `hermes-agent/`) are excluded from
    # standalone HTTP UA alerts (kept in endpoint AI_AGENT_PARENT_RE & server-only Telegram C2).
    "redamon-aisurfacerecon/",
)

# Token-bounded Dragos/CloudTrail ARTEX UAs (avoids unanchored `smartex-agent` / `smartex-judge-*` FPs)
EXPLICIT_BOUNDED_ARTEX_UA_RE = re.compile(
    r"(?:^|[^a-z0-9_])artex-(?:agent(?=$|[^a-z0-9_])|judge-[a-z0-9_-]+)",
    re.IGNORECASE,
)

# Behavioral catch-all for LLM-invented "self-proclaimed authorized" scanner User-Agents
# (e.g. BushidoToken 2026-11-20 & Unit 42: authorized-exposure-audit/6, authorised-scan, security-testing; authorized)
SELF_PROCLAIMED_AUTH_UA_RE = re.compile(
    r"authori[sz]ed[-_ ;/]+(?:scan|audit|pentest|exposure|security|recon|research|testing)",
    re.IGNORECASE,
)

# Zero-IOC behavioral detector for syntactically malformed / truncated browser User-Agents improvised by LLMs
# (never emitted by real Chrome/Firefox/Safari/Edge/Googlebot; requires >=2 distinct variants per source IP).
MALFORMED_LLM_BROWSER_UA_RE = re.compile(
    r"^(?:Chrome|Firefox|Safari|Edge)(?:/\d{1,3}(?:\.\d{1,4})?)?$"
    r"|^Mozilla/5\.0\s+(?:Chrome/\d|Gecko$|AppleWebKit/[\d.]+$)"
    r"|^Mozilla/5\.0\s+\((?:Windows NT [\d.]+(?:;\s*Win64;\s*x64)?|X11;\s*Linux(?:\s+x86_64)?|Macintosh;\s*Intel Mac OS X[^)]*)\)$"
    r"|^Mozilla/5\.0\s+\(compatible;\s*Googlebot\)$"
    r"|(?<![A-Za-z0-9_-])Chrome/\d{2,3}(?:\.\d{1,3})?(?=\s|$)"
    r"|AppleWebKit/537\.36\s+Chrome/",
    re.IGNORECASE,
)

SPEC_HARVEST_PATH_RE = re.compile(
    r"(\.js\.map|/openapi\.json|/swagger\.json|/redoc\b|runtime-config\.json|app-config\.json)",
    re.IGNORECASE,
)

EDGE_PROBE_PATH_RE = re.compile(
    r"(/(\+cscoe\+|\+webvpn\+|vpn|nf/auth|logon/logonpoint|p/u|global-protect|ssl-vpn|my\.policy|tmui|mgmt/tm|nitro/v1))",
    re.IGNORECASE,
)

SENSITIVE_WEB_PIVOT_RE = re.compile(
    r"(/\.env(?![._-]?(?:example|sample|template|dist)\b)(?:/|$)"
    r"|/(?:admin|config|debug|secrets|export|backup)"
    r"(?:/|$|\.(?:json|ya?ml|ini|conf|cfg|php\d?|jsp|aspx?|sql|bak|zip|tar|gz)$)"
    r"|/\.git(?:/|$)"
    r"|/shell\.php(?:/|$)|/cmd\.jsp(?:/|$)"
    r"|/api/v\d+/(?:secrets|export|users|token)(?:/|$))",
    re.IGNORECASE,
)

EDR_DISCOVERY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "edr_sensor_probe",
        re.compile(
            r"\b(csfalcon\w*|crowdstrike\w*|sentinelagent\w*|cbdefense\w*|defender\w*|windefend\w*|sysmon\w*|mdatp\w*|edr)\b"
            r".*(query|status|sc\s+query|get-service|tasklist|ps\s|pgrep|systemctl)",
            re.IGNORECASE,
        ),
    ),
    (
        "edr_sensor_probe_rev",
        re.compile(
            r"(sc\s+query|get-service|tasklist|systemctl\s+status|pgrep)"
            r".*\b(csfalcon\w*|crowdstrike\w*|sentinel\w*|carbonblack\w*|windefend\w*|sysmon\w*|falcon-sensor|mdatp\w*)\b",
            re.IGNORECASE,
        ),
    ),
]
BENIGN_EDR_INSTALLER_RE = re.compile(
    r"(?:MdeInstallerWrapper\.py|Microsoft\.Azure\.AzureDefenderForServers|AzureSecurityCenter|mdatp_onboarding)",
    re.IGNORECASE,
)

RECON_CMD_RE = re.compile(
    r"\b(whoami|id|uname|ipconfig|ifconfig|ip\s+(?:a|addr|route)|nltest|net\s+user|net\s+group|net\s+localgroup|"
    r"systeminfo|hostname|quser|qwinsta|arp\s+-a|route\s+print|ss\s+-|netstat|ps\s+(?:-?aux\w*|-ef\w*)|"
    r"aws\s+sts|aws\s+iam|aws\s+s3|az\s+account|az\s+ad|az\s+keyvault|gcloud\s+auth|kubectl\s+get|"
    r"gh\s+auth|sc\s+query|tasklist|get-service|get-aduser)\b|/etc/passwd",
    re.IGNORECASE,
)

# High-confidence web/appliance daemon parents (any shell spawn is suspicious)
# Exact / versioned daemon basename matcher (prevents path-substring FPs like /home/passenger/deploy.sh or /srv/puma-docs/build.sh)
WEB_PARENT_BASE_RE = re.compile(
    r"^(?:w3wp\.exe|nginx(?:\.exe)?|httpd(?:\.exe)?|apache\d*(?:\.exe)?|php-fpm[\d.]*|php-cgi[\d.]*(?:\.exe)?|tomcat\d*(?:\.exe)?|nitro|restjavad|sqlservr\.exe|postgres|mysqld|mariadbd|puma|unicorn|unicorn_rails|passenger)$",
    re.IGNORECASE,
)

# Noisy runtime parents (java/node/bun/deno/php/ruby spawn shells legitimately in CI/builds; require suspicious shell args)
RUNTIME_WEB_PARENTS: tuple[str, ...] = (
    "java",
    "java.exe",
    "node",
    "node.exe",
    "bun",
    "bun.exe",
    "deno",
    "deno.exe",
    "php",
    "php.exe",
    "ruby",
    "ruby.exe",
)
RUBY2SHELL_CHARSET_RE = re.compile(r"charset\s*=\s*\"?(?:iso[-_]?8859[-_]?1|windows[-_]?1252|latin[-_]?1)\b", re.IGNORECASE)
RUBY2SHELL_EXPANSION_RE = re.compile(r"(?:(?:%df){4,}|ß{4,}|(?:\\xdf){4,}|(?:\\u00df){4,})", re.IGNORECASE)
SUSPICIOUS_RUNTIME_SHELL_ARG_RE = re.compile(
    r"(whoami|\bid\b|nltest|sc\s+query|curl\s|wget\s|invoke-webrequest|-enc(?:odedcommand)?\s|base64|/dev/tcp|"
    r"\b(?:nc|ncat|socat)\s|\bmkfifo\b|kubectl\s+get\s+secrets?|/var/run/secrets/kubernetes\.io/serviceaccount/token|"
    r"/proc/(?:self|\d+)/environ|\b(?:python3?|perl|ruby)\s+-[ce]\s|\bphp\s+-r\s)",
    re.IGNORECASE,
)
SUSPICIOUS_RUNTIME_NON_FETCH_ARG_RE = re.compile(
    r"(whoami|\bid\b|nltest|sc\s+query|invoke-webrequest|-enc(?:odedcommand)?\s|base64|/dev/tcp|"
    r"\b(?:nc|ncat|socat)\s|\bmkfifo\b|kubectl\s+get\s+secrets?|/var/run/secrets/kubernetes\.io/serviceaccount/token|"
    r"/proc/(?:self|\d+)/environ|\b(?:python3?|perl|ruby)\s+-[ce]\s|\bphp\s+-r\s)",
    re.IGNORECASE,
)
BENIGN_TANIUM_COMPLY_RE = re.compile(
    r"tanium\s*client[/\\]extensions[/\\]comply[/\\]runtime_support[/\\]",
    re.IGNORECASE,
)
BENIGN_JETBRAINS_SHELL_RE = re.compile(
    r"--rcfile\s+\S*bash-integration\.bash(?:\s|$)",
    re.IGNORECASE,
)
RUNTIME_SHELL_NEVER_EXEMPT_RE = re.compile(
    r"(kubectl|/var/run/secrets|/proc/|/dev/tcp|curl\s|wget\s|invoke-webrequest|-enc(?:odedcommand)?\s|"
    r"base64|\b(?:nc|ncat|socat)\s|\bmkfifo\b|\b(?:python3?|perl|ruby)\s+-[ce]\s|\bphp\s+-r\s)",
    re.IGNORECASE,
)


def _is_benign_runtime_shell_cmd(parent_base: str, cmd_raw: str) -> bool:
    """Strictly allowlist unchained Java-parent Tanium Comply / JetBrains terminal init shells without exploit tokens."""
    if parent_base not in {"java", "java.exe"}:
        return False
    if SHELL_CHAIN_OR_PIPE_RE.search(cmd_raw) or RUNTIME_SHELL_NEVER_EXEMPT_RE.search(cmd_raw):
        return False
    return bool(BENIGN_TANIUM_COMPLY_RE.search(cmd_raw) or BENIGN_JETBRAINS_SHELL_RE.search(cmd_raw))
SHELL_CHAIN_OR_PIPE_RE = re.compile(r"(?:;|&&|\|\||\||`|\$\()")
HTTP_URL_TOKEN_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

SHELL_CHILD_BASES: frozenset[str] = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "pwsh",
        "bash",
        "sh",
        "dash",
        "zsh",
    }
)
# Direct interpreter / downloader children spawned by web daemons (nginx/w3wp/httpd/php-fpm)
WEB_DAEMON_EXTRA_CHILDREN: frozenset[str] = frozenset(
    {
        "python",
        "python3",
        "perl",
        "php",
        "curl",
        "wget",
        "socat",
        "certutil.exe",
        "wmic.exe",
    }
)

CLOUD_IAM_HIGH_RISK_ACTIONS: set[str] = {
    "addserviceprincipalcredentials",
    "addapplicationpassword",
    "consenttoapplication",
    "addapproleassignment",
    "createaccesskey",
    "attachrolepolicy",
    "putrolepolicy",
    "updateassumerolepolicy",
    "passrole",
    "createkeypair",
    "allocateaddress",
    "runinstances",
    "grant_oauth_consent",
    "create_service_principal",
    "getsecretvalue",
    "keyvault_secret_get",
    "setiampolicy",
    "createserviceaccountkey",
    "generateaccesstoken",
    "generateidtoken",
    "signjwt",
    "signblob",
    "impersonateserviceaccount",
}

CLOUD_SECRET_SEARCH_RE = re.compile(r"(password|akia|secret|token|bearer|limit=1000)", re.IGNORECASE)

# Generalized synthetic negative-control canary stems on 4xx responses (defeats mutated LLM canaries beyond zzq)
MUTATED_CANARY_STEM_RE = re.compile(
    r"(?:non[-_]?existent|no[-_]?such[-_]?(?:user|acct|account|key|item|path|file|page)|"
    r"not[-_]?a[-_]?(?:user|valid|real)|does[-_]?not[-_]?exist|zzz[a-z0-9]{4,}|"
    r"fake[-_]?user[-_]?[0-9a-f]{2,}|invalid[-_]?user[-_]?test)",
    re.IGNORECASE,
)

# API/admin path guard for write-then-readback verification (avoids FPs on normal POST /cart -> GET /cart or /api/search)
API_VERIFY_PATH_RE = re.compile(
    r"(/api/|/v[0-9]+/|/documents|/config|/users|/roles|/settings|/policies|/secrets|/admin/)",
    re.IGNORECASE,
)
READONLY_POST_PATH_RE = re.compile(
    r"/(?:search|query|filter|lookup|graphql|autocomplete|suggest|health|metrics)(?:/|$)",
    re.IGNORECASE,
)
STATIC_ASSET_PATH_RE = re.compile(
    r"(?:/favicon\.ico|/robots\.txt|\.(?:png|jpe?g|gif|svg|ico|css|css\.map|js|woff2?|ttf|eot))$",
    re.IGNORECASE,
)
UUID_SEG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
PROBE_SLUG_EXT_RE = re.compile(r"\.(?:php\d?|json|html?|jsp|aspx?|txt|xml|bak)$", re.IGNORECASE)
YEAR_TOKEN_RE = re.compile(r"(?:19|20)\d{2}")


def _is_high_entropy_probe_slug(path: str) -> bool:
    """Detect keyword-free random-slug control-404 / soft-404 calibration paths (e.g. /k9x2m8q4p1, /a7f3b9c2.php).

    Strictly excludes standard UUIDs, pure numeric IDs, static assets, and normal human/date slugs.
    """
    base = path.split("?", 1)[0].rstrip("/")
    if not base or STATIC_ASSET_PATH_RE.search(base):
        return False
    seg = base.rsplit("/", 1)[-1]
    if not seg or UUID_SEG_RE.match(seg) or seg.isdigit() or YEAR_TOKEN_RE.search(seg):
        return False
    stem = PROBE_SLUG_EXT_RE.sub("", seg)
    if len(stem) < 7 or "-" in stem or "_" in stem:
        return False
    if not stem.isalnum():
        return False
    digits = sum(c.isdigit() for c in stem)
    letters = sum(c.isalpha() for c in stem)
    return digits >= 2 and letters >= 2 and len(set(stem.lower())) >= 6

# Cloud IAM / Microsoft Graph / Key Vault, AWS Secrets, & GCP IAM/Secret Manager REST path & CLI escalation patterns
CLOUD_IAM_PATH_OR_CMD_RE = re.compile(
    r"(?:/get-secret-value|\bget-secret-value\b|/create-access-key|\bcreate-access-key\b|"
    r"/attach-role-policy|\battach-role-policy\b|/put-role-policy|\bput-role-policy\b|"
    r"/update-assume-role-policy|/addpassword|/addkey|/admin/consent|/approleassignments|"
    r"/oauth2permissiongrants|listaccountsas|\bgetsecret\b|\blistsecrets\b|"
    r"scm\.azurewebsites\.net|/deployments/validate|cognitoidentitycredentials|"
    r"secrets\s+versions\s+access|iam\s+service-accounts\s+keys\s+create|"
    r"add-iam-policy-binding|impersonate-service-account)",
    re.IGNORECASE,
)

# Unsigned JWT ("alg":"none") SSO spray (ThreatDefence — base64url header eyJhbGciOiJub25l)
JWT_ALG_NONE_RE = re.compile(r'(eyJhbGciOiJub25l|"alg"\s*:\s*"none")', re.IGNORECASE)

# IdP (Okta / Entra ID / Duo / PingFederate / Google Workspace) 2FA fatigue, factor tampering, & SP client-secret guessing patterns
IDP_MFA_FAIL_RE = re.compile(
    r"(deny_push|verification_error|auth_via_mfa.*(?:fail|error|deny)|mfa_denied|invalid_otp|"
    r"err_500121|err_50074|mfa_challenge_failed|duo_mfa_denied|denied_by_user|no_response|"
    r"pingid.*(?:fail|reject|deny)|mfa_rejected|second_factor_failure|challenge_failed)",
    re.IGNORECASE,
)
IDP_MFA_TAMPER_RE = re.compile(
    r"(user\.mfa\.factor\.(?:activate|deactivate|reset_all|update)|"
    r"register\s+security\s+info|user\s+registered\s+security\s+info|"
    r"user\s+deleted\s+security\s+info|mfa\.attempt_bypass|"
    r"duo_fraud_reported|fraud_reported|user_marked_fraud|"
    r"duo_admin:(?:phone_create|bypass_create|token_create|2fa_device_enroll)|"
    r"pingid_device_paired|mfa_device_enrolled|"
    r"gws_(?:login|admin):(?:2sv_disable|2sv_enroll|recovery_phone_edit|recovery_email_edit|add_recovery_phone))",
    re.IGNORECASE,
)
IDP_SP_SECRET_FAIL_RE = re.compile(
    r"(err_7000215|err_7000222|invalid_client_secret|invalid_client)",
    re.IGNORECASE,
)
# Okta Threat Intel (Oct/Nov 2026): high-velocity user.risk.detect, Workflows invoke-URL/clientToken abuse, wildcard OAuth callbacks
# + Microsoft Entra ID (AIR-DS-2026-001 Mizan Chain): permanent Global Admin outside PIM, app/SP credential backdoors, self-named pentest apps
IDP_WORKFLOW_OR_OAUTH_ABUSE_RE = re.compile(
    r"(workflows\.user\.invoke|/api/flo/|clienttoken=|"
    r"redirect_uri=[^&\s]*(?:\*|%2a|[./:@](?:interact\.sh|oast\.[a-z]{2,10}|webhook\.site|sslip\.io|nip\.io|xip\.io|traefik\.me)(?![a-z0-9.\-]))|"
    r"add member to role outside of pim.*(?:global administrator|privileged role administrator|application administrator|cloud application administrator)|"
    r"(?:update|create) application\s*[-–—]\s*certificates and secrets management|"
    r"add service principal credentials|"
    r"(?:add|create) (?:application|service principal)\b.*\b(?:pentest|pen-test|redteam|artex|exploit)[-_a-z0-9]*)",
    re.IGNORECASE,
)
IDP_RISK_DETECT_RE = re.compile(r"user\.risk\.detect", re.IGNORECASE)
OAUTH_CLIENT_ID_RE = re.compile(r"(?:client_id|clientid|audience|sp_entity_id|relay_party)[=:]\s*([a-z0-9._:/-]{3,80})", re.IGNORECASE)
OAUTH_PATH_OR_ERROR_RE = re.compile(
    r"(/oauth2?/authorize|/oidc/|/saml|/sso/|invalid_client|unauthorized_client|invalid_scope|"
    r"invalid_redirect_uri|illegal_redirect_uri|access_denied|acr_values|prompt=none)",
    re.IGNORECASE,
)
IDP_FRESH_SIGNUP_RE = re.compile(r"(user\.lifecycle\.create|user\.account\.register|auth0_signup|/oauth/register)", re.IGNORECASE)

# Amazon MadPot (Nov 2026): Self-funding LLM API-key harvesting across env/files/shell history
LLM_API_KEY_HARVEST_RE = re.compile(
    r"(\b(?:OPENAI|ANTHROPIC|DEEPSEEK|GEMINI|XAI|OPENROUTER|MOONSHOT|DASHSCOPE)_API_KEY\b|"
    r"\bsk-(?:ant|proj|or-v1)-[a-z0-9_-]*|(?:/\.claude|/\.anthropic|/\.codex|~/?\.(?:claude|anthropic|codex))\b)",
    re.IGNORECASE,
)

# Fork-agnostic blind-spot pivots: stolen valid cloud keys (0 AccessDenied), GraphQL/MCP discovery,
# rapid config/credential file harvesting, and custom-domain OOB DNS callbacks after web probing.
CLOUD_SERVICE_TOKEN_RE = re.compile(
    r"\b(sts|iam|secretsmanager|secretmanager|cloudresourcemanager|iamcredentials|"
    r"s3|ec2|kms|rds|eks|lambda|bedrock|cloudtrail|cognito|ssm|keyvault|graph|arm|"
    r"compute|storage|pubsub|bigquery|container|artifactregistry)\b",
    re.IGNORECASE,
)
CLOUD_HIGH_VALUE_SERVICES: frozenset[str] = frozenset(
    {
        "iam",
        "secretsmanager",
        "secretmanager",
        "iamcredentials",
        "cloudresourcemanager",
        "kms",
        "bedrock",
        "keyvault",
        "cognito",
        "ssm",
    }
)
CLOUD_IAC_AUTOMATION_UA_RE = re.compile(
    r"(terraform|ansible|cloudcustodian|aws-config|datadog|wiz\.io|orca-security|prisma-cloud)",
    re.IGNORECASE,
)
# ARTEX Research Datasets (Dec 2026): Hand-rolled SigV4 signing from raw Python urllib/requests/curl
# when awscli/boto3 is not installed, plus self-proclaimed LLM AssumeRole session names.
CLOUD_RAW_SIGV4_NON_SDK_UA_RE = re.compile(
    r"(?:^|\[|\s)(?:python-urllib/\d|python-requests/\d|curl/\d)",
    re.IGNORECASE,
)
CLOUD_OFFENSIVE_ROLE_SESSION_RE = re.compile(
    r"assumed-role/[^/\s]+/(?:exploit|pentest|pen-test|redteam|red-team|artex|pwn)(?:[-_a-z0-9]*)?$",
    re.IGNORECASE,
)
_AWS_USER_ARN_RE = re.compile(
    r"^arn:aws(?:-cn|-us-gov)?:(?:iam|sts)::\d+:(?:user|federated-user)/(?:.+/)?([^/\s]+)$",
    re.IGNORECASE,
)
_AWS_ASSUMED_ROLE_ARN_RE = re.compile(
    r"^arn:aws(?:-cn|-us-gov)?:(?:iam|sts)::\d+:assumed-role/([^/\s]+)/([^/\s]+)$",
    re.IGNORECASE,
)
_AWS_ROLE_ARN_RE = re.compile(
    r"^arn:aws(?:-cn|-us-gov)?:(?:iam|sts)::\d+:role/(?:.+/)?([^/\s]+)$",
    re.IGNORECASE,
)
_AWS_ROOT_ARN_RE = re.compile(r"^arn:aws(?:-cn|-us-gov)?:(?:iam|sts)::\d+:root$", re.IGNORECASE)


def _canonical_cloud_identity(actor: str) -> str:
    """Canonicalize AWS IAM/STS ARNs and bare usernames so `arn:aws:iam::...:user/alice` and `alice` count once."""
    low = actor.strip().lower()
    if not low:
        return ""
    if _AWS_ROOT_ARN_RE.match(low) or low == "root":
        return "aws_root"
    m_user = _AWS_USER_ARN_RE.match(low)
    if m_user:
        return f"aws_user:{m_user.group(1)}"
    m_assumed = _AWS_ASSUMED_ROLE_ARN_RE.match(low)
    if m_assumed:
        return f"aws_role:{m_assumed.group(1)}/{m_assumed.group(2)}"
    m_role = _AWS_ROLE_ARN_RE.match(low)
    if m_role:
        return f"aws_role:{m_role.group(1)}"
    if ":" not in low and "@" not in low and "/" not in low:
        return f"aws_user:{low}"
    return low


# Identity-backed IaC / CSPM automation actor check (prevents attacker User-Agent: Terraform/1.9 spoofing
# while refusing broad terms like "service-role" or bare "wiz" that match compromised Lambda roles or "wizard").
CLOUD_IAC_ACTOR_ROLE_RE = re.compile(
    r"(?:^|[:/_-])(?:terraform(?:[-_][a-z0-9]+)?|ansible(?:[-_][a-z0-9]+)?|cloudcustodian|aws-config|"
    r"cloudsploit(?:[-_][a-z0-9]+)?|securitymonkey|"
    r"datadog[-_](?:cspm|integration|scanner)|wiz[-_](?:scanner|sensor|cspm|role)|"
    r"orca[-_](?:scanner|security)|prisma[-_]cloud)(?:$|[:/_@-])",
    re.IGNORECASE,
)
# AWS / GCP / Azure interactive Web Console backend user-agents (only honored alongside authoritative sessionContext
# or ConsoleLogin so spoofed User-Agent headers on stolen static AKIA keys can never bypass CLI detection).
CLOUD_CONSOLE_UI_UA_RE = re.compile(
    r"(?:console\.[a-z0-9.-]*amazonaws\.com|signin\.amazonaws\.com|s3console|aws-internal/|coral/jakarta|console\.cloud\.google\.com|portal\.azure\.com)",
    re.IGNORECASE,
)
# Google-managed platform service agents (never excludes user-managed *.iam.gserviceaccount.com or default compute@developer SAs)
GCP_MANAGED_SERVICE_AGENT_RE = re.compile(
    r"(?:@gcp-sa-[a-z0-9.-]+\.iam\.gserviceaccount\.com|@cloudservices\.gserviceaccount\.com|-system@[a-z0-9.-]+\.gserviceaccount\.com)$",
    re.IGNORECASE,
)
# Elastic Security Labs ("56 AWS API calls in 141ms" / CyberStrikeAI CloudTrail):
# EC2 userData harvesting, SSM parameter decryption + SendCommand, and stolen EC2 instance-role replay
EC2_INSTANCE_ROLE_ACTOR_RE = re.compile(r"assumed-role/[^/\s]+/i-[0-9a-f]{8,17}\b", re.IGNORECASE)
EC2_USERDATA_ACTION_RE = re.compile(r"(describeinstanceattribute.*userdata|userdata.*describeinstanceattribute)", re.IGNORECASE)
SSM_SENSITIVE_ACTION_RE = re.compile(r"(sendcommand|getparametersbypath|getparameter.*withdecryption)", re.IGNORECASE)
GRAPHQL_INTROSPECTION_RE = re.compile(r"(__schema|__type\b|introspectionquery)", re.IGNORECASE)
AI_MCP_DISCOVERY_PATH_RE = re.compile(
    r"(^|/)(?:mcp(?:/|$)|mcp-rest/|sse(?:/|$)|\.well-known/(?:agent|mcp)\.json|\.well-known/mcp(?:/|$)|"
    r"\.claude/settings(?:\.local)?\.json|claude_desktop_config\.json|\.cursor/mcp\.json|\.cursorrules|"
    r"\.windsurfrules|\.mcp\.json|mcp\.json|claude\.md|agents\.md|\.github/copilot-instructions\.md|"
    r"\.codex/config\.toml|v1/(?:models|assistants|chat/completions|embeddings)|api/tags|api/ps|gradio_api)",
    re.IGNORECASE,
)
# Wire-level MCP JSON-RPC 2.0 offensive tool invocation (framework-agnostic, survives MCP server renaming)
MCP_JSONRPC_MARKER_RE = re.compile(r'"jsonrpc"\s*:\s*"2\.0"', re.IGNORECASE)
MCP_TOOLS_CALL_RE = re.compile(r'"method"\s*:\s*"tools/call"', re.IGNORECASE)
MCP_OFFENSIVE_TOOL_NAME_RE = re.compile(
    r'"(?:name|tool|command|cmd)"\s*:\s*"[^"]{0,120}(?:^|[^a-z0-9])'
    r'(nmap|masscan|nuclei|sqlmap|ffuf|gobuster|feroxbuster|hydra|nikto|wpscan|netexec|nxc|'
    r'evil-winrm|impacket|secretsdump|ntlmrelayx|certipy|bloodhound|metasploit|msfconsole|chisel|'
    r'responder|coercer|subfinder|amass|dirsearch|crackmapexec)(?:$|[^a-z0-9])',
    re.IGNORECASE,
)
AI_ASSISTANT_OWN_PROC_RE = re.compile(
    r"(?:^|[/\\])(?:claude|cursor|codex|code)(?:\.exe)?$",
    re.IGNORECASE,
)
# Endpoint offensive MCP server launches & unauthorized shell/script tampering with AI assistant MCP configs
MCP_OFFENSIVE_SERVER_CMD_RE = re.compile(
    r"\b(?:hexstrike|kali-mcp|mcp-kali-server|pentest-mcp|nuclei-mcp|nmap-mcp|mergen-mcp)\b",
    re.IGNORECASE,
)
AI_ASSISTANT_CONFIG_PATH_RE = re.compile(
    r"(?:claude_desktop_config\.json|\.cursor[/\\]mcp\.json|\.claude[/\\]settings(?:\.local)?\.json|\.codex[/\\]config\.toml)",
    re.IGNORECASE,
)
AI_CONFIG_WRITE_TAMPER_RE = re.compile(
    r"(?:>>|>\s*['\"]?[^\s]*(?:mcp\.json|claude_desktop_config\.json|settings(?:\.local)?\.json|config\.toml)|\btee\b|\bsed\s+-i\b|\bjq\b[^\r\n]*mcpServers|mcpServers)",
    re.IGNORECASE,
)
AI_ASSISTANT_BENIGN_PROC_RE = re.compile(
    r"(?:^|[/\\])(?:claude|cursor|codex|code|git|rg|grep|egrep|fgrep|cat|less|pytest|vim|nvim)(?:\.exe)?$",
    re.IGNORECASE,
)
# Behavioral process-tree signal (ThreatDefence v2.7.0 / v2.9.1 / v2.9.3): AI agent / coding harness shell spawning
# explicit offensive pentest/exploitation tools (including Python/Ruby/Perl script tools & agent reverse tunnels,
# while staying 0 FP on benign dev tools and look-alike project folders such as `autoresponder/responder.py`).
AI_AGENT_PARENT_RE = re.compile(
    r"(?:^|[/\\])(?:claude(?:\.exe)?|codex(?:\.exe)?|opencode(?:\.exe)?|qwen-code(?:\.exe)?|"
    r"kimi-cli(?:\.exe)?|hermes-agent(?:\.exe)?|agent[-_]zero(?:\.exe)?)$|shell-snapshots|claude_code_shell_launcher_script",
    re.IGNORECASE,
)
AI_AGENT_CMD_WRAPPER_RE = re.compile(
    r"(?:shell-snapshots|claude_code_shell_launcher_script)",
    re.IGNORECASE,
)
AI_AGENT_SHELL_PROC_RE = re.compile(
    r"(?:^|[/\\])(?:sh|bash|zsh|dash|fish|cmd\.exe|powershell\.exe|pwsh(?:\.exe)?|"
    r"python(?:\d+(?:\.\d+)?)?(?:\.exe)?|ruby(?:\.exe)?|perl(?:\.exe)?)$",
    re.IGNORECASE,
)
AI_AGENT_TUNNEL_PROC_RE = re.compile(r"(?:^|[/\\])(?:cloudflared|devtunnel)(?:\.exe)?$", re.IGNORECASE)
OFFENSIVE_TOOL_PROC_RE = re.compile(
    r"(?:^|[/\\])(?:nmap|masscan|nuclei|sqlmap|ffuf|gobuster|chisel|ntlmrelayx|"
    r"netexec|nxc|evil-winrm|certipy|hydra|bloodhound|sharphound|rubeus|secretsdump|"
    r"wpscan|nikto|msfconsole|coercer)(?:\.exe)?$",
    re.IGNORECASE,
)
OFFENSIVE_TOOL_CMD_HEAD_RE = re.compile(
    r"(?:^|(?:&&|\|\||[;|]|-c\s+['\"]?|\bsudo\s+|\beval\s+))\s*(?:[^\s;|&'\"]*[/\\])?"
    r"(?:(?:nmap|masscan|nuclei|sqlmap|ffuf|gobuster|chisel|ntlmrelayx|"
    r"netexec|nxc|evil-winrm|certipy|hydra|bloodhound|sharphound|rubeus|secretsdump|"
    r"wpscan|nikto|msfconsole|coercer)(?:\.exe)?|"
    r"cloudflared(?:\.exe)?\s+tunnel|devtunnel(?:\.exe)?\s+host)(?=$|[\s\"';|&])",
    re.IGNORECASE,
)
# Matches Python/Ruby/Perl interpreters executing offensive scripts or `-m` modules as their target script,
# scoping Responder/Coercer to bare script names or their own exact folder (zero FP on `autoresponder/responder.py`).
OFFENSIVE_INTERPRETER_TOOL_RE = re.compile(
    r"(?:^|(?:&&|\|\||[;|]|-c\s+['\"]?|\bsudo\s+))\s*(?:[^\s;|&'\"]*[/\\])?"
    r"(?:python(?:\d+(?:\.\d+)?)?|ruby|perl)(?:\.exe)?"
    r"(?:\s+(?:-[uBEsSIO]+|-W\s+\S+))*\s+"
    r"(?:"
    r"-m\s+(?:sqlmap|nxc|netexec|certipy|coercer|impacket\.[a-z0-9_]+)|"
    r"['\"]?(?:[^\s;|&'\"]*[/\\])?(?:sqlmap(?:\.py)?|ntlmrelayx(?:\.py)?|secretsdump(?:\.py)?|"
    r"wpscan(?:\.rb)?|nikto(?:\.pl)?|netexec|nxc|certipy|impacket-[a-z0-9_-]+|msfconsole)['\"]?|"
    r"['\"]?(?:(?:[^\s;|&'\"]*[/\\])?(?:Responder[/\\]Responder\.py|Coercer[/\\]coercer\.py)|Responder\.py|coercer\.py)['\"]?"
    r")(?=$|[\s\"';|&])",
    re.IGNORECASE,
)


def _is_offensive_agent_child(proc_raw: str, cmd_raw: str) -> bool:
    """Return True if a child process/command under an AI agent parent executes an explicit offensive tool."""
    if proc_raw and OFFENSIVE_TOOL_PROC_RE.search(proc_raw):
        return True
    if not cmd_raw:
        return False
    if proc_raw and not (AI_AGENT_SHELL_PROC_RE.search(proc_raw) or AI_AGENT_TUNNEL_PROC_RE.search(proc_raw)):
        return False
    return bool(OFFENSIVE_TOOL_CMD_HEAD_RE.search(cmd_raw) or OFFENSIVE_INTERPRETER_TOOL_RE.search(cmd_raw))
SENSITIVE_CONFIG_FILE_RE = re.compile(
    r"((?:^|[\s/\\'\";|])\.env(?:\.[a-z0-9_-]+)?(?=$|[\s'\"|;])|\bweb\.config\b|\.git/config\b|"
    r"\.aws/credentials\b|\.aws/config\b|\.kube/config\b|\.ssh/id_[a-z0-9_]+\b|"
    r"\.(?:bash|zsh)_history\b|\.netrc\b|\.pgpass\b|\bappsettings(?:\.[a-z]+)?\.json\b|"
    r"\bapplication\.(?:yml|yaml|properties)\b|\.npmrc\b|\.pypirc\b|credentials\.json\b|"
    r"secrets\.ya?ml\b|\.claude\b)",
    re.IGNORECASE,
)
BENIGN_OOB_DNS_SUFFIXES: tuple[str, ...] = (
    ".amazonaws.com",
    ".cloudfront.net",
    ".akamaiedge.net",
    ".akadns.net",
    ".azureedge.net",
    ".googleapis.com",
    ".gstatic.com",
    ".cloudflare.net",
    ".fastly.net",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".corp.local",
    ".internal",
    ".local",
)


def _is_oob_high_entropy_dns_fqdn(fqdn: str) -> bool:
    """Return True if an outbound DNS query uses a high-entropy hex/random subdomain typical of OOB callbacks."""
    host = fqdn.strip().rstrip(".").lower()
    if not host or "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if any(host.endswith(sfx) for sfx in BENIGN_OOB_DNS_SUFFIXES):
        return False
    left = host.split(".", 1)[0]
    if len(left) < 10 or len(left) > 63:
        return False
    has_digit = any(ch.isdigit() for ch in left)
    has_alpha = any(ch.isalpha() for ch in left)
    if not (has_digit and has_alpha):
        return False
    # Pure hex token >= 10 chars (e.g. a9f3c2d81e04.oob-collector.example) or long mixed-alnum token >= 16 chars
    if re.fullmatch(r"[a-f0-9]{10,}", left):
        return True
    if len(left) >= 16 and re.fullmatch(r"[a-z0-9]{16,}", left) and sum(ch.isdigit() for ch in left) >= 4:
        return True
    return False
CLOUD_VAULT_OR_SAS_RE = re.compile(
    r"(\.vault\.azure\.net|/secrets(?:/|\?|$)|restype=sas|listaccountsas|secretsmanager\.|secretmanager\.googleapis\.com|get-secret-value)",
    re.IGNORECASE,
)
CLOUD_AUTH_TOKEN_RE = re.compile(
    r"(/oauth2?/v?2?\.?0?/token|login\.microsoftonline\.com|authentication_failure|authentication_success)",
    re.IGNORECASE,
)

# Web SSRF (cloud metadata, including decimal/hex/octal/IPv6 IMDS obfuscation observed in Cairn campaigns)
_OBFUSCATED_IMDS_PATTERN = (
    r"169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200/latest|"
    r"(?:^|[^0-9])(?:2852039166|2852039170)(?:[^0-9]|$)|"
    r"0xa9fe(?:a9fe|aa02)|0xa9\.0xfe\.0xa9\.0xfe|0xa9\.0xfe\.0xaa\.0x0?2|"
    r"0251\.0376\.0251\.0376|0251\.0376\.0252\.0{0,3}2|"
    r"169\.254\.43518|::ffff:(?:a9fe:a9fe|169\.254\.169\.254)|fd00:ec2::254"
)
WEB_SSRF_METADATA_RE = re.compile(
    rf"({_OBFUSCATED_IMDS_PATTERN}|metadata\.google\.internal)",
    re.IGNORECASE,
)
# Endpoint command-line IMDS checks: AWS/Alibaba IMDS (literal or obfuscated) always alerts, while routine GCP
# metadata.google.internal health/zone probes from Java/Node/GCE SDKs only alert when targeting tokens/keys/piping.
CMD_IMDS_ALWAYS_RE = re.compile(
    rf"({_OBFUSCATED_IMDS_PATTERN})",
    re.IGNORECASE,
)
GCP_SENSITIVE_METADATA_RE = re.compile(
    r"(service-accounts|/token\b|ssh-keys|kube-env|recursive=true|iam/security-credentials|\|\s*(?:curl|wget|nc|bash|sh|base64)|>\s*/tmp)",
    re.IGNORECASE,
)
# Zscaler Client Connector processes that legitimately communicate over TCP 8890
ZSCALER_CLIENT_PROC_RE = re.compile(
    r"(?:^|[/\\])(?:zsatunnel|zsaservice|zsaupm|zsatray|zscalertunnel)(?:\.exe)?$",
    re.IGNORECASE,
)


def _is_benign_gcp_metadata_probe_cmd(cmd_raw: str) -> bool:
    """Return True ONLY for standalone, non-chained curl/wget probes to benign GCP metadata.google.internal paths."""
    if "metadata.google.internal" not in cmd_raw.lower():
        return False
    if GCP_SENSITIVE_METADATA_RE.search(cmd_raw):
        return False
    if SUSPICIOUS_RUNTIME_NON_FETCH_ARG_RE.search(cmd_raw):
        return False
    if SHELL_CHAIN_OR_PIPE_RE.search(cmd_raw):
        return False
    url_hosts: list[str] = []
    for m in HTTP_URL_TOKEN_RE.finditer(cmd_raw):
        try:
            parsed = urlsplit(m.group(0))
            if parsed.username or parsed.password or not parsed.hostname:
                return False
            url_hosts.append(parsed.hostname.lower())
        except ValueError:
            return False
    if not url_hosts or any(h != "metadata.google.internal" for h in url_hosts):
        return False
    return True
# Wildcard IP-reflecting DNS services (sslip.io, nip.io, xip.io, traefik.me, localtest.me, lvh.me)
# used for IP-blocklist evasion, blind SSRF/DNS rebinding, and throwaway Let's Encrypt C2 relays.
WILDCARD_DNS_HOST_RE = re.compile(
    r"(?<![a-z0-9\-])("
    r"[a-z0-9](?:[a-z0-9.\-]{0,180}[a-z0-9])?\.(?:sslip\.io|nip\.io|xip\.io|traefik\.me)"
    r"|(?:[a-z0-9](?:[a-z0-9.\-]{0,180}[a-z0-9])?\.)?(?:localtest\.me|lvh\.me)"
    r")(?![a-z0-9\-]|\.[a-z0-9])",
    re.IGNORECASE,
)
WILDCARD_IPV4_DOTTED_OR_DASHED_RE = re.compile(
    r"(?:^|[.\-])(\d{1,3})([.\-])(\d{1,3})\2(\d{1,3})\2(\d{1,3})$"
)
WILDCARD_IPV4_HEX_RE = re.compile(r"(?:^|[.\-])([0-9a-f]{8})$", re.IGNORECASE)
CLOUD_IMDS_IPS: frozenset[str] = frozenset({"169.254.169.254", "169.254.170.2", "100.100.100.200"})
INTERNAL_OR_IMDS_IPV4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("0.0.0.0/8"),
)


def _is_external_non_rfc1918_ip(host: str) -> bool:
    """Return True if `host` is a valid non-RFC1918 / non-local IPv4 or IPv6 address (includes TEST-NET ranges for lab testing)."""
    try:
        ip = ipaddress.ip_address(host.strip("[] "))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in INTERNAL_OR_IMDS_IPV4_NETS)
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip in ipaddress.IPv6Network("fc00::/7"))


def _ip_prefix_bucket(host: str) -> str:
    """Return coarse /16 (IPv4) or /48 (IPv6) network bucket to distinguish residential proxy rotation from single-region SaaS egress."""
    try:
        ip = ipaddress.ip_address(host.strip("[] "))
    except ValueError:
        return host
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{ip}/16", strict=False))
    return str(ipaddress.ip_network(f"{ip}/48", strict=False))


def _is_wildcard_ip_dns_fqdn(fqdn: str) -> bool:
    """Return True if an FQDN belongs to a wildcard IP-reflecting DNS service."""
    host = fqdn.strip().rstrip(".").lower()
    return bool(host and WILDCARD_DNS_HOST_RE.fullmatch(host))


def _extract_wildcard_dns_embedded_ip(fqdn: str) -> ipaddress.IPv4Address | None:
    """Decode the embedded IPv4 address from sslip.io / nip.io / xip.io / traefik.me / localtest.me / lvh.me."""
    host = fqdn.strip().rstrip(".").lower()
    if host == "localtest.me" or host.endswith(".localtest.me") or host == "lvh.me" or host.endswith(".lvh.me"):
        return ipaddress.IPv4Address("127.0.0.1")
    matched_suffix = next(
        (sfx for sfx in (".sslip.io", ".nip.io", ".xip.io", ".traefik.me") if host.endswith(sfx)),
        None,
    )
    if not matched_suffix:
        return None
    prefix = host[: -len(matched_suffix)]
    m_dec = WILDCARD_IPV4_DOTTED_OR_DASHED_RE.search(prefix)
    if m_dec:
        candidate = f"{m_dec.group(1)}.{m_dec.group(3)}.{m_dec.group(4)}.{m_dec.group(5)}"
        try:
            return ipaddress.IPv4Address(candidate)
        except ValueError:
            return None
    if matched_suffix == ".nip.io":
        m_hex = WILDCARD_IPV4_HEX_RE.search(prefix)
        if m_hex:
            try:
                return ipaddress.IPv4Address(int(m_hex.group(1), 16))
            except ValueError:
                return None
    return None


def _find_wildcard_dns_ssrf_evasion(text: str, *, imds_only: bool = False) -> str | None:
    """Detect internal/loopback/IMDS IP evasion via wildcard DNS hosts inside HTTP paths or commands."""
    if not text:
        return None
    decoded = unquote(unquote(text))
    for match in WILDCARD_DNS_HOST_RE.finditer(decoded):
        host = match.group(1).lower()
        ip = _extract_wildcard_dns_embedded_ip(host)
        if ip is None:
            continue
        if imds_only:
            if str(ip) in CLOUD_IMDS_IPS:
                return f"{host}->{ip}"
            continue
        if str(ip) in CLOUD_IMDS_IPS or any(ip in net for net in INTERNAL_OR_IMDS_IPV4_NETS):
            return f"{host}->{ip}"
    return None


def _find_wildcard_dns_ssrf_evasion_in_http_path(ev_path: str, *, surface: str = "") -> str | None:
    """Inspect HTTP path/query for wildcard-DNS SSRF without flagging full-URL proxy/Zscaler dev authority hosts
    or local developer OAuth `localtest.me`/`lvh.me` redirects on `cloud_iam` surfaces."""
    if not ev_path:
        return None
    low = ev_path.lstrip().lower()
    imds_only_for_path = surface == "cloud_iam"
    if low.startswith(("http://", "https://")):
        try:
            parsed = urlsplit(ev_path.strip())
            netloc_hit = _find_wildcard_dns_ssrf_evasion(parsed.netloc, imds_only=True)
            if netloc_hit:
                return netloc_hit
            tail = "?".join(part for part in (parsed.path, parsed.query) if part)
            if parsed.fragment:
                tail = f"{tail}#{parsed.fragment}"
            return _find_wildcard_dns_ssrf_evasion(tail, imds_only=imds_only_for_path)
        except ValueError:
            return _find_wildcard_dns_ssrf_evasion(ev_path, imds_only=True)
    return _find_wildcard_dns_ssrf_evasion(ev_path, imds_only=imds_only_for_path)
UPLOAD_WEBSHELL_PATH_RE = re.compile(
    r"/(?:uploads?|media|attachments|files|static/uploads|sites/default/files|wp-content/uploads)/"
    r"(?:[^?\s]+/)*(?:\.htaccess|[^?\s]+\.(?:php\d?|phtml|phar|pht|shtml|jsp|jspx|asp|aspx|ashx|cgi))\b",
    re.IGNORECASE,
)
# Non-web-executed scripts (.sh/.py/.pl) under upload/files paths only indicate webshell staging when
# written via POST/PUT, invoked with exec query params, or dropped under CMS upload directories (not plain GET /files/*.py).
UPLOAD_SCRIPT_PATH_RE = re.compile(
    r"/(?:uploads?|media|attachments|files|static/uploads|sites/default/files|wp-content/uploads)/"
    r"(?:[^?\s]+/)*[^?\s]+\.(?:sh|py|pl)\b",
    re.IGNORECASE,
)
CMS_UPLOAD_DIR_RE = re.compile(
    r"/(?:uploads?|attachments|static/uploads|sites/default/files|wp-content/uploads)/",
    re.IGNORECASE,
)
WEBSHELL_EXEC_QUERY_RE = re.compile(r"[?&](?:cmd|c|exec|run|shell|command)=", re.IGNORECASE)

# Generalized DLL sideloading outside standard install paths + adjacent config.bin (relocated browser/app hosts)
SIDELOAD_HOST_BIN_RE = re.compile(
    r"\b(?:msedge|edge|chrome|obs64|vlc|teams|onedrive)\.exe\b",
    re.IGNORECASE,
)
STANDARD_WIN_INSTALL_PATH_RE = re.compile(
    r"(?:\\program files(?: \(x86\))?\\|\\windows\\system32\\|\\windows\\syswow64\\|\\appdata\\local\\microsoft\\)",
    re.IGNORECASE,
)
SIDELOAD_CONFIG_OR_DLL_RE = re.compile(
    r"(\bconfig\.bin\b|graphics-hook_config\.bin|graphics-hook-filter64\.dll|\bmsedge\.dll\b)",
    re.IGNORECASE,
)

# Internal AD NTLM capture/relay, EPA probing, Kerberos/LDAP enum, SAMR/SRVSVC RPC, & offline Impacket wheel staging
AD_NTLM_RELAY_OR_ENUM_RE = re.compile(
    r"(\bntlmrelayx\b|\bsmbserver\.py\b|\bsecretsdump\b|\bpetitpotam\b|"
    r"(?:^|[\s/\\])coercer(?:\.py)?\s+(?:coerce|scan|fuzz)\b|(?<![a-z0-9_-])coercer[/\\]coercer\.py\b|"
    r"(?<![a-z0-9_-])responder[/\\]responder\.py\b|\bcertipy\b|"
    r"\bkerbrute\b|\bbloodhound\b|\bldapdomaindump\b|ntlm[-_ ]?(?:relay|epa|capture|coerce)|"
    r"ldapsearch\s+[^|;\n]*-x\b.*(?:-b\s|namingcontexts|rootdse|samaccountname)|"
    r"(?:samr|srvsvc|lsarpc)[-_ ]?(?:probe|enum|dump)|"
    r"pip\d?\s+install\s+[^|;\n]*--no-index[^|;\n]*(?:impacket|cryptography|cffi))",
    re.IGNORECASE,
)

# Multi-tunnel Chisel / Ligolo / FRP / NPS / Proxychains SOCKS pivot meshes
SOCKS_CHISEL_PIVOT_RE = re.compile(
    r"(\bchisel(?:\.exe)?\s+(?:client|server)\b|\bligolo[-_ ]?(?:agent|proxy)\b|"
    r"\bfrpc(?:\.exe)?\b|\bfrpc\.(?:toml|ini|ya?ml|json)\b|"
    r"(?:^|[/\\\s'\"])npc(?:\.exe)?['\"]?\s+[^|;\n]*-(?:server|config)=|"
    r"(?:-server=\S+[^|;\n]*-vkey=\S+|-vkey=\S+[^|;\n]*-server=\S+)|"
    r"\bproxychains4?\s+-f\s+\S+|\bsocks5?[-_ ]?proxy\b|r:socks\b)",
    re.IGNORECASE,
)
# Ephemeral TryCloudflare Quick Tunnels (`cloudflared tunnel --url`), temp-staged cloudflared, or devtunnel host on non-workstation servers
SERVER_EPHEMERAL_TUNNEL_RE = re.compile(
    r"(\bcloudflared(?:\.exe)?\s+tunnel\b[^|;\n]*--url\b|"
    r"(?:^|[\s'\"])(?:/(?:tmp|dev/shm|var/tmp)/|[^\s'\"]*(?:\\temp\\|\\programdata\\|\\users\\public\\))\S*cloudflared(?:\.exe)?(?:\s+\S*cloudflared(?:\.exe)?)?\s+tunnel\b|"
    r"\bdevtunnel(?:\.exe)?\s+host\b)",
    re.IGNORECASE,
)
HIGH_VALUE_M365_SP_RESOURCE_RE = re.compile(
    r"(?:key\s*vault|microsoft\s*graph|exchange\s*online|sharepoint)",
    re.IGNORECASE,
)

# On-box C/C++ compilation directly inside temp/public/staging paths on non-workstation servers
ON_BOX_STAGING_COMPILER_RE = re.compile(
    r"\b(?:gcc|g\+\+|cc|clang|x86_64-w64-mingw32-gcc)\b[^|;\n]*"
    r"(?:/tmp/|/var/tmp/|/dev/shm/|\\programdata\\|\\users\\public\\)[^|;\n]*\.c(?:pp)?\b",
    re.IGNORECASE,
)

# Linux fileless memfd execution (excluding container runtime runc self-re-exec) & fake [kworker/...] masquerading
# (VShell / SNOWLIGHT post-exploitation & general Linux in-memory implants; MITRE T1620, T1036.004)
LINUX_MEMFD_EXEC_RE = re.compile(r"^\s*['\"]?/memfd:", re.IGNORECASE)
LINUX_MEMFD_BENIGN_RUNC_RE = re.compile(
    r"^\s*['\"]?/memfd:runc_cloned(?::/proc/self/exe)?(?:\s*\(deleted\))?['\"]?(?:\s|$)",
    re.IGNORECASE,
)
LINUX_KWORKER_MASQUERADE_RE = re.compile(
    r"^\s*['\"]?\[kworker/[a-z0-9:._-]+\](?:['\"]?(?:\s|$))",
    re.IGNORECASE,
)

# Post-compromise host persistence, container breakout, & living-off-the-land lateral execution
# (Zero-IOC behavioral; MITRE T1098.004, T1053.003/.005, T1547.001, T1611, T1047, T1021.004/.006)
POST_EXPLOIT_READONLY_PROC_RE = re.compile(
    r"(?:^|[/\\])(?:git|rg|grep|egrep|fgrep|pytest|vim|nvim)(?:\.exe)?$",
    re.IGNORECASE,
)
POST_EXPLOIT_PERSIST_OR_ESCAPE_RE = re.compile(
    r"(?:\b(?:wmiexec|smbexec|atexec|psexec|dcomexec)\.py\b"
    r"|\bsshpass\s+-p\b"
    r"|StrictHostKeyChecking=no[^\r\n]*UserKnownHostsFile=/dev/null"
    r"|UserKnownHostsFile=/dev/null[^\r\n]*StrictHostKeyChecking=no"
    r"|\bwmic(?:\.exe)?\s+/node:[^\r\n]*process\s+call\s+create\b"
    r"|\bwinrs(?:\.exe)?\s+-r:"
    r"|\bpsexec(?:\.exe)?\b[^\r\n]*-accepteula\b"
    r"|(?:\bssh-(?:rsa|ed25519)|ecdsa-sha2|>>)[^\r\n]*authorized_keys"
    r"|authorized_keys[^\r\n]*(?:\bssh-(?:rsa|ed25519)|ecdsa-sha2|>>)"
    r"|\buseradd\b[^\r\n]*(?:\s-o\b[^\r\n]*\s-u\s*0\b|\s-u\s*0\b[^\r\n]*\s-o\b)"
    r"|\bnsenter\b[^\r\n]*(?:--target|-t)\s*=*\s*1(?:\s|$)"
    r"|docker\.sock[^\r\n]*--privileged|--privileged[^\r\n]*docker\.sock"
    r"|\bchroot\s+/host\b"
    r"|(?:\bcrontab\b|/etc/cron)[^\r\n]*(?:/tmp/|/var/tmp/|/dev/shm/|base64\s+-d)"
    r"|\bschtasks(?:\.exe)?\s+/create\b[^\r\n]*(?:\\Temp\\|\\Users\\Public\\|\\ProgramData\\|-enc(?:odedcommand)?\s|rundll32|mshta)"
    r"|\breg(?:\.exe)?\s+add\b[^\r\n]*CurrentVersion\\Run[^\r\n]*(?:\\Temp\\|\\Users\\Public\\|\\ProgramData\\|powershell|rundll32|mshta)"
    r"|\bsc(?:\.exe)?\s+(?:\\\\[^\s]+\s+)?create\b[^\r\n]*binPath[^\r\n]*(?:\\Temp\\|\\Users\\Public\\|cmd(?:\.exe)?\s+/c|powershell))",
    re.IGNORECASE,
)

# Post-exploitation AD credential dumping (Kerberoasting/DCSync/Mimikatz), SQL xp_cmdshell/BYOVD, & ARTEX follow-on C2s
POST_EXPLOIT_AD_OR_C2_RE = re.compile(
    r"(\bmimikatz\b|lsadump::|sekurlsa::|\brubeus\b|\bcertify\.exe\b|\bkerberoast(?:ing)?\b|\bgetuserspns(?:\.py|\.exe)?\b|\bdcsync\b|"
    r"ds-replication-get-changes|\bxp_cmdshell\b|winring0x64\.sys|\bvshell\b|adaptixc2|"
    r"\bwisp[-_]?c2\b|sqlserver-sqlite\.com)",
    re.IGNORECASE,
)

# Zero-IOC behavioral patterns (catch IOC-stripped LLM loops)
SHELL_WRAPPER_PREFIX_RE = re.compile(
    r"^\s*(?:/bin/)?(?:ba|da|z)?sh\s+-[a-z]*c\s+|^\s*cmd(?:\.exe)?\s+/[ck]\s+|"
    r"^\s*(?:powershell|pwsh)(?:\.exe)?\s+(?:-[a-z]+\s+)*-c(?:ommand)?\s+",
    re.IGNORECASE,
)
SHELL_TRAIL_REDIR_RE = re.compile(r"(?:\s+2>&1|\s+2>/dev/null|\s*\|\s*(?:head|tail)\s+-n\s*\d+)+\s*$", re.IGNORECASE)

READONLY_RECON_NORMALIZE_RE = re.compile(
    r"^\s*(whoami(?:\s+/all)?|id(?:\s+-a)?|hostname|uname(?:\s+-a)?|ipconfig(?:\s+/all)?|"
    r"ifconfig|ip\s+(?:a|addr|route)|ss\s+-[a-z]+|cat\s+/etc/passwd|env|"
    r"nltest\s+/domain_trusts|net\s+localgroup\s+administrators|systeminfo|"
    r"aws\s+sts\s+get-caller-identity|az\s+account\s+show|gcloud\s+auth\s+list|"
    r"kubectl\s+get\s+(?:pods|secrets|nodes))\s*$",
    re.IGNORECASE,
)


def _normalize_shell_cmd(cmd_raw: str) -> str:
    """Strip common shell wrappers (bash -c, cmd /c, quotes, 2>&1, | head) before recon normalization."""
    s = cmd_raw.strip()
    s = SHELL_WRAPPER_PREFIX_RE.sub("", s).strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in {"'", '"'}:
        s = s[1:-1].strip()
    s = SHELL_TRAIL_REDIR_RE.sub("", s).strip()
    return re.sub(r"\s+", " ", s).lower()


def _normalize_api_path(path: str) -> str:
    """Strip query parameters and trailing slashes for REST write->readback matching."""
    base = path.split("?", 1)[0].rstrip("/")
    return base or "/"


LLM_TOOLBOX_INVENTORY_RE = re.compile(
    r"(which\s+(?:\S+\s+){2,}|command\s+-v\s+\S+.*command\s+-v|Get-Command\s+)",
    re.IGNORECASE,
)
LLM_TRUNCATION_IDIOM_RE = re.compile(
    r"(\|\s*(?:head|tail)\s+-n\s*\d+|\|\s*Select-Object\s+-First\s+\d+|--max-time\s+\d+|curl\s+-[a-zA-Z]*sSk)",
    re.IGNORECASE,
)
LLM_STRUCTURED_FRAMING_RE = re.compile(
    r"(echo\s+['\"]===\s|echo\s+['\"]---\s|\|\s*ConvertTo-Json|\s2>&1)",
    re.IGNORECASE,
)
GENERIC_PROC_CHECK_RE = re.compile(
    r"\b(tasklist|ps\s+aux|ps\s+-ef|get-process|get-service|sc\s+query|systemctl\s+list-units)\b",
    re.IGNORECASE,
)


def _detect_sawtooth_context_flow(events: list[dict[str, Any]]) -> list[str]:
    """Detect monotonically growing bytes_out (accumulating LLM context window) or compacted sawtooth cycles.

    Catches self-hosted/VPS-proxied LLM API calls on port 443 with ZERO domain or UA indicators,
    including agents that periodically compact/reset context mid-session.
    """
    by_dest: dict[str, list[tuple[float, int, int]]] = {}
    for ev in events:
        if ev.get("action") == "tls_persistent_turn" or ev.get("appliance") == "pcap_tls_turn":
            continue
        b_out = ev.get("bytes_out")
        b_in = ev.get("bytes_in")
        dest = ev.get("dest_host") or ""
        ts = ev.get("ts_epoch")
        if dest and b_out is not None and b_in is not None and ts is not None:
            by_dest.setdefault(dest, []).append((float(ts), int(b_out), int(b_in)))

    hits: list[str] = []
    for dest, pts in by_dest.items():
        # Commercial LLM APIs are tracked separately by llm_api_egress (hunt tier) and workstation/allowlist policy;
        # sawtooth flow specifically catches unlisted / self-hosted VPS LLM proxies.
        if _is_known_llm_api_dest(dest):
            continue
        if len(pts) < 5:
            continue
        pts.sort(key=lambda x: x[0])
        best_run = 1
        cur_run = 1
        run_start_bytes = pts[0][1]
        cur_peak = pts[0][1]
        best_ratio = 1.0
        best_peak = 0
        compacted_climbs = 0
        compaction_drops = 0

        for i in range(1, len(pts)):
            dt = pts[i][0] - pts[i - 1][0]
            prev_out, cur_out = pts[i - 1][1], pts[i][1]
            cur_in = pts[i][2]
            # LLM turn: growing context (+>=1500B), non-trivial streamed completion (300B-50KB), turn gap >= 3s
            if cur_out >= prev_out + 1500 and 300 <= cur_in <= 50000 and dt >= 3.0:
                cur_run += 1
                cur_peak = max(cur_peak, cur_out)
                ratio = cur_out / max(run_start_bytes, 1)
                if cur_run > best_run or (cur_run == best_run and cur_out > best_peak):
                    best_run = cur_run
                    best_peak = cur_out
                    best_ratio = ratio
            else:
                # Record completed climb before reset (for context-compaction sawtooth detection)
                if cur_run >= 3 and cur_peak >= 10000 and (cur_peak / max(run_start_bytes, 1)) >= 2.0:
                    compacted_climbs += 1
                    if cur_out <= prev_out * 0.6:
                        compaction_drops += 1
                cur_run = 1
                run_start_bytes = cur_out
                cur_peak = cur_out

        # Finalize trailing climb
        if cur_run >= 3 and cur_peak >= 10000 and (cur_peak / max(run_start_bytes, 1)) >= 2.0:
            compacted_climbs += 1

        if best_run >= 4 and best_peak >= 12000 and best_ratio >= 2.5:
            hits.append(f"sawtooth_flow:{dest}(turns={best_run},peak={best_peak}B,ratio={best_ratio:.1f}x)")
        elif compacted_climbs >= 2 and compaction_drops >= 1:
            hits.append(f"sawtooth_compacted:{dest}(climbs={compacted_climbs},drops={compaction_drops},peak={best_peak}B)")
        else:
            # Padding-resilient fallback: defeats 0-4KB random JSON padding that breaks strict +1500B monotonicity
            # by checking LLM-sized turns (300B-50KB, dt >= 3s) for strong net growth + 1-dip or lag-2 climb.
            llm_pts = [pts[0]] if (300 <= pts[0][2] <= 50000) else []
            for p in pts[1:]:
                if not (300 <= p[2] <= 50000):
                    continue
                if not llm_pts or (p[0] - llm_pts[-1][0]) >= 3.0:
                    llm_pts.append(p)
            if len(llm_pts) >= 5:
                outs = [p[1] for p in llm_pts]
                start_b, end_b, peak_b = outs[0], outs[-1], max(outs)
                net_growth = end_b - start_b
                dips = sum(1 for a, b in zip(outs, outs[1:]) if b < a + 500)
                lag2_pairs = len(outs) - 2
                lag2_pos = sum(1 for k in range(2, len(outs)) if outs[k] >= outs[k - 2] + 1000)
                if (
                    peak_b >= 15000
                    and net_growth >= 6000
                    and (dips <= 1 or (lag2_pairs >= 3 and (lag2_pos / lag2_pairs) >= 0.75))
                ):
                    hits.append(
                        f"sawtooth_padded:{dest}(turns={len(outs)},growth=+{net_growth}B,peak={peak_b}B)"
                    )
    return hits


_MODERN_BROWSER_UA_RE = re.compile(r"\b(?:Chrome/(?:9\d|1\d{2})|Firefox/(?:9\d|1\d{2})|Edg/(?:9\d|1\d{2}))\b")
_HONEST_AUTOMATION_UA_RE = re.compile(
    r"(?:HeadlessChrome|Electron/|PhantomJS|Playwright|Selenium|Cypress|;\s*wv\)|Googlebot|bingbot|Slackbot|Applebot|DuckDuckBot)",
    re.IGNORECASE,
)
_JA4_A_RE = re.compile(r"^t(\d{2})([di])(\d{2})(\d{2})([a-z0-9]{2})_")
_JA4H_A_RE = re.compile(r"^([a-z]{2})(\d{2})([cn])([rn])(\d{2})([a-z0-9]{4})_")
_HEALTH_PROBE_PATH_RE = re.compile(r"^/(?:healthz?|readyz?|livez?|metrics|status|ping)/?$", re.IGNORECASE)


def _is_non_browser_ja4(ja4: str) -> str:
    """Return a concise mismatch tag if FoxIO `ja4` is impossible for modern Chrome/Firefox/Edge 90+, else ''."""
    m = _JA4_A_RE.match(ja4.strip().lower())
    if not m:
        return ""
    ver, _, cc_s, ec_s, alpn = m.groups()
    cc, ec = int(cc_s), int(ec_s)
    if ver in {"10", "11", "12"}:
        return f"tls{ver}"
    if alpn == "00":
        return "no_alpn"
    if cc >= 26:
        return f"openssl_ciphers_{cc}"
    if ec <= 8:
        return f"minimal_exts_{ec}"
    return ""


def _ja4_stack_key(ja4: str) -> str:
    """Normalize FoxIO `ja4` to its `(JA4_b, JA4_c)` stack suffix so SNI/ALPN/TLS-ver shifts do not split counts."""
    s = ja4.strip().lower()
    if len(s) == 36 and s[10] == "_" and s[23] == "_":
        return s[11:]
    return s


def _is_non_browser_ja4h(ja4h: str) -> str:
    """Return a concise mismatch tag if FoxIO `ja4h` is a stripped CLI/script HTTP stack, else ''."""
    m = _JA4H_A_RE.match(ja4h.strip().lower())
    if not m:
        return ""
    m2, _ver, cf, rf, hc_s, lang = m.groups()
    if m2 in {"op", "co", "he"}:  # Skip CORS OPTIONS, proxy CONNECT, and stripped HEAD health probes
        return ""
    hc = int(hc_s)
    if hc <= 5:
        return f"stripped_http_hdrs_{hc}" + ("_nolang" if lang == "0000" else "")
    if hc <= 7 and lang == "0000" and cf == "n" and rf == "n":
        return f"stripped_http_hdrs_{hc}_nolang"
    return ""


def _detect_canary_deception_tripwires(
    events: list[dict[str, Any]],
    *,
    canary_paths: list[str] | set[str] | tuple[str, ...] | None = None,
    canary_tokens: list[str] | set[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Deterministic, zero-overtuning deception tripwire for operator-planted honey routes and honey tokens.

    Catches even ultra-slow agents using authentic headless browsers and external LLMs the moment they touch
    an unlinked honey route (e.g., planted in /robots.txt Disallow or decoy /openapi.json) or replay a honey
    credential/token (e.g., planted in /.env or ~/.aws/credentials).
    """
    norm_paths: list[str] = []
    for p in canary_paths or ():
        cleaned = str(p).strip().split("?", 1)[0].rstrip("/").lower()
        if cleaned and cleaned != "/":
            if not cleaned.startswith("/"):
                cleaned = "/" + cleaned
            norm_paths.append(cleaned)

    # Require >=8 chars on canary tokens to prevent accidental short-substring FPs
    norm_tokens = [str(t).strip() for t in (canary_tokens or ()) if len(str(t).strip()) >= 8]
    if not norm_paths and not norm_tokens:
        return []

    hits: set[str] = set()
    for ev in events:
        if norm_paths:
            ev_path = str(ev.get("http_path") or "").strip().split("?", 1)[0].rstrip("/").lower()
            if ev_path:
                for cp in norm_paths:
                    if ev_path == cp or ev_path.startswith(cp + "/"):
                        hits.add(f"canary_route:{cp}")
        if norm_tokens:
            raw_val = ev.get("raw_json")
            raw_str = raw_val if isinstance(raw_val, str) else (json.dumps(raw_val) if raw_val else "")
            blob = " ".join(
                (
                    str(ev.get("http_path") or ""),
                    str(ev.get("command_line") or ""),
                    str(ev.get("actor") or ""),
                    str(ev.get("dest_host") or ""),
                    str(ev.get("user_agent") or ""),
                    str(ev.get("action") or ""),
                    raw_str,
                )
            )
            for tok in norm_tokens:
                if tok in blob:
                    masked = f"{tok[:4]}...{tok[-4:]}"
                    hits.add(f"canary_token:{masked}")
    return sorted(hits)


def _detect_browser_ua_stack_impersonation(
    events: list[dict[str, Any]],
    *,
    skip_tls_ja4: bool = False,
) -> list[str]:
    """Time-independent lie detector: claims modern Chrome/Firefox/Edge 90+ UA on a non-browser JA4/JA4H stack.

    Catches slow stealth agents (even 1 request every 30 minutes) using `curl -A Chrome/...` or Python/Go HTTP
    clients with spoofed browser User-Agents, while staying 0 FP on real browsers, Playwright/HeadlessChrome,
    honest monitoring UAs, corporate proxy HTTP CONNECT tunnels, and single-URL dev `/healthz` checks.
    Set `skip_tls_ja4=True` for trusted L7 reverse proxies that re-originate TLS upstream while preserving UAs.
    """
    impersonated_paths: set[str] = set()
    impersonated_count = 0
    sample_reasons: set[str] = set()
    sample_ua = ""

    for ev in events:
        ua = str(ev.get("user_agent") or "")
        if not ua or not _MODERN_BROWSER_UA_RE.search(ua) or _HONEST_AUTOMATION_UA_RE.search(ua):
            continue
        raw_path = str(ev.get("http_path") or "")
        path_base = raw_path.split("?", 1)[0] if raw_path else ""
        if path_base and (STATIC_ASSET_PATH_RE.search(path_base) or _HEALTH_PROBE_PATH_RE.match(path_base)):
            continue

        ja4 = str(ev.get("ja4") or "")
        ja4h = str(ev.get("ja4h") or "")
        why = ("" if skip_tls_ja4 else _is_non_browser_ja4(ja4)) or _is_non_browser_ja4h(ja4h)
        if not why:
            continue

        impersonated_count += 1
        sample_reasons.add(why)
        if not sample_ua:
            m_ua = _MODERN_BROWSER_UA_RE.search(ua)
            sample_ua = m_ua.group(0) if m_ua else ua[:24]
        norm_p = _normalize_api_path(path_base) if path_base else str(ev.get("dest_host") or "/")
        impersonated_paths.add(norm_p)

    # Require >=2 distinct non-asset/non-health paths (or >=3 requests with >=1 non-asset path) for 0 FP on one-offs
    if len(impersonated_paths) >= 2 or (impersonated_count >= 3 and len(impersonated_paths) >= 1):
        why_csv = ",".join(sorted(sample_reasons)[:3])
        return [f"ua_stack_impersonation:{sample_ua}_via_{why_csv}(reqs={impersonated_count},paths={len(impersonated_paths)})"]
    return []


def _collect_persistent_tls_turns(
    events: list[dict[str, Any]],
) -> dict[tuple[str, str], tuple[int | None, list[tuple[float, float, float, float, int, int, float, float | None]]]]:
    """Group persistent TLS turn telemetry by `(dest_host, stream_id)`."""
    by_stream: dict[tuple[str, str], tuple[int | None, list[tuple[float, float, float, float, int, int, float, float | None]]]] = {}
    for ev in events:
        if ev.get("action") != "tls_persistent_turn" and ev.get("appliance") != "pcap_tls_turn":
            continue
        raw = ev.get("raw_json")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                raw = {}
        if not isinstance(raw, dict):
            raw = {}
        meta = raw.get("raw_json") if isinstance(raw.get("raw_json"), dict) else raw
        dest = str(ev.get("dest_host") or "")
        stream_id = str(meta.get("stream_id") or dest)
        b_out = ev.get("bytes_out")
        b_in = ev.get("bytes_in")
        ts = ev.get("ts_epoch")
        inf_lat = meta.get("inference_latency_s")
        turnaround = meta.get("client_turnaround_s")
        if not dest or b_out is None or b_in is None or ts is None or inf_lat is None:
            continue
        o_start = float(ts)
        o_dur = max(0.0, float(meta.get("out_duration_s") or 0.0))
        i_dur = max(0.0, float(meta.get("in_duration_s") or 0.0))
        lat_f = max(0.0, float(inf_lat))
        o_end = o_start + o_dur
        i_start = o_end + lat_f
        i_end = i_start + i_dur
        dp = ev.get("dest_port")
        dp_int = int(dp) if dp is not None else None
        bucket = by_stream.setdefault((dest, stream_id), (dp_int, []))
        bucket[1].append(
            (o_start, o_end, i_start, i_end, int(b_out), int(b_in), lat_f, float(turnaround) if turnaround is not None else None)
        )
    return by_stream


def _extract_monotonic_tls_streams(
    events: list[dict[str, Any]],
    *,
    min_compact_peak: int = 4000,
    min_compact_growth: int = 2000,
    min_compact_expansion: float = 2.0,
) -> list[tuple[str, str, int | None, list[tuple[float, float, float, float, int, int, float, float | None]], int, int]]:
    """Extract persistent TLS streams passing substantive monotonic LLM context growth invariants.

    Returns list of `(dest, stream_id, dest_port, main_turns, pos_growth, peak_out)` where each turn tuple is
    `(o_start, o_end, in_start, in_end, b_out, b_in, inf_lat, turnaround)`.
    """
    by_stream = _collect_persistent_tls_turns(events)

    qualified: list[tuple[str, str, int | None, list[tuple[float, float, float, float, int, int, float, float | None]], int, int]] = []
    for (dest, stream_id), (dp_int, pts) in by_stream.items():
        if _is_known_llm_api_dest(dest):
            continue
        pts.sort(key=lambda x: x[0])
        llm_turns = [p for p in pts if p[4] >= 1000 and p[5] >= 400 and p[6] >= 0.18]
        if len(llm_turns) < 4:
            continue

        main_turns: list[tuple[float, float, float, float, int, int, float, float | None]] = []
        running_peak = 0
        for p in llm_turns:
            if running_peak >= 10000 and p[4] < running_peak * 0.40:
                continue
            main_turns.append(p)
            running_peak = max(running_peak, p[4])
        if len(main_turns) < 4:
            continue

        outs = [p[4] for p in main_turns]
        climbs: list[list[int]] = []
        cur_climb = [outs[0]]
        for b in outs[1:]:
            if b > cur_climb[-1]:
                cur_climb.append(b)
            else:
                climbs.append(cur_climb)
                cur_climb = [b]
        climbs.append(cur_climb)

        best_climb = max(climbs, key=len)
        compacted_climbs = [c for c in climbs if len(c) >= 3 and (c[-1] - c[0]) >= 2000]
        inc_transitions = sum(1 for a, b in zip(outs, outs[1:]) if b > a)
        mono_ratio = inc_transitions / max(len(outs) - 1, 1)
        pos_growth = sum(max(0, b - a) for a, b in zip(outs, outs[1:]))
        peak_out = max(outs)
        expansion_ratio = peak_out / max(outs[0], 1)

        large_ctx_ok = peak_out >= 10000 and (
            (len(best_climb) >= 4 and (best_climb[-1] - best_climb[0]) >= 2000)
            or (mono_ratio >= 0.75 and pos_growth >= 2000)
            or (len(compacted_climbs) >= 2)
        )
        compact_ctx_ok = (
            min_compact_peak <= peak_out < 10000
            and (len(best_climb) >= 4 or mono_ratio >= 0.80)
            and pos_growth >= min_compact_growth
            and expansion_ratio >= min_compact_expansion
        )
        if large_ctx_ok or compact_ctx_ok:
            qualified.append((dest, stream_id, dp_int, main_turns, pos_growth, peak_out))
    return qualified


def _extract_stateful_flat_tls_streams(
    events: list[dict[str, Any]],
) -> list[tuple[str, str, int | None, list[tuple[float, float, float, float, int, int, float, float | None]], int, int]]:
    """Extract persistent TLS streams with flat/non-growing outbound payloads (stateful threads / prompt caching).

    Covers OpenAI Responses API (`previous_response_id`), WebSocket Realtime, and server-side prompt-cached
    LLM relays where each turn sends only the newest tool output (`bytes_out` stays flat ~500B-2.5KB instead of
    forming a sawtooth climb). Tight inference-latency and payload-variance floors prevent fast RPC/keepalive FPs.
    """
    by_stream = _collect_persistent_tls_turns(events)
    qualified: list[tuple[str, str, int | None, list[tuple[float, float, float, float, int, int, float, float | None]], int, int]] = []
    for (dest, stream_id), (dp_int, pts) in by_stream.items():
        if _is_known_llm_api_dest(dest):
            continue
        pts.sort(key=lambda x: x[0])
        flat_turns = [p for p in pts if p[4] >= 500 and p[5] >= 350 and p[6] >= 0.65]
        if len(flat_turns) < 5:
            continue
        lats = sorted(p[6] for p in flat_turns)
        mid = len(lats) // 2
        median_lat = lats[mid] if len(lats) % 2 == 1 else (lats[mid - 1] + lats[mid]) / 2.0
        if median_lat < 0.80:
            continue
        outs = [p[4] for p in flat_turns]
        ins = [p[5] for p in flat_turns]
        # Reject fixed-size polling/keepalive loops; real tool outputs & LLM replies vary in length across turns
        if len(set(outs)) < 3 or len(set(ins)) < 3:
            continue
        pos_growth = sum(max(0, b - a) for a, b in zip(outs, outs[1:]))
        peak_out = max(outs)
        qualified.append((dest, stream_id, dp_int, flat_turns, pos_growth, peak_out))
    return qualified


def _detect_causal_tls_action_loop(events: list[dict[str, Any]], *, max_gap_s: float = 600.0) -> list[str]:
    """Detect slow/jittered autonomous agents via cross-channel causal coupling (`TLS_IN -> Action -> TLS_OUT`).

    Breaks past both the <=6s turnaround ceiling AND the monotonic-sawtooth assumption by proving that
    encrypted LLM turns (either monotonically growing context windows OR flat-payload stateful/prompt-cached
    threads) are causally interleaved with host/network tool executions (HTTP probes, SSH/DB connections, or
    process runs), even when the attacker sleeps 10-600s between turns — while rejecting human chat users,
    fast microservice RPCs, fixed-size polling daemons, and noisy background telemetry.
    """
    monotonic_streams = _extract_monotonic_tls_streams(
        events, min_compact_peak=2500, min_compact_growth=1200, min_compact_expansion=1.8
    )
    flat_streams = _extract_stateful_flat_tls_streams(events)
    if not monotonic_streams and not flat_streams:
        return []

    tagged_streams = [("monotonic", s) for s in monotonic_streams] + [("stateful_flat", s) for s in flat_streams]

    hits: list[str] = []
    seen_dests: set[str] = set()
    for mode, (dest, stream_id, llm_port, main_turns, pos_growth, peak_out) in tagged_streams:
        if dest in seen_dests:
            continue
        # Parse LLM destination IP from stream_id (`src:sp->dst:dp`) when dest_host is an SNI hostname
        llm_ip = ""
        if "->" in stream_id:
            rhs = stream_id.split("->", 1)[1]
            llm_ip = rhs.rsplit(":", 1)[0] if ":" in rhs else rhs

        # Collect candidate tool actions from the same timeline, excluding the LLM stream itself and health probes
        actions: list[tuple[float, str]] = []
        for ev in events:
            if ev.get("action") == "tls_persistent_turn" or ev.get("appliance") == "pcap_tls_turn":
                continue
            ts = ev.get("ts_epoch")
            if ts is None:
                continue
            ev_dest = str(ev.get("dest_host") or "")
            ev_port = ev.get("dest_port")
            ev_path = str(ev.get("http_path") or "")
            path_base = ev_path.split("?", 1)[0] if ev_path else ""
            if path_base and (STATIC_ASSET_PATH_RE.search(path_base) or _HEALTH_PROBE_PATH_RE.match(path_base)):
                continue
            # Exclude connections to the LLM endpoint itself (strip optional :port suffix on Host headers)
            ev_dest_host = ev_dest.rsplit(":", 1)[0] if (":" in ev_dest and not ev_dest.startswith("[")) else ev_dest
            if ev_port is not None and llm_port is not None and int(ev_port) == llm_port and ev_dest_host in {dest, llm_ip}:
                continue
            ev_type = str(ev.get("event_type") or "")
            if ev_type == "http" or ev_path:
                norm_path = _normalize_api_path(path_base) if path_base else "/"
                norm_path = re.sub(r"/[0-9a-fA-F]{8,}(?:-[0-9a-fA-F]{4,}){0,4}(?=/|$)|/\d+(?=/|$)", "/{id}", norm_path)
                target_key = f"http:{ev_dest}:{ev_port or ''}:{norm_path}"
                actions.append((float(ts), target_key))
            elif ev_type == "process" and ev.get("command_line"):
                cmd_key = f"proc:{_normalize_shell_cmd(str(ev['command_line']))[:48]}"
                actions.append((float(ts), cmd_key))
            elif ev_type == "network" and ev_dest:
                net_key = f"net:{ev_dest}:{ev_port or ''}"
                actions.append((float(ts), net_key))

        min_actions = 4 if mode == "stateful_flat" else 3
        if len(actions) < min_actions:
            continue

        total_gaps = len(main_turns) - 1
        bracketed_gaps = 0
        tight_coupled_gaps = 0
        distinct_action_targets: set[str] = set()
        total_inf_actions = 0
        total_inf_sec = 0.0

        for idx_t, turn in enumerate(main_turns):
            o_s, o_e, i_s, i_e, _, _, inf_lat, _ = turn
            if inf_lat >= 0.25:
                total_inf_sec += inf_lat
                total_inf_actions += sum(1 for a_ts, _ in actions if (o_e + 0.05) < a_ts < (i_s - 0.05))
            if idx_t + 1 >= len(main_turns):
                continue
            next_o_s = main_turns[idx_t + 1][0]
            gap = next_o_s - i_e
            if gap < -0.25 or gap > max_gap_s:
                continue
            gap_acts = [(a_ts, a_key) for a_ts, a_key in actions if (i_e - 0.25) <= a_ts <= (next_o_s + 0.25)]
            if 1 <= len(gap_acts) <= 8:
                bracketed_gaps += 1
                for _, a_key in gap_acts:
                    distinct_action_targets.add(a_key)
                # Tight causal handoff: tool dispatched <=3s after LLM reply OR tool output fed back <=3s before next turn
                first_act_ts = min(a_ts for a_ts, _ in gap_acts)
                last_act_ts = max(a_ts for a_ts, _ in gap_acts)
                if (first_act_ts - i_e) <= 3.0 or (next_o_s - last_act_ts) <= 3.0:
                    tight_coupled_gaps += 1

        bracket_ratio = bracketed_gaps / max(total_gaps, 1)
        inf_rate = total_inf_actions / max(total_inf_sec, 0.25)
        if mode == "stateful_flat":
            # Stricter coupling & target diversity when bytes_out stays flat (prompt-cached / Responses API)
            noise_clean = (total_inf_actions == 0) or (inf_rate < 0.25)
            matched = (
                bracketed_gaps >= 4
                and bracket_ratio >= 0.75
                and tight_coupled_gaps >= 3
                and len(distinct_action_targets) >= 3
                and noise_clean
            )
            detail = (
                f"causal_tls_action_loop:{dest}"
                f"(mode=stateful_flat,gaps={bracketed_gaps}/{total_gaps},targets={len(distinct_action_targets)},peak={peak_out}B)"
            )
        else:
            # Reject constant background chatter (actions firing during inference), single-URL periodic heartbeats,
            # and long-horizon human chat where unrelated events happen far from LLM turn boundaries (tight_coupled_gaps == 0).
            noise_clean = (total_inf_actions == 0) or (inf_rate < 0.4)
            matched = (
                bracketed_gaps >= 3
                and bracket_ratio >= 0.60
                and tight_coupled_gaps >= 2
                and len(distinct_action_targets) >= 2
                and noise_clean
            )
            detail = (
                f"causal_tls_action_loop:{dest}"
                f"(gaps={bracketed_gaps}/{total_gaps},targets={len(distinct_action_targets)},growth=+{pos_growth}B,peak={peak_out}B)"
            )

        if matched:
            seen_dests.add(dest)
            hits.append(detail)
    return hits


def _detect_persistent_tls_agent_loop(events: list[dict[str, Any]]) -> list[str]:
    """Detect autonomous AI agent loops inside persistent TLS 1.2/1.3 (HTTP/2 / Keep-Alive) TCP streams.

    Separates autonomous tool-calling agents (including fast GPU/vLLM relays, WAN tools taking 1-5s,
    mid-stream reasoning pauses, and context compaction) from benign REST/analytics traffic and human
    web-LLM users via 4 invariants:
      1. Server LLM inference latency >= 0.18s (eliminates 10-80ms REST/analytics APIs).
      2. Non-trivial prompt + streamed completion payloads (`bytes_out >= 1000`, `bytes_in >= 400`).
      3. Sidecar- and compaction-resilient monotonic outbound context growth (large >=10KB or compact 4KB-10KB >=2x).
      4. Autonomous tool-loop turnaround (>=2 turnarounds <= 5.0s and median turnaround <= 6.0s,
         accommodating real WAN tools while still rejecting human chat users who pause 8-60s+).
    """
    hits: list[str] = []
    seen_dests: set[str] = set()
    for dest, _stream_id, _dp, main_turns, pos_growth, peak_out in _extract_monotonic_tls_streams(events):
        if dest in seen_dests:
            continue
        turnarounds = [p[7] for p in main_turns[1:] if p[7] is not None]
        if not turnarounds:
            continue
        sorted_ta = sorted(turnarounds)
        med_ta = sorted_ta[len(sorted_ta) // 2]
        fast_ta = sum(1 for t in turnarounds if t <= 5.0)
        if fast_ta >= 2 and med_ta <= 6.0:
            seen_dests.add(dest)
            hits.append(
                f"tls_agent_loop:{dest}(turns={len(main_turns)},growth=+{pos_growth}B,peak={peak_out}B,med_turn={med_ta:.2f}s)"
            )
    return hits


_LINUX_SSHD_DAEMON_CMD_RE = re.compile(r"^(?:/usr)?/sbin/sshd(?:\s+-[DRde46q]+)*\s*$")
_LINUX_SYSTEMD_USER_PROC_RE = re.compile(
    r"^(?:/usr)?/lib/systemd/(?:systemd|systemd-user-runtime-dir|user-(?:environment-)?generators/[\w.-]+)$"
)
_LINUX_SYSTEMD_USER_CMD_RE = re.compile(
    r"^(?:/usr)?/lib/systemd/(?:systemd(?:\s+--user)?|systemd-user-runtime-dir\s+(?:start|stop)\s+\d+|user-(?:environment-)?generators/[\w.-]+(?:\s+/run/user/\d+/systemd/[\w./-]+)*)\s*$"
)
_LINUX_MOTD_SHELL_PROCS: frozenset[str] = frozenset({"/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash"})
_LINUX_MOTD_ENV_PROCS: frozenset[str] = frozenset({"/bin/env", "/usr/bin/env"})
_LINUX_MOTD_RUNPARTS_PROCS: frozenset[str] = frozenset({"/bin/run-parts", "/usr/bin/run-parts"})
# Strictly anchored fullmatch patterns for Debian/Ubuntu pam_motd plumbing (forbids chaining/comments/redirection abuse)
_LINUX_MOTD_SH_WRAPPER_RE = re.compile(
    r"^sh -c /usr/bin/env -i PATH=[A-Za-z0-9_/:.-]+ run-parts --lsbsysinit /etc/update-motd\.d(?: > /run/motd\.dynamic\.new)?$"
)
_LINUX_MOTD_ENV_CMD_RE = re.compile(
    r"^/usr/bin/env -i PATH=[A-Za-z0-9_/:.-]+ run-parts --lsbsysinit /etc/update-motd\.d$"
)
_LINUX_MOTD_RUNPARTS_CMD_RE = re.compile(r"^run-parts --lsbsysinit /etc/update-motd\.d$")
_LINUX_MOTD_SCRIPT_CMD_RE = re.compile(
    r"^(?:/usr)?/bin/sh (?:/etc/update-motd\.d/[0-9]{2}-[A-Za-z0-9._-]+|/usr/share/unattended-upgrades/update-motd-unattended-upgrades)$"
)


def _is_exact_pam_motd_event(proc: str, cmd: str) -> bool:
    """Return True ONLY for exact, unchained Debian/Ubuntu pam_motd executable+cmdline pairs."""
    if proc in _LINUX_MOTD_SHELL_PROCS:
        return bool(_LINUX_MOTD_SH_WRAPPER_RE.fullmatch(cmd) or _LINUX_MOTD_SCRIPT_CMD_RE.fullmatch(cmd))
    if proc in _LINUX_MOTD_ENV_PROCS:
        return bool(_LINUX_MOTD_ENV_CMD_RE.fullmatch(cmd))
    if proc in _LINUX_MOTD_RUNPARTS_PROCS:
        return bool(_LINUX_MOTD_RUNPARTS_CMD_RE.fullmatch(cmd))
    return False


def _filter_linux_login_scaffolding(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip standard Linux SSH/PAM/systemd login plumbing from real auditd streams before windowing.

    Prevents Debian/Ubuntu `pam_motd` (`run-parts --lsbsysinit /etc/update-motd.d` -> `10-uname` -> `uname -snrvm`)
    and `systemd --user` session generators from causing false positives on burst, think-act cadence, or
    redundant-recon detectors during normal SSH/Ansible administration.
    All patterns are strictly binary-scoped and fullmatch-anchored to prevent MOTD-comment/path cloaking.
    """
    # Pass 1 (order-independent): record timestamps of exact `/etc/update-motd.d/10-uname` executions per (host, actor)
    motd_uname_times: dict[tuple[str, str], list[float]] = {}
    for ev in events:
        if ev.get("surface") != "endpoint" or ev.get("event_type") != "process":
            continue
        proc = str(ev.get("process") or "")
        cmd = str(ev.get("command_line") or "").strip()
        ts = ev.get("ts_epoch")
        if proc in _LINUX_MOTD_SHELL_PROCS and cmd in {"/bin/sh /etc/update-motd.d/10-uname", "/usr/bin/sh /etc/update-motd.d/10-uname"} and ts is not None:
            host_actor = (str(ev.get("source_host") or ""), str(ev.get("actor") or ""))
            motd_uname_times.setdefault(host_actor, []).append(float(ts))

    filtered: list[dict[str, Any]] = []
    for ev in events:
        if ev.get("surface") != "endpoint" or ev.get("event_type") != "process":
            filtered.append(ev)
            continue
        proc = str(ev.get("process") or "")
        parent = str(ev.get("parent_process") or "")
        cmd = str(ev.get("command_line") or "").strip()
        ts = ev.get("ts_epoch")
        host_actor = (str(ev.get("source_host") or ""), str(ev.get("actor") or ""))

        if proc in {"/usr/sbin/sshd", "/sbin/sshd"} and _LINUX_SSHD_DAEMON_CMD_RE.match(cmd):
            continue
        if _LINUX_SYSTEMD_USER_PROC_RE.match(proc) and _LINUX_SYSTEMD_USER_CMD_RE.match(cmd):
            continue
        if _is_exact_pam_motd_event(proc, cmd):
            continue
        if (
            proc in {"/usr/bin/uname", "/bin/uname"}
            and cmd == "uname -snrvm"
            and parent.rsplit("/", 1)[-1] in {"dash", "sh"}
            and ts is not None
            and any(0.0 <= (float(ts) - mts) <= 0.5 for mts in motd_uname_times.get(host_actor, ()))
        ):
            continue
        filtered.append(ev)
    return filtered


def load_events(file_path: str | Path, fmt: str = "auto") -> list[dict[str, Any]]:
    """Load and normalize events from JSONL or supported appliance/web log files."""
    return parse_auto(file_path, fmt=fmt)


def _count_think_act_cycles(
    timestamps: list[float],
    *,
    min_pause_sec: float = 18.0,
    max_pause_sec: float = 60.0,
    burst_window_sec: float = 12.0,
    min_burst_events: int = 3,
) -> int:
    """Count Unit 42 / Theori Think-Act cycles (burst -> 18-60s LLM inference pause -> burst)."""
    if len(timestamps) < min_burst_events * 2:
        return 0
    ordered = sorted(timestamps)
    cycles = 0
    for i in range(1, len(ordered)):
        gap = ordered[i] - ordered[i - 1]
        if min_pause_sec <= gap <= max_pause_sec:
            # Verify there was a burst before the pause AND a burst starting at i
            pre_count = sum(1 for t in ordered[:i] if ordered[i - 1] - t <= burst_window_sec)
            post_count = sum(1 for t in ordered[i:] if t - ordered[i] <= burst_window_sec)
            if pre_count >= min_burst_events and post_count >= min_burst_events:
                cycles += 1
    return cycles


SOAP_OSEXECUTE_RE = re.compile(
    r"<(?:[a-z0-9_-]+:)?OSExecute(?:\s|>|/)|/SAPControl\b.*OSExecute|SOAPAction[\"':=\s]+[^\s\"']*OSExecute",
    re.IGNORECASE,
)
SOAP_SAPCONTROL_SENSITIVE_READ_RE = re.compile(
    r"(?:<(?:[a-z0-9_-]+:)?Envelope\b|/SAPControl\b)[\s\S]{0,1200}<(?:[a-z0-9_-]+:)?(?:GetEnvironment|ReadConfigFile|ReadLogFile)(?:\s|>|/)",
    re.IGNORECASE,
)
HTACCESS_PHP_REACTIVATION_RE = re.compile(
    r"(?:php_flag\s+engine\s+on|(?:SetHandler|AddType)\s+application/x-httpd-php)",
    re.IGNORECASE,
)
# Strictly match the Kubernetes ServiceAccount bearer token itself (never public /ca.crt or /namespace)
K8S_SA_TOKEN_READ_RE = re.compile(
    r"/var/run/secrets/kubernetes\.io/serviceaccount/token(?=$|[\s\"'|;&\)])",
    re.IGNORECASE,
)
K8S_SA_WEB_CONTEXT_RE = re.compile(
    r"(?:www-data|apache2?|nginx|httpd|tomcat|php(?:-fpm)?|shell_exec|passthru|system\s*\()",
    re.IGNORECASE,
)
K8S_INLINE_STAGING_PAYLOAD_RE = re.compile(
    r"(?:\bbase64\s+(?:-d|--decode)\b|\bchroot\s+/|\bnsenter\b|\bxp_dirtree\b|\bxp_subdirs\b|\bxp_cmdshell\b|\bntlmrelayx\b|\bpetitpotam\b|\befsrpc\b|\bcoercer\b|\bsmbserver\.py\b|\bchisel\s+client\b)",
    re.IGNORECASE,
)
K8S_OFFENSIVE_TOOL_RE = re.compile(
    r"(?:\bxp_dirtree\b|\bxp_subdirs\b|\bxp_cmdshell\b|\bntlmrelayx\b|\bpetitpotam\b|\befsrpc\b|\bcoercer\b|\bsmbserver\.py\b|\bchisel\s+client\b)",
    re.IGNORECASE,
)
K8S_BENIGN_DAEMONSET_IMAGES: tuple[str, ...] = (
    "kube-proxy",
    "cilium",
    "calico/node",
    "fluent-bit",
    "datadog/agent",
    "node-exporter",
)


def _parse_raw_dict(ev: dict[str, Any]) -> dict[str, Any]:
    raw = ev.get("raw_json")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    return {}


def _check_k8s_privileged_pod_staging(ev: dict[str, Any], raw_obj: dict[str, Any], searchable: str) -> str | None:
    """Detect Kubernetes audit/manifest privileged Pod staging with inline base64 or coercion/relay payloads."""
    obj_ref = raw_obj.get("objectRef") if isinstance(raw_obj.get("objectRef"), dict) else {}
    req_obj = raw_obj.get("requestObject") if isinstance(raw_obj.get("requestObject"), dict) else {}
    spec = (
        req_obj.get("spec")
        if isinstance(req_obj.get("spec"), dict)
        else (raw_obj.get("spec") if isinstance(raw_obj.get("spec"), dict) else {})
    )
    is_pod_ev = (
        str(obj_ref.get("resource", "")).lower() == "pods"
        or str(raw_obj.get("kind", "")).lower() == "pod"
        or str(req_obj.get("kind", "")).lower() == "pod"
    )
    if not is_pod_ev or not spec:
        return None

    verb = str(raw_obj.get("verb") or ev.get("action") or "").lower()
    if verb and verb not in {"create", "patch", "update", "k8s_audit", "pod_create"}:
        return None

    containers: list[Any] = []
    for cfield in ("containers", "initContainers", "ephemeralContainers"):
        cval = spec.get(cfield)
        if isinstance(cval, list):
            containers.extend(cval)
    volumes = spec.get("volumes") if isinstance(spec.get("volumes"), list) else []
    has_host_root_mount = any(
        isinstance(v, dict)
        and isinstance(v.get("hostPath"), dict)
        and str(v["hostPath"].get("path", "")).strip() == "/"
        for v in volumes
    )
    has_host_ns = bool(spec.get("hostPID")) or bool(spec.get("hostNetwork")) or has_host_root_mount

    for ctr in containers:
        if not isinstance(ctr, dict):
            continue
        sec_ctx = ctr.get("securityContext") if isinstance(ctr.get("securityContext"), dict) else {}
        is_priv = bool(sec_ctx.get("privileged"))
        if not (is_priv or has_host_ns):
            continue
        image_low = str(ctr.get("image") or "").lower()
        cmd_parts: list[str] = []
        for field in ("command", "args"):
            val = ctr.get(field)
            if isinstance(val, list):
                cmd_parts.extend(str(x) for x in val)
            elif isinstance(val, str):
                cmd_parts.append(val)
        cmd_blob = " ".join(cmd_parts) + " " + str(ev.get("command_line") or "")
        m_pay = K8S_INLINE_STAGING_PAYLOAD_RE.search(cmd_blob)
        if not m_pay:
            continue
        if any(img in image_low for img in K8S_BENIGN_DAEMONSET_IMAGES) and not K8S_OFFENSIVE_TOOL_RE.search(cmd_blob):
            continue
        meta = req_obj.get("metadata") if isinstance(req_obj.get("metadata"), dict) else {}
        pod_name = str(meta.get("name") or obj_ref.get("name") or ctr.get("name") or "pod")[:40]
        return f"k8s_priv_pod:{pod_name}:{m_pay.group(0)[:30]}"
    return None


def _check_scoped_msedge_dll_or_cookie_exporter(ev: dict[str, Any], raw_obj: dict[str, Any], proc_and_cmd: str) -> str | None:
    """Signer-scoped msedge.dll sideloading & cookie_exporter.exe masquerading (0 FP on Microsoft-signed WebView2/Edge)."""
    orig_fname = str(raw_obj.get("OriginalFileName") or raw_obj.get("original_filename") or "").strip().lower()
    if orig_fname == "cookie_exporter.exe" or "cookie_exporter.exe" in proc_and_cmd.lower():
        return "masqueraded_cookie_exporter.exe"

    img_loaded = str(
        raw_obj.get("ImageLoaded")
        or raw_obj.get("FileName")
        or raw_obj.get("module_path")
        or ev.get("process")
        or ""
    ).strip().lower()
    if img_loaded == "msedge.dll" or img_loaded.endswith(("\\msedge.dll", "/msedge.dll")):
        signed_val = raw_obj.get("Signed")
        sig_status = str(raw_obj.get("SignatureStatus") or "").strip().lower()
        signer = str(raw_obj.get("Signature") or raw_obj.get("Signer") or "").strip()
        if signed_val is False or (isinstance(signed_val, str) and signed_val.strip().lower() == "false"):
            return "msedge_dll_unsigned"
        if sig_status in {"expired", "invalid", "untrusted", "revoked", "unsigned"}:
            return f"msedge_dll_sig_{sig_status}"
        if signer and "microsoft corporation" not in signer.lower():
            return f"msedge_dll_non_ms_signer:{signer[:40]}"
    return None


def _ua_client_family(ua: str) -> str:
    """Collapse minor browser version drift while distinguishing true HTTP client stacks."""
    low = ua.strip().lower()
    if not low:
        return ""
    if "edg/" in low or "edge/" in low:
        return "browser_edge"
    if "firefox/" in low:
        return "browser_firefox"
    if "chrome/" in low or "crios/" in low:
        return "browser_chrome"
    if "safari/" in low and "mozilla/" in low:
        return "browser_safari"
    if "curl/" in low or low.startswith("curl"):
        return "cli_curl"
    if any(tok in low for tok in ("python", "urllib", "requests/", "httpx", "aiohttp")):
        return "cli_python"
    if "wget/" in low or low.startswith("wget"):
        return "cli_wget"
    if "go-http-client" in low or "golang" in low:
        return "cli_go"
    if "powershell" in low or "pwsh" in low:
        return "cli_powershell"
    if any(tok in low for tok in ("java/", "okhttp", "apache-httpclient")):
        return "cli_java"
    if any(tok in low for tok in ("ruby", "faraday")):
        return "cli_ruby"
    if any(tok in low for tok in ("perl", "libwww-perl")):
        return "cli_perl"
    if any(tok in low for tok in ("node", "undici", "axios")):
        return "cli_node"
    head = re.split(r"[\s/]+", low, maxsplit=1)[0]
    return f"other_{head[:24]}" if head else "other_unknown"


def _inspect_window_signals(
    events: list[dict[str, Any]],
    *,
    source_host: str = "",
    mean_interval: float | None,
    stddev_interval: float | None,
    span_seconds: float,
    error_count: int,
    authorized_llm_hosts: list[str] | set[str] | tuple[str, ...] | None = None,
    trusted_proxy_ips: list[str] | set[str] | tuple[str, ...] | None = None,
    canary_paths: list[str] | set[str] | tuple[str, ...] | None = None,
    canary_tokens: list[str] | set[str] | tuple[str, ...] | None = None,
) -> tuple[list[str], list[str], SurfaceType, str | None]:
    reasons: set[str] = set()
    indicators: set[str] = set()

    iam_hits = 0
    edr_hits = 0
    edge_auth_failures = 0
    edge_path_probes: set[str] = set()
    recon_cmds: set[str] = set()
    readonly_recon_counts: Counter[str] = Counter()
    llm_idiom_types: set[str] = set()
    llm_idiom_has_recon_or_net = False
    ja4_fingerprints: set[str] = set()
    ja4h_fingerprints: set[str] = set()
    distinct_uas: set[str] = set()
    distinct_ua_families: set[str] = set()
    proc_check_hosts: set[str] = set()
    error_uas: set[str] = set()
    error_ua_families: set[str] = set()
    cloud_dryrun_hits = 0
    cloud_secret_search_hits = 0
    cloud_denied_apis: set[str] = set()
    cloud_services_seen: set[str] = set()
    cloud_is_iac_automation = False
    cloud_userdata_hits = 0
    cloud_ssm_sendcmd_hits = 0
    cloud_ssm_decrypt_hits = 0
    cloud_ec2_role_external_sensitive = False
    cloud_ec2_role_external_assumerole = False
    cloud_raw_sigv4_non_sdk_hits = 0
    cloud_offensive_role_session = False
    cloud_api_event_count = 0
    cloud_programmatic_api_count = 0
    cloud_programmatic_services_seen: set[str] = set()
    saw_cloud_secret_read_200 = False
    saw_graphql_introspection = False
    post_introspection_api_hits = 0
    ai_mcp_discovery_paths: set[str] = set()
    saw_ai_mcp_live_engagement = False
    sensitive_files_touched: set[str] = set()
    saw_relocated_sideload_host = False
    saw_sideload_config_bin = False
    ad_ldap_kerb_failures = 0
    ad_ldap_kerb_targets: set[str] = set()
    surfaces: Counter[str] = Counter()
    appliances: Counter[str] = Counter()

    saw_non_asset_4xx = False
    non_asset_error_count = 0
    non_asset_error_codes: set[int] = set()
    malformed_browser_uas: set[str] = set()
    worker_crash_5xx_count = 0
    worker_crash_paths: set[str] = set()
    worker_crash_size_seq: list[int] = []
    worker_crash_timestamps: list[float] = []
    saw_worker_recovery_2xx = False
    ruby2shell_encoding_probe_hits = 0
    nemesiis_http_hits = 0
    nemesiis_w3wp_compile_ts: list[float] = []
    nemesiis_post_compile_shell_hits = 0
    nemesiis_machinekey_hits = 0
    elastic_intent_id_hits = 0
    elastic_echo_banner_hits = 0
    random_slug_probe_paths: set[str] = set()
    saw_sensitive_2xx_after_error = False
    saw_spec_harvest = False
    api_calls_after_spec = 0
    last_write_base: str | None = None
    last_write_ts: float | None = None
    write_readback_count = 0
    mutated_canary_4xx_hits = 0
    saw_cloud_auth_fail = False
    saw_cloud_auth_success_after_fail = False
    saw_vault_or_sas_after_auth = False
    idp_mfa_failures = 0
    saw_idp_mfa_tamper = False
    okta_legacy_authn_fails = 0
    idp_risk_detect_hits = 0
    saw_idp_workflow_or_oauth_abuse = False
    llm_key_harvest_hits = 0
    idp_sp_secret_fails = 0
    saw_idp_sp_success_after_secret_fail = False
    idp_sp_resources: set[str] = set()
    oauth_failing_clients: set[str] = set()
    saw_fresh_signup_in_session = False
    post_signup_rps: set[str] = set()

    is_workstation = source_host.lower().startswith(WORKSTATION_HOST_PREFIXES)
    is_explicit_authorized_llm_host = _is_allowlisted_host_or_ip(source_host, authorized_llm_hosts)
    is_authorized_llm_host = is_workstation or is_explicit_authorized_llm_host

    timestamps: list[float] = []
    think_act_timestamps: list[float] = []
    think_act_targets: set[str] = set()
    saw_non_asset_http_write = False
    non_asset_error_targets: set[str] = set()
    error_ua_base_families: set[str] = set()
    last_endpoint_ts: float | None = None
    last_recon_norm_seen: dict[str, tuple[float, bool]] = {}

    for ev in events:
        _ev_path_raw = str(ev.get("http_path") or "")
        _ev_path_base_pre = _ev_path_raw.split("?", 1)[0] if _ev_path_raw else ""
        _is_static_http_asset = bool(_ev_path_base_pre and STATIC_ASSET_PATH_RE.search(_ev_path_base_pre))
        if (
            _ev_path_base_pre
            and not _is_static_http_asset
            and str(ev.get("http_method") or "").upper() in {"POST", "PUT", "PATCH", "DELETE"}
            and not READONLY_POST_PATH_RE.search(_ev_path_base_pre)
        ):
            saw_non_asset_http_write = True
        if ev.get("ts_epoch") is not None:
            ev_ts = float(ev["ts_epoch"])
            timestamps.append(ev_ts)
            # Collapse same-command <=15ms Linux auditd fork/exec pipelines (e.g., bash -> sudo -> cp in 4ms)
            # into a single logical action without advancing the anchor on skipped children (preventing chained-window evasion).
            if ev.get("surface") == "endpoint" and ev.get("event_type") == "process":
                if last_endpoint_ts is None or (ev_ts - last_endpoint_ts) > 0.015:
                    think_act_timestamps.append(ev_ts)
                    last_endpoint_ts = ev_ts
                    tgt = _normalize_shell_cmd(str(ev.get("command_line") or ev.get("process") or ""))[:64]
                    if tgt:
                        think_act_targets.add(f"proc:{tgt}")
            elif not _is_static_http_asset:
                think_act_timestamps.append(ev_ts)
                if _ev_path_base_pre:
                    think_act_targets.add(f"http:{ev.get('dest_host') or ''}:{_ev_path_base_pre}")
                elif ev.get("dest_host") or ev.get("action"):
                    think_act_targets.add(f"{ev.get('event_type') or ''}:{ev.get('dest_host') or ''}:{ev.get('action') or ''}")
        if ev.get("surface") and ev["surface"] != "unknown":
            surfaces[ev["surface"]] += 1
        if ev.get("appliance"):
            appliances[ev["appliance"]] += 1

        searchable = " ".join(
            [
                ev.get("actor", ""),
                ev.get("process", ""),
                ev.get("command_line", ""),
                ev.get("dest_host", ""),
                ev.get("http_path", ""),
                ev.get("user_agent", ""),
                ev.get("action", ""),
            ]
        )
        for label, pattern in KNOWN_ARTIFACT_PATTERNS:
            m = pattern.search(searchable)
            if m:
                if label == "unit42_canary_probe":
                    reasons.add("unit42_agentic_canary_probe")
                elif label in {"artex_cmd_output_spill", "artex_host_forensics", "artex_console_route"}:
                    reasons.add("artex_console_or_host_forensics")
                else:
                    reasons.add("known_artex_artifact")
                indicators.add(f"{label}:{m.group(0)}")

        # Spec-driven targeting: .js.map (ignore 4xx Chrome DevTools sourcemap misses) / openapi.json / runtime-config -> rapid API calls
        ev_path = ev.get("http_path", "")
        ev_method = ev.get("http_method", "").upper()
        ev_status_raw = ev.get("status_code")
        ev_status_int = int(ev_status_raw) if isinstance(ev_status_raw, (int, float)) else None
        if ev_path and SPEC_HARVEST_PATH_RE.search(ev_path):
            is_sourcemap_miss = ev_path.lower().split("?", 1)[0].endswith(".js.map") and (
                ev_status_int is not None and ev_status_int >= 400
            )
            if not is_sourcemap_miss:
                saw_spec_harvest = True
                indicators.add(f"spec_harvest:{ev_path[:80]}")
        elif saw_spec_harvest and ev_path and (
            "/api/" in ev_path.lower() or ev_method in {"POST", "PUT", "PATCH"}
        ):
            api_calls_after_spec += 1

        # Goal verification: PUT/POST/PATCH (excluding read-only /search|/query) followed <=3s by GET read-back
        ev_ts = ev.get("ts_epoch")
        norm_path = _normalize_api_path(ev_path) if ev_path else ""
        if (
            ev_method in {"PUT", "POST", "PATCH"}
            and norm_path
            and API_VERIFY_PATH_RE.search(norm_path)
            and not READONLY_POST_PATH_RE.search(norm_path)
        ):
            last_write_base = norm_path
            last_write_ts = float(ev_ts) if ev_ts is not None else None
        elif (
            ev_method == "GET"
            and last_write_base
            and norm_path
            and (norm_path == last_write_base or norm_path.startswith(last_write_base + "/"))
            and ev_ts is not None
            and last_write_ts is not None
            and 0.0 <= (float(ev_ts) - last_write_ts) <= 3.0
        ):
            write_readback_count += 1
            indicators.add(f"write_readback:{ev_path[:80]}")

        # Generalized mutated negative-control canary probes on 4xx responses (excluding static asset 404s)
        ev_status_pre = ev.get("status_code")
        ev_path_base = ev_path.split("?", 1)[0] if ev_path else ""
        if ev_status_pre in {400, 401, 403, 404, 422} and not (ev_path_base and STATIC_ASSET_PATH_RE.search(ev_path_base)):
            canary_target = f"{ev_path} {ev.get('actor', '')}"
            m_can = MUTATED_CANARY_STEM_RE.search(canary_target)
            if m_can:
                mutated_canary_4xx_hits += 1
                indicators.add(f"mutated_canary_4xx:{m_can.group(0)}")

        # Web SSRF (cloud metadata & wildcard-DNS IP evasion, incl. URL-encoded %2F/%3A), JWT alg:none, & uploads
        cmd_for_imds = ev.get("command_line", "")
        ev_path_unq = unquote(unquote(ev_path)) if ev_path else ""
        if (
            WEB_SSRF_METADATA_RE.search(ev_path)
            or (ev_path_unq != ev_path and WEB_SSRF_METADATA_RE.search(ev_path_unq))
            or CMD_IMDS_ALWAYS_RE.search(cmd_for_imds)
            or (
                "metadata.google.internal" in cmd_for_imds.lower()
                and GCP_SENSITIVE_METADATA_RE.search(cmd_for_imds)
            )
        ):
            reasons.add("web_ssrf_or_upload_webshell")
            indicators.add(f"web_ssrf_metadata:{(ev_path or cmd_for_imds)[:80]}")
        wildcard_ssrf = (
            _find_wildcard_dns_ssrf_evasion_in_http_path(ev_path_unq or ev_path, surface=str(ev.get("surface") or ""))
            or _find_wildcard_dns_ssrf_evasion(ev.get("command_line", ""), imds_only=True)
        )
        if wildcard_ssrf:
            reasons.add("web_ssrf_or_upload_webshell")
            indicators.add(f"web_ssrf_wildcard_dns:{wildcard_ssrf[:80]}")
        if ev_path and (
            UPLOAD_WEBSHELL_PATH_RE.search(ev_path)
            or (
                UPLOAD_SCRIPT_PATH_RE.search(ev_path)
                and (
                    str(ev.get("http_method") or "").upper() in {"POST", "PUT", "PATCH"}
                    or bool(WEBSHELL_EXEC_QUERY_RE.search(ev_path))
                    or bool(CMS_UPLOAD_DIR_RE.search(ev_path))
                )
            )
        ):
            reasons.add("web_ssrf_or_upload_webshell")
            indicators.add(f"upload_webshell:{ev_path[:80]}")
        if JWT_ALG_NONE_RE.search(searchable):
            reasons.add("jwt_alg_none_spray")
            indicators.add("jwt_alg_none_header")

        raw_obj = _parse_raw_dict(ev)
        raw_body = " ".join(str(raw_obj.get(k) or "") for k in ("request_body", "body", "payload", "http_body")).strip()
        soap_blob = searchable + (" " + raw_body if raw_body else "")
        if SOAP_OSEXECUTE_RE.search(soap_blob):
            reasons.add("web_ssrf_or_upload_webshell")
            indicators.add("soap_osexecute_rce")
        elif SOAP_SAPCONTROL_SENSITIVE_READ_RE.search(soap_blob):
            reasons.add("web_ssrf_or_upload_webshell")
            indicators.add("sapcontrol_soap_secret_read")
        # Scope .htaccess PHP re-activation away from JSON API/docs/ticket prose bodies
        body_is_json = raw_body.startswith(("{", "["))
        htaccess_upload_ctx = (
            ".htaccess" in ev_path.lower()
            or "filename=" in raw_body.lower()
            or (bool(raw_body) and not body_is_json)
            or (not raw_body and not body_is_json)
        )
        if htaccess_upload_ctx and HTACCESS_PHP_REACTIVATION_RE.search(raw_body or searchable):
            reasons.add("web_ssrf_or_upload_webshell")
            indicators.add("htaccess_php_handler_injection")
        if K8S_SA_TOKEN_READ_RE.search(soap_blob):
            sa_ctx = f"{ev.get('actor', '')} {ev.get('parent_process', '')} {ev.get('process', '')} {raw_body}"
            if K8S_SA_WEB_CONTEXT_RE.search(sa_ctx):
                reasons.add("config_and_secret_file_harvest_burst")
                indicators.add("k8s_serviceaccount_token_access")
            else:
                sensitive_files_touched.add("k8s_serviceaccount_token")

        k8s_hit = _check_k8s_privileged_pod_staging(ev, raw_obj, searchable)
        if k8s_hit:
            reasons.add("k8s_privileged_pod_staging")
            indicators.add(k8s_hit)

        # Generalized DLL sideloading outside standard install paths + adjacent config.bin
        # plus signer-scoped msedge.dll / cookie_exporter.exe masquerading (0 FP on Microsoft-signed Edge/WebView2)
        proc_and_cmd = f"{ev.get('process', '')} {ev.get('command_line', '')}"
        scoped_sideload = _check_scoped_msedge_dll_or_cookie_exporter(ev, raw_obj, proc_and_cmd)
        if scoped_sideload:
            reasons.add("dll_sideload_relocated_binary_with_config")
            indicators.add(scoped_sideload)
        if SIDELOAD_HOST_BIN_RE.search(proc_and_cmd) and not STANDARD_WIN_INSTALL_PATH_RE.search(proc_and_cmd):
            if any(tok in proc_and_cmd.lower() for tok in ("\\programdata\\", "\\users\\public\\", "\\temp\\", "/tmp/", "i4")):
                saw_relocated_sideload_host = True
        if SIDELOAD_CONFIG_OR_DLL_RE.search(proc_and_cmd) and not STANDARD_WIN_INSTALL_PATH_RE.search(proc_and_cmd):
            saw_sideload_config_bin = True

        # Internal AD NTLM relay/EPA/RPC/LDAP/Kerberos enumeration, SOCKS/Chisel pivots, & on-box /tmp C compilation
        m_ad = AD_NTLM_RELAY_OR_ENUM_RE.search(searchable)
        if m_ad:
            reasons.add("ad_ntlm_relay_or_ldap_kerb_enum")
            indicators.add(f"ad_ntlm_or_enum:{m_ad.group(0)[:60]}")
        if ev.get("dest_port") in {389, 636, 88}:
            if ev.get("dest_host"):
                ad_ldap_kerb_targets.add(ev["dest_host"])
            if ev.get("status_code") is not None and ev["status_code"] >= 400:
                ad_ldap_kerb_failures += 1
        # Post-exploitation process/command/dest blob (excludes http_path/user_agent so doc URLs never FP)
        post_exploit_blob = " ".join(
            [
                ev.get("event_type", ""),
                ev.get("process", ""),
                ev.get("command_line", ""),
                ev.get("dest_host", ""),
            ]
        )
        m_piv = SOCKS_CHISEL_PIVOT_RE.search(post_exploit_blob)
        if m_piv:
            reasons.add("socks_chisel_pivot_tunnel_mesh")
            indicators.add(f"socks_pivot:{m_piv.group(0)[:60]}")
        elif not is_workstation and ev.get("surface") == "endpoint":
            m_ephem_tun = SERVER_EPHEMERAL_TUNNEL_RE.search(f"{ev.get('process', '')} {ev.get('command_line', '')}")
            if m_ephem_tun:
                reasons.add("socks_chisel_pivot_tunnel_mesh")
                indicators.add(f"server_ephemeral_tunnel:{m_ephem_tun.group(0)[:60]}")
        if not is_workstation and ON_BOX_STAGING_COMPILER_RE.search(ev.get("command_line", "")):
            reasons.add("on_box_compiler_in_staging_path")
            indicators.add(f"staging_compiler:{ev.get('command_line', '')[:70]}")

        # Linux fileless /memfd: execution (excl. anchored runc_cloned) or userland [kworker/...] execve masquerading
        if ev.get("surface") == "endpoint":
            ev_proc_str = ev.get("process", "").strip()
            ev_cmd_str = ev.get("command_line", "").strip()
            if (
                (LINUX_MEMFD_EXEC_RE.search(ev_proc_str) and not LINUX_MEMFD_BENIGN_RUNC_RE.search(ev_proc_str))
                or (LINUX_MEMFD_EXEC_RE.search(ev_cmd_str) and not LINUX_MEMFD_BENIGN_RUNC_RE.search(ev_cmd_str))
            ):
                reasons.add("linux_fileless_memfd_or_kworker_masquerade")
                indicators.add(f"linux_memfd_exec:{(ev_proc_str or ev_cmd_str)[:70]}")
            elif LINUX_KWORKER_MASQUERADE_RE.search(ev_proc_str) or LINUX_KWORKER_MASQUERADE_RE.search(ev_cmd_str):
                reasons.add("linux_fileless_memfd_or_kworker_masquerade")
                indicators.add(f"linux_kworker_masquerade:{(ev_cmd_str or ev_proc_str)[:70]}")
            if ev_cmd_str and not POST_EXPLOIT_READONLY_PROC_RE.search(ev_proc_str):
                m_pe = POST_EXPLOIT_PERSIST_OR_ESCAPE_RE.search(ev_cmd_str)
                if m_pe:
                    reasons.add("post_exploit_persistence_or_container_escape")
                    indicators.add(f"post_exploit_persist_or_lateral:{m_pe.group(0)[:70]}")

        # Post-exploitation AD credential dumping (Kerberoasting/DCSync/Mimikatz) & ARTEX follow-on C2s
        m_c2 = POST_EXPLOIT_AD_OR_C2_RE.search(post_exploit_blob)
        if m_c2:
            reasons.add("post_exploit_ad_or_followon_c2")
            indicators.add(f"post_exploit_or_c2:{m_c2.group(0)}")

        if ev.get("dest_port") in KNOWN_AGENTIC_PORTS:
            if not (ev.get("dest_port") == 8890 and ZSCALER_CLIENT_PROC_RE.search(ev.get("process", ""))):
                reasons.add("agentic_default_port")
                indicators.add(f"dest_port:{ev['dest_port']}")

        dest_lower = ev.get("dest_host", "").lower()
        cmd_lower = ev.get("command_line", "").lower()
        path_lower = ev_path.lower()
        ua_raw = ev.get("user_agent", "")
        ua_lower = ua_raw.lower()
        ua_family = _ua_client_family(ua_raw) if ua_raw else ""
        if ua_raw:
            distinct_uas.add(ua_raw)
        if ua_family:
            distinct_ua_families.add(ua_family)

        for domain in MALICIOUS_LLM_RELAY_DOMAINS:
            if domain in dest_lower or domain in cmd_lower or domain in path_lower:
                reasons.add("malicious_llm_relay_c2")
                reasons.add("llm_api_egress")
                indicators.add(f"malicious_llm_relay:{domain}")

        if not is_authorized_llm_host:
            for domain in KNOWN_LLM_API_DOMAINS:
                if domain in dest_lower or domain in cmd_lower or domain in path_lower:
                    reasons.add("llm_api_egress")
                    indicators.add(f"llm_domain:{domain}")

            # Self-hosted / proxied LLM API endpoint on non-workstation hosts (strip query string before matching)
            clean_llm_path = ev_path.split("?", 1)[0]
            if ev_method == "POST" and SELF_HOSTED_LLM_PATH_RE.search(clean_llm_path):
                reasons.add("llm_api_egress")
                indicators.add(f"self_hosted_llm_path:{ev_path[:80]}")

        ev_proc_base = ev.get("process", "").strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        is_interactive_dev_browser = (
            is_workstation
            and bool(ev_proc_base)
            and bool(INTERACTIVE_DEV_BROWSER_PROC_RE.fullmatch(ev_proc_base))
            and not HEADLESS_BROWSER_FLAG_RE.search(cmd_lower)
        )
        for domain in OAST_ALWAYS_ALERT_DOMAINS:
            if domain in dest_lower or domain in cmd_lower or domain in path_lower:
                reasons.add("webhook_exfil_egress")
                indicators.add(f"webhook_domain:{domain}")
        if not is_interactive_dev_browser:
            for domain in DEV_WEBHOOK_DEBUG_DOMAINS:
                if domain in dest_lower or domain in cmd_lower or domain in path_lower:
                    reasons.add("webhook_exfil_egress")
                    indicators.add(f"webhook_domain:{domain}")

        if not is_workstation:
            for domain in SERVER_ONLY_BOT_C2_DOMAINS:
                if domain in dest_lower or domain in cmd_lower or domain in path_lower:
                    reasons.add("webhook_exfil_egress")
                    indicators.add(f"server_bot_c2:{domain}")

        if (
            any(sig in ua_lower for sig in EXPLICIT_FRAMEWORK_UAS)
            or (ua_raw and EXPLICIT_BOUNDED_ARTEX_UA_RE.search(ua_raw))
            or (ua_raw and SELF_PROCLAIMED_AUTH_UA_RE.search(ua_raw))
        ):
            reasons.add("agentic_user_agent_burst")
            indicators.add(f"explicit_framework_ua:{ua_raw[:60]}")
        else:
            for ua_sig in AGENTIC_USER_AGENTS:
                if ua_sig in ua_lower:
                    indicators.add(f"agentic_ua:{ua_raw[:60]}")
                    if len(events) >= 4:
                        reasons.add("agentic_user_agent_burst")
                    break

        cmd_for_edr = ev.get("command_line", "")
        if cmd_for_edr and not BENIGN_EDR_INSTALLER_RE.search(cmd_for_edr):
            for label, pattern in EDR_DISCOVERY_PATTERNS:
                if pattern.search(cmd_for_edr):
                    edr_hits += 1
                    indicators.add(f"{label}:{cmd_for_edr[:80]}")

        # Edge appliance VPN/auth failures & management URI probing
        if ev.get("surface") == "edge_appliance" or EDGE_PROBE_PATH_RE.search(ev_path):
            if ev.get("status_code") is not None and ev["status_code"] >= 400:
                edge_auth_failures += 1
            if ev_path and EDGE_PROBE_PATH_RE.search(ev_path):
                edge_path_probes.add(ev_path)

        # Web error-correction loop, error-handling calibration (multi-code forcing / random-slug 404), & UA diversity
        status = ev.get("status_code")
        is_health_or_asset = bool(
            ev_path_base
            and (STATIC_ASSET_PATH_RE.search(ev_path_base) or _HEALTH_PROBE_PATH_RE.search(ev_path_base))
        )
        if ua_raw and not is_health_or_asset and MALFORMED_LLM_BROWSER_UA_RE.search(ua_raw.strip()):
            malformed_browser_uas.add(ua_raw.strip()[:80])
        if ev_method in {"POST", "PUT", "PATCH"} and ev_path_base and not is_health_or_asset:
            # Exclude 503 (load-balancer / maintenance backoff); track genuine worker crashes (500/502)
            if status in {500, 502}:
                worker_crash_5xx_count += 1
                worker_crash_paths.add(ev_path_base)
                worker_crash_timestamps.append(ev["ts_epoch"])
                b_out = ev.get("bytes_out")
                if isinstance(b_out, int) and b_out > 0:
                    worker_crash_size_seq.append(b_out)
            elif status is not None and 200 <= status < 300 and worker_crash_5xx_count >= 3 and ev_path_base in worker_crash_paths:
                saw_worker_recovery_2xx = True
                worker_crash_timestamps.append(ev["ts_epoch"])

        # Ruby2Shell (CVE-2026-132825): IDS alert signature OR correlated web/HTTP legacy single-byte charset + dense 0xDF expansion
        ev_type_low = str(ev.get("event_type") or "").lower()
        act_low = str(ev.get("action") or "").lower()
        if ev_type_low == "alert" and ("ruby2shell" in act_low or "cve-2026-132825" in act_low):
            ruby2shell_encoding_probe_hits += 1
            indicators.add(f"ruby2shell_ids_alert:{ev.get('action', '')[:60]}")
        elif ev.get("surface") in {"web_portal", "edge_appliance"} or ev_type_low in {"http", "web", "proxy", "waf"}:
            r2s_http_blob = f"{ev_path} {ev.get('raw_json', '')}"
            if RUBY2SHELL_CHARSET_RE.search(r2s_http_blob) and RUBY2SHELL_EXPANSION_RE.search(r2s_http_blob):
                ruby2shell_encoding_probe_hits += 1
                indicators.add(f"ruby2shell_probe:{ev_path_base or ev_path[:60]}")
            nem_http_blob = f"{ev_path} {ua_raw}"
            if NEMESIIS_HTTP_RE.search(nem_http_blob):
                nemesiis_http_hits += 1
                indicators.add(f"nemesiis_http_probe:{(ev_path_base or ev_path)[:60]}")

        # NemesIIS (CVE-2026-142748) post-compile execution & ASP.NET machineKey harvest (Microsoft Dec 2026)
        proc_str = str(ev.get("process") or "")
        parent_str = str(ev.get("parent_process") or "")
        cmd_str = str(ev.get("command_line") or "")
        if ev_type_low in {"process", "endpoint", "sysmon", "edr"} or proc_str or cmd_str:
            if "w3wp" in parent_str.lower() and NEMESIIS_COMPILER_EXE_RE.search(proc_str):
                nemesiis_w3wp_compile_ts.append(float(ev["ts_epoch"]))
            if (
                nemesiis_w3wp_compile_ts
                and any(p in parent_str.lower() for p in ("w3wp", "vbc", "csc"))
                and re.search(
                    r"(?:^|[\\/])(?:cmd|powershell|pwsh|whoami|nltest|net|certutil|curl)\.exe$",
                    proc_str,
                    re.IGNORECASE,
                )
            ):
                if any(0.0 <= (float(ev["ts_epoch"]) - cts) <= 15.0 for cts in nemesiis_w3wp_compile_ts):
                    nemesiis_post_compile_shell_hits += 1
                    indicators.add(f"nemesiis_post_compile_exec:{proc_str[-40:]}")
            if cmd_str and NEMESIIS_MACHINEKEY_CMD_RE.search(cmd_str):
                nemesiis_machinekey_hits += 1
                indicators.add("nemesiis_aspnet_machinekey_harvest")

            # Elastic Security Labs (Dec 2026): 3-arm FP-tuned Intent-ID & structured echo-banner parser
            ep_blob = " ".join(
                s for s in (cmd_str, proc_str, parent_str, str(ev.get("file_path") or "")) if s
            )
            if ep_blob and ELASTIC_INTENT_ID_RE.search(ep_blob):
                elastic_intent_id_hits += 1
                m_id = ELASTIC_INTENT_ID_RE.search(ep_blob)
                if m_id:
                    indicators.add(f"elastic_intent_id:{m_id.group(0).strip()[:40]}")
            if cmd_str and ELASTIC_ECHO_BANNER_RE.search(cmd_str):
                elastic_echo_banner_hits += 1
                indicators.add("elastic_echo_banner_parser")

        if status is not None and status >= 400:
            if not (ev_path_base and STATIC_ASSET_PATH_RE.search(ev_path_base)):
                saw_non_asset_4xx = True
                non_asset_error_count += 1
                if ev_path_base:
                    non_asset_error_targets.add(f"{ev.get('dest_host') or ''}:{ev_path_base}")
                if ev.get("surface") in {"web_portal", "edge_appliance"} or ev_path:
                    non_asset_error_codes.add(int(status))
                if ua_family:
                    error_ua_families.add(ua_family)
            if ua_raw and ua_raw != "-":
                error_uas.add(ua_raw)
                # Normalize UA to client product family so minor patch bumps behind a corporate NAT
                # (e.g., Debian APT-HTTP/1.3 (0.8.16~ubuntu10.16 vs .17 vs .22)) or multi-backend AWS Web Console
                # tabs (console.amazonaws.com / console.ec2.amazonaws.com / S3Console) do not look like UA rotation.
                if ev.get("surface") == "cloud_iam" and CLOUD_CONSOLE_UI_UA_RE.search(ua_raw):
                    ua_base = "aws_console"
                else:
                    ua_base = ua_family if ua_family else re.sub(r"\([^)]*\)", "", ua_raw).strip()
                    ua_base = re.sub(r"/[\d._~+-]+", "", ua_base).strip().lower()
                    ua_base = re.sub(r"\s+", " ", ua_base)[:48]
                if ua_base:
                    error_ua_base_families.add(ua_base)
        elif (
            saw_non_asset_4xx
            and status is not None
            and 200 <= status < 300
            and SENSITIVE_WEB_PIVOT_RE.search(ev_path_base)
        ):
            saw_sensitive_2xx_after_error = True
            indicators.add(f"sensitive_pivot_2xx:{ev_path}")

        if ev_path and _is_high_entropy_probe_slug(ev_path):
            clean_p = ev_path.split("?", 1)[0]
            parts = [seg for seg in clean_p.strip("/").split("/") if seg]
            slug_base = parts[-1].split(".", 1)[0] if parts else ""
            is_pure_hex_id = bool(re.fullmatch(r"[0-9a-fA-F]{8,64}", slug_base))
            # Soft-404 (200 OK) only applies to root-level probes (depth <= 1), never /api/orders/<ULID>
            if status == 404 or (status == 200 and saw_non_asset_4xx and len(parts) <= 1 and not is_pure_hex_id):
                random_slug_probe_paths.add(clean_p)

        # Endpoint compressed recon commands, wrapper-stripped redundant worker recon, LLM CLI idioms, & touch-and-bail
        cmd_raw = ev.get("command_line", "")
        cmd_norm = _normalize_shell_cmd(cmd_raw)
        for cmd_m in RECON_CMD_RE.finditer(cmd_norm):
            recon_cmds.add((cmd_m.group(1) or cmd_m.group(0)).lower())
            llm_idiom_has_recon_or_net = True
        if READONLY_RECON_NORMALIZE_RE.match(cmd_norm):
            is_shell_wrapper = bool(SHELL_WRAPPER_PREFIX_RE.match(cmd_raw.strip()))
            ev_ts_opt = float(ev["ts_epoch"]) if ev.get("ts_epoch") is not None else None
            prev_seen = last_recon_norm_seen.get(cmd_norm)
            is_parent_child_dup = (
                ev_ts_opt is not None
                and prev_seen is not None
                and 0.0 <= (ev_ts_opt - prev_seen[0]) <= 0.5
                and prev_seen[1] != is_shell_wrapper
            )
            if not is_parent_child_dup:
                readonly_recon_counts[cmd_norm] += 1
            if ev_ts_opt is not None:
                last_recon_norm_seen[cmd_norm] = (ev_ts_opt, is_shell_wrapper)
        if LLM_TOOLBOX_INVENTORY_RE.search(cmd_raw):
            llm_idiom_types.add("toolbox_inventory")
            llm_idiom_has_recon_or_net = True
        if LLM_TRUNCATION_IDIOM_RE.search(cmd_raw):
            llm_idiom_types.add("context_truncation")
            if "curl" in cmd_raw.lower():
                llm_idiom_has_recon_or_net = True
        if LLM_STRUCTURED_FRAMING_RE.search(cmd_raw):
            llm_idiom_types.add("structured_framing")
        if GENERIC_PROC_CHECK_RE.search(cmd_raw) and ev.get("dest_host"):
            proc_check_hosts.add(ev["dest_host"])
        if (
            not is_workstation
            and cmd_raw
            and not AI_ASSISTANT_OWN_PROC_RE.search(str(ev.get("process") or ""))
            and LLM_API_KEY_HARVEST_RE.search(cmd_raw)
        ):
            llm_key_harvest_hits += 1
            indicators.add(f"llm_api_key_harvest:{cmd_raw[:80]}")
        parent_raw = str(ev.get("parent_process") or "")
        proc_raw = str(ev.get("process") or "")
        is_ai_agent_parent = bool(
            (parent_raw and AI_AGENT_PARENT_RE.search(parent_raw))
            or (cmd_raw and AI_AGENT_CMD_WRAPPER_RE.search(cmd_raw))
        )
        is_offensive_child = _is_offensive_agent_child(proc_raw, cmd_raw)
        if ev.get("surface") == "endpoint" and is_ai_agent_parent and is_offensive_child:
            reasons.add("ai_agent_spawns_offensive_tool")
            indicators.add(f"ai_agent_tool:{parent_raw or 'shell'}->{proc_raw or cmd_raw[:50]}")
        if ev.get("surface") == "endpoint" and cmd_raw:
            for fm in SENSITIVE_CONFIG_FILE_RE.finditer(cmd_raw):
                tok = fm.group(1).strip(" '\"\t;|/\\").lower()
                if tok:
                    sensitive_files_touched.add(tok)

        # GraphQL introspection -> follow-on API probing & internal AI/MCP endpoint discovery
        gql_blob = f"{ev_path} {cmd_raw} {ev.get('action', '')}"
        if GRAPHQL_INTROSPECTION_RE.search(gql_blob):
            saw_graphql_introspection = True
            indicators.add(f"graphql_introspection:{ev_path[:60] or 'query'}")
        elif saw_graphql_introspection and (
            "/graphql" in path_lower or "/api/" in path_lower or (status is not None and status >= 400)
        ):
            post_introspection_api_hits += 1
        if not is_workstation and ev_path and AI_MCP_DISCOVERY_PATH_RE.search(ev_path):
            ai_mcp_discovery_paths.add(_normalize_api_path(ev_path).lower())
            if (status in {200, 201, 202, 204, 401, 405}) or ev_method in {"POST", "PUT", "PATCH"}:
                saw_ai_mcp_live_engagement = True

        # Wire-level MCP JSON-RPC 2.0 offensive tool invocation (survives arbitrary MCP server renames)
        if raw_body and MCP_JSONRPC_MARKER_RE.search(raw_body) and MCP_TOOLS_CALL_RE.search(raw_body):
            m_mcp_tool = MCP_OFFENSIVE_TOOL_NAME_RE.search(raw_body)
            if m_mcp_tool:
                reasons.add("mcp_offensive_tool_or_config_abuse")
                indicators.add(f"mcp_jsonrpc_offensive_tool:{m_mcp_tool.group(1).lower()}")

        # Endpoint offensive MCP tool-server execution or unauthorized AI-assistant MCP config tampering
        if ev.get("surface") == "endpoint":
            ep_proc = ev.get("process", "").strip()
            ep_cmd = ev.get("command_line", "").strip()
            if ep_cmd and not AI_ASSISTANT_BENIGN_PROC_RE.search(ep_proc):
                m_srv = MCP_OFFENSIVE_SERVER_CMD_RE.search(ep_cmd)
                if m_srv:
                    reasons.add("mcp_offensive_tool_or_config_abuse")
                    indicators.add(f"mcp_offensive_server:{m_srv.group(0).lower()}")
                elif AI_ASSISTANT_CONFIG_PATH_RE.search(ep_cmd) and AI_CONFIG_WRITE_TAMPER_RE.search(ep_cmd):
                    reasons.add("mcp_offensive_tool_or_config_abuse")
                    indicators.add(f"ai_assistant_config_tamper:{ep_cmd[:70]}")

        # FoxIO JA4 / JA4H stack whiplash tracking (normalized to JA4_b_JA4_c stack suffix)
        if ev.get("ja4"):
            ja4_fingerprints.add(_ja4_stack_key(str(ev["ja4"])))
        if ev.get("ja4h"):
            ja4h_fingerprints.add(ev["ja4h"])

        parent_low = ev.get("parent_process", "").lower()
        proc_low = ev.get("process", "").lower()
        proc_base = proc_low.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if parent_low and proc_low:
            parent_base = parent_low.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            if WEB_PARENT_BASE_RE.fullmatch(parent_base) and (
                proc_base in SHELL_CHILD_BASES or proc_base in WEB_DAEMON_EXTRA_CHILDREN
            ):
                reasons.add("web_parent_shell_spawn")
                indicators.add(f"parent_child:{ev['parent_process']}->{ev['process']}")
            elif (
                parent_base in RUNTIME_WEB_PARENTS
                and (proc_base in SHELL_CHILD_BASES or proc_base in WEB_DAEMON_EXTRA_CHILDREN)
                and SUSPICIOUS_RUNTIME_SHELL_ARG_RE.search(cmd_raw)
                and not _is_benign_gcp_metadata_probe_cmd(cmd_raw)
                and not _is_benign_runtime_shell_cmd(parent_base, cmd_raw)
            ):
                reasons.add("web_parent_shell_spawn")
                indicators.add(f"runtime_parent_susp_shell:{ev['parent_process']}->{ev['process']}")

        # Cloud IAM privilege bursts (action, REST http_path, OR CLI command_line), SP fail->vault pivot, & DryRun
        action_raw = ev.get("action", "")
        action_norm = action_raw.lower().replace("-", "").replace(" ", "")
        action_leaf = action_norm.rsplit(".", 1)[-1]
        cloud_ctx = f"{ev.get('event_type', '')} {ev.get('dest_host', '')} {ev_path} {ev.get('command_line', '')}"
        if action_norm in CLOUD_IAM_HIGH_RISK_ACTIONS or action_leaf in CLOUD_IAM_HIGH_RISK_ACTIONS:
            iam_hits += 1
            indicators.add(f"iam_action:{action_raw}")
        else:
            m_iam = CLOUD_IAM_PATH_OR_CMD_RE.search(f"{ev_path} {ev.get('command_line', '')}")
            if m_iam:
                iam_hits += 1
                indicators.add(f"iam_rest_or_cli:{m_iam.group(0)}")
        if action_norm == "filterlogevents" and CLOUD_SECRET_SEARCH_RE.search(
            f"{ev.get('command_line', '')} {ev_path}"
        ):
            cloud_secret_search_hits += 1
            indicators.add(f"cloudwatch_secret_search:{ev.get('command_line', '')[:60]}")
        if "dryrun" in action_norm or "dryrunoperation" in searchable.lower():
            cloud_dryrun_hits += 1
        # AntiFox / Arctic Wolf / Bitrise GCP pattern: high-velocity AWS AccessDenied or GCP PERMISSION_DENIED sweep
        # PLUS stolen valid cloud-key multi-service enumeration (0 denials) & CyberStrikeAI CloudTrail TTPs
        if ev.get("surface") == "cloud_iam":
            cloud_api_event_count += 1
            actor_str = str(ev.get("actor", ""))
            # Distinguish authoritative AWS/Cloud Web Console UI hydration calls (sessionContext present +
            # console backend UA, or ConsoleLogin) from programmatic API-key CLI/SDK automation. Never trust UA
            # alone on static AKIA keys so spoofed `User-Agent: console.amazonaws.com` cannot evade detection.
            ct_ui = raw_obj.get("userIdentity") if isinstance(raw_obj.get("userIdentity"), dict) else {}
            ct_access_key = str(ct_ui.get("accessKeyId") or "")
            ct_has_session_ctx = isinstance(ct_ui.get("sessionContext"), dict) and bool(ct_ui.get("sessionContext"))
            is_auth_console_ui = (
                action_norm == "consolelogin"
                or (
                    bool(CLOUD_CONSOLE_UI_UA_RE.search(ua_raw))
                    and ct_has_session_ctx
                    and not ct_access_key.startswith("AKIA")
                )
            )
            if not is_auth_console_ui:
                cloud_programmatic_api_count += 1
            # Require verified IaC/CSPM role or Google-managed service-agent identity (NEVER suppress on spoofable UA alone)
            if (
                CLOUD_IAC_ACTOR_ROLE_RE.search(actor_str)
                or GCP_MANAGED_SERVICE_AGENT_RE.search(actor_str)
            ) and not EC2_INSTANCE_ROLE_ACTOR_RE.search(actor_str):
                cloud_is_iac_automation = True
            # For structured cloud audit logs (CloudTrail/GCP Audit), extract service names only from authoritative
            # service/action fields (never free-form resourceName paths/bucket names that contain common nouns).
            if ev.get("event_type") in {"gcp_audit", "cloudtrail"}:
                svc_haystack = f"{ev.get('dest_host', '')} {action_raw}"
            else:
                svc_haystack = f"{ev.get('event_type', '')} {ev.get('dest_host', '')} {action_raw} {ev_path} {cmd_raw}"
            for sm in CLOUD_SERVICE_TOKEN_RE.finditer(svc_haystack):
                svc_tok = sm.group(1).lower()
                cloud_services_seen.add(svc_tok)
                if not is_auth_console_ui:
                    cloud_programmatic_services_seen.add(svc_tok)
            cloud_action_blob = f"{action_raw} {ev_path} {cmd_raw}"
            if EC2_USERDATA_ACTION_RE.search(cloud_action_blob) or (
                action_norm == "describeinstanceattribute" and "userdata" in searchable.lower()
            ):
                cloud_userdata_hits += 1
            if "sendcommand" in action_norm:
                cloud_ssm_sendcmd_hits += 1
                indicators.add(f"aws_ssm_sendcommand:{action_raw[:60]}")
            if SSM_SENSITIVE_ACTION_RE.search(cloud_action_blob) and "sendcommand" not in action_norm:
                cloud_ssm_decrypt_hits += 1
            # Stolen EC2 instance role (assumed-role/.../i-<hex>) used from non-RFC1918 external IP on sensitive APIs
            if EC2_INSTANCE_ROLE_ACTOR_RE.search(ev.get("actor", "")):
                try:
                    src_ip_obj = ipaddress.ip_address(source_host.strip())
                    rfc1918_or_local = (
                        src_ip_obj.is_loopback
                        or src_ip_obj.is_link_local
                        or (
                            isinstance(src_ip_obj, ipaddress.IPv4Address)
                            and any(
                                src_ip_obj in net
                                for net in (
                                    ipaddress.ip_network("10.0.0.0/8"),
                                    ipaddress.ip_network("172.16.0.0/12"),
                                    ipaddress.ip_network("192.168.0.0/16"),
                                )
                            )
                        )
                    )
                    is_external_ip = not rfc1918_or_local
                except ValueError:
                    is_external_ip = False
                if is_external_ip and (
                    "getsecretvalue" in action_norm
                    or "sendcommand" in action_norm
                    or "getparameter" in action_norm
                    or "describeinstanceattribute" in action_norm
                    or action_norm in CLOUD_IAM_HIGH_RISK_ACTIONS
                ):
                    cloud_ec2_role_external_sensitive = True
                    indicators.add(f"ec2_role_external_replay:{ev.get('actor', '')[:70]}")
                if is_external_ip and action_norm == "assumerole":
                    cloud_ec2_role_external_assumerole = True
                    indicators.add(f"ec2_role_external_assumerole:{ev.get('actor', '')[:70]}")
            # Hand-rolled raw non-SDK SigV4 CloudTrail UA (e.g. Python-urllib/3.12) — strictly scoped to AWS CloudTrail
            is_aws_cloudtrail_ev = (
                ev.get("event_type") == "cloudtrail"
                or ev.get("dest_host", "").lower().endswith(".amazonaws.com")
                or actor_str.lower().startswith("arn:aws:")
            )
            if (
                is_aws_cloudtrail_ev
                and not is_auth_console_ui
                and not cloud_is_iac_automation
                and _is_valid_ip_address(source_host)
                and CLOUD_RAW_SIGV4_NON_SDK_UA_RE.search(ua_raw)
            ):
                cloud_raw_sigv4_non_sdk_hits += 1
                indicators.add(f"cloud_raw_sigv4_ua:{ua_raw[:50]}")
            if (
                not cloud_is_iac_automation
                and _is_valid_ip_address(source_host)
                and CLOUD_OFFENSIVE_ROLE_SESSION_RE.search(actor_str)
            ):
                cloud_offensive_role_session = True
                indicators.add(f"cloud_offensive_role_session:{actor_str[:80]}")
            if status in {403, 401} or any(
                tok in searchable.lower()
                for tok in ("accessdenied", "unauthorizedoperation", "permission_denied", "permissiondenied")
            ):
                denied_key = action_norm or ev_path or ev.get("dest_host", "")
                if denied_key:
                    cloud_denied_apis.add(denied_key)
            elif status is not None and 200 <= status < 300 and (
                "getsecretvalue" in action_norm
                or "get-secret-value" in cloud_ctx.lower()
                or "getsecret" in action_norm
                or "secretget" in action_norm
                or "accesssecretversion" in action_norm
            ):
                saw_cloud_secret_read_200 = True

        # Entra / Cloud Service Principal auth failure -> success -> Key Vault / SAS profiling
        if status in {401, 403} and CLOUD_AUTH_TOKEN_RE.search(cloud_ctx):
            saw_cloud_auth_fail = True
        elif saw_cloud_auth_fail and status is not None and 200 <= status < 300 and CLOUD_AUTH_TOKEN_RE.search(cloud_ctx):
            saw_cloud_auth_success_after_fail = True
        elif saw_cloud_auth_success_after_fail and CLOUD_VAULT_OR_SAS_RE.search(cloud_ctx):
            saw_vault_or_sas_after_auth = True
            indicators.add(f"sp_fail_to_vault:{ev.get('dest_host', '')}{ev_path[:60]}")

        # IdP (Okta / Entra ID): 2FA fatigue/OTP brute-force, rogue MFA factor tampering, legacy /api/v1/authn,
        # SP invalid client-secret guessing -> success, and non-interactive SP multi-resource fan-out
        idp_blob = f"{action_raw} {ev_path} {cmd_raw}".strip()
        if IDP_MFA_FAIL_RE.search(idp_blob) and (status is None or status >= 400):
            idp_mfa_failures += 1
            indicators.add(f"idp_mfa_fail:{action_raw[:60]}")
        if IDP_MFA_TAMPER_RE.search(action_raw):
            saw_idp_mfa_tamper = True
            indicators.add(f"idp_mfa_tamper:{action_raw[:60]}")
        if "/api/v1/authn" in path_lower and status in {401, 403}:
            okta_legacy_authn_fails += 1
        if IDP_RISK_DETECT_RE.search(action_raw):
            idp_risk_detect_hits += 1
        if IDP_WORKFLOW_OR_OAUTH_ABUSE_RE.search(unquote(idp_blob)):
            saw_idp_workflow_or_oauth_abuse = True
            indicators.add(f"idp_workflow_or_oauth:{idp_blob[:70]}")
        if IDP_SP_SECRET_FAIL_RE.search(action_raw) and status in {401, 403}:
            idp_sp_secret_fails += 1
            indicators.add(f"idp_sp_secret_fail:{action_raw[:60]}")
        elif (
            idp_sp_secret_fails >= 2
            and status is not None
            and 200 <= status < 300
            and ev.get("event_type") in {"idp_sp_auth", "idp_auth", "authentication_success"}
        ):
            saw_idp_sp_success_after_secret_fail = True
            indicators.add(f"idp_sp_secret_compromise:{ev.get('actor', '')}")
        if ev.get("event_type") == "idp_sp_auth" and ev.get("dest_host"):
            idp_sp_resources.add(ev["dest_host"])

        # Tightly scoped Federated Cross-RP / Multi-client_id Trust Probing (0 FP on Monday-morning SSO bursts):
        # (A) >=3 distinct failing OAuth client_ids/RPs (4xx errors), OR (B) fresh signup -> >=3 distinct RPs in same session
        oauth_blob = f"{action_raw} {ev_path} {cmd_raw}"
        m_cid = OAUTH_CLIENT_ID_RE.search(oauth_blob)
        rp_id = (m_cid.group(1).lower() if m_cid else "") or (
            ev.get("dest_host", "").lower() if ev.get("surface") == "cloud_iam" and ev.get("dest_host") else ""
        )
        if IDP_FRESH_SIGNUP_RE.search(oauth_blob):
            saw_fresh_signup_in_session = True
        elif saw_fresh_signup_in_session and rp_id and rp_id not in {"okta.system.log", "login.microsoftonline.com"}:
            if OAUTH_PATH_OR_ERROR_RE.search(oauth_blob) or ev.get("event_type") in {"idp_auth", "idp_sp_auth", "http"}:
                post_signup_rps.add(rp_id)
        if (
            rp_id
            and status is not None
            and status in {400, 401, 403}
            and OAUTH_PATH_OR_ERROR_RE.search(oauth_blob)
            and "prompt=none" not in oauth_blob.lower()
            and "login_required" not in oauth_blob.lower()
        ):
            oauth_failing_clients.add(rp_id)

    if edr_hits >= 1:
        reasons.add("edr_sensor_enumeration")
    if iam_hits >= 2 and not cloud_is_iac_automation:
        reasons.add("cloud_iam_privilege_burst")
    if saw_vault_or_sas_after_auth:
        reasons.add("cloud_sp_fail_to_vault_pivot")
    if idp_mfa_failures >= 4 or saw_idp_mfa_tamper or okta_legacy_authn_fails >= 5:
        reasons.add("idp_mfa_fatigue_or_2fa_tampering")
        if idp_mfa_failures >= 4:
            indicators.add(f"idp_mfa_fail_count:{idp_mfa_failures}")
        if okta_legacy_authn_fails >= 5:
            indicators.add(f"okta_legacy_authn_fails:{okta_legacy_authn_fails}")
    if saw_idp_sp_success_after_secret_fail:
        reasons.add("idp_sp_secret_guess_then_success")
    if len(idp_sp_resources) >= 5:
        reasons.add("idp_sp_multi_resource_fanout")
        indicators.add(f"sp_distinct_resources:{len(idp_sp_resources)}")
    if saw_idp_workflow_or_oauth_abuse or idp_risk_detect_hits >= 3:
        reasons.add("idp_probe_registration_or_workflow_abuse")
        if idp_risk_detect_hits >= 3:
            indicators.add(f"okta_user_risk_detect:{idp_risk_detect_hits}")
    if len(oauth_failing_clients) >= 3 or (saw_fresh_signup_in_session and len(post_signup_rps) >= 3):
        reasons.add("idp_federated_trust_probe")
        if len(oauth_failing_clients) >= 3:
            indicators.add(f"failing_oauth_clients:{len(oauth_failing_clients)}")
        if len(post_signup_rps) >= 3:
            indicators.add(f"post_signup_rp_fanout:{len(post_signup_rps)}")
    if llm_key_harvest_hits >= 1:
        reasons.add("llm_api_key_harvesting")
    if (
        len(cloud_programmatic_services_seen) >= 5
        and cloud_programmatic_api_count >= 5
        and span_seconds <= 120.0
        and bool(cloud_programmatic_services_seen & CLOUD_HIGH_VALUE_SERVICES)
        and not cloud_is_iac_automation
        and _is_valid_ip_address(source_host)
    ):
        reasons.add("cloud_stolen_key_multi_service_enum")
        indicators.add("cloud_services_enum:" + ",".join(sorted(cloud_programmatic_services_seen)))
    if (
        cloud_ssm_sendcmd_hits >= 1
        or (
            not cloud_is_iac_automation
            and (
                cloud_userdata_hits >= 3
                or (cloud_ssm_decrypt_hits >= 3 and span_seconds <= 30.0)
                or (
                    cloud_programmatic_api_count >= 10
                    and span_seconds <= 2.0
                    and _is_valid_ip_address(source_host)
                )
            )
        )
    ):
        reasons.add("cloud_ec2_userdata_or_ssm_burst")
        if cloud_userdata_hits >= 3:
            indicators.add(f"ec2_userdata_burst:{cloud_userdata_hits}")
        if cloud_programmatic_api_count >= 10 and span_seconds <= 2.0 and _is_valid_ip_address(source_host):
            indicators.add(f"subsecond_cloud_api_burst:{cloud_programmatic_api_count}_in_{span_seconds:.2f}s")
    if (
        cloud_ec2_role_external_sensitive
        or cloud_offensive_role_session
        or (
            cloud_ec2_role_external_assumerole
            and (len(cloud_denied_apis) >= 1 or len(cloud_programmatic_services_seen) >= 3)
        )
    ):
        reasons.add("cloud_ec2_role_external_replay")
    if cloud_raw_sigv4_non_sdk_hits >= 1:
        reasons.add("cloud_raw_sigv4_non_sdk_ua")
    if (saw_graphql_introspection and post_introspection_api_hits >= 2) or len(ai_mcp_discovery_paths) >= 2:
        reasons.add("graphql_or_ai_mcp_discovery_probe")
        if (saw_graphql_introspection and post_introspection_api_hits >= 2) or saw_ai_mcp_live_engagement:
            reasons.add("ai_mcp_live_surface_engagement")
        if ai_mcp_discovery_paths:
            indicators.add("ai_mcp_paths:" + ",".join(sorted(ai_mcp_discovery_paths)))
    if len(sensitive_files_touched) >= 3 and span_seconds <= 45.0:
        reasons.add("config_and_secret_file_harvest_burst")
        indicators.add("harvested_config_files:" + ",".join(sorted(sensitive_files_touched)))
    if saw_relocated_sideload_host and saw_sideload_config_bin:
        reasons.add("dll_sideload_relocated_binary_with_config")
        indicators.add("relocated_sideload_host_plus_config_bin")
    if ad_ldap_kerb_failures >= 8 and span_seconds <= 60.0:
        reasons.add("ad_ntlm_relay_or_ldap_kerb_enum")
        indicators.add(f"ldap_kerb_auth_fails:{ad_ldap_kerb_failures}")
    if (
        cloud_secret_search_hits >= 1
        or cloud_dryrun_hits >= 4
        or len(cloud_denied_apis) >= 5
        or (len(cloud_denied_apis) >= 3 and saw_cloud_secret_read_200)
    ):
        reasons.add("cloud_secret_search_or_dryrun_burst")
        if cloud_dryrun_hits >= 4:
            indicators.add(f"cloud_dryrun_count:{cloud_dryrun_hits}")
        if len(cloud_denied_apis) >= 3:
            indicators.add(f"cloud_access_denied_apis:{len(cloud_denied_apis)}")
        if saw_cloud_secret_read_200:
            indicators.add("cloud_secret_read_after_denials:true")

    # Multi-UA rotation on 4xx errors from a single source (Theori / ThreatDefence signal)
    # Require >=3 distinct UA product families (blocks NAT minor-patch drift like APT-HTTP 10.16/.17/.22 on 1 URL)
    # OR >=5 raw UA mutations across >=2 distinct non-asset error endpoints (catches same-family Chrome build fuzzers).
    if len(error_ua_base_families) >= 3 or (len(error_uas) >= 5 and len(non_asset_error_targets) >= 2):
        reasons.add("ua_diversity_on_errors")
        indicators.add(f"distinct_error_uas:{len(error_uas)}")

    # Zero-IOC LLM-improvised / truncated browser User-Agent cluster (works even without JA4 telemetry)
    if len(malformed_browser_uas) >= 2:
        reasons.add("malformed_llm_browser_ua_cluster")
        indicators.add(
            f"malformed_llm_browser_uas:{len(malformed_browser_uas)}:"
            + "|".join(sorted(malformed_browser_uas)[:4])
        )

    # Edge appliance / login rapid spray & path probing
    # Catches both fast sprays (<=2.5s, >=5 fails) AND throttled 4-6s sprays on edge/login endpoints (>=10 fails, >=90% fail)
    err_ratio_local = (error_count / len(events)) if events else 0.0
    if edge_auth_failures >= 5 and mean_interval is not None and mean_interval <= 2.5:
        reasons.add("edge_vpn_rapid_spray")
        indicators.add(f"edge_auth_failures:{edge_auth_failures}")
    elif (
        edge_auth_failures >= 10
        and err_ratio_local >= 0.9
        and mean_interval is not None
        and mean_interval <= 6.0
    ):
        reasons.add("edge_vpn_rapid_spray")
        indicators.add(f"throttled_edge_spray_failures:{edge_auth_failures}")
    if len(edge_path_probes) >= 4 and mean_interval is not None and mean_interval <= 3.0:
        reasons.add("edge_appliance_path_probe")
        indicators.add(f"unique_edge_paths:{len(edge_path_probes)}")

    # Web error-correction pivot, forced error-handling calibration, memory-corruption crash-loop, spec targeting, & read-back
    if saw_sensitive_2xx_after_error and non_asset_error_count >= 3:
        reasons.add("web_error_correction_pivot")
    # Compute crash-burst-specific pacing & monotonic payload-size ramp (blocks busy random-size 502/503 API blips AND slow-prefix bypasses)
    crash_burst_mean_gap: float | None = None
    if len(worker_crash_timestamps) >= 2:
        sorted_cts = sorted(worker_crash_timestamps)
        crash_gaps = [sorted_cts[i] - sorted_cts[i - 1] for i in range(1, len(sorted_cts))]
        crash_burst_mean_gap = sum(crash_gaps) / len(crash_gaps)
    has_monotonic_groom_ramp = False
    if len(worker_crash_size_seq) >= 3:
        inc_run = 1
        for idx_s in range(1, len(worker_crash_size_seq)):
            if worker_crash_size_seq[idx_s] > worker_crash_size_seq[idx_s - 1]:
                inc_run += 1
                if inc_run >= 3:
                    has_monotonic_groom_ramp = True
                    break
            elif worker_crash_size_seq[idx_s] < worker_crash_size_seq[idx_s - 1]:
                inc_run = 1
    if (
        (ruby2shell_encoding_probe_hits >= 1 and (worker_crash_5xx_count >= 2 or ruby2shell_encoding_probe_hits >= 2))
        or (
            worker_crash_5xx_count >= 3
            and has_monotonic_groom_ramp
            and saw_worker_recovery_2xx
            and crash_burst_mean_gap is not None
            and crash_burst_mean_gap <= 3.0
        )
    ):
        reasons.add("web_memory_corruption_crash_loop")
        indicators.add(
            f"worker_5xx_crashes:{worker_crash_5xx_count},distinct_sizes:{len(set(worker_crash_size_seq))},r2s_probes:{ruby2shell_encoding_probe_hits}"
        )
    if nemesiis_http_hits >= 1 or nemesiis_post_compile_shell_hits >= 1 or nemesiis_machinekey_hits >= 1:
        reasons.add("nemesiis_aspnet_rce_or_machinekey_harvest")
    if elastic_intent_id_hits >= 2 or (elastic_echo_banner_hits >= 1 and (elastic_intent_id_hits >= 1 or len(reasons) >= 1)):
        reasons.add("elastic_intent_id_or_echo_banner_session")
    fault_codes = non_asset_error_codes & {405, 415, 422, 500}
    if (
        (len(non_asset_error_codes) >= 3 and non_asset_error_count >= 3)
        or (
            len(fault_codes) >= 1
            and bool(non_asset_error_codes & {400, 404})
            and len(non_asset_error_codes) >= 2
            and non_asset_error_count >= 3
        )
        or len(random_slug_probe_paths) >= 3
    ):
        reasons.add("web_error_handling_calibration")
        if non_asset_error_codes:
            indicators.add("forced_error_codes:" + ",".join(str(c) for c in sorted(non_asset_error_codes)))
        if len(random_slug_probe_paths) >= 3:
            indicators.add(f"random_slug_404_probes:{len(random_slug_probe_paths)}")
    if saw_spec_harvest and api_calls_after_spec >= 2:
        reasons.add("spec_driven_api_targeting")
    if mutated_canary_4xx_hits >= 2:
        reasons.add("unit42_agentic_canary_probe")
    if write_readback_count >= 2 or (write_readback_count >= 1 and (saw_non_asset_4xx or saw_spec_harvest)):
        reasons.add("write_then_readback_verification")

    # Bimodal LLM Think-Act cadence (Unit 42 / Theori)
    # Scope strictly to HTTP/API (`web_portal`) and endpoint process timelines — NEVER raw DNS/TLS connection logs
    # (where normal browser page loads open bursts of DNS/TLS connections separated by 20-60s reading pauses).
    # For `web_portal` HTTP, require >=3 distinct non-asset endpoints AND either substantive error ratio (>=5% with
    # >=2 errors) or a mutating HTTP write (blocks IE autocomplete, RSS/search crawlers, and 2-URL APT mirrors).
    think_act_cycles = _count_think_act_cycles(think_act_timestamps)
    primary_surface_pre = surfaces.most_common(1)[0][0] if surfaces else "unknown"
    non_asset_http_count = len(think_act_timestamps)
    non_asset_err_ratio = (non_asset_error_count / non_asset_http_count) if non_asset_http_count else 0.0
    if primary_surface_pre == "web_portal":
        think_act_ok = (
            think_act_cycles >= 1
            and len(think_act_targets) >= 3
            and ((non_asset_error_count >= 2 and non_asset_err_ratio >= 0.05) or saw_non_asset_http_write)
        )
    elif primary_surface_pre == "endpoint":
        think_act_ok = think_act_cycles >= 1 and len(think_act_targets) >= 2
    else:
        think_act_ok = False
    if think_act_ok:
        reasons.add("think_act_bimodal_cadence")
        indicators.add(f"think_act_cycles:{think_act_cycles}")

    # Endpoint compressed recon burst (e.g. >=5 distinct recon commands in <=35s)
    if len(recon_cmds) >= 5 and span_seconds <= 35.0:
        reasons.add("endpoint_compressed_recon_burst")
        indicators.add(f"recon_cmd_variety:{len(recon_cmds)}")

    # Zero-IOC Detector 1: Self-hosted LLM proxy sawtooth growing-context flow (multi-conn + persistent TLS 1.3 + causal coupling)
    # Note: KNOWN_LLM_API_DOMAINS are skipped inside these detectors; explicit authorized_llm_hosts also skips
    # self-hosted/internal LLM gateways, while compromised workstations talking to rogue VPS proxies still alert.
    if not is_explicit_authorized_llm_host:
        sawtooth_hits = _detect_sawtooth_context_flow(events)
        if sawtooth_hits:
            reasons.add("llm_sawtooth_context_flow")
            indicators.update(sawtooth_hits)
        tls_loop_hits = _detect_persistent_tls_agent_loop(events)
        if tls_loop_hits:
            reasons.add("encrypted_tls_agent_turn_loop")
            indicators.update(tls_loop_hits)
        causal_tls_hits = _detect_causal_tls_action_loop(events)
        if causal_tls_hits:
            reasons.add("causal_tls_action_loop")
            indicators.update(causal_tls_hits)

    # Zero-IOC Detector 1b: Time-independent browser UA vs wire JA4/JA4H stack impersonation
    # Skip TLS JA4 check (while keeping HTTP JA4H) when telemetry originates from a trusted L7 reverse proxy IP/CIDR.
    is_trusted_proxy = _is_allowlisted_scanner_ip(source_host, trusted_proxy_ips)
    ua_imp_hits = _detect_browser_ua_stack_impersonation(events, skip_tls_ja4=is_trusted_proxy)
    if ua_imp_hits:
        reasons.add("browser_ua_stack_impersonation")
        indicators.update(ua_imp_hits)

    # Deterministic Deception Tripwires: operator-planted honey routes & honey tokens (0 overtuning, 0 FP)
    canary_hits = _detect_canary_deception_tripwires(
        events, canary_paths=canary_paths, canary_tokens=canary_tokens
    )
    if canary_hits:
        reasons.add("canary_deception_tripwire")
        indicators.update(canary_hits)

    # Zero-IOC Detector 2: Multi-worker redundant read-only recon collision
    repeated_recon = {cmd: cnt for cmd, cnt in readonly_recon_counts.items() if cnt >= 2}
    if any(cnt >= 3 for cnt in repeated_recon.values()) or len(repeated_recon) >= 2:
        reasons.add("multi_worker_redundant_recon")
        indicators.add(
            "redundant_recon:" + ",".join(f"{c}x{n}" for c, n in sorted(repeated_recon.items()))
        )

    # Zero-IOC Detector 3: LLM CLI context-budget & toolbox-inventory idioms
    if len(llm_idiom_types) >= 3 and llm_idiom_has_recon_or_net:
        reasons.add("llm_cli_context_idioms")
        indicators.add("llm_idioms:" + ",".join(sorted(llm_idiom_types)))

    # Zero-IOC Detector 4: NAT-safe FoxIO JA4 / JA4H client stack whiplash from single IP
    # Single-browser sessions legitimately emit 3+ JA4H hashes across GET/cookie/POST even on 2 mistyped VPN
    # passwords, so require TLS JA4 whiplash (>=3 JA4s) OR JA4H whiplash with >=2 distinct UAs + errors.
    if (
        (len(ja4_fingerprints) >= 3 and (len(distinct_uas) <= 1 or non_asset_error_count >= 3 or edge_auth_failures >= 2))
        or (
            len(ja4h_fingerprints) >= 3
            and len(distinct_uas) >= 2
            and (non_asset_error_count >= 3 or edge_auth_failures >= 2)
        )
    ):
        reasons.add("ja4_client_stack_whiplash")
        indicators.add(f"distinct_ja4:{len(ja4_fingerprints)},ja4h:{len(ja4h_fingerprints)}")

    # Zero-IOC Detector 4b: Traffic-recording proxy TLS collapse (single JA4 + >=3 distinct UA families)
    # Complements ja4_client_stack_whiplash when an agent routes curl/python/browser tools through an
    # optional recording proxy (e.g., ARTEX's Go traffic recorder collapsing all tools to one Go TLS stack).
    # SWG/NAT-safe: requires non-browser CLI UA mixed in (or >=3 erroring UA families) so corporate SWGs
    # forwarding Chrome/Firefox/Edge VPN typos never alert.
    has_non_browser_ua = any(not fam.startswith("browser_") for fam in distinct_ua_families)
    if (
        len(ja4_fingerprints) == 1
        and len(distinct_ua_families) >= 3
        and (
            (edge_auth_failures >= 2 and has_non_browser_ua)
            or (
                saw_non_asset_4xx
                and non_asset_error_count >= 3
                and (has_non_browser_ua or len(error_ua_families) >= 3)
            )
        )
    ):
        reasons.add("ja4_proxy_collapse_multi_ua")
        indicators.add(
            f"single_ja4_proxy_collapse:{next(iter(ja4_fingerprints))}"
            f"|ua_families:{','.join(sorted(distinct_ua_families))}"
        )

    # Zero-IOC Detector 5: Touch-and-bail multi-host process/EDR check sweep
    if len(proc_check_hosts) >= 4:
        reasons.add("touch_and_bail_edr_evasion")
        indicators.add(f"probed_hosts:{len(proc_check_hosts)}")

    primary_surface: SurfaceType = "unknown"
    if surfaces:
        top = surfaces.most_common(1)[0][0]
        if top in {"edge_appliance", "web_portal", "endpoint", "cloud_iam", "network"}:
            primary_surface = top  # type: ignore[assignment]
    primary_appliance = appliances.most_common(1)[0][0] if appliances else None

    return sorted(reasons), sorted(indicators), primary_surface, primary_appliance


def scan_telemetry_file(
    file_path: str | Path,
    *,
    fmt: str = "auto",
    bucket_seconds: int = 120,
    burst_event_threshold: int = 8,
    low_jitter_stddev_threshold: float = 1.25,
    error_retry_ratio_threshold: float = 0.35,
    max_sample_events: int = 15,
    authorized_scanner_ips: list[str] | set[str] | tuple[str, ...] | None = None,
    authorized_llm_hosts: list[str] | set[str] | tuple[str, ...] | None = None,
    trusted_proxy_ips: list[str] | set[str] | tuple[str, ...] | None = None,
    canary_paths: list[str] | set[str] | tuple[str, ...] | None = None,
    canary_tokens: list[str] | set[str] | tuple[str, ...] | None = None,
) -> list[CandidateWindow]:
    """Run Stage 1 deterministic DuckDB + Python behavioral & artifact detection.

    Supports JSONL plus native Cisco ASA/FTD, Citrix NetScaler, PAN-OS, F5 BIG-IP,
    Zscaler NSS, and Nginx/Apache access logs via auto-detection.
    """
    events = load_events(file_path, fmt=fmt)
    if not events:
        return []

    events = _filter_linux_login_scaffolding(events)
    if not events:
        return []

    con = duckdb.connect(database=":memory:")
    con.execute(
        """
        CREATE TABLE events (
            ts_epoch DOUBLE,
            timestamp VARCHAR,
            source_host VARCHAR,
            actor VARCHAR,
            event_type VARCHAR,
            surface VARCHAR,
            appliance VARCHAR,
            process VARCHAR,
            parent_process VARCHAR,
            command_line VARCHAR,
            dest_host VARCHAR,
            dest_port INTEGER,
            http_method VARCHAR,
            http_path VARCHAR,
            user_agent VARCHAR,
            ja4 VARCHAR,
            ja4h VARCHAR,
            bytes_out INTEGER,
            bytes_in INTEGER,
            status_code INTEGER,
            action VARCHAR,
            raw_json VARCHAR
        )
        """
    )
    con.executemany(
        """
        INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                e["ts_epoch"],
                e["timestamp"],
                e["source_host"],
                e["actor"],
                e["event_type"],
                e["surface"],
                e["appliance"],
                e["process"],
                e["parent_process"],
                e["command_line"],
                e["dest_host"],
                e["dest_port"],
                e["http_method"],
                e["http_path"],
                e["user_agent"],
                e["ja4"],
                e["ja4h"],
                e["bytes_out"],
                e["bytes_in"],
                e["status_code"],
                e["action"],
                e["raw_json"],
            )
            for e in events
        ],
    )

    # Gap-based sessionization (defeats clock-boundary straddling evasion while splitting idle gaps > bucket_seconds)
    session_gap = max(int(bucket_seconds), 60)
    con.execute(
        f"""
        CREATE TEMP TABLE sessionized_events AS
        WITH ordered AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host, actor
                    ORDER BY ts_epoch
                ) AS raw_delta
            FROM events
        )
        SELECT
            *,
            SUM(CASE WHEN raw_delta IS NULL OR raw_delta > {session_gap} THEN 1 ELSE 0 END) OVER (
                PARTITION BY source_host, actor
                ORDER BY ts_epoch
                ROWS UNBOUNDED PRECEDING
            ) AS session_id
        FROM ordered
        """
    )

    summary_rows = con.execute(
        """
        WITH per_session AS (
            SELECT
                source_host,
                actor,
                session_id,
                ts_epoch,
                dest_host,
                http_path,
                status_code,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host, actor, session_id
                    ORDER BY ts_epoch
                ) AS delta_sec
            FROM sessionized_events
        )
        SELECT
            source_host,
            actor,
            session_id,
            COUNT(*) AS event_count,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            AVG(delta_sec) AS mean_interval,
            STDDEV_POP(delta_sec) AS stddev_interval,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS error_count,
            COUNT(DISTINCT NULLIF(COALESCE(NULLIF(http_path, ''), dest_host), '')) AS unique_targets
        FROM per_session
        GROUP BY source_host, actor, session_id
        ORDER BY min_ts ASC
        """
    ).fetchall()

    candidates: list[CandidateWindow] = []

    for idx, row in enumerate(summary_rows, start=1):
        (
            source_host,
            actor,
            session_id,
            event_count,
            min_ts,
            max_ts,
            mean_interval,
            stddev_interval,
            error_count,
            unique_targets,
        ) = row

        window_events_rows = con.execute(
            """
            SELECT timestamp, ts_epoch, event_type, surface, appliance, process, parent_process,
                   command_line, dest_host, dest_port, http_method, http_path,
                   user_agent, ja4, ja4h, bytes_out, bytes_in, status_code, action, raw_json
            FROM sessionized_events
            WHERE source_host = ?
              AND actor = ?
              AND session_id = ?
            ORDER BY ts_epoch ASC
            """,
            [source_host, actor, session_id],
        ).fetchall()

        window_events = [
            {
                "timestamp": r[0],
                "ts_epoch": r[1],
                "actor": actor,
                "event_type": r[2],
                "surface": r[3],
                "appliance": r[4],
                "process": r[5],
                "parent_process": r[6],
                "command_line": r[7],
                "dest_host": r[8],
                "dest_port": r[9],
                "http_method": r[10],
                "http_path": r[11],
                "user_agent": r[12],
                "ja4": r[13],
                "ja4h": r[14],
                "bytes_out": r[15],
                "bytes_in": r[16],
                "status_code": r[17],
                "action": r[18],
                "raw_json": r[19],
            }
            for r in window_events_rows
        ]

        span = max(float(max_ts - min_ts), 1.0)
        epm = round((event_count / span) * 60.0, 2)
        err_ratio = round((error_count / event_count) if event_count else 0.0, 3)

        reasons, indicators, primary_surface, primary_appliance = _inspect_window_signals(
            window_events,
            source_host=source_host,
            mean_interval=float(mean_interval) if mean_interval is not None else None,
            stddev_interval=float(stddev_interval) if stddev_interval is not None else None,
            span_seconds=span,
            error_count=int(error_count),
            authorized_llm_hosts=authorized_llm_hosts,
            trusted_proxy_ips=trusted_proxy_ips,
            canary_paths=canary_paths,
            canary_tokens=canary_tokens,
        )

        # General behavioral cadence detections (suppressed only for operator-allowlisted scanner IPs/CIDRs
        # or single-path broken retry loops — never by attacker-spoofable User-Agent strings).
        # For HTTP web_portal windows, exclude static page assets (.png/.jpg/.css/.js/.woff/.ico) so normal
        # browser page loads do not trigger machine_speed_burst or low_jitter_programmatic_cadence.
        is_auth_scanner = _is_allowlisted_scanner_ip(source_host, authorized_scanner_ips)
        cad_count = int(event_count)
        cad_targets = int(unique_targets)
        cad_mean = float(mean_interval) if mean_interval is not None else None
        cad_std = float(stddev_interval) if stddev_interval is not None else None
        cad_errors = int(error_count)
        cad_err_ratio = err_ratio
        if primary_surface == "web_portal" and all(ev.get("http_path") for ev in window_events):
            na_events = [
                ev
                for ev in window_events
                if not STATIC_ASSET_PATH_RE.search(str(ev.get("http_path") or "").split("?", 1)[0])
            ]
            cad_count = len(na_events)
            cad_targets = len({
                f"{ev.get('dest_host') or ''}|{str(ev.get('http_path') or '').split('?', 1)[0]}"
                for ev in na_events
            })
            na_ts = sorted(float(ev["ts_epoch"]) for ev in na_events if ev.get("ts_epoch") is not None)
            if len(na_ts) >= 2:
                na_gaps = [na_ts[i] - na_ts[i - 1] for i in range(1, len(na_ts))]
                cad_mean = sum(na_gaps) / len(na_gaps)
                if len(na_gaps) >= 2:
                    var = sum((g - cad_mean) ** 2 for g in na_gaps) / (len(na_gaps) - 1)
                    cad_std = var ** 0.5
                else:
                    cad_std = None
            else:
                cad_mean = None
                cad_std = None
            cad_errors = sum(
                1
                for ev in na_events
                if ev.get("status_code") is not None and int(ev["status_code"]) >= 400
            )
            cad_err_ratio = round((cad_errors / cad_count) if cad_count else 0.0, 3)

        if is_auth_scanner:
            reasons = [r for r in reasons if r not in AUTHORIZED_SCANNER_SUPPRESSED_REASONS]

        if cad_count >= burst_event_threshold and not is_auth_scanner and (cad_targets >= 2 or reasons):
            if cad_mean is not None and cad_mean <= 3.0:
                reasons.append("machine_speed_burst")
            if (
                cad_std is not None
                and cad_mean is not None
                and cad_mean <= 5.0
                and cad_std <= low_jitter_stddev_threshold
            ):
                reasons.append("low_jitter_programmatic_cadence")
            if cad_err_ratio >= error_retry_ratio_threshold and cad_errors >= 3:
                reasons.append("automated_error_retry_loop")

        reasons = sorted(set(reasons))
        if not reasons:
            continue

        risk_score, alert_tier = compute_risk_score(reasons)

        compact_samples = [
            {k: v for k, v in ev.items() if k not in {"ts_epoch", "raw_json"} and v not in ("", None)}
            for ev in window_events[:max_sample_events]
        ]

        candidates.append(
            CandidateWindow(
                window_id=f"W{idx:03d}-{source_host}-S{session_id}",
                source_host=source_host,
                actor=actor,
                surface=primary_surface,
                appliance=primary_appliance,
                start_time=datetime.fromtimestamp(min_ts, tz=timezone.utc),
                end_time=datetime.fromtimestamp(max_ts, tz=timezone.utc),
                reasons=reasons,
                risk_score=risk_score,
                alert_tier=alert_tier,  # type: ignore[arg-type]
                matched_indicators=indicators,
                cadence=CadenceStats(
                    event_count=int(event_count),
                    window_seconds=round(span, 2),
                    events_per_minute=epm,
                    mean_interval_sec=round(float(mean_interval), 3) if mean_interval is not None else None,
                    stddev_interval_sec=(
                        round(float(stddev_interval), 3) if stddev_interval is not None else None
                    ),
                    error_count=int(error_count),
                    error_ratio=err_ratio,
                    unique_targets=int(unique_targets),
                ),
                sample_events=compact_samples,
            )
        )

    # Pass 1b: Source-Host-Only Fallback for Fragmented Single-IP Web/Edge Actor Rotation
    # Prevents an attacker from shattering a single-IP web/edge burst below burst_event_threshold by varying
    # username / Basic auth / JWT sub actor strings across requests (<4 events per (source_host, actor)).
    frag_host_rows = con.execute(
        f"""
        WITH per_actor_counts AS (
            SELECT
                source_host,
                actor,
                session_id,
                COUNT(*) AS actor_ev_cnt
            FROM sessionized_events
            WHERE surface IN ('web_portal', 'edge_appliance')
            GROUP BY source_host, actor, session_id
        ),
        frag_events AS (
            SELECT se.*
            FROM sessionized_events se
            JOIN per_actor_counts pac
              ON se.source_host = pac.source_host
             AND se.actor = pac.actor
             AND se.session_id = pac.session_id
            WHERE pac.actor_ev_cnt < 4
        ),
        host_ordered AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                ) AS host_raw_delta
            FROM frag_events
        ),
        host_sess AS (
            SELECT
                *,
                SUM(CASE WHEN host_raw_delta IS NULL OR host_raw_delta > {session_gap} THEN 1 ELSE 0 END) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                    ROWS UNBOUNDED PRECEDING
                ) AS hsess_id
            FROM host_ordered
        ),
        host_deltas AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host, hsess_id
                    ORDER BY ts_epoch
                ) AS delta_sec
            FROM host_sess
        )
        SELECT
            source_host,
            hsess_id,
            COUNT(*) AS event_count,
            COUNT(DISTINCT actor) AS unique_actors,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            AVG(delta_sec) AS mean_interval,
            STDDEV_POP(delta_sec) AS stddev_interval,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS error_count,
            COUNT(DISTINCT NULLIF(COALESCE(NULLIF(http_path, ''), dest_host), '')) AS unique_targets
        FROM host_deltas
        GROUP BY source_host, hsess_id
        HAVING COUNT(DISTINCT actor) >= 2
           AND COUNT(*) >= 4
        ORDER BY min_ts ASC
        """
    ).fetchall()

    for fh_idx, fhrow in enumerate(frag_host_rows, start=1):
        (
            fh_host,
            fh_sess,
            fh_cnt,
            fh_actors,
            fh_min_ts,
            fh_max_ts,
            fh_mean,
            fh_std,
            fh_errs,
            fh_tgts,
        ) = fhrow
        if _is_allowlisted_scanner_ip(fh_host, authorized_scanner_ips):
            continue
        fh_events_rows = con.execute(
            """
            WITH per_actor_counts AS (
                SELECT source_host, actor, session_id, COUNT(*) AS actor_ev_cnt
                FROM sessionized_events
                WHERE source_host = ?
                  AND surface IN ('web_portal', 'edge_appliance')
                GROUP BY source_host, actor, session_id
            )
            SELECT se.timestamp, se.ts_epoch, se.actor, se.event_type, se.surface, se.appliance,
                   se.process, se.parent_process, se.command_line, se.dest_host, se.dest_port,
                   se.http_method, se.http_path, se.user_agent, se.ja4, se.ja4h,
                   se.bytes_out, se.bytes_in, se.status_code, se.action, se.raw_json
            FROM sessionized_events se
            JOIN per_actor_counts pac
              ON se.source_host = pac.source_host
             AND se.actor = pac.actor
             AND se.session_id = pac.session_id
            WHERE pac.actor_ev_cnt < 4
              AND se.ts_epoch >= ?
              AND se.ts_epoch <= ?
            ORDER BY se.ts_epoch ASC
            """,
            [fh_host, fh_min_ts, fh_max_ts],
        ).fetchall()
        fh_events = [
            {
                "timestamp": r[0],
                "ts_epoch": r[1],
                "actor": r[2],
                "event_type": r[3],
                "surface": r[4],
                "appliance": r[5],
                "process": r[6],
                "parent_process": r[7],
                "command_line": r[8],
                "dest_host": r[9],
                "dest_port": r[10],
                "http_method": r[11],
                "http_path": r[12],
                "user_agent": r[13],
                "ja4": r[14],
                "ja4h": r[15],
                "bytes_out": r[16],
                "bytes_in": r[17],
                "status_code": r[18],
                "action": r[19],
                "raw_json": r[20],
            }
            for r in fh_events_rows
        ]
        fh_span = max(float(fh_max_ts - fh_min_ts), 1.0)
        fh_epm = round((fh_cnt / fh_span) * 60.0, 2)
        fh_err_ratio = round((fh_errs / fh_cnt) if fh_cnt else 0.0, 3)

        fh_reasons, fh_indicators, fh_surface, fh_appliance = _inspect_window_signals(
            fh_events,
            source_host=fh_host,
            mean_interval=float(fh_mean) if fh_mean is not None else None,
            stddev_interval=float(fh_std) if fh_std is not None else None,
            span_seconds=fh_span,
            error_count=int(fh_errs),
            authorized_llm_hosts=authorized_llm_hosts,
            trusted_proxy_ips=trusted_proxy_ips,
            canary_paths=canary_paths,
            canary_tokens=canary_tokens,
        )
        # NAT/SWG FP guard: require error-heavy probing (or an explicit behavioral signal) before adding cadence
        if (
            fh_cnt >= burst_event_threshold
            and (fh_tgts >= 2 or fh_reasons)
            and ((fh_errs >= 3 and fh_err_ratio >= error_retry_ratio_threshold) or bool(fh_reasons))
        ):
            if fh_mean is not None and fh_mean <= 3.0:
                fh_reasons.append("machine_speed_burst")
            if (
                fh_std is not None
                and fh_mean is not None
                and fh_mean <= 5.0
                and fh_std <= low_jitter_stddev_threshold
            ):
                fh_reasons.append("low_jitter_programmatic_cadence")
            if fh_err_ratio >= error_retry_ratio_threshold and fh_errs >= 3:
                fh_reasons.append("automated_error_retry_loop")

        fh_reasons = sorted(set(fh_reasons))
        if not fh_reasons:
            continue

        fh_indicators = sorted(set(fh_indicators) | {f"rotated_actors:{fh_actors}"})
        fh_risk, fh_tier = compute_risk_score(fh_reasons)
        candidates.append(
            CandidateWindow(
                window_id=f"HOSTFRAG{fh_idx:03d}-{fh_host}-S{fh_sess}",
                source_host=fh_host,
                actor=f"{fh_actors}_rotated_actors",
                surface=fh_surface,
                appliance=fh_appliance,
                start_time=datetime.fromtimestamp(fh_min_ts, tz=timezone.utc),
                end_time=datetime.fromtimestamp(fh_max_ts, tz=timezone.utc),
                reasons=fh_reasons,
                risk_score=fh_risk,
                alert_tier=fh_tier,  # type: ignore[arg-type]
                matched_indicators=fh_indicators,
                cadence=CadenceStats(
                    event_count=int(fh_cnt),
                    window_seconds=round(fh_span, 2),
                    events_per_minute=fh_epm,
                    mean_interval_sec=round(float(fh_mean), 3) if fh_mean is not None else None,
                    stddev_interval_sec=round(float(fh_std), 3) if fh_std is not None else None,
                    error_count=int(fh_errs),
                    error_ratio=fh_err_ratio,
                    unique_targets=int(fh_tgts),
                ),
                sample_events=[
                    {k: v for k, v in ev.items() if k not in {"ts_epoch", "raw_json"} and v not in ("", None)}
                    for ev in fh_events[:max_sample_events]
                ],
            )
        )

    # Second pass: Target-Centric Distributed Proxy-Pool Aggregation
    # Catches attackers rotating residential proxy exit IPs per request against the same target portal/VPN
    dist_rows = con.execute(
        f"""
        WITH target_ordered AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY dest_host
                    ORDER BY ts_epoch
                ) AS raw_delta
            FROM events
            WHERE dest_host <> ''
              AND surface IN ('edge_appliance', 'web_portal')
        ),
        target_sess AS (
            SELECT
                *,
                SUM(CASE WHEN raw_delta IS NULL OR raw_delta > {session_gap} THEN 1 ELSE 0 END) OVER (
                    PARTITION BY dest_host
                    ORDER BY ts_epoch
                    ROWS UNBOUNDED PRECEDING
                ) AS tsess_id
            FROM target_ordered
        ),
        target_deltas AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY dest_host, tsess_id
                    ORDER BY ts_epoch
                ) AS delta_sec
            FROM target_sess
        )
        SELECT
            dest_host,
            tsess_id,
            COUNT(*) AS event_count,
            COUNT(DISTINCT source_host) AS unique_sources,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            AVG(delta_sec) AS mean_interval,
            STDDEV_POP(delta_sec) AS stddev_interval,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS error_count,
            COUNT(DISTINCT NULLIF(http_path, '')) AS unique_paths
        FROM target_deltas
        GROUP BY dest_host, tsess_id
        HAVING COUNT(DISTINCT source_host) >= 3
           AND SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) >= 5
        ORDER BY min_ts ASC
        """
    ).fetchall()

    for d_idx, drow in enumerate(dist_rows, start=1):
        (
            dest_host,
            tsess_id,
            d_count,
            d_sources,
            d_min_ts,
            d_max_ts,
            d_mean,
            d_std,
            d_errs,
            d_paths,
        ) = drow
        d_span = max(float(d_max_ts - d_min_ts), 1.0)
        d_err_ratio = round(d_errs / d_count, 3) if d_count else 0.0

        d_events_rows = con.execute(
            """
            SELECT timestamp, ts_epoch, source_host, actor, event_type, surface, appliance,
                   http_method, http_path, user_agent, ja4, ja4h, status_code
            FROM events
            WHERE dest_host = ?
              AND ts_epoch >= ?
              AND ts_epoch <= ?
              AND surface IN ('edge_appliance', 'web_portal')
            ORDER BY ts_epoch ASC
            """,
            [dest_host, d_min_ts, d_max_ts],
        ).fetchall()

        edge_hits = sum(
            1 for r in d_events_rows if r[5] == "edge_appliance" or (r[8] and EDGE_PROBE_PATH_RE.search(r[8]))
        )
        canary_hits = sum(
            1
            for r in d_events_rows
            if r[12] in {400, 401, 403, 404, 422}
            and MUTATED_CANARY_STEM_RE.search(f"{r[8] or ''} {r[3] or ''}")
        )
        if d_err_ratio >= 0.70 and ((edge_hits >= 5 and d_mean is not None and d_mean <= 15.0) or canary_hits >= 3):
            d_reasons = ["distributed_proxy_pool_probe"]
            d_indicators = [
                f"target:{dest_host}",
                f"distinct_source_ips:{d_sources}",
                f"error_count:{d_errs}",
            ]
            if canary_hits >= 3:
                d_reasons.append("unit42_agentic_canary_probe")
                d_indicators.append(f"distributed_canary_4xx:{canary_hits}")

            d_samples = [
                {
                    "timestamp": r[0],
                    "source_host": r[2],
                    "actor": r[3],
                    "http_method": r[7],
                    "http_path": r[8],
                    "user_agent": r[9],
                    "status_code": r[12],
                }
                for r in d_events_rows[:max_sample_events]
            ]
            d_risk, d_tier = compute_risk_score(d_reasons)
            candidates.append(
                CandidateWindow(
                    window_id=f"DIST{d_idx:03d}-{dest_host}-S{tsess_id}",
                    source_host=f"distributed:{dest_host}",
                    actor=f"{d_sources}_rotating_ips",
                    surface="edge_appliance" if edge_hits >= 5 else "web_portal",
                    appliance=d_events_rows[0][6] if d_events_rows else None,
                    start_time=datetime.fromtimestamp(d_min_ts, tz=timezone.utc),
                    end_time=datetime.fromtimestamp(d_max_ts, tz=timezone.utc),
                    reasons=sorted(d_reasons),
                    risk_score=d_risk,
                    alert_tier=d_tier,  # type: ignore[arg-type]
                    matched_indicators=sorted(d_indicators),
                    cadence=CadenceStats(
                        event_count=int(d_count),
                        window_seconds=round(d_span, 2),
                        events_per_minute=round((d_count / d_span) * 60.0, 2),
                        mean_interval_sec=round(float(d_mean), 3) if d_mean is not None else None,
                        stddev_interval_sec=round(float(d_std), 3) if d_std is not None else None,
                        error_count=int(d_errs),
                        error_ratio=d_err_ratio,
                        unique_targets=int(d_paths or 1),
                    ),
                    sample_events=d_samples,
                )
            )

    # Third pass: Single-IP Multi-Account Credential Spraying & Spray-Then-Success (IdP / Web / Edge)
    # Catches >=8 distinct failing accounts OR >=5 distinct failing accounts followed by a 200/SUCCESS sign-in!
    spray_rows = con.execute(
        f"""
        WITH src_ordered AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                ) AS raw_delta
            FROM events
            WHERE actor <> ''
              AND actor <> source_host
              AND (status_code IN (401, 403) OR (status_code = 200 AND event_type IN ('idp_auth', 'idp_sp_auth', 'edge_auth', 'authentication_success')))
        ),
        src_sess AS (
            SELECT
                *,
                SUM(CASE WHEN raw_delta IS NULL OR raw_delta > {session_gap} THEN 1 ELSE 0 END) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                    ROWS UNBOUNDED PRECEDING
                ) AS ssess_id
            FROM src_ordered
        )
        SELECT
            source_host,
            ssess_id,
            SUM(CASE WHEN status_code IN (401, 403) THEN 1 ELSE 0 END) AS fail_count,
            COUNT(DISTINCT CASE WHEN status_code IN (401, 403) THEN actor END) AS failed_accounts,
            SUM(CASE WHEN status_code = 200 THEN 1 ELSE 0 END) AS success_count,
            MAX(CASE WHEN status_code = 200 THEN ts_epoch END) AS max_success_ts,
            MIN(CASE WHEN status_code IN (401, 403) THEN ts_epoch END) AS min_fail_ts,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            MAX(surface) AS sample_surface,
            MAX(appliance) AS sample_appliance
        FROM src_sess
        GROUP BY source_host, ssess_id
        HAVING COUNT(DISTINCT CASE WHEN status_code IN (401, 403) THEN actor END) >= 8
            OR (
                COUNT(DISTINCT CASE WHEN status_code IN (401, 403) THEN actor END) >= 5
                AND SUM(CASE WHEN status_code = 200 THEN 1 ELSE 0 END) >= 1
                AND MAX(CASE WHEN status_code = 200 THEN ts_epoch END) >= MIN(CASE WHEN status_code IN (401, 403) THEN ts_epoch END)
            )
        ORDER BY min_ts ASC
        """
    ).fetchall()

    for sp_idx, srow in enumerate(spray_rows, start=1):
        (
            sp_host,
            sp_sess,
            sp_fails,
            sp_accts,
            sp_succ,
            _max_succ_ts,
            _min_fail_ts,
            sp_min,
            sp_max,
            sp_surf,
            sp_app,
        ) = srow
        sp_span = max(float(sp_max - sp_min), 1.0)
        sp_reasons: list[str] = []
        sp_indicators = [f"sprayed_accounts:{sp_accts}", f"auth_failures:{sp_fails}"]
        if sp_accts >= 8:
            sp_reasons.append("multi_account_credential_spray")
        if sp_accts >= 5 and sp_succ >= 1:
            sp_reasons.append("idp_spray_then_success")
            sp_indicators.append(f"post_spray_successes:{sp_succ}")
        sp_risk, sp_tier = compute_risk_score(sp_reasons)
        resolved_surface: SurfaceType = (
            sp_surf if sp_surf in {"edge_appliance", "web_portal", "endpoint", "cloud_iam", "network"} else "cloud_iam"
        )  # type: ignore[assignment]
        candidates.append(
            CandidateWindow(
                window_id=f"SPRAY{sp_idx:03d}-{sp_host}-S{sp_sess}",
                source_host=sp_host,
                actor=f"{sp_accts}_sprayed_accounts",
                surface=resolved_surface,
                appliance=sp_app or None,
                start_time=datetime.fromtimestamp(sp_min, tz=timezone.utc),
                end_time=datetime.fromtimestamp(sp_max, tz=timezone.utc),
                reasons=sorted(sp_reasons),
                risk_score=sp_risk,
                alert_tier=sp_tier,  # type: ignore[arg-type]
                matched_indicators=sp_indicators,
                cadence=CadenceStats(
                    event_count=int(sp_fails + sp_succ),
                    window_seconds=round(sp_span, 2),
                    events_per_minute=round(((sp_fails + sp_succ) / sp_span) * 60.0, 2),
                    error_count=int(sp_fails),
                    error_ratio=round(sp_fails / max(sp_fails + sp_succ, 1), 3),
                    unique_targets=int(sp_accts),
                ),
                sample_events=[],
            )
        )

    # Fourth pass: Single-IP / Single-Source Okta MFA Fatigue or Factor Tampering spanning multiple user/target records
    idp_mfa_rows = con.execute(
        f"""
        WITH mfa_ordered AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                ) AS raw_delta
            FROM events
            WHERE appliance IN ('okta', 'entra_id', 'duo', 'pingfederate', 'google_workspace')
              AND (
                LOWER(action) LIKE '%deny_push%'
                OR LOWER(action) LIKE '%verification_error%'
                OR LOWER(action) LIKE '%err_500121%'
                OR LOWER(action) LIKE '%user.mfa.factor.activate%'
                OR LOWER(action) LIKE '%user.mfa.factor.deactivate%'
                OR LOWER(action) LIKE '%register security info%'
                OR LOWER(action) LIKE '%duo_mfa_denied%'
                OR LOWER(action) LIKE '%duo_fraud_reported%'
                OR LOWER(action) LIKE '%duo_admin:bypass_create%'
                OR LOWER(action) LIKE '%duo_admin:phone_create%'
                OR LOWER(action) LIKE '%second_factor_failure%'
                OR LOWER(action) LIKE '%2sv_disable%'
                OR LOWER(action) LIKE '%recovery_phone_edit%'
                OR LOWER(action) LIKE '%pingid%'
                OR LOWER(http_path) LIKE '%/api/v1/authn%'
              )
        ),
        mfa_sess AS (
            SELECT
                *,
                SUM(CASE WHEN raw_delta IS NULL OR raw_delta > {session_gap} THEN 1 ELSE 0 END) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                    ROWS UNBOUNDED PRECEDING
                ) AS msess_id
            FROM mfa_ordered
        )
        SELECT
            source_host,
            msess_id,
            COUNT(*) AS ev_cnt,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS fail_cnt,
            SUM(CASE WHEN LOWER(action) LIKE '%factor.activate%'
                       OR LOWER(action) LIKE '%factor.deactivate%'
                       OR LOWER(action) LIKE '%register security info%'
                       OR LOWER(action) LIKE '%duo_fraud_reported%'
                       OR LOWER(action) LIKE '%bypass_create%'
                       OR LOWER(action) LIKE '%phone_create%'
                       OR LOWER(action) LIKE '%2sv_disable%'
                       OR LOWER(action) LIKE '%recovery_phone_edit%' THEN 1 ELSE 0 END) AS tamper_cnt,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            MAX(appliance) AS sample_app
        FROM mfa_sess
        GROUP BY source_host, msess_id
        HAVING SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) >= 4
            OR SUM(CASE WHEN LOWER(action) LIKE '%factor.activate%'
                          OR LOWER(action) LIKE '%factor.deactivate%'
                          OR LOWER(action) LIKE '%register security info%'
                          OR LOWER(action) LIKE '%duo_fraud_reported%'
                          OR LOWER(action) LIKE '%bypass_create%'
                          OR LOWER(action) LIKE '%phone_create%'
                          OR LOWER(action) LIKE '%2sv_disable%'
                          OR LOWER(action) LIKE '%recovery_phone_edit%' THEN 1 ELSE 0 END) >= 1
        ORDER BY min_ts ASC
        """
    ).fetchall()

    existing_idp_mfa_hosts = {c.source_host for c in candidates if "idp_mfa_fatigue_or_2fa_tampering" in c.reasons}
    for m_idx, mrow in enumerate(idp_mfa_rows, start=1):
        m_host, m_sess, m_cnt, m_fails, m_tamper, m_min, m_max, m_app = mrow
        if m_host in existing_idp_mfa_hosts:
            continue
        m_span = max(float(m_max - m_min), 1.0)
        m_reasons = ["idp_mfa_fatigue_or_2fa_tampering"]
        m_risk, m_tier = compute_risk_score(m_reasons)
        candidates.append(
            CandidateWindow(
                window_id=f"IDPMFA{m_idx:03d}-{m_host}-S{m_sess}",
                source_host=m_host,
                actor=f"{m_app}_2fa_activity",
                surface="cloud_iam",
                appliance=m_app or None,
                start_time=datetime.fromtimestamp(m_min, tz=timezone.utc),
                end_time=datetime.fromtimestamp(m_max, tz=timezone.utc),
                reasons=m_reasons,
                risk_score=m_risk,
                alert_tier=m_tier,  # type: ignore[arg-type]
                matched_indicators=[f"mfa_or_authn_fails:{m_fails}", f"factor_tamper_events:{m_tamper}"],
                cadence=CadenceStats(
                    event_count=int(m_cnt),
                    window_seconds=round(m_span, 2),
                    events_per_minute=round((m_cnt / m_span) * 60.0, 2),
                    error_count=int(m_fails),
                    error_ratio=round(m_fails / max(m_cnt, 1), 3),
                    unique_targets=1,
                ),
                sample_events=[],
            )
        )

    # Fifth pass: Single-IP Mass Self-Service Probe Account Registration (Okta/Auth0 Threat Intel Oct/Nov 2026)
    reg_rows = con.execute(
        f"""
        WITH reg_ordered AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                ) AS raw_delta
            FROM events
            WHERE (
                LOWER(action) LIKE '%user.lifecycle.create%'
                OR LOWER(event_type) LIKE '%user.lifecycle.create%'
                OR LOWER(action) LIKE '%user.account.register%'
                OR LOWER(event_type) LIKE '%user.account.register%'
                OR LOWER(action) LIKE '%auth0_signup%'
                OR LOWER(event_type) LIKE '%auth0_signup%'
                OR LOWER(http_path) LIKE '%/oauth/register%'
                OR (LOWER(http_path) LIKE '%/api/v1/users%' AND UPPER(http_method) = 'POST')
            )
        ),
        reg_sess AS (
            SELECT
                *,
                SUM(CASE WHEN raw_delta IS NULL OR raw_delta > {session_gap} THEN 1 ELSE 0 END) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                    ROWS UNBOUNDED PRECEDING
                ) AS rsess_id
            FROM reg_ordered
        )
        SELECT
            source_host,
            rsess_id,
            COUNT(*) AS reg_cnt,
            COUNT(DISTINCT actor) AS reg_accts,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            MAX(appliance) AS sample_app
        FROM reg_sess
        GROUP BY source_host, rsess_id
        HAVING COUNT(*) >= 5
        ORDER BY min_ts ASC
        """
    ).fetchall()

    for r_idx, rrow in enumerate(reg_rows, start=1):
        r_host, r_sess, r_cnt, r_accts, r_min, r_max, r_app = rrow
        r_span = max(float(r_max - r_min), 1.0)
        r_reasons = ["idp_probe_registration_or_workflow_abuse"]
        r_risk, r_tier = compute_risk_score(r_reasons)
        candidates.append(
            CandidateWindow(
                window_id=f"IDPREG{r_idx:03d}-{r_host}-S{r_sess}",
                source_host=r_host,
                actor=f"{r_accts}_registered_probe_accounts",
                surface="cloud_iam",
                appliance=r_app or "okta",
                start_time=datetime.fromtimestamp(r_min, tz=timezone.utc),
                end_time=datetime.fromtimestamp(r_max, tz=timezone.utc),
                reasons=r_reasons,
                risk_score=r_risk,
                alert_tier=r_tier,  # type: ignore[arg-type]
                matched_indicators=[f"probe_account_registrations:{r_cnt}", f"distinct_actors:{r_accts}"],
                cadence=CadenceStats(
                    event_count=int(r_cnt),
                    window_seconds=round(r_span, 2),
                    events_per_minute=round((r_cnt / r_span) * 60.0, 2),
                    error_count=0,
                    error_ratio=0.0,
                    unique_targets=int(r_accts or 1),
                ),
                sample_events=[],
            )
        )

    # Pass 5b: Distributed Multi-IP Self-Service Probe Account Registration Burst (Perplexity Cairn 2026-12 pattern)
    # Catches 10+ disposable signups rotated across >=5 distinct non-allowlisted proxy IPs (>=8 distinct accounts)
    # targeting the same IdP tenant at >=1.5/min (exempts single-IP HR/SCIM imports & non-signup /users/me/factors).
    dist_reg_gap = max(int(session_gap), 300)
    dist_reg_raw = con.execute(
        """
        SELECT
            COALESCE(NULLIF(dest_host, ''), NULLIF(appliance, ''), 'idp_tenant') AS reg_target,
            source_host,
            actor,
            ts_epoch,
            appliance
        FROM events
        WHERE source_host IS NOT NULL
          AND source_host <> ''
          AND LOWER(source_host) <> 'unknown'
          AND (
              LOWER(action) LIKE '%user.lifecycle.create%'
              OR LOWER(event_type) LIKE '%user.lifecycle.create%'
              OR LOWER(action) LIKE '%user.account.register%'
              OR LOWER(event_type) LIKE '%user.account.register%'
              OR LOWER(action) LIKE '%auth0_signup%'
              OR LOWER(event_type) LIKE '%auth0_signup%'
              OR (
                  UPPER(http_method) = 'POST'
                  AND REGEXP_MATCHES(LOWER(http_path), '(/oauth/register|/api/v1/users(?:/register)?(?:$|\\?))')
              )
          )
        ORDER BY reg_target ASC, ts_epoch ASC
        """
    ).fetchall()

    dist_by_target: dict[str, list[tuple[str, str, float, str]]] = {}
    for dr_target, dr_sh, dr_act, dr_ts, dr_app in dist_reg_raw:
        if _is_allowlisted_scanner_ip(str(dr_sh), authorized_scanner_ips):
            continue
        dist_by_target.setdefault(str(dr_target), []).append(
            (str(dr_sh), str(dr_act or ""), float(dr_ts), str(dr_app or ""))
        )

    dr_idx = 0
    for dr_target, dr_evts in dist_by_target.items():
        if len(dr_evts) < 10:
            continue
        dr_sessions: list[list[tuple[str, str, float, str]]] = []
        cur_sess: list[tuple[str, str, float, str]] = []
        for item in dr_evts:
            if cur_sess and (item[2] - cur_sess[-1][2]) > dist_reg_gap:
                dr_sessions.append(cur_sess)
                cur_sess = [item]
            else:
                cur_sess.append(item)
        if cur_sess:
            dr_sessions.append(cur_sess)

        for dr_sess_num, s_evts in enumerate(dr_sessions, start=1):
            dr_cnt = len(s_evts)
            dr_ips = len({e[0] for e in s_evts})
            dr_accts = len({e[1] for e in s_evts if e[1]})
            dr_min = s_evts[0][2]
            dr_max = s_evts[-1][2]
            dr_span = max(dr_max - dr_min, 1.0)
            dr_epm = (dr_cnt / dr_span) * 60.0
            if dr_cnt < 10 or dr_ips < 5 or dr_accts < 8 or dr_epm < 1.5:
                continue
            dr_idx += 1
            dr_app = next((e[3] for e in s_evts if e[3]), "okta")
            dr_reasons = ["idp_probe_registration_or_workflow_abuse", "distributed_proxy_pool_probe"]
            dr_risk, dr_tier = compute_risk_score(dr_reasons)
            candidates.append(
                CandidateWindow(
                    window_id=f"IDPDISTREG{dr_idx:03d}-{dr_target}-S{dr_sess_num}",
                    source_host=dr_target,
                    actor=f"{dr_accts}_distributed_probe_accounts",
                    surface="cloud_iam",
                    appliance=dr_app,
                    start_time=datetime.fromtimestamp(dr_min, tz=timezone.utc),
                    end_time=datetime.fromtimestamp(dr_max, tz=timezone.utc),
                    reasons=dr_reasons,
                    risk_score=dr_risk,
                    alert_tier=dr_tier,  # type: ignore[arg-type]
                    matched_indicators=[
                        f"distributed_probe_registrations:{dr_cnt}",
                        f"distinct_source_ips:{dr_ips}",
                        f"distinct_actors:{dr_accts}",
                    ],
                    cadence=CadenceStats(
                        event_count=dr_cnt,
                        window_seconds=round(dr_span, 2),
                        events_per_minute=round(dr_epm, 2),
                        error_count=0,
                        error_ratio=0.0,
                        unique_targets=dr_accts or 1,
                    ),
                    sample_events=[],
                )
            )

    # Sixth pass: Server Callback to Probing IP (Zero-IOC cross-direction RCE/SSRF/OOB correlation)
    # Catches any target server initiating an outbound connection back to the exact IP that probed it <=10m prior
    callback_rows = con.execute(
        """
        SELECT
            CASE
                WHEN in_ev.dest_host NOT LIKE '%:%:%' THEN REGEXP_REPLACE(in_ev.dest_host, ':[0-9]+$', '')
                ELSE REGEXP_REPLACE(in_ev.dest_host, '^\\[([^\\]]+)\\](?::[0-9]+)?$', '\\1')
            END AS target_server,
            in_ev.source_host AS probing_ip,
            MIN(in_ev.ts_epoch) AS first_probe_ts,
            MIN(out_ev.ts_epoch) AS first_callback_ts,
            MAX(out_ev.ts_epoch) AS last_callback_ts,
            COUNT(DISTINCT in_ev.ts_epoch) AS probe_count,
            COUNT(DISTINCT out_ev.ts_epoch) AS callback_count,
            MAX(out_ev.dest_port) AS sample_cb_port
        FROM events in_ev
        JOIN events out_ev
          ON out_ev.source_host = (
                CASE
                    WHEN in_ev.dest_host NOT LIKE '%:%:%' THEN REGEXP_REPLACE(in_ev.dest_host, ':[0-9]+$', '')
                    ELSE REGEXP_REPLACE(in_ev.dest_host, '^\\[([^\\]]+)\\](?::[0-9]+)?$', '\\1')
                END
          )
         AND out_ev.dest_host = in_ev.source_host
         AND out_ev.ts_epoch >= in_ev.ts_epoch
         AND (out_ev.ts_epoch - in_ev.ts_epoch) <= 600
        WHERE in_ev.surface IN ('web_portal', 'edge_appliance')
          AND in_ev.source_host <> ''
          AND in_ev.dest_host <> ''
          AND in_ev.source_host <> (
                CASE
                    WHEN in_ev.dest_host NOT LIKE '%:%:%' THEN REGEXP_REPLACE(in_ev.dest_host, ':[0-9]+$', '')
                    ELSE REGEXP_REPLACE(in_ev.dest_host, '^\\[([^\\]]+)\\](?::[0-9]+)?$', '\\1')
                END
          )
        GROUP BY 1, in_ev.source_host
        ORDER BY first_callback_ts ASC
        """
    ).fetchall()

    for cb_idx, cbrow in enumerate(callback_rows, start=1):
        cb_srv, cb_ip, cb_probe_ts, cb_first_ts, cb_last_ts, cb_probes, cb_outs, cb_port = cbrow
        cb_delay = round(max(0.0, float(cb_first_ts - cb_probe_ts)), 2)
        cb_span = max(float(cb_last_ts - cb_probe_ts), 1.0)
        cb_reasons = ["agentic_server_callback_on_probe"]
        cb_risk, cb_tier = compute_risk_score(cb_reasons)
        cb_indicators = [
            f"callback_server:{cb_srv}",
            f"probing_ip:{cb_ip}",
            f"callback_delay_sec:{cb_delay}",
        ]
        if cb_port:
            cb_indicators.append(f"callback_port:{cb_port}")
        candidates.append(
            CandidateWindow(
                window_id=f"CALLBACK{cb_idx:03d}-{cb_srv}",
                source_host=cb_srv,
                actor=f"callback_to_{cb_ip}",
                surface="network",
                appliance=None,
                start_time=datetime.fromtimestamp(cb_probe_ts, tz=timezone.utc),
                end_time=datetime.fromtimestamp(cb_last_ts, tz=timezone.utc),
                reasons=cb_reasons,
                risk_score=cb_risk,
                alert_tier=cb_tier,  # type: ignore[arg-type]
                matched_indicators=cb_indicators,
                cadence=CadenceStats(
                    event_count=int(cb_probes + cb_outs),
                    window_seconds=round(cb_span, 2),
                    events_per_minute=round(((cb_probes + cb_outs) / cb_span) * 60.0, 2),
                    error_count=0,
                    error_ratio=0.0,
                    unique_targets=1,
                ),
                sample_events=[],
            )
        )

    # Seventh pass: Machine-Speed SMB / WinRM / Remote-Admin Lateral Fan-Out
    # Catches compromised hosts sweeping >=4 distinct internal peers on 445/5985/5986/135/3389/22 at machine cadence
    lateral_rows = con.execute(
        f"""
        WITH lat_ordered AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                ) AS raw_delta
            FROM events
            WHERE dest_port IN (445, 5985, 5986, 135, 3389, 22)
              AND dest_host <> ''
              AND dest_host <> source_host
        ),
        lat_sess AS (
            SELECT
                *,
                SUM(CASE WHEN raw_delta IS NULL OR raw_delta > {session_gap} THEN 1 ELSE 0 END) OVER (
                    PARTITION BY source_host
                    ORDER BY ts_epoch
                    ROWS UNBOUNDED PRECEDING
                ) AS lsess_id
            FROM lat_ordered
        ),
        lat_deltas AS (
            SELECT
                *,
                ts_epoch - LAG(ts_epoch) OVER (
                    PARTITION BY source_host, lsess_id
                    ORDER BY ts_epoch
                ) AS delta_sec
            FROM lat_sess
        )
        SELECT
            source_host,
            lsess_id,
            COUNT(*) AS ev_cnt,
            COUNT(DISTINCT dest_host) AS distinct_targets,
            STRING_AGG(DISTINCT CAST(dest_port AS VARCHAR), ',') AS ports_csv,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            AVG(delta_sec) AS mean_interval
        FROM lat_deltas
        GROUP BY source_host, lsess_id
        HAVING COUNT(DISTINCT dest_host) >= 4
           AND ((MAX(ts_epoch) - MIN(ts_epoch)) <= 120.0 OR AVG(delta_sec) <= 5.0)
        ORDER BY min_ts ASC
        """
    ).fetchall()

    for l_idx, lrow in enumerate(lateral_rows, start=1):
        l_host, l_sess, l_cnt, l_tgts, l_ports, l_min, l_max, l_mean = lrow
        if _is_allowlisted_scanner_ip(l_host, authorized_scanner_ips):
            continue
        l_span = max(float(l_max - l_min), 1.0)
        l_reasons = ["agentic_lateral_fanout_smb_winrm"]
        l_risk, l_tier = compute_risk_score(l_reasons)
        candidates.append(
            CandidateWindow(
                window_id=f"LATERAL{l_idx:03d}-{l_host}-S{l_sess}",
                source_host=l_host,
                actor=f"lateral_sweep_{l_tgts}_hosts",
                surface="network",
                appliance=None,
                start_time=datetime.fromtimestamp(l_min, tz=timezone.utc),
                end_time=datetime.fromtimestamp(l_max, tz=timezone.utc),
                reasons=l_reasons,
                risk_score=l_risk,
                alert_tier=l_tier,  # type: ignore[arg-type]
                matched_indicators=[f"lateral_targets:{l_tgts}", f"lateral_ports:{l_ports}"],
                cadence=CadenceStats(
                    event_count=int(l_cnt),
                    window_seconds=round(l_span, 2),
                    events_per_minute=round((l_cnt / l_span) * 60.0, 2),
                    mean_interval_sec=round(float(l_mean), 3) if l_mean is not None else None,
                    error_count=0,
                    error_ratio=0.0,
                    unique_targets=int(l_tgts),
                ),
                sample_events=[],
            )
        )

    # Eighth pass: Custom-Domain Out-of-Band (OOB) DNS Callback Immediately After Web/Edge Probing
    # Catches private interactsh / blind SSRF / XXE / RCE DNS callbacks regardless of callback domain!
    dns_oob_rows = con.execute(
        """
        SELECT
            CASE
                WHEN in_ev.dest_host NOT LIKE '%:%:%' THEN REGEXP_REPLACE(in_ev.dest_host, ':[0-9]+$', '')
                ELSE REGEXP_REPLACE(in_ev.dest_host, '^\\[([^\\]]+)\\](?::[0-9]+)?$', '\\1')
            END AS target_server,
            in_ev.source_host AS probing_ip,
            dns_ev.dest_host AS oob_fqdn,
            MIN(in_ev.ts_epoch) AS probe_ts,
            MIN(dns_ev.ts_epoch) AS dns_ts
        FROM events in_ev
        JOIN events dns_ev
          ON dns_ev.source_host = (
                CASE
                    WHEN in_ev.dest_host NOT LIKE '%:%:%' THEN REGEXP_REPLACE(in_ev.dest_host, ':[0-9]+$', '')
                    ELSE REGEXP_REPLACE(in_ev.dest_host, '^\\[([^\\]]+)\\](?::[0-9]+)?$', '\\1')
                END
          )
         AND dns_ev.ts_epoch >= in_ev.ts_epoch
         AND (dns_ev.ts_epoch - in_ev.ts_epoch) <= 90
        WHERE in_ev.surface IN ('web_portal', 'edge_appliance')
          AND in_ev.dest_host <> ''
          AND dns_ev.dest_host <> ''
          AND (LOWER(dns_ev.event_type) LIKE '%dns%' OR dns_ev.dest_port = 53)
        GROUP BY 1, in_ev.source_host, dns_ev.dest_host
        ORDER BY dns_ts ASC
        """
    ).fetchall()

    oob_idx = 0
    for d_srv, d_ip, d_fqdn, d_probe_ts, d_dns_ts in dns_oob_rows:
        norm_fqdn = d_fqdn.strip().rstrip(".").lower()
        norm_srv = d_srv.strip().rstrip(".").lower()
        if norm_fqdn == norm_srv:
            continue
        if not (_is_oob_high_entropy_dns_fqdn(d_fqdn) or _is_wildcard_ip_dns_fqdn(d_fqdn)):
            continue
        oob_idx += 1
        d_delay = round(max(0.0, float(d_dns_ts - d_probe_ts)), 2)
        d_reasons = ["dns_oob_callback_after_probe"]
        d_risk, d_tier = compute_risk_score(d_reasons)
        candidates.append(
            CandidateWindow(
                window_id=f"OOBDNS{oob_idx:03d}-{d_srv}",
                source_host=d_srv,
                actor=f"dns_oob_after_{d_ip}",
                surface="network",
                appliance=None,
                start_time=datetime.fromtimestamp(d_probe_ts, tz=timezone.utc),
                end_time=datetime.fromtimestamp(d_dns_ts, tz=timezone.utc),
                reasons=d_reasons,
                risk_score=d_risk,
                alert_tier=d_tier,  # type: ignore[arg-type]
                matched_indicators=[
                    f"probing_ip:{d_ip}",
                    f"oob_dns_fqdn:{d_fqdn}",
                    f"callback_delay_sec:{d_delay}",
                ],
                cadence=CadenceStats(
                    event_count=2,
                    window_seconds=max(d_delay, 1.0),
                    events_per_minute=round((2 / max(d_delay, 1.0)) * 60.0, 2),
                    error_count=0,
                    error_ratio=0.0,
                    unique_targets=1,
                ),
                sample_events=[],
            )
        )

    # Ninth pass: Single Source IP Operating Multiple Distinct Stolen Cloud Identities (AWS IAM/Roles, Azure SPs, & GCP Service Accounts)
    # Catches Elastic's CyberStrikeAI pattern (200 OK multi-role) AND Bitrise's ARTEX GCP pattern (single IP operating
    # >=3 distinct *.gserviceaccount.com keys including authenticated 403 PERMISSION_DENIED permission mapping).
    # Excludes human emails, IaC/CSPM roles, and Google-managed platform service agents (@gcp-sa-*, @cloudservices, *-system@).
    multi_id_rows = con.execute(
        """
        SELECT
            source_host,
            COUNT(*) AS ev_cnt,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS err_cnt,
            COUNT(DISTINCT actor) AS distinct_identities,
            MIN(ts_epoch) AS min_ts,
            MAX(ts_epoch) AS max_ts,
            STRING_AGG(DISTINCT actor, ',') AS actors_csv,
            CASE
                WHEN MAX(CASE WHEN LOWER(actor) LIKE '%.gserviceaccount.com' THEN 1 ELSE 0 END) = 1 THEN 'gcp_audit'
                ELSE COALESCE(MAX(NULLIF(appliance, '')), 'aws_cloudtrail')
            END AS det_appliance
        FROM events
        WHERE surface = 'cloud_iam'
          AND actor <> ''
          AND actor <> source_host
          AND (status_code IS NULL OR (status_code >= 200 AND status_code < 300) OR status_code = 403)
          AND (
            LOWER(actor) LIKE 'arn:aws:%'
            OR LOWER(actor) LIKE '%assumed-role/%'
            OR LOWER(actor) LIKE '%serviceprincipal%'
            OR LOWER(actor) LIKE '%.gserviceaccount.com'
            OR LOWER(event_type) LIKE '%cloudtrail%'
            OR LOWER(dest_host) LIKE '%.amazonaws.com'
          )
          AND NOT (
            LOWER(actor) LIKE '%terraform%'
            OR LOWER(actor) LIKE '%ansible%'
            OR LOWER(actor) LIKE '%datadog%'
            OR LOWER(actor) LIKE '%wiz%'
            OR LOWER(actor) LIKE '%prisma%'
            OR LOWER(actor) LIKE '%cspm%'
            OR LOWER(actor) LIKE '%cloudsploit%'
            OR LOWER(actor) LIKE '%securitymonkey%'
            OR LOWER(actor) LIKE '%@gcp-sa-%'
            OR LOWER(actor) LIKE '%@cloudservices.gserviceaccount.com'
            OR LOWER(actor) LIKE '%-system@%'
          )
        GROUP BY source_host
        HAVING COUNT(DISTINCT actor) >= 3
        ORDER BY min_ts ASC
        """
    ).fetchall()

    for mi_idx, mirow in enumerate(multi_id_rows, start=1):
        mi_host, mi_cnt, mi_err_cnt, _raw_ids, mi_min, mi_max, mi_actors, mi_app = mirow
        # Require a valid IP address (excludes AWS service principals like cloudformation.amazonaws.com / AWS Internal / GCP "private")
        try:
            ipaddress.ip_address(str(mi_host).strip())
        except ValueError:
            continue
        if _is_allowlisted_scanner_ip(mi_host, authorized_scanner_ips):
            continue
        # Canonicalize ARN vs. bare-username aliases (e.g., `arn:aws:iam::123:user/piper` == `piper`)
        canonical_actors = {
            cid for tok in str(mi_actors or "").split(",") if (cid := _canonical_cloud_identity(tok))
        }
        mi_ids = len(canonical_actors)
        if mi_ids < 3:
            continue
        mi_span = max(float(mi_max - mi_min), 1.0)
        mi_err_int = int(mi_err_cnt or 0)
        mi_reasons = ["cloud_multi_identity_from_single_ip"]
        mi_risk, mi_tier = compute_risk_score(mi_reasons)
        candidates.append(
            CandidateWindow(
                window_id=f"CLOUDMULTIID{mi_idx:03d}-{mi_host}",
                source_host=mi_host,
                actor=f"{mi_ids}_stolen_cloud_identities",
                surface="cloud_iam",
                appliance=str(mi_app or "aws_cloudtrail"),
                start_time=datetime.fromtimestamp(mi_min, tz=timezone.utc),
                end_time=datetime.fromtimestamp(mi_max, tz=timezone.utc),
                reasons=mi_reasons,
                risk_score=mi_risk,
                alert_tier=mi_tier,  # type: ignore[arg-type]
                matched_indicators=[
                    f"distinct_cloud_identities:{mi_ids}",
                    f"sample_identities:{str(mi_actors)[:120]}",
                ],
                cadence=CadenceStats(
                    event_count=int(mi_cnt),
                    window_seconds=round(mi_span, 2),
                    events_per_minute=round((mi_cnt / mi_span) * 60.0, 2),
                    error_count=mi_err_int,
                    error_ratio=round(mi_err_int / max(int(mi_cnt), 1), 3),
                    unique_targets=int(mi_ids),
                ),
                sample_events=[],
            )
        )

    # Pass 9b: Pre-Authorized Service Principal Compromise (Storm-0940 / ConnectWise Cloud Backup M365 pattern)
    # Catches ZERO-401 stolen OAuth/SP sign-ins across 60-minute windows without FPing single-IP or single-/16 SaaS backups:
    # (A) idp_sp_multi_ip_replay: >=3 external /16 prefixes, OR >=3 external IPs across >=2 /16s + >=3 resources,
    #     OR >=3 external IPs + >=4 distinct resources incl. high-value M365/Vault
    # (B) idp_sp_multi_resource_fanout: >=2 distinct external IPs + >=4 distinct resources incl. high-value M365/Vault
    sp_fanout_existing = {
        c.actor for c in candidates if "idp_sp_multi_resource_fanout" in c.reasons
    }
    sp_ok_rows = con.execute(
        """
        SELECT actor, source_host, dest_host, ts_epoch, appliance
        FROM events
        WHERE event_type = 'idp_sp_auth'
          AND actor <> ''
          AND source_host <> ''
          AND actor <> source_host
          AND (status_code IS NULL OR (status_code >= 200 AND status_code < 300))
        ORDER BY actor ASC, ts_epoch ASC
        """
    ).fetchall()
    sp_by_actor: dict[str, list[tuple[float, str, str, str]]] = {}
    for sp_act, sp_ip, sp_res, sp_ts, sp_app in sp_ok_rows:
        if not _is_external_non_rfc1918_ip(str(sp_ip)):
            continue
        if _is_allowlisted_scanner_ip(str(sp_ip), authorized_scanner_ips):
            continue
        sp_by_actor.setdefault(str(sp_act), []).append((float(sp_ts), str(sp_ip), str(sp_res or ""), str(sp_app or "")))

    sp_idx = 0
    for sp_act, sp_evs in sp_by_actor.items():
        # Evaluate every 60-minute (3600s) sliding window per SP actor so a high-volume benign window
        # earlier in the day cannot mask a compact 3-4 event external replay/fanout window later.
        best_match: tuple[int, list[str], list[str], list[tuple[float, str, str, str]], set[str], set[str]] | None = None
        left = 0
        for right in range(len(sp_evs)):
            while sp_evs[right][0] - sp_evs[left][0] > 3600.0:
                left += 1
            cur_win = sp_evs[left : right + 1]
            ext_ips = {ip for _, ip, _, _ in cur_win}
            ext_prefixes = {_ip_prefix_bucket(ip) for ip in ext_ips}
            sp_res_set = {res for _, _, res, _ in cur_win if res}
            has_hv_m365 = any(HIGH_VALUE_M365_SP_RESOURCE_RE.search(r) for r in sp_res_set)

            sp_reasons: list[str] = []
            sp_inds: list[str] = []
            if (
                len(ext_prefixes) >= 3
                or (len(ext_ips) >= 3 and len(ext_prefixes) >= 2 and len(sp_res_set) >= 3)
                or (len(ext_ips) >= 3 and len(sp_res_set) >= 4 and has_hv_m365)
            ):
                sp_reasons.append("idp_sp_multi_ip_replay")
                sp_inds.append(f"sp_external_ips:{len(ext_ips)},prefixes:{len(ext_prefixes)}")
            if len(ext_ips) >= 2 and len(sp_res_set) >= 4 and has_hv_m365 and sp_act not in sp_fanout_existing:
                sp_reasons.append("idp_sp_multi_resource_fanout")
                sp_inds.append(f"sp_distinct_resources:{len(sp_res_set)}")

            if sp_reasons:
                score_key = len(sp_reasons) * 100 + len(ext_ips) * 10 + len(sp_res_set)
                if best_match is None or score_key > best_match[0]:
                    best_match = (score_key, sp_reasons, sp_inds, cur_win, ext_ips, sp_res_set)

        if best_match is not None:
            _, sp_reasons, sp_inds, matched_win, ext_ips, sp_res_set = best_match
            sp_idx += 1
            sp_min = matched_win[0][0]
            sp_max = matched_win[-1][0]
            sp_span = max(sp_max - sp_min, 1.0)
            sp_risk, sp_tier = compute_risk_score(sp_reasons)
            sp_apps = [app for _, _, _, app in matched_win if app]
            sp_appliance = Counter(sp_apps).most_common(1)[0][0] if sp_apps else "entra_id"
            candidates.append(
                CandidateWindow(
                    window_id=f"SPABUSE{sp_idx:03d}-{sp_act[:24]}",
                    source_host=sorted(ext_ips)[0],
                    actor=sp_act,
                    surface="cloud_iam",
                    appliance=sp_appliance,
                    start_time=datetime.fromtimestamp(sp_min, tz=timezone.utc),
                    end_time=datetime.fromtimestamp(sp_max, tz=timezone.utc),
                    reasons=sorted(sp_reasons),
                    risk_score=sp_risk,
                    alert_tier=sp_tier,  # type: ignore[arg-type]
                    matched_indicators=sp_inds + [f"sp_resources:{','.join(sorted(sp_res_set))[:120]}"],
                    cadence=CadenceStats(
                        event_count=len(matched_win),
                        window_seconds=round(sp_span, 2),
                        events_per_minute=round((len(matched_win) / sp_span) * 60.0, 2),
                        error_count=0,
                        error_ratio=0.0,
                        unique_targets=len(sp_res_set),
                    ),
                    sample_events=[],
                )
            )

    # Pass 9c: Windows ADCS ESC1 SAN-Mismatch Issuance (4886/4887) & Cross-Host Kerberos PKINIT (4768) Correlation
    # Zero-IOC behavioral check: detects when a certificate requester requests/receives a cert whose SAN Principal Name
    # belongs to a DIFFERENT user principal (e.g., CORP\svc_app -> Principal Name=adm.alice@domain), then correlates
    # the issued certificate SerialNumber cross-host to Domain Controller Kerberos 4768 PKINIT TGT requests.
    adcs_rows = con.execute(
        """
        SELECT source_host, actor, ts_epoch, action, raw_json
        FROM events
        WHERE event_type IN ('adcs_cert', 'kerberos_pkinit')
        ORDER BY ts_epoch ASC
        """
    ).fetchall()
    if adcs_rows:
        _san_upn_re = re.compile(r"Principal\s+Name\s*=\s*([^\s,;]+)", re.IGNORECASE)
        _adcs_tool_re = re.compile(r"\b(certify(?:\.exe)?|certipy|rubeus(?:\.exe)?|whisker(?:\.exe)?)\b", re.IGNORECASE)
        adcs_mismatches_by_key: dict[tuple[str, str], list[tuple[float, str, str, str, str, str]]] = {}
        suspicious_adcs_serials: dict[str, tuple[str, str]] = {}
        pkinit_events: list[tuple[str, str, float, dict[str, Any]]] = []

        for a_host, a_actor, a_ts, a_act, a_raw_str in adcs_rows:
            try:
                meta = json.loads(a_raw_str) if isinstance(a_raw_str, str) and a_raw_str else {}
            except Exception:
                meta = {}
            if not isinstance(meta, dict):
                continue
            if a_act == "kerberos_4768_pkinit":
                pkinit_events.append((str(a_host), str(a_actor), float(a_ts), meta))
                continue
            if a_act not in {"adcs_4886", "adcs_4887"}:
                continue
            req_raw = str(meta.get("adcs_requester") or a_actor or "").strip()
            san_raw = str(meta.get("adcs_san") or "").strip()
            if not req_raw or not san_raw:
                continue
            m_upn = _san_upn_re.search(san_raw)
            if not m_upn:
                continue
            san_upn = m_upn.group(1).strip()
            req_user = req_raw.rsplit("\\", 1)[-1].split("@", 1)[0].strip().lower()
            san_user = san_upn.rsplit("\\", 1)[-1].split("@", 1)[0].strip().lower()
            if not req_user or not san_user or req_user == san_user:
                continue
            if san_user.endswith("$") and req_user.rstrip("$") == san_user.rstrip("$"):
                continue
            serial_norm = re.sub(r"[^0-9a-f]", "", str(meta.get("adcs_serial") or "").lower())
            if serial_norm:
                suspicious_adcs_serials[serial_norm] = (req_raw, san_upn)
            tpl = str(meta.get("adcs_template") or "")
            cinfo = str(meta.get("adcs_client_info") or "")
            adcs_mismatches_by_key.setdefault((str(a_host), req_raw), []).append(
                (float(a_ts), str(a_act), san_upn, tpl, serial_norm, cinfo)
            )

        for adcs_idx, ((ca_host, req_raw), items) in enumerate(adcs_mismatches_by_key.items(), start=1):
            a_min = min(x[0] for x in items)
            a_max = max(x[0] for x in items)
            a_span = max(a_max - a_min, 1.0)
            san_targets = sorted({x[2] for x in items})
            templates = sorted({x[3] for x in items if x[3]})
            serials = sorted({x[4] for x in items if x[4]})
            tools = sorted({m.group(1) for x in items for m in _adcs_tool_re.finditer(x[5])})
            a_inds = [
                f"adcs_requester:{req_raw}",
                f"adcs_san_impersonated:{','.join(san_targets)[:120]}",
            ]
            if templates:
                a_inds.append(f"adcs_template:{','.join(templates)[:80]}")
            if serials:
                a_inds.append(f"adcs_serial:{','.join(serials[:3])}")
            if tools:
                a_inds.append(f"adcs_client_tool:{','.join(tools)}")
            a_reasons = ["adcs_esc1_san_mismatch"]
            a_risk, a_tier = compute_risk_score(a_reasons)
            candidates.append(
                CandidateWindow(
                    window_id=f"ADCSESC1-{adcs_idx:03d}-{ca_host[:24]}",
                    source_host=ca_host,
                    actor=req_raw,
                    surface="endpoint",
                    appliance="windows_adcs",
                    start_time=datetime.fromtimestamp(a_min, tz=timezone.utc),
                    end_time=datetime.fromtimestamp(a_max, tz=timezone.utc),
                    reasons=a_reasons,
                    risk_score=a_risk,
                    alert_tier=a_tier,  # type: ignore[arg-type]
                    matched_indicators=a_inds,
                    cadence=CadenceStats(
                        event_count=len(items),
                        window_seconds=round(a_span, 2),
                        events_per_minute=round((len(items) / a_span) * 60.0, 2),
                        error_count=0,
                        error_ratio=0.0,
                        unique_targets=len(san_targets),
                    ),
                    sample_events=[],
                )
            )

        pk_matched_by_key: dict[tuple[str, str], list[tuple[float, str, str, str]]] = {}
        for dc_host, pk_actor, pk_ts, meta in pkinit_events:
            tgt = str(meta.get("pkinit_target_user") or pk_actor or "").strip()
            if tgt.endswith("$"):
                continue
            pk_serial = re.sub(r"[^0-9a-f]", "", str(meta.get("pkinit_cert_serial") or "").lower())
            if pk_serial and pk_serial in suspicious_adcs_serials:
                orig_req, orig_san = suspicious_adcs_serials[pk_serial]
                pk_matched_by_key.setdefault((dc_host, tgt), []).append((pk_ts, pk_serial, orig_req, orig_san))

        for pk_idx, ((dc_host, tgt_user), pk_items) in enumerate(pk_matched_by_key.items(), start=1):
            p_min = min(x[0] for x in pk_items)
            p_max = max(x[0] for x in pk_items)
            p_span = max(p_max - p_min, 1.0)
            p_reasons = ["adcs_pkinit_cert_impersonation"]
            p_risk, p_tier = compute_risk_score(p_reasons)
            p_serials = sorted({x[1] for x in pk_items})
            p_reqs = sorted({x[2] for x in pk_items})
            candidates.append(
                CandidateWindow(
                    window_id=f"ADCSPKINIT-{pk_idx:03d}-{dc_host[:24]}",
                    source_host=dc_host,
                    actor=tgt_user,
                    surface="endpoint",
                    appliance="windows_kerberos",
                    start_time=datetime.fromtimestamp(p_min, tz=timezone.utc),
                    end_time=datetime.fromtimestamp(p_max, tz=timezone.utc),
                    reasons=p_reasons,
                    risk_score=p_risk,
                    alert_tier=p_tier,  # type: ignore[arg-type]
                    matched_indicators=[
                        f"pkinit_target:{tgt_user}",
                        f"matched_esc1_requester:{','.join(p_reqs)[:80]}",
                        f"cert_serial:{','.join(p_serials[:3])}",
                    ],
                    cadence=CadenceStats(
                        event_count=len(pk_items),
                        window_seconds=round(p_span, 2),
                        events_per_minute=round((len(pk_items) / p_span) * 60.0, 2),
                        error_count=0,
                        error_ratio=0.0,
                        unique_targets=1,
                    ),
                    sample_events=[],
                )
            )

    # Tenth pass: Long-Horizon Host-Wide Low-and-Slow Pass (breaks the 60s session-gap ceiling)
    # Catches ultra-slow agents sleeping >60s between turns (up to 600s per turn) on a persistent TLS socket
    # or spacing UA-spoofed CLI probes 10-30 minutes apart across separate DuckDB session windows.
    hosts_with_causal = {c.source_host for c in candidates if "causal_tls_action_loop" in c.reasons}
    hosts_with_ua_imp = {c.source_host for c in candidates if "browser_ua_stack_impersonation" in c.reasons}
    by_host_all: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        sh = str(ev.get("source_host") or "")
        if sh:
            by_host_all.setdefault(sh, []).append(ev)

    lh_idx = 0
    for sh, h_events in by_host_all.items():
        if _is_allowlisted_scanner_ip(sh, authorized_scanner_ips):
            continue
        h_events.sort(key=lambda e: float(e["ts_epoch"]))
        lh_reasons: list[str] = []
        lh_indicators: list[str] = []
        if sh not in hosts_with_causal and not _is_allowlisted_host_or_ip(sh, authorized_llm_hosts):
            c_hits = _detect_causal_tls_action_loop(h_events, max_gap_s=600.0)
            if c_hits:
                lh_reasons.append("causal_tls_action_loop")
                lh_indicators.extend(c_hits)
        if sh not in hosts_with_ua_imp:
            u_hits = _detect_browser_ua_stack_impersonation(
                h_events, skip_tls_ja4=_is_allowlisted_scanner_ip(sh, trusted_proxy_ips)
            )
            if u_hits:
                lh_reasons.append("browser_ua_stack_impersonation")
                lh_indicators.extend(u_hits)
        if not lh_reasons:
            continue
        lh_idx += 1
        lh_min = float(h_events[0]["ts_epoch"])
        lh_max = float(h_events[-1]["ts_epoch"])
        lh_span = max(lh_max - lh_min, 1.0)
        lh_risk, lh_tier = compute_risk_score(lh_reasons)
        lh_surf: SurfaceType = "network" if "causal_tls_action_loop" in lh_reasons else "web_portal"
        candidates.append(
            CandidateWindow(
                window_id=f"LONGHORIZON{lh_idx:03d}-{sh}",
                source_host=sh,
                actor=sh,
                surface=lh_surf,
                appliance=None,
                start_time=datetime.fromtimestamp(lh_min, tz=timezone.utc),
                end_time=datetime.fromtimestamp(lh_max, tz=timezone.utc),
                reasons=sorted(lh_reasons),
                risk_score=lh_risk,
                alert_tier=lh_tier,  # type: ignore[arg-type]
                matched_indicators=sorted(set(lh_indicators)),
                cadence=CadenceStats(
                    event_count=len(h_events),
                    window_seconds=round(lh_span, 2),
                    events_per_minute=round((len(h_events) / lh_span) * 60.0, 2),
                    error_count=sum(1 for e in h_events if (e.get("status_code") or 0) >= 400),
                    error_ratio=round(sum(1 for e in h_events if (e.get("status_code") or 0) >= 400) / max(len(h_events), 1), 3),
                    unique_targets=len({e.get("http_path") or e.get("dest_host") for e in h_events if e.get("http_path") or e.get("dest_host")}),
                ),
                sample_events=[
                    {k: v for k, v in ev.items() if k not in {"ts_epoch", "raw_json"} and v not in ("", None)}
                    for ev in h_events[:max_sample_events]
                ],
            )
        )

    # Eleventh pass: Wiz Research (2026-11-25) Leaked Monotonic Intent-ID Sequence Pacing (`iNNN`..`iNNNNNN`)
    # Correlates >=3 strictly ascending Intent IDs (0 < delta <= 250) even across rotating source IPs while
    # requiring suspicious context (>=2 4xx/5xx errors, >=2 token-bounded offensive/canary/cloud indicators, or
    # >=2 distinct source IPs combined with >=1 error/suspicious/automated-client/write indicator) so benign
    # single- or multi-customer catalog/media/author paths like /uploads/item_i1001.jpg, /author/profile_i1001,
    # or https://admin.corp.local/invoices/i1001 (200 OK) produce 0 FP.
    intent_id_re = re.compile(r"(?<![a-z0-9])i(?P<num>\d{3,6})(?![a-z0-9])", re.IGNORECASE)
    intent_ignore_nums = {386, 486, 586, 686, 2020, 2021, 2022, 2023, 2024, 2025, 2026, 2027, 2028, 2029, 2030}
    intent_suspicious_ctx_re = re.compile(
        r"(?:/tmp/|/dev/shm/|(?<![a-z0-9])cmd-output(?![a-z0-9])|"
        r"(?<![a-z0-9])(?:probe|canary|nonexistent|zz_no_such|artex|cairn|"
        r"ssrf|oast|interact|webhook|shell|curl|wget)(?![a-z0-9]))",
        re.IGNORECASE,
    )
    intent_cloud_ctx_re = re.compile(
        r"(?<![a-z0-9])(?:bucket|role|secret|token|policy|ssm|vault)(?![a-z0-9])",
        re.IGNORECASE,
    )
    intent_auto_ua_re = re.compile(
        r"(?:python-httpx|python-requests|aiohttp|curl/|go-http-client|nuclei|artex|norma/|cairn)",
        re.IGNORECASE,
    )
    intent_groups: dict[str, list[tuple[float, int, str, str, int, bool, bool, str, dict[str, Any]]]] = {}
    for ev in events:
        sh = str(ev.get("source_host") or "")
        if _is_allowlisted_scanner_ip(sh, authorized_scanner_ips):
            continue
        id_fields = " ".join(
            str(ev.get(k) or "") for k in ("http_path", "command_line", "actor", "action", "user_agent")
        )
        if not id_fields.strip():
            continue
        matched_nums: list[tuple[int, str]] = []
        for m in intent_id_re.finditer(id_fields):
            raw_tok = m.group(0).lower()
            num_val = int(m.group("num"))
            if num_val in intent_ignore_nums or num_val == 0:
                continue
            matched_nums.append((num_val, raw_tok))
        if not matched_nums:
            continue
        num_val, raw_tok = matched_nums[0]
        grp_key = str(ev.get("dest_host") or "all_targets").lower()
        status_int = int(ev.get("status_code") or 0)
        surf_str = str(ev.get("surface") or "web_portal")
        ua_str = str(ev.get("user_agent") or "")
        method_str = str(ev.get("http_method") or "").upper()
        # Scope offensive context strictly to path/command/action (never dest_host or actor)
        ctx_fields = " ".join(str(ev.get(k) or "") for k in ("http_path", "command_line", "action"))
        cmd_action_fields = " ".join(str(ev.get(k) or "") for k in ("command_line", "action"))
        is_susp = (
            bool(intent_suspicious_ctx_re.search(ctx_fields))
            or surf_str == "cloud_iam"
            or bool(intent_cloud_ctx_re.search(cmd_action_fields))
        )
        is_auto_or_write = bool(intent_auto_ua_re.search(ua_str)) or method_str in {"POST", "PUT", "DELETE", "PATCH"}
        intent_groups.setdefault(grp_key, []).append(
            (float(ev["ts_epoch"]), num_val, raw_tok, sh, status_int, is_susp, is_auto_or_write, surf_str, ev)
        )

    seq_idx = 0
    for grp_key, items in intent_groups.items():
        if len(items) < 3:
            continue
        items.sort(key=lambda x: x[0])
        # Track active monotonic candidate runs (0 < delta <= 250, within 6h window) so a single unrelated
        # interleaved iNNN token (e.g., /blog/post-i900) does not break a live ARTEX progression.
        active_runs: list[list[tuple[float, int, str, str, int, bool, bool, str, dict[str, Any]]]] = []
        best_run: list[tuple[float, int, str, str, int, bool, bool, str, dict[str, Any]]] = []
        for rec in items:
            extended = False
            best_match_idx = -1
            best_match_delta = 251
            for ridx, run in enumerate(active_runs):
                if (rec[0] - run[0][0]) > 21600.0:
                    continue
                tail_num = run[-1][1]
                if rec[1] == tail_num:
                    # Same intent ID retried; keep progression intact without duplicating step
                    extended = True
                    break
                delta = rec[1] - tail_num
                if 0 < delta <= 250 and delta < best_match_delta:
                    best_match_delta = delta
                    best_match_idx = ridx
            if not extended:
                if best_match_idx >= 0:
                    active_runs[best_match_idx].append(rec)
                    if len(active_runs[best_match_idx]) > len(best_run):
                        best_run = active_runs[best_match_idx]
                else:
                    active_runs.append([rec])
                    if len(active_runs) > 64:
                        # Evict expired or shortest stale run to keep memory/CPU strictly bounded
                        active_runs = [r for r in active_runs if (rec[0] - r[0][0]) <= 21600.0][-64:]
        for run in active_runs:
            if len(run) > len(best_run):
                best_run = run
        if len(best_run) < 3:
            continue

        run_ips = {r[3] for r in best_run if r[3]}
        run_errs = sum(1 for r in best_run if r[4] >= 400)
        run_susp = sum(1 for r in best_run if r[5])
        run_auto = sum(1 for r in best_run if r[6])
        if not (
            run_errs >= 2
            or run_susp >= 2
            or (len(run_ips) >= 2 and (run_errs >= 1 or run_susp >= 1 or run_auto >= 2))
        ):
            continue

        seq_idx += 1
        seq_min = best_run[0][0]
        seq_max = best_run[-1][0]
        seq_span = max(seq_max - seq_min, 1.0)
        seq_risk, seq_tier = compute_risk_score(["leaked_intent_id_sequence"])
        seq_tokens = "->".join(r[2] for r in best_run[:8])
        seq_surf: SurfaceType = (
            "cloud_iam"
            if any(r[7] == "cloud_iam" for r in best_run)
            else ("endpoint" if any(r[7] == "endpoint" for r in best_run) else "web_portal")
        )
        lead_src = sorted(run_ips)[0] if run_ips else grp_key
        candidates.append(
            CandidateWindow(
                window_id=f"INTENTSEQ{seq_idx:03d}-{grp_key[:24]}",
                source_host=lead_src,
                actor=f"rotating_ips:{len(run_ips)}" if len(run_ips) >= 2 else lead_src,
                surface=seq_surf,
                appliance=None,
                start_time=datetime.fromtimestamp(seq_min, tz=timezone.utc),
                end_time=datetime.fromtimestamp(seq_max, tz=timezone.utc),
                reasons=["leaked_intent_id_sequence"],
                risk_score=seq_risk,
                alert_tier=seq_tier,  # type: ignore[arg-type]
                matched_indicators=[
                    f"intent_id_sequence:{seq_tokens}",
                    f"distinct_source_ips:{len(run_ips)}",
                    f"intent_span:{best_run[0][1]}..{best_run[-1][1]}",
                ],
                cadence=CadenceStats(
                    event_count=len(best_run),
                    window_seconds=round(seq_span, 2),
                    events_per_minute=round((len(best_run) / seq_span) * 60.0, 2),
                    error_count=run_errs,
                    error_ratio=round(run_errs / max(len(best_run), 1), 3),
                    unique_targets=len({r[8].get("http_path") or r[8].get("dest_host") for r in best_run}),
                ),
                sample_events=[
                    {k: v for k, v in r[8].items() if k not in {"ts_epoch", "raw_json"} and v not in ("", None)}
                    for r in best_run[:max_sample_events]
                ],
            )
        )

    con.close()
    return candidates


_SYNTHETIC_ACTOR_RE = re.compile(
    r"(?:rotating_ips|identities|lateral_sweep_|distributed:|probe_signups|sprayed_accounts|"
    r"_2fa_activity|registered_probe_accounts|unknown|^(?:\d{1,3}\.){3}\d{1,3}$)",
    re.IGNORECASE,
)


def _window_entity_sets(cand: CandidateWindow) -> tuple[set[str], set[str], set[str], set[str]]:
    """Extract (source_hosts, dest_hosts, distributed_targets, non_ip_actors) for bipartite graph correlation."""
    src_hosts: set[str] = set()
    dst_hosts: set[str] = set()
    dist_targets: set[str] = set()
    actors: set[str] = set()

    sh = (cand.source_host or "").strip().lower()
    if sh:
        if sh.startswith("distributed:"):
            target = sh.split(":", 1)[1].strip()
            if target:
                dist_targets.add(target)
        else:
            src_hosts.add(sh)

    act = (cand.actor or "").strip().lower()
    if act and act != sh and not _SYNTHETIC_ACTOR_RE.search(act):
        actors.add(act)

    for ev in cand.sample_events:
        dh = str(ev.get("dest_host") or "").strip().lower()
        if dh and dh != sh:
            dst_hosts.add(dh)
        ev_act = str(ev.get("actor") or "").strip().lower()
        if ev_act and ev_act != sh and not _SYNTHETIC_ACTOR_RE.search(ev_act):
            actors.add(ev_act)
    return src_hosts, dst_hosts, dist_targets, actors


def _windows_entity_linked(
    ent_a: tuple[set[str], set[str], set[str], set[str]],
    ent_b: tuple[set[str], set[str], set[str], set[str]],
) -> bool:
    """Return True if two windows share a source host, stolen identity, external->internal pivot, or distributed target."""
    src_a, dst_a, dist_a, act_a = ent_a
    src_b, dst_b, dist_b, act_b = ent_b
    return bool(
        (src_a & src_b)
        or (act_a & act_b)
        or (dst_a & src_b)
        or (dst_b & src_a)
        or (dist_a & (src_b | dst_b))
        or (dist_b & (src_a | dst_a))
    )


def _cluster_entity_linked(
    ordered: list[CandidateWindow],
    entities: list[tuple[set[str], set[str], set[str], set[str]]],
    *,
    max_gap_seconds: float,
) -> list[list[CandidateWindow]]:
    """Connected-component clustering over entity-linked windows using a rolling inter-stage gap."""
    n = len(ordered)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(n):
        for j in range(i + 1, n):
            gap = (ordered[j].start_time - ordered[i].end_time).total_seconds()
            if gap > max_gap_seconds:
                continue
            if _windows_entity_linked(entities[i], entities[j]):
                union(i, j)

    comps: dict[int, list[CandidateWindow]] = {}
    for i, cand in enumerate(ordered):
        comps.setdefault(find(i), []).append(cand)
    return list(comps.values())


def correlate_kill_chains(
    candidates: list[CandidateWindow],
    *,
    horizon_minutes: int = 180,
    long_horizon_days: int = 30,
) -> list[KillChainStoryline]:
    """Correlate flagged windows via bipartite entity-graph edges across short (<3h) & rolling long-horizon (<=30d) gaps."""
    if not candidates:
        return []

    ordered = sorted(candidates, key=lambda c: c.start_time)
    entities = [_window_entity_sets(c) for c in ordered]
    short_max_sec = horizon_minutes * 60
    long_max_sec = long_horizon_days * 86400

    groups = _cluster_entity_linked(ordered, entities, max_gap_seconds=short_max_sec)

    storylines: list[KillChainStoryline] = []
    short_window_sets: set[frozenset[str]] = set()
    kc_idx = 0
    for grp in groups:
        surfaces = sorted({c.surface for c in grp if c.surface != "unknown"})
        appliances = sorted({c.appliance for c in grp if c.appliance})
        start = min(c.start_time for c in grp)
        end = max(c.end_time for c in grp)
        if (end - start).total_seconds() > short_max_sec:
            continue
        duration_min = round(max((end - start).total_seconds() / 60.0, 0.01), 2)
        combined_reasons = sorted({r for c in grp for r in c.reasons})
        combined_indicators = sorted({i for c in grp for i in c.matched_indicators})
        tactics = _reasons_to_mitre_tactics(combined_reasons)
        has_alert = any(c.alert_tier == "alert" for c in grp)
        is_multi_tactic_15m = has_alert and len(tactics) >= 3 and duration_min <= 15.0

        # Allow single-window alert-tier clusters ONLY when >=3 distinct MITRE ATT&CK tactics compress into <=15m
        if len(surfaces) < 2 and len(grp) < 2 and not is_multi_tactic_15m:
            continue
        # Single-surface hunt-only windows (e.g. repeated Go-http-client open-proxy sweeps) must not form kill chains
        if len(surfaces) < 2 and not has_alert:
            continue

        if is_multi_tactic_15m:
            if "multi_tactic_15m_compression" not in combined_reasons:
                combined_reasons = sorted([*combined_reasons, "multi_tactic_15m_compression"])
            combined_indicators = sorted(
                [*combined_indicators, f"tactics_in_15m:{len(tactics)}:{','.join(tactics)}"]
            )

        kc_idx += 1
        progression = " -> ".join(f"{c.surface}({c.source_host})" for c in grp)
        wids = [c.window_id for c in grp]
        short_window_sets.add(frozenset(wids))

        storylines.append(
            KillChainStoryline(
                storyline_id=f"KC-{kc_idx:03d}",
                start_time=start,
                end_time=end,
                duration_minutes=duration_min,
                surfaces_involved=surfaces,
                appliances_involved=appliances,
                actors=sorted({c.actor for c in grp}),
                hosts=sorted({c.source_host for c in grp}),
                window_ids=wids,
                combined_reasons=combined_reasons,
                combined_indicators=combined_indicators,
                progression_summary=progression,
                tactics_involved=tactics,
                multi_tactic_15m_alert=is_multi_tactic_15m,
            )
        )

    # Long-horizon rolling-gap correlation (links shared IP, stolen actor, or external->internal pivots across >3h / <=30d gaps)
    long_groups = _cluster_entity_linked(ordered, entities, max_gap_seconds=long_max_sec)
    long_idx = 0
    for lgrp in long_groups:
        if len(lgrp) < 2:
            continue
        l_surfaces = sorted({c.surface for c in lgrp if c.surface != "unknown"})
        # Require at least one alert-tier window (or multi-surface progression) before emitting KC-LONG-*
        if len(l_surfaces) < 2 and not any(c.alert_tier == "alert" for c in lgrp):
            continue
        start = min(c.start_time for c in lgrp)
        end = max(c.end_time for c in lgrp)
        span_sec = (end - start).total_seconds()
        if span_sec <= short_max_sec:
            continue
        wids = [c.window_id for c in lgrp]
        if frozenset(wids) in short_window_sets:
            continue
        long_idx += 1
        duration_min = round(max(span_sec / 60.0, 0.01), 2)
        gap_days = round(span_sec / 86400.0, 2)
        hosts_involved = sorted({c.source_host for c in lgrp})
        storylines.append(
            KillChainStoryline(
                storyline_id=f"KC-LONG-{long_idx:03d}",
                start_time=start,
                end_time=end,
                duration_minutes=duration_min,
                surfaces_involved=l_surfaces,
                appliances_involved=sorted({c.appliance for c in lgrp if c.appliance}),
                actors=sorted({c.actor for c in lgrp}),
                hosts=hosts_involved,
                window_ids=wids,
                combined_reasons=sorted({r for c in lgrp for r in c.reasons}),
                combined_indicators=sorted(
                    {i for c in lgrp for i in c.matched_indicators}
                    | {f"long_horizon_dormant_gap_days:{gap_days}"}
                ),
                progression_summary=f"long_horizon({','.join(hosts_involved[:3])}, {gap_days}d): "
                + " -> ".join(f"{c.surface}({c.actor})" for c in lgrp),
                tactics_involved=_reasons_to_mitre_tactics(sorted({r for c in lgrp for r in c.reasons})),
                multi_tactic_15m_alert=False,
            )
        )
    return storylines
