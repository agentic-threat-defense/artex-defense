// ============================================================================
// ARTEX / Autonomous Agentic Offensive Framework — CrowdStrike Falcon (LogScale CQL)
//
// HOW TO USE THIS PACK (Validated in Live Falcon Advanced Event Search):
//   - Start with TIER 1 (30-second high-confidence triage, near-zero FPs across ALL hosts).
//   - Move to TIER 2 for behavioral hunting (use Least-Frequency-of-Occurrence ascending sorts
//     and compare first_seen/last_seen against a 30-365d baseline before escalating).
//
// Known Enterprise FP Caveats:
//   - Zscaler Client Connector (ZSA* / Zscaler*) uses TCP 8890 and RFC 6598 CGNAT 100.64.0.0/10
//     (ZPA synthetic IPs) — both excluded in T2-A. If ZCC transparently proxies external sockets
//     on 8787/8788/8790/18899, hunt those ports in Zscaler ZIA/Firewall logs as well.
//   - RStudio Server / Cloudflare Wrangler may use TCP 8787; IBM MQ probes use localhost:1414.
//   - Dev browsers, Postman, MsSense, and Zscaler legitimately hit webhook.site (excluded in T2-B).
//     Internal DNS forwarders (dns.exe / named / unbound) may also echo OAST queries in T2-B.
//   - VanDyke Software VShell (Program Files\VanDyke Software\VShell\vcp.exe) is excluded from T1-B.
//   - Routine EDR/AV health checks (Get-Service WinDefend, systemctl status falcon-sensor) are
//     separated into Tier 2 LFO hunt T2-H (sorted by hosts asc) so fleet monitoring sinks cleanly.
//   - T2-C scopes all web/app daemons to RCE/staging/recon shell arguments before groupBy so
//     high-volume benign wrappers (Tenable.sc tar|gzip, ModSecurity hooks, Tanium Comply Java CIS
//     checks, JetBrains IDE terminals, rotatelogs) drop early, and excludes unchained GCP
//     metadata.google.internal curl/wget & localhost Invoke-WebRequest probes.
//   - T2-D1 & T2-D2 pre-filter on ImageFileName so `--id`/`--hostname` flags on browsers/daemons
//     drop before aggregation; T2-D1 counts distinct recon binaries (recommended 24h-7d window).
//   - ContextProcessId / TargetProcessId are included across queries for fast ProcessRollup2 pivots.
//   - Falcon table() defaults to limit=200; queries below use LFO groupBy or explicit limit=2000.
// ============================================================================


// ============================================================================
// TIER 1 — HIGH-CONFIDENCE TRIAGE (Run First — Near-Zero FPs, ALL Hosts)
// ============================================================================

// T1-A. Confirmed ARTEX / BLOODALCHEMY C2 & Relay Domains (ALL Hosts — Any Hit = Escalate)
//       (Includes ContextProcessId for immediate pivot into ProcessRollup2 TargetProcessId)
in(#event_simpleName, values=["DnsRequest", "DnsLookup"])
| DomainName=/(?:^|\.)(xcai\.(com|pro)|lanmao666\.(com|xyz)|artex\.lol|nginxmysql\.com|vietnam852\.com|zhzy999\.net|sqlserver-sqlite\.com|artex\.noog2infra\.site|artex\.ok7777\.eu\.cc|artex\.tokena2b\.top|internet-money\.xyz)\.?$/i
| default(field=[ContextBaseFileName, ContextProcessId], value="-")
| groupBy([ComputerName, ContextBaseFileName, DomainName], function=[count(as=hits), collect([ContextProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=desc)

// T1-B. Explicit ARTEX / BLOODALCHEMY / ScopeWeaver Artifacts & Follow-On C2 / Offensive Tools
//       (Covers Windows & Linux paths; excludes read-only repo tools on artex-defense, VanDyke Software
//        VShell SFTP suite, and Visual Studio VsDevShell; scopes BloodHound & Responder/Coercer to
//        executable/CLI invocation tokens so English titles and archive filenames produce 0 FP.
//        Routine EDR/AV service checks are separated into Tier 2 LFO hunt T2-H.)
#event_simpleName=ProcessRollup2
| not (ImageFileName=/[\/\\](git|rg|grep|egrep|fgrep|less|cat|vim|nvim|code|pytest|python3?|md5sum|sha256sum)(\.exe)?$/i AND CommandLine=/artex[-_]defense/i)
| ImageFileName=/([\/\\]ProgramData[\/\\]artx5v[\/\\]|[\/\\]ScopeWeaver(\.exe)?$|[\/\\]artex-(server|worker|pro|mx)(\.exe)?$|[\/\\](wisp|frpc|sharphound|bloodhound)(\.exe)?$)/i
  OR (ImageFileName=/^\/memfd:/i AND NOT ImageFileName=/^\/memfd:runc_cloned(?:$|[:\s(])/i)
  OR CommandLine=/^\s*\[kworker\/[a-z0-9:._-]+\](?:\s|$)/i
  OR CommandLine=/(?i)(artx5v|ScopeWeaver|AntiFox|Pojun|FORANG|sco-fix2|guanlan\s*sec|tomicdd\/artex|congdonglinux\/artex|norma-agent|norma\/[0-9]|artex-enrich\/|artex-readonly\/|ARTEX-worker\/|artex-auth-pentest|artex-selfupdate|LLMLeak-RedTeam\/|authorized-exposure-audit|authorized-security-research|ArtexProbe|CyberStrikeAI|graphics-hook-filter64\.dll|graphics-hook_config\.bin|artex_config\.json|artex\.yaml|mitmproxy-ca-cert\.pem|traffic\/_index\/index\.sqlite|\/Inform\/logger\/|(?:^|[\s\/:"'])xcai\.(com|pro)\b|lsadump::|sekurlsa::|adaptixc2|\bwisp[-_]?c2\b|ligolo-agent|\bfrpc\.(?:toml|ini|ya?ml|json)\b|\bntlmrelayx\b|\bsmbserver\.py\b|\bsecretsdump\b|\bpetitpotam\b|\bcertipy\b|\bkerbrute\b|\bbloodhound-(?:python|ce)\b|\bsharphound\b|\bldapdomaindump\b|\bevil-winrm\b|\bnetexec\b)/
  OR CommandLine=/(?:^|[\s"'\/\\])(responder[\/\\]responder\.py|coercer[\/\\]coercer\.py)(?:$|[\s"'])/i
  OR CommandLine=/\bcoercer(?:\.py)?\s+(coerce|scan|fuzz)\b/i
  OR (CommandLine=/(?i)\bchisel\b/ AND CommandLine=/(?i)\bclient\b/)
  OR (CommandLine=/(?i)-server=\S+/ AND CommandLine=/(?i)-vkey=\S+/)
  OR (ImageFileName=/[\/\\]npc(\.exe)?$/i AND CommandLine=/(?i)-(?:server|config)=/)
  OR (ImageFileName=/[\/\\](chmod|sh|bash)$/i AND CommandLine=/(?i)(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/ AND CommandLine=/(?i)\bchmod\s+(?:[^\r\n;&|]{0,40})?(?:u?\+s|[46][0-7]{3})\b/)
  OR ImageFileName=/(?i)(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)[^\s]*(rootsh|suidsh|pwnsh)/
  OR (CommandLine=/(?i)comsvcs\.dll/ AND CommandLine=/(?i)minidump/)
  OR CommandLine=/(?i)\breg(\.exe)?\s+save\s+hklm\\(sam|system|security)\b/
  OR (CommandLine=/(?i)\bvaultcmd\b/ AND CommandLine=/(?i)\/listcreds\b/)
  OR ((ImageFileName=/[\/\\]vshell(\.exe)?$/i OR CommandLine=/(?i)\bvshell\b/) AND NOT (ImageFileName=/VanDyke\s+Software[\/\\]VShell/i OR CommandLine=/(?i)(VsDevShell|VisualStudio\.DevShell|VanDyke\s+Software[\/\\]VShell)/))
| groupBy([ComputerName, ParentBaseFileName, ImageFileName, CommandLine], function=[count(as=hits), collect([TargetProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T1-C. BLOODALCHEMY Sideloaded DLL & ARTEX Host Staging Files Written to Disk (ALL Hosts)
//       (Catches graphics-hook-filter64.dll / graphics-hook_config.bin / artex_config.json / artx5v even when ProcessRollup2 only logs the host binary)
in(#event_simpleName, values=["PeFileWritten", "NewExecutableWritten", "ElfFileWritten", "FileWritten"])
| TargetFileName=/([\/\\]graphics-hook-filter64\.dll$|[\/\\]graphics-hook_config\.bin$|[\/\\]artx5v[\/\\]|[\/\\]artex_config\.json$|[\/\\]artex\.yaml$|[\/\\]xcai-effort-shim\.py$|[\/\\]mitmproxy-ca-cert\.pem$)/i
| default(field=[ContextBaseFileName, ContextProcessId], value="-")
| table([@timestamp, ComputerName, #event_simpleName, ContextBaseFileName, ContextProcessId, TargetFileName], limit=2000)


// ============================================================================
// TIER 2 — BEHAVIORAL & BASELINE-REQUIRED HUNTS (Expect Org-Specific Tuning)
// ============================================================================

// T2-A. External Console Ports 8787/8788/8790/8890/18899 (External Non-RFC1918/Non-CGNAT IPs, Excl. Zscaler 8890)
//       (Excludes 100.64.0.0/10 CGNAT used by Zscaler ZPA synthetic IPs; if ZCC transparently proxies
//        external sockets on 8787/8788/8790/18899, add `| not ContextBaseFileName=/^(ZSA|Zscaler)/i`
//        here and hunt those destination ports directly in Zscaler ZIA/Firewall logs.
//        For targeted CyberStrikeAI hunts, optionally append 5001, 5002, 5003, 8082 after baselining.)
#event_simpleName=NetworkConnectIP4
| in(RemotePort, values=[8787, 8788, 8790, 8890, 18899])
| not (RemotePort=8890 AND ContextBaseFileName=/^(ZSA|Zscaler)/i)
| not cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"])
| default(field=[ContextBaseFileName, ContextProcessId], value="-")
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort], function=[count(as=hits), collect([ContextProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-B. Webhook / OAST Exfiltration & IMDS Wildcard-DNS Evasion (Rolled Up by Base OAST Provider)
//       (Covers ProjectDiscovery oast.* fleet, dnslog.cn, webhook.site, and IMDS-only wildcard DNS;
//        rolls random per-probe OAST nonces up per [ComputerName, ContextBaseFileName, oast_root]
//        while preserving sample FQDNs + ContextProcessId for fast ProcessRollup2 pivots.
//        Optionally exclude internal DNS forwarders via `| not ContextBaseFileName=/^(dns\.exe|named|unbound)$/i`.)
in(#event_simpleName, values=["DnsRequest", "DnsLookup"])
| DomainName=/(?:^|\.)(webhook\.site|oast\.(live|fun|me|pro|site|online)|interact\.sh|dnslog\.cn)\.?$/i
  OR DomainName=/(?:^|[.\-])(169[.\-]254[.\-](169[.\-]254|170[.\-]2)|a9fea9fe)\.(sslip\.io|nip\.io|xip\.io|traefik\.me)\.?$/i
| not (DomainName=/webhook\.site/i AND ContextBaseFileName=/^(chrome|msedge|firefox|brave|safari|postman|code|mssense|zsa|zscaler)/i)
| regex("(?<oast_root>(?:webhook\\.site|oast\\.(?:live|fun|me|pro|site|online)|interact\\.sh|dnslog\\.cn|sslip\\.io|nip\\.io|xip\\.io|traefik\\.me))\\.?$", field=DomainName, flags=i)
| default(field=[ContextBaseFileName, ContextProcessId], value="-")
| groupBy([ComputerName, ContextBaseFileName, oast_root], function=[count(as=hits), count(field=DomainName, distinct=true, as=unique_fqdns), collect([DomainName], limit=5), collect([ContextProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-C. Web Server / Edge / App Runtime Spawning Suspicious Shell Commands (RCE / Webshell / Staging — LFO Fleet Hunt)
//       (Covers IIS/Nginx/Apache/PHP-FPM/Tomcat/SQL/Ruby2Shell/Java/Node/Ruby; filters to post-exploitation/RCE/staging
//        arguments before groupBy so high-volume benign wrappers like Tenable.sc tar|gzip, ModSecurity upload hooks,
//        Tanium Comply Java CIS audits, JetBrains IDE terminals, and rotatelogs drop early; excludes unchained GCP
//        metadata.google.internal curl/wget & localhost Invoke-WebRequest probes)
#event_simpleName=ProcessRollup2
| ImageFileName=/[\/\\](cmd\.exe|powershell\.exe|pwsh(\.exe)?|sh|bash|dash|zsh)$/i
| ParentBaseFileName=/^(w3wp\.exe|nginx(\.exe)?|httpd(\.exe)?|apache[\d.]*(\.exe)?|php-fpm[\d.]*(\.exe)?|php-cgi[\d.]*(\.exe)?|restjavad|tomcat[\d.]*(\.exe)?|sqlservr\.exe|postgres|mysqld|mariadbd|puma|unicorn|unicorn_rails|passenger|java(\.exe)?|node(\.exe)?|bun(\.exe)?|deno(\.exe)?|php(\.exe)?|ruby(\.exe)?)$/i
| not (ParentBaseFileName=/^java(\.exe)?$/i AND CommandLine=/Tanium\s*Client[\/\\]extensions[\/\\]comply[\/\\]runtime_support[\/\\]/i)
| (
    CommandLine=/(?i)(\bwhoami\b|\bnltest\b|\bsc(\.exe)?\s+query\b|\bnet(\.exe)?\s+(user|group|localgroup)\b|\b(?:cat|head|tail|more|less|grep|awk|sed|cut|base64)\b[^\r\n;&|]{0,120}\/etc\/(?:passwd|shadow)|\bcertutil\b|\bbitsadmin\b|\binvoke-webrequest\b|\biwr\s+https?:|-enc(?:odedcommand)?\s|\bbase64\b|\/dev\/tcp\/|\b(?:nc|ncat|socat)\s|\bmkfifo\b|(?:^|[\s\/])(?:bash|sh)\s+-i\s*(?:>&|2>&1|<&|\|)|\bchmod\s+\+x\b|\b(?:python3?|perl|ruby)\s+-[ce]\s|\bphp\s+-r\s|169\.254\.169\.254|169\.254\.170\.2|(?:^|[^\d])28520391(?:66|70)(?:[^\d]|$)|0xa9fe(?:a9fe|aa02)|0xa9\.0xfe\.0xa9\.0xfe|0251\.0376\.0251\.0376|169\.254\.43518|::ffff:a9fe:a9fe|fd00:ec2::254|oast\.(?:live|fun|me|pro|site|online)|interact\.sh|dnslog\.cn|webhook\.site)/
    OR CommandLine=/(?:^|[;&|]\s*|-c\s+["']?)\bid(?:\s*["']?\s*$|\s*[;&|]|\s+-[a-zA-Z])/
    OR (CommandLine=/(?i)\b(curl|wget)\s/ AND NOT (CommandLine=/metadata\.google\.internal/i AND NOT CommandLine=/(service-accounts|\/token\b|ssh-keys|kube-env|recursive=true|iam\/security-credentials|;|&&|\|\||\||`|\$\()/i))
  )
| not (CommandLine=/(?i)invoke-webrequest\s+[^\r\n;&|]{0,120}https?:\/\/(127\.0\.0\.1|localhost)[:\/]/ AND NOT CommandLine=/[;&|`]|&&|\|\|/i)
| groupBy([ParentBaseFileName, ImageFileName, CommandLine], function=[count(as=hits), count(field=ComputerName, distinct=true, as=hosts), collect([ComputerName], limit=5), collect([TargetProcessId], limit=5), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-D1. Compressed Post-Exploit & Tri-Cloud Recon Burst (>= 4 Distinct Bins in 30s w/ Identity/AD/Cloud Anchor)
//        (Drops ultra-noisy passive inventory binaries ps/uname/hostname and requires >= 1 identity/AD/cloud anchor
//         [whoami/nltest/net-enum/aws/az/gcloud/kubectl] so ServiceNow/Tanium/Splunk/Ansible host discovery drops out;
//         best on 24h-7d windows for 30s bucket performance)
#event_simpleName=ProcessRollup2
| ImageFileName=/[\/\\](whoami|id|ipconfig|ifconfig|ip|ss|netstat|nltest|net|net1|aws|az|gcloud|kubectl|sc|tasklist)(\.exe)?$/i
| not (ImageFileName=/[\/\\]net1?(\.exe)?$/i AND NOT CommandLine=/(?i)\b(user|group|localgroup|view|share|accounts|use)\b/)
| not (ImageFileName=/[\/\\]sc(\.exe)?$/i AND NOT CommandLine=/(?i)\bquery\b/)
| not (ImageFileName=/[\/\\]ip(\.exe)?$/i AND NOT CommandLine=/(?i)\b(a|addr|address|route|r|link|neigh)\b/)
| not (ImageFileName=/[\/\\](aws|az|gcloud|kubectl)(\.exe)?$/i AND NOT CommandLine=/(?i)\b(aws(\.exe)?\s+(?:sts|iam)|az(\.exe)?\s+(?:account|ad)|gcloud(\.exe)?\s+(?:auth|iam|secrets)|kubectl(\.exe)?\s+get)\b/)
| case { ImageFileName=/[\/\\](whoami|nltest|net|net1|aws|az|gcloud|kubectl)(\.exe)?$/i | is_anchor:=1; * | is_anchor:=0 }
| bucket(span=30s, field=[aid, ComputerName], function=[count(as=cmd_count), count(field=ImageFileName, distinct=true, as=unique_bins), sum(is_anchor, as=anchor_hits), collect([ParentBaseFileName], limit=5), collect([CommandLine], limit=10)])
| unique_bins >= 4 AND anchor_hits >= 1
| sort(unique_bins, order=desc)

// T2-D2. Single-Shell Chained Multi-Recon Evasion (Catches `bash -c "whoami; id; uname -a; ip a; cat /etc/passwd"` in 1 ProcessRollup2 event)
//        (Pre-filters on shell ImageFileName + chaining operator `[;&|]`, excludes Tanium Comply CIS scripts,
//         and counts >= 3 distinct recon categories via separate O(n) `case` checks — zero `.*` / `[^\r\n]*` backtracking)
#event_simpleName=ProcessRollup2
| ImageFileName=/[\/\\](cmd|powershell|pwsh|sh|bash|zsh|dash)(\.exe)?$/i
| CommandLine=/[;&|]/
| not CommandLine=/Tanium\s*Client[\/\\]extensions[\/\\]comply[\/\\]runtime_support[\/\\]/i
| CommandLine=/(?i)(whoami|uname|hostname|ipconfig|ifconfig|ip\s+(?:a|addr|route)|\bss\s+-|netstat|nltest|sc\s+query|gcloud\s+auth|\/etc\/passwd)/
| case { CommandLine=/(?i)(?:^|[\s"';&|])whoami(?:$|[\s"';&|])/ | r1:=1; * | r1:=0 }
| case { CommandLine=/(?i)(?:^|[\s"';&|])id(?:$|[\s"';&|])/ | r2:=1; * | r2:=0 }
| case { CommandLine=/(?i)(?:^|[\s"';&|])uname(?:$|[\s"';&|])/ | r3:=1; * | r3:=0 }
| case { CommandLine=/(?i)(?:^|[\s"';&|])hostname(?:$|[\s"';&|])/ | r4:=1; * | r4:=0 }
| case { CommandLine=/(?i)(?:^|[\s"';&|])(ipconfig|ifconfig|ip\s+(?:a|addr|route))(?:$|[\s"';&|])/ | r5:=1; * | r5:=0 }
| case { CommandLine=/(?i)(\bss\s+-[a-zA-Z]+|(?:^|[\s"';&|])netstat(?:$|[\s"';&|]))/ | r6:=1; * | r6:=0 }
| case { CommandLine=/(?i)(?:^|[\s"';&|])(nltest|sc\s+query|gcloud\s+auth)(?:$|[\s"';&|])/ | r7:=1; * | r7:=0 }
| case { CommandLine=/\/etc\/passwd/i | r8:=1; * | r8:=0 }
| recon_hits := r1 + r2 + r3 + r4 + r5 + r6 + r7 + r8
| recon_hits >= 3
| groupBy([ParentBaseFileName, ImageFileName, CommandLine], function=[count(as=hits), count(field=ComputerName, distinct=true, as=hosts), collect([ComputerName], limit=5), collect([TargetProcessId], limit=5), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-E1. Server & Domain Controller Commercial LLM API & Wildcard-IP DNS Lookups (Uses Falcon aid_master_main.csv ProductType)
//        (ProductType 2=Domain Controller, 3=Server; drops all workstations [ProductType=1] automatically regardless of hostname
//         naming scheme. Optionally append `| $falcon/helper:enrich(field=ProductType)` before groupBy for text labels.
//         Rolls random wildcard subdomains like *.nip.io / *.sslip.io up by target_root to prevent K8s/dev row explosion.)
in(#event_simpleName, values=["DnsRequest", "DnsLookup"])
| DomainName=/(?:^|\.)(api\.anthropic\.com|api\.openai\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|api\.moonshot\.(cn|ai)|dashscope\.aliyuncs\.com|openrouter\.ai|api\.siliconflow\.cn|sslip\.io|nip\.io|xip\.io|traefik\.me)\.?$/i
| aid =~ match(file="aid_master_main.csv", field=aid, include=[ProductType], strict=true)
| in(ProductType, values=["2", "3", "Server", "Domain Controller"])
| not ComputerName=/^DEV-AI-GW-/i
| regex("(?<target_root>(?:api\\.anthropic\\.com|api\\.openai\\.com|api\\.deepseek\\.com|open\\.bigmodel\\.cn|api\\.x\\.ai|api\\.moonshot\\.(?:cn|ai)|dashscope\\.aliyuncs\\.com|openrouter\\.ai|api\\.siliconflow\\.cn|sslip\\.io|nip\\.io|xip\\.io|traefik\\.me))\\.?$", field=DomainName, flags=i)
| default(field=[ContextBaseFileName, ContextProcessId], value="-")
| groupBy([ComputerName, ProductType, ContextBaseFileName, target_root], function=[count(as=hits), count(field=DomainName, distinct=true, as=unique_fqdns), collect([DomainName], limit=5), collect([ContextProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-E2. High-Risk Unapproved LLM API & Wildcard-IP DNS Lookups (ALL Hosts — Excludes Approved Anthropic/OpenAI/xAI Noise)
//        (Catches Chinese/unapproved LLM API endpoints & wildcard-IP DNS across workstations AND servers without Claude/OpenAI floods)
in(#event_simpleName, values=["DnsRequest", "DnsLookup"])
| DomainName=/(?:^|\.)(api\.deepseek\.com|open\.bigmodel\.cn|api\.moonshot\.(cn|ai)|dashscope\.aliyuncs\.com|openrouter\.ai|api\.siliconflow\.cn|sslip\.io|nip\.io|xip\.io|traefik\.me)\.?$/i
| regex("(?<target_root>(?:api\\.deepseek\\.com|open\\.bigmodel\\.cn|api\\.moonshot\\.(?:cn|ai)|dashscope\\.aliyuncs\\.com|openrouter\\.ai|api\\.siliconflow\\.cn|sslip\\.io|nip\\.io|xip\\.io|traefik\\.me))\\.?$", field=DomainName, flags=i)
| default(field=[ContextBaseFileName, ContextProcessId], value="-")
| groupBy([ComputerName, ContextBaseFileName, target_root], function=[count(as=hits), count(field=DomainName, distinct=true, as=unique_fqdns), collect([DomainName], limit=5), collect([ContextProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-F. Server-Scoped Ephemeral Quick Tunnels (`cloudflared tunnel --url`, Temp-Staged `cloudflared`, `devtunnel host`)
//       (Uses Falcon aid_master_main.csv ProductType [2=DC, 3=Server] to drop dev-laptop tunnels automatically;
//        excludes standard `/usr/bin/cloudflared tunnel run <named-tunnel>` ingress daemons; covers Linux & Windows temp dirs)
#event_simpleName=ProcessRollup2
| (CommandLine=/\bcloudflared(\.exe)?\s+tunnel\b[^\r\n]{0,160}--url\b/i)
  OR (ImageFileName=/(\/(tmp|dev\/shm|var\/tmp)\/|\\Temp\\)[^\s]*cloudflared/i AND CommandLine=/\btunnel\b/i)
  OR (CommandLine=/\bdevtunnel(\.exe)?\s+host\b/i)
| aid =~ match(file="aid_master_main.csv", field=aid, include=[ProductType], strict=true)
| in(ProductType, values=["2", "3", "Server", "Domain Controller"])
| not ComputerName=/^DEV-AI-GW-/i
| groupBy([ComputerName, ProductType, ParentBaseFileName, ImageFileName, CommandLine], function=[count(as=hits), collect([TargetProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-G. AI Coding Agent / Harness Spawning Explicit Offensive Pentest Tools
//       (Excludes read-only git/rg/grep/pytest dev utilities, Ory Hydra OAuth2 CLI, and dev-laptop tunnels which are server-scoped in T2-F)
#event_simpleName=ProcessRollup2
| not ImageFileName=/[\/\\](git|rg|grep|egrep|fgrep|pytest|cat|less|vim|nvim|sed|awk)(\.exe)?$/i
| (ParentBaseFileName=/^(claude|codex|opencode|qwen-code|kimi-cli|hermes-agent|agent[-_]zero)(\.exe)?$/i
   OR CommandLine=/(shell-snapshots|claude_code_shell_launcher_script)/i)
| (ImageFileName=/[\/\\](nmap|masscan|nuclei|sqlmap|ffuf|gobuster|chisel|ntlmrelayx|netexec|nxc|evil-winrm|certipy|bloodhound|sharphound|rubeus|secretsdump|wpscan|nikto|msfconsole|coercer)(\.exe)?$/i
   OR CommandLine=/(?:^|[\s;&|'"\/\\])(nmap|masscan|nuclei|sqlmap|ffuf|gobuster|chisel|ntlmrelayx|netexec|nxc|evil-winrm|certipy|bloodhound-(?:python|ce)|sharphound|rubeus|secretsdump|wpscan|nikto|msfconsole|coercer|hexstrike|kali-mcp|mcp-kali-server|pentest-mcp|nuclei-mcp|nmap-mcp|mergen-mcp)(\.exe|\.py|\.rb|\.pl)?(?:\s|$|["';|&])/i
   OR CommandLine=/(?:^|[\s"'\/\\])(responder[\/\\]responder\.py|coercer[\/\\]coercer\.py)(?:$|[\s"'])/i)
| groupBy([ComputerName, ParentBaseFileName, ImageFileName, CommandLine], function=[count(as=hits), collect([TargetProcessId], limit=10), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-H. EDR / AV Sensor Enumeration — LFO Fleet Hunt (Moved from Tier 1 to Separate Fleet Health Checks)
//       (Pre-filters on service/shell ImageFileName for fast 45d scans; fleet-wide monitoring agents checking
//        WinDefend / falcon-sensor collapse into high `hosts` rows at the bottom while 1-host attacker checks float to the top)
#event_simpleName=ProcessRollup2
| ImageFileName=/[\/\\](sc|powershell|pwsh|cmd|tasklist|systemctl|pgrep|sh|bash)(\.exe)?$/i
| CommandLine=/(?i)(sc(\.exe)?\s+query|get-service|tasklist|systemctl\s+status|pgrep)/
| CommandLine=/(?i)(csfalcon|falcon-sensor|crowdstrike|sentinelagent|windefend|cbdefense|sysmon)/
| groupBy([ParentBaseFileName, ImageFileName, CommandLine], function=[count(as=hits), count(field=ComputerName, distinct=true, as=hosts), collect([ComputerName], limit=5), collect([TargetProcessId], limit=5), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hosts, order=asc)

// T2-I. Post-Compromise Machine-Identity & Multi-Store Secret Harvesting Burst (FBI/IC3 I-120526-PSA)
//       (Correlates >= 2 distinct local/cloud credential stores accessed within 60s OR direct cloud IMDS/Azure/GCP/K8s SA token grabs;
//        uses O(n) RE2-safe case checks with zero backtracking wildcards; excludes benign K8s ca.crt/namespace & unchained GCP probes)
#event_simpleName=ProcessRollup2
| not ImageFileName=/[\/\\](kubelet|kube-proxy|containerd|prometheus|systemd|mssense\.exe)$/i
| not CommandLine=/(?i)kubernetes\.io\/serviceaccount\/(ca\.crt|namespace)/
| not (CommandLine=/(?i)metadata\.google\.internal/ AND NOT CommandLine=/(?i)(service-accounts|\/token\b|ssh-keys|kube-env|recursive=true|iam\/security-credentials)/)
| CommandLine=/(?i)([\/\\]\.aws[\/\\]credentials|[\/\\]\.azure[\/\\]accessTokens\.json|msal_token_cache\.json|[\/\\]\.kube[\/\\]config|kubernetes\.io\/serviceaccount\/token|\/proc\/(\d+|\*|self)\/environ|\/etc\/shadow|claude_desktop_config\.json|[\/\\]\.cursor[\/\\]mcp\.json|[\/\\]\.claude[\/\\]settings(?:\.local)?\.json|[\/\\]\.codex[\/\\]config\.toml|\.(git-credentials|npmrc|pypirc|netrc|pgpass|my\.cnf)|[\/\\]\.ssh[\/\\]id_(rsa|ed25519)|169\.254\.169\.254\/(latest\/meta-data\/iam\/security-credentials|metadata\/identity\/oauth2\/token)|169\.254\.170\.2|(?:^|[^\d])28520391(?:66|70)(?:[^\d]|$)|0xa9fe(?:a9fe|aa02)|::ffff:a9fe:a9fe|fd00:ec2::254|metadata\.google\.internal|comsvcs\.dll|hklm\\(?:sam|system|security)|vaultcmd)/
| case {
    CommandLine=/(?i)(169\.254\.169\.254\/(latest\/meta-data\/iam\/security-credentials|metadata\/identity\/oauth2\/token)|169\.254\.170\.2|(?:^|[^\d])28520391(?:66|70)(?:[^\d]|$)|0xa9fe(?:a9fe|aa02)|::ffff:a9fe:a9fe|fd00:ec2::254|metadata\.google\.internal)/ | store:="cloud_imds_token" | direct:=1;
    (CommandLine=/(?i)comsvcs\.dll/ AND CommandLine=/(?i)minidump/) OR CommandLine=/(?i)\breg(\.exe)?\s+save\s+hklm\\(sam|system|security)\b/ OR (CommandLine=/(?i)\bvaultcmd\b/ AND CommandLine=/(?i)\/listcreds\b/) | store:="win_cred_dump" | direct:=1;
    CommandLine=/(?i)kubernetes\.io\/serviceaccount\/token/ | store:="k8s_sa_token" | direct:=1;
    CommandLine=/(?i)[\/\\]\.aws[\/\\]credentials/ | store:="aws_creds" | direct:=0;
    CommandLine=/(?i)([\/\\]\.azure[\/\\]accessTokens\.json|msal_token_cache\.json)/ | store:="azure_cli_creds" | direct:=0;
    CommandLine=/(?i)[\/\\]\.kube[\/\\]config/ | store:="kube_config" | direct:=0;
    CommandLine=/(?i)\/proc\/(\d+|\*|self)\/environ/ | store:="proc_environ" | direct:=0;
    CommandLine=/(?i)\/etc\/shadow/ | store:="etc_shadow" | direct:=0;
    CommandLine=/(?i)(claude_desktop_config\.json|[\/\\]\.cursor[\/\\]mcp\.json|[\/\\]\.claude[\/\\]settings(?:\.local)?\.json|[\/\\]\.codex[\/\\]config\.toml)/ | store:="ai_mcp_creds" | direct:=0;
    CommandLine=/(?i)\.(git-credentials|npmrc|pypirc|netrc|pgpass|my\.cnf)/ | store:="dev_db_creds" | direct:=0;
    CommandLine=/(?i)[\/\\]\.ssh[\/\\]id_(rsa|ed25519)/ | store:="ssh_keys" | direct:=0;
    * | store:="" | direct:=0
  }
| store!=""
| bucket(span=60s, field=[aid, ComputerName, UserName], function=[count(as=hits), count(field=store, distinct=true, as=distinct_stores), sum(direct, as=direct_hits), collect([store], limit=8), collect([CommandLine], limit=10), collect([TargetProcessId], limit=10)])
| distinct_stores >= 2 OR direct_hits >= 1
| sort(distinct_stores, order=desc)

// T2-J. Machine-Speed Internal Lateral Movement Fan-Out (SMB/WinRM/WMI/RDP/SSH >= 4 RFC1918 Peers in 2m)
//       (Catches post-compromise credential replay across internal hosts; excludes AD/DFSR/SCCM/Tanium/scanner daemons)
#event_simpleName=NetworkConnectIP4
| in(RemotePort, values=[445, 5985, 5986, 135, 3389, 22])
| cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
| not ContextBaseFileName=/^(system|lsass\.exe|dfsrs\.exe|ccmexec\.exe|nessusd|taniumclient\.exe)$/i
| default(field=[ContextBaseFileName, ContextProcessId], value="-")
| bucket(span=2m, field=[aid, ComputerName, ContextBaseFileName], function=[count(as=conns), count(field=RemoteAddressIP4, distinct=true, as=distinct_targets), collect([RemotePort], limit=6), collect([RemoteAddressIP4], limit=10), collect([ContextProcessId], limit=10)])
| distinct_targets >= 4
| sort(distinct_targets, order=desc)

// T2-K. Post-Compromise Living-off-the-Land Lateral Execution, Host Persistence & Container Escape (LFO Fleet Hunt)
//       (RE2-safe with bounded quantifiers; covers Impacket remote exec, automated SSH pivots, WMIC/WinRS/PsExec, SSH key backdoors,
//        UID-0 root, volatile cron/schtasks/Run/sc persistence, and nsenter/docker.sock container breakout)
#event_simpleName=ProcessRollup2
| not ImageFileName=/[\/\\](git|rg|grep|egrep|fgrep|pytest|vim|nvim)(\.exe)?$/i
| CommandLine=/(?i)\b(wmiexec|smbexec|atexec|psexec|dcomexec)\.py\b/
  OR CommandLine=/(?i)\bsshpass\s+-p\b/
  OR (CommandLine=/(?i)StrictHostKeyChecking=no/ AND CommandLine=/(?i)UserKnownHostsFile=\/dev\/null/)
  OR (CommandLine=/(?i)\bwmic(\.exe)?\s+\/node:/ AND CommandLine=/(?i)process\s+call\s+create/)
  OR CommandLine=/(?i)\bwinrs(\.exe)?\s+-r:/
  OR (CommandLine=/(?i)\bpsexec/ AND CommandLine=/(?i)-accepteula/)
  OR (CommandLine=/(?i)authorized_keys/ AND (CommandLine=/>>/ OR CommandLine=/(?i)\b(ssh-(rsa|ed25519)|ecdsa-sha2)/))
  OR (CommandLine=/(?i)\buseradd\b/ AND CommandLine=/(?i)(?:^|\s)-o(?:\s|$)/ AND CommandLine=/(?i)(?:^|\s)-u\s*0(?:\s|$)/)
  OR (CommandLine=/(?i)\bnsenter\b/ AND CommandLine=/(?i)(--target|-t)\s*=*\s*1(?:\s|$)/)
  OR (CommandLine=/(?i)docker\.sock/ AND CommandLine=/(?i)--privileged/)
  OR CommandLine=/(?i)\bchroot\s+\/host\b/
  OR (CommandLine=/(?i)(\bcrontab\b|\/etc\/cron)/ AND CommandLine=/(?i)(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|curl\s[^\r\n|]{0,80}\|\s*(ba)?sh|base64\s+-d)/)
  OR (CommandLine=/(?i)\bschtasks(\.exe)?\s+\/create\b/ AND CommandLine=/(?i)(\\Temp\\|\\Users\\Public\\|\\ProgramData\\|-enc(odedcommand)?\s|rundll32|mshta)/)
  OR (CommandLine=/(?i)\breg(\.exe)?\s+add\b/ AND CommandLine=/(?i)CurrentVersion\\Run/ AND CommandLine=/(?i)(\\Temp\\|\\Users\\Public\\|\\ProgramData\\|powershell|rundll32|mshta)/)
  OR (CommandLine=/(?i)\bsc(\.exe)?\s+(\\\\[^\s]+\s+)?create\b/ AND CommandLine=/(?i)binPath/ AND CommandLine=/(?i)(\\Temp\\|\\Users\\Public\\|cmd(\.exe)?\s+\/c|powershell)/)
| groupBy([ParentBaseFileName, ImageFileName, CommandLine], function=[count(as=hits), count(field=ComputerName, distinct=true, as=hosts), collect([ComputerName], limit=5), collect([TargetProcessId], limit=5), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=asc)

// T2-L. 3+ MITRE ATT&CK Behavioral Tactics Compressed Into 15 Minutes on One Host/Account (Zero-IOC Velocity Meta-Hunt)
//       (Catches autonomous offensive agents chaining >= 3 distinct tactics [Discovery, Credential Access, Persistence,
//        PrivEsc/Escape, Defense Evasion, Lateral/C2] within 15m using O(n) RE2-safe case checks; excludes read-only dev tools)
#event_simpleName=ProcessRollup2
| not ImageFileName=/[\/\\](git|rg|grep|egrep|fgrep|pytest|vim|nvim|kubelet|kube-proxy|containerd|prometheus|systemd)(\.exe)?$/i
| not CommandLine=/(?i)kubernetes\.io\/serviceaccount\/(ca\.crt|namespace)/
| case {
    CommandLine=/(?i)([\/\\]\.aws[\/\\]credentials|[\/\\]\.azure[\/\\]accessTokens\.json|msal_token_cache\.json|[\/\\]\.kube[\/\\]config|kubernetes\.io\/serviceaccount\/token|\/etc\/shadow|\/proc\/(\d+|\*|self)\/environ|169\.254\.169\.254\/(latest\/meta-data\/iam\/security-credentials|metadata\/identity\/oauth2\/token)|hklm\\(?:sam|system|security)|secretsdump|lsadump::|sekurlsa::)/ OR (CommandLine=/(?i)comsvcs\.dll/ AND CommandLine=/(?i)minidump/) OR (CommandLine=/(?i)\bvaultcmd\b/ AND CommandLine=/(?i)\/listcreds\b/) | tactic:="TA0006_CredentialAccess";
    CommandLine=/(?i)(\bnsenter\b|\bchroot\s+\/host\b|\bchmod\s+(?:[^\r\n;&|]{0,40})?(?:u?\+s|[46][0-7]{3})\b)/ OR (CommandLine=/(?i)docker\.sock/ AND CommandLine=/(?i)--privileged/) OR ImageFileName=/(?i)(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)[^\s]*(rootsh|suidsh|pwnsh)/ | tactic:="TA0004_PrivEsc_Escape";
    (CommandLine=/(?i)authorized_keys/ AND (CommandLine=/>>/ OR CommandLine=/(?i)\b(ssh-(rsa|ed25519)|ecdsa-sha2)/)) OR CommandLine=/(?i)(\bschtasks(\.exe)?\s+\/create\b|CurrentVersion\\Run|\bcrontab\b|\/etc\/cron)/ OR (CommandLine=/(?i)\buseradd\b/ AND CommandLine=/(?i)(?:^|\s)-o(?:\s|$)/) | tactic:="TA0003_Persistence";
    CommandLine=/(?i)(\b(wmiexec|smbexec|atexec|psexec|dcomexec)\.py\b|\bsshpass\s+-p\b|\bwmic(\.exe)?\s+\/node:|\bwinrs(\.exe)?\s+-r:|evil-winrm|netexec|ligolo-agent|proxychains|\bfrpc\.(toml|ini|ya?ml|json)\b)/ OR (CommandLine=/(?i)StrictHostKeyChecking=no/ AND CommandLine=/(?i)UserKnownHostsFile=\/dev\/null/) OR (CommandLine=/(?i)\bchisel\b/ AND CommandLine=/(?i)\bclient\b/) | tactic:="TA0008_Lateral_C2";
    (ImageFileName=/^\/memfd:/i AND NOT ImageFileName=/^\/memfd:runc_cloned(?:$|[:\s(])/i) OR CommandLine=/^\s*\[kworker\/[a-z0-9:._-]+\](?:\s|$)/i OR CommandLine=/(?i)(\bbase64\s+-d\b|-enc(odedcommand)?\s)/ OR (CommandLine=/(?i)(sc(\.exe)?\s+query|get-service|systemctl\s+status)/ AND CommandLine=/(?i)(csfalcon|falcon-sensor|sentinelagent|windefend)/) | tactic:="TA0005_DefenseEvasion";
    CommandLine=/(?i)\b(whoami|nltest|ipconfig|ifconfig|ip\s+(a|addr|route)|aws\s+sts|az\s+account|gcloud\s+auth|kubectl\s+get)\b/ | tactic:="TA0007_Discovery";
    * | tactic:=""
  }
| tactic!=""
| bucket(span=15m, field=[aid, ComputerName, UserName], function=[count(as=hits), count(field=tactic, distinct=true, as=distinct_tactics), collect([tactic], limit=8), collect([CommandLine], limit=10), collect([TargetProcessId], limit=10)])
| distinct_tactics >= 3
| sort(distinct_tactics, order=desc)


// ----------------------------------------------------------------------------
// T2-M. NemesIIS (CVE-2026-142748) IIS ASP.NET Post-Compile Execution &
//       MachineKey Persistence Harvest (Microsoft Threat Intel, 2026-12-11)
//       Catches ARTEX executing commands ~1s after w3wp.exe invokes vbc/csc
//       and hunting web.config for ASP.NET machineKey / decryptionKey secrets.
// ----------------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| (
    (ParentBaseFileName=/^(w3wp|vbc|csc)\.exe$/i AND ImageFileName=/[\/\\](cmd|powershell|pwsh|whoami|findstr|nltest|curl|certutil)\.exe$/i)
    OR (CommandLine=/web\.config/i AND CommandLine=/(machineKey|decryptionKey|validationKey|connectionStrings)/i)
  )
| groupBy([aid, ComputerName, UserName, ParentBaseFileName, ImageFileName], function=[count(as=hits), collect([CommandLine], limit=8), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(hits, order=desc)

// ----------------------------------------------------------------------------
// T2-N. Agentic Intent-ID & Structured Echo-Banner Session Correlation
//       (Elastic Security Labs, 2026-12-11 — 3-arm FP-tuned regex)
// ----------------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| CommandLine=/(?:^|[ \/\\="':;(])i[0-9]{4,7}[a-z_][a-z0-9_]{0,15}(?:[^a-z0-9_]|$)|(?:artex|pentest|probe|canary)[-_]?i[0-9]{4,7}(?:[^a-z0-9]|$)|(?:temp|tmp|programdata|var|opt|shm|run|html|www|wp-content)[\/\\]i[0-9]{4,7}(?:[\/\\]|$)|(?:echo[^a-z0-9\r\n]{0,3}={3}[^=\r\n]{1,80}={3}[^a-z0-9\r\n;]{0,3};.*){3}/i
| bucket(span=1h, field=[aid, ComputerName, UserName], function=[count(as=hits), collect([ImageFileName], limit=6), collect([CommandLine], limit=8)])
| hits >= 2
| sort(hits, order=desc)
