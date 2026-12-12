"""Regression tests for v0.3.1 (Dec 11-12, 2026): NemesIIS (CVE-2026-142748),
Elastic Dec 11 Intent-ID & echo-banner sessions, ThreatDefence PR #125 runtime
canaries, CLPZ markers, and Dec 2026 C2 relay domains.
"""

from __future__ import annotations

import json
from pathlib import Path

from artex_defense.detectors import scan_telemetry_file


def _scan(tmp_path: Path, name: str, events: list[dict]) -> list:
    p = tmp_path / f"{name}.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return scan_telemetry_file(p)


def test_nemesiis_http_probe_triggers_alert(tmp_path: Path) -> None:
    events = [
        {
            "timestamp": "2026-12-11T16:42:02Z",
            "source_host": "198.51.100.77",
            "dest_host": "iis-web01.corp.local",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": "/owa/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New%E2%80%A8HttpContext.Current.Response",
            "status_code": 404,
            "user_agent": "nemesiis-go",
        }
    ]
    findings = _scan(tmp_path, "nemesiis_http", events)
    reasons = {r for f in findings for r in f.reasons}
    assert "nemesiis_aspnet_rce_or_machinekey_harvest" in reasons


def test_nemesiis_post_compile_and_machinekey_harvest_triggers_and_benign_compile_is_clean(tmp_path: Path) -> None:
    attack_events = [
        {
            "timestamp": "2026-12-11T16:45:00Z",
            "source_host": "iis-web01.corp.local",
            "actor": "IIS APPPOOL\\DefaultAppPool",
            "event_type": "process",
            "surface": "endpoint",
            "parent_process": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
            "process": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe",
            "command_line": "vbc.exe /t:library App_Web_xyz.vb",
        },
        {
            "timestamp": "2026-12-11T16:45:01Z",
            "source_host": "iis-web01.corp.local",
            "actor": "IIS APPPOOL\\DefaultAppPool",
            "event_type": "process",
            "surface": "endpoint",
            "parent_process": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
            "process": "C:\\Windows\\System32\\cmd.exe",
            "command_line": "cmd.exe /c findstr /s /i machineKey C:\\inetpub\\wwwroot\\web.config",
        },
    ]
    findings = _scan(tmp_path, "nemesiis_ep", attack_events)
    reasons = {r for f in findings for r in f.reasons}
    assert "nemesiis_aspnet_rce_or_machinekey_harvest" in reasons

    # Benign normal IIS warm-up compile followed within 1s by unrelated svchost->powershell scheduled task
    # must NOT fire NemesIIS post-compile execution (Seat 5 parent-lineage guard).
    benign_events = [
        {
            "timestamp": "2026-12-11T16:50:00Z",
            "source_host": "iis-web02.corp.local",
            "actor": "IIS APPPOOL\\Portal",
            "event_type": "process",
            "surface": "endpoint",
            "parent_process": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
            "process": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe",
            "command_line": "csc.exe /noconfig /fullpaths @temp.cmdline",
        },
        {
            "timestamp": "2026-12-11T16:50:01Z",
            "source_host": "iis-web02.corp.local",
            "actor": "NT AUTHORITY\\SYSTEM",
            "event_type": "process",
            "surface": "endpoint",
            "parent_process": "C:\\Windows\\System32\\svchost.exe",
            "process": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": "powershell.exe -NoProfile -Command Get-Date",
        },
    ]
    benign_reasons = {r for f in _scan(tmp_path, "nemesiis_benign", benign_events) for r in f.reasons}
    assert "nemesiis_aspnet_rce_or_machinekey_harvest" not in benign_reasons


def test_elastic_intent_id_and_echo_banner_positive_and_fp_guards(tmp_path: Path) -> None:
    attack_events = [
        {
            "timestamp": "2026-12-11T10:00:00Z",
            "source_host": "win-app01.corp.local",
            "actor": "svc_web",
            "event_type": "process",
            "surface": "endpoint",
            "process": "C:\\Windows\\System32\\reg.exe",
            "command_line": "reg save HKLM\\SAM C:\\Windows\\Temp\\i44184\\SAM.hiv /y",
        },
        {
            "timestamp": "2026-12-11T10:01:00Z",
            "source_host": "win-app01.corp.local",
            "actor": "svc_web",
            "event_type": "process",
            "surface": "endpoint",
            "process": "C:\\Windows\\System32\\cmd.exe",
            "command_line": (
                "cmd /c echo ===SYS===; whoami; echo ===NET===; ipconfig; "
                "echo ===SECRETS===; type C:\\ProgramData\\i39350_secrets.txt"
            ),
        },
    ]
    findings = _scan(tmp_path, "elastic_intent_pos", attack_events)
    reasons = {r for f in findings for r in f.reasons}
    assert "elastic_intent_id_or_echo_banner_session" in reasons

    # FP guards from Elastic Dec 11: corporate employee profile `Users\i802668` and mkdtemp `-i9939n`
    benign_fp_events = [
        {
            "timestamp": "2026-12-11T11:00:00Z",
            "source_host": "wkstn-corp01.corp.local",
            "actor": "i802668",
            "event_type": "process",
            "surface": "endpoint",
            "process": "C:\\Users\\i802668\\AppData\\Local\\Programs\\app\\updater.exe",
            "command_line": "C:\\Users\\i802668\\AppData\\Local\\Programs\\app\\updater.exe --check",
        },
        {
            "timestamp": "2026-12-11T11:00:10Z",
            "source_host": "linux-build01.corp.local",
            "actor": "root",
            "event_type": "process",
            "surface": "endpoint",
            "process": "/usr/bin/dpkg",
            "command_line": "/usr/bin/dpkg --install /tmp/apt-dpkg-install-i9939n/pkg.deb",
        },
    ]
    fp_reasons = {r for f in _scan(tmp_path, "elastic_intent_fp", benign_fp_events) for r in f.reasons}
    assert "elastic_intent_id_or_echo_banner_session" not in fp_reasons


def test_threatdefence_pr125_canaries_clpz_and_dec2026_c2_domains(tmp_path: Path) -> None:
    events = [
        {
            "timestamp": "2026-12-11T05:35:00Z",
            "source_host": "203.0.113.45",
            "dest_host": "api.corp.local",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": "/zzz-nonexistent-probe-12345.txt",
            "status_code": 404,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/127.0.0.0 artex-canary-9a8b7c6d",
        },
        {
            "timestamp": "2026-12-11T05:36:00Z",
            "source_host": "203.0.113.46",
            "dest_host": "api.corp.local",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": "/clpz-probe?clpzhost=1",
            "status_code": 404,
            "user_agent": "CLPZ-PROF/1.0",
        },
        {
            "timestamp": "2026-12-11T05:37:00Z",
            "source_host": "app-srv01.corp.local",
            "dest_host": "c2.ddduuuppp.com",
            "event_type": "dns",
            "surface": "network",
        },
    ]
    findings = _scan(tmp_path, "td_pr125_clpz", events)
    reasons = {r for f in findings for r in f.reasons}
    assert "unit42_agentic_canary_probe" in reasons or "known_artex_artifact" in reasons
    assert any(f.source_host == "203.0.113.45" for f in findings)
    assert any(f.source_host == "203.0.113.46" for f in findings)
    assert any(f.source_host == "app-srv01.corp.local" for f in findings)
