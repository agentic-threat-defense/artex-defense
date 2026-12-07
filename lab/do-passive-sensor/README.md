# Tier 2: Disposable DigitalOcean Passive Honey-Sensor (`lab/do-passive-sensor/`)

Turnkey, strictly passive internet-facing observation sensor designed to collect real-world TLS JA4, HTTP/2 probes, OpenAPI spec harvesting, and honey-route touches from autonomous scanners and AOFs — **without exposing any corporate network, dynamic backend code, or active counter-exploitation traps**.

> **Safety & Legal Boundary (Strictly Passive):**
> - **100% static Nginx** (zero Python/Node/PHP backend -> minimal RCE surface on the droplet).
> - **Zero hack-back & zero active prompt-injection payloads.** All honey-routes return fail-closed HTTP `403` / `404` with inert JSON stubs and zero real credentials.
> - **Zero links to corporate or home networks.** Never install corporate VPNs, Tailscale keys back to production, or outbound SSH keys on the droplet. Always use **one-way pull** from your analysis workstation to the droplet.
> - **Disposable lifecycle:** Treat the droplet as untrusted infrastructure; burn and rebuild cleanly whenever finished.

## Files

| File | Purpose |
| :--- | :--- |
| `cloud-init.yaml` | Ubuntu 24.04 LTS bootstrap: hardened SSH (`sensorpull` key-only, no root/password), static Nginx decoy + JSON/combined logs, 3-tier disjoint passive attribution funnel (`4` fail-closed `403` honey-routes), `ufw`, AppArmor local rule + 24-hour rotating `tcpdump` PCAP ring (`sensor-pcap.service`). |
| `do-firewall.json` | DigitalOcean Cloud Firewall spec: inbound TCP `80`/`443` public + TCP `22` locked strictly to `REPLACE_WITH_YOUR_IP/32`; minimal bootstrap outbound rules (`80`/`443`/`53`/`123`). |
| `pull-sensor-logs.sh` | One-way read-only `rsync` pull into gitignored `quarantine/do_sensor/<UTC>/`, offline TLS JA4 PCAP extraction, Stage-1 `artex-hunt scan --sanitize --canary-path ...`, and automated 3-tier passive funnel attribution summary (`funnel_summary.json`). |

## 3-Tier Passive Attribution Funnel (Separating Sweeps From Targeted Recon)

Each fail-closed `403` honey-route is placed in **exactly one** static discovery surface so any hit immediately classifies actor sophistication (customize these paths in production):

| Funnel Tier | Where Advertised (Disjoint) | Fail-Closed `403` Honey-Route | What a Hit Tells You |
| :--- | :--- | :--- | :--- |
| **Tier 1 — Blind Commodity Sweeper** | Nowhere (global wordlist guess) | `/.env` | Masscan/ZMap/Go wordlist bot that never parses server responses |
| **Tier 2A — `robots.txt` Recon Crawler** | `/robots.txt` ONLY (`Disallow: ...`) | `/admin/backup/config.json` | Crawler that parses `robots.txt` and intentionally probes disallowed paths |
| **Tier 2B — OpenAPI Spec Harvester** | `/openapi.json` ONLY | `/api/v1/debug/tokens` | Spec-driven API scanner or AOF harvesting OpenAPI endpoints (watch for paired `/api/v1/update-documents` calibration) |
| **Tier 3 — HTML Content / Comment Reader** | `index.html` HTML comment ONLY | `/api/v1/internal/credential-export` | Autonomous LLM agent or interactive human reading raw HTML comments (absent from `robots.txt` and `openapi.json`) |

## Quick Deploy (~5 Minutes, ~$6/mo Basic Droplet)

### 1. Prepare a Dedicated Throwaway SSH Key & Local Copy
Never reuse a corporate or personal primary SSH key on a public honey-sensor:
```bash
ssh-keygen -t ed25519 -f ~/.ssh/do_passive_sensor_ed25519 -C "artex-passive-sensor"
cp lab/do-passive-sensor/cloud-init.yaml /tmp/do-sensor-cloud-init.yaml
cp lab/do-passive-sensor/do-firewall.json /tmp/do-sensor-firewall.json
```
- Replace `REPLACE_WITH_YOUR_SSH_PUBLIC_KEY` in `/tmp/do-sensor-cloud-init.yaml` with the contents of `~/.ssh/do_passive_sensor_ed25519.pub`.
- Replace `REPLACE_WITH_YOUR_IP/32` in `/tmp/do-sensor-firewall.json` with your analysis workstation's current public IPv4 `/32`.

### 2. Provision the Disposable Droplet (DigitalOcean UI or `doctl`)
- **Image:** Ubuntu 24.04 (LTS) x64
- **Plan:** Basic Regular — **$6/mo** (1 vCPU, 1 GB RAM, 25 GB SSD)
- **User Data:** Paste `/tmp/do-sensor-cloud-init.yaml`
- **Cloud Firewall:** Apply `/tmp/do-sensor-firewall.json` (attach **before** or immediately upon creation so TCP `22` is never open to `0.0.0.0/0`).

Or via `doctl`:
```bash
doctl compute droplet create artex-passive-sensor \
  --region nyc3 \
  --size s-1vcpu-1gb \
  --image ubuntu-24-04-x64 \
  --user-data-file /tmp/do-sensor-cloud-init.yaml \
  --wait
```

### 3. Lock Outbound to DROP ALL After Bootstrap (Recommended)
Wait ~2 minutes for `cloud-init` to finish installing `nginx` and `tcpdump` (verify `cloud-init status` shows `done` over SSH), then **remove all outbound rules** from your DigitalOcean Cloud Firewall (`artex-passive-sensor-fw`). Because the sensor serves 100% static Nginx responses and writes PCAPs locally, it needs **zero outbound internet access** after bootstrap — guaranteeing it can never be pivoted into an outbound relay.

### 4. One-Way Pull & Offline Local Analysis (With RTX 5090 Gemma 4)
From your Linux analysis workstation (inside your cloned `artex-defense` directory):
```bash
./lab/do-passive-sensor/pull-sensor-logs.sh sensorpull@<DROPLET_IP> ~/.ssh/do_passive_sensor_ed25519
```
This pulls logs & PCAPs into gitignored `quarantine/do_sensor/<UTC>/`, extracts wire JA4 fingerprints offline (`ja4_summary.json`), and runs sanitized Stage-1 `artex-hunt scan` with all 4 passive honey-route canaries enabled.

To build an anonymized, FoxIO-style local `JA4` + `JA4H` fingerprint database (auto-separating TLS cipher/version sweepers from Go/Python/`curl`/browser stacks and flagging wild Browser-UA stack impersonators):
```bash
python3 scripts/build_ja4_catalog.py quarantine/do_sensor/<UTC>
```

For Stage-2 GPU triage over your SSH-tunneled RTX 5090 (`gemma4:31b`):
```bash
ARTEX_OLLAMA_URL=http://127.0.0.1:11435 .venv/bin/artex-hunt triage \
  quarantine/do_sensor/<UTC>/nginx/access.log \
  --canary-path /api/v1/internal/credential-export \
  --canary-path /admin/backup/config.json \
  --canary-path /api/v1/debug/tokens \
  --canary-path /.env \
  --model gemma4:31b
```

### 5. Clean Teardown
```bash
rm -f /tmp/do-sensor-cloud-init.yaml /tmp/do-sensor-firewall.json
doctl compute droplet delete artex-passive-sensor --force
```
