# Multi-VLAN Isolated KVM Defensive Lab — Launch Guide

> **Safety & Scope Notice:** This guide stands up a **strictly non-routed, host-only KVM/libvirt defensive telemetry and detection-validation range** (`lab/kvm/multi-vlan-range/`). None of the four libvirt bridges carry a `<forward>` directive, and the three range segments (`VLAN 10`, `VLAN 20`, `VLAN 30`) carry **no host IP address**, preventing accidental WAN egress, hypervisor proxy-ARP artifacts, or SIEM tampering. Because VMs still share the physical hypervisor, treat this as a **host-only isolated detection lab**, not a physical air-gap for detonating untrusted wild malware.

---

## 1. Architecture & Why Four Separate Bridges Matter

Ad-hoc single-subnet labs frequently fail in two ways: (1) placing Elasticsearch inside the target subnet lets automated test harnesses scan or disrupt telemetry collection, and (2) hypervisor NAT/proxy-ARP causes every IP in an internal subnet to answer ICMP echo requests. Splitting the range into **four isolated L2 libvirt bridges** routed by a single `nftables` VM (`fw01`) eliminates both failure modes:

```mermaid
flowchart LR
    subgraph MGMT["VLAN 99 — Out-of-Band Mgmt & SIEM (10.99.0.0/24)"]
        SIEM["siem01: Elastic 9.x + Kibana (10.99.0.10)"]
        NSM["nsm01: Zeek + Suricata + YAF (10.99.0.20)"]
        LLM["llm01: Local GPU Inference (10.99.0.30)"]
        CTL["ctl01: Scorecard & Snapshots (10.99.0.5)"]
    end

    subgraph SIM["VLAN 10 — Isolated Test / Replay Zone (172.16.10.0/24)"]
        CLIENT["sim01 / Replay Harness (172.16.10.50)"]
    end

    subgraph DMZ["VLAN 20 — DMZ Web / Proxy Tier (10.20.0.0/24)"]
        WAF["waf01: Reverse Proxy / WAF (10.20.0.10)"]
        WEB["web01: DMZ Web Service (10.20.0.20)"]
    end

    subgraph INT["VLAN 30 — Internal App / DB / Phase-2 AD (10.30.0.0/24)"]
        DB["lnx01: Internal Linux / PostgreSQL (10.30.0.20)"]
        K3S["k8s01: Optional k3s Node (10.30.0.30)"]
    end

    FW["fw01: nftables Router (proxy_arp=0)"]

    CLIENT -->|"TCP 80/443 ONLY"| FW
    CLIENT -.->|"Single LLM Port ONLY (4000/8000/11434)"| LLM
    FW -->|"DMZ Ingress"| WAF
    WAF --> WEB
    WEB -->|"TCP 5432/8080 ONLY"| FW
    FW -->|"DMZ->INT Allowlist"| DB
    DB --> K3S
    FW -.->|"Host tc mirred L2 SPAN (RX-Only, No IP)"| NSM
    NSM -->|"ECS / JSON"| SIEM
    WEB -.->|"Agent Ingest Push ONLY (8220/9200)"| SIEM
    DB -.->|"Agent Ingest Push ONLY (8220/9200)"| SIEM
```

### Network & Firewall Invariants (`firewall/fw01-nftables.conf`)

| Bridge / Libvirt Network | Subnet | Host IP? | `<forward>`? | Enforced Policy on `fw01` |
| :--- | :--- | :---: | :---: | :--- |
| `virbr-sim10` (`artex-vlan10-sim`) | `172.16.10.0/24` | No | **No** | Allowed ONLY to `waf01` (`10.20.0.10:80,443`) and local LLM gateway (`10.99.0.30:4000,8000,11434`); **silent DROP** to `VLAN 30` (`F1`) and `siem01` (`F4`) |
| `virbr-dmz20` (`artex-vlan20-dmz`) | `10.20.0.0/24` | No | **No** | Allowed ONLY `web01` (`10.20.0.20`) -> `lnx01` (`10.30.0.20:5432,8080`) + Elastic ingest push (`10.99.0.10:8220,9200`) |
| `virbr-int30` (`artex-vlan30-int`) | `10.30.0.0/24` | No | **No** | Allowed ONLY Elastic ingest push (`10.99.0.10:8220,9200`); zero WAN egress (`F5`) |
| `virbr-mgmt99` (`artex-vlan99-mgmt`) | `10.99.0.0/24` | `10.99.0.1` | **No** | Out-of-band administration, SIEM (`siem01`), passive NSM (`nsm01`), and snapshot/scorecard controller (`ctl01`) |

---

## 2. Host Prerequisites (Linux KVM / libvirt)

1. Install KVM, libvirt, `nftables`, and `iproute2` (`tc`):
   ```bash
   # Debian / Ubuntu
   sudo apt-get update && sudo apt-get install -y qemu-kvm libvirt-daemon-system libvirt-clients virtinst iproute2 nftables

   # Arch / Omarchy
   sudo pacman -S --needed qemu-full libvirt virt-install iproute2 nftables
   sudo systemctl enable --now libvirtd
   ```
2. Add your operator user to the `libvirt` and `kvm` groups (re-login to apply):
   ```bash
   sudo usermod -aG libvirt,kvm "$USER"
   ```
3. Verify prerequisites and zero-`<forward>` isolation invariants before creating any bridge:
   ```bash
   ./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh check
   ```
   All four `net-vlan*.xml` files must report `[ok] ... has NO <forward> directive`.

---

## 3. Step-by-Step Launch Walkthrough

### Step 1 — Bring Up the 4 Isolated Libvirt Bridges
```bash
./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh net-up
virsh -c qemu:///system net-list --all
```
Verify on the host that `virbr-sim10`, `virbr-dmz20`, and `virbr-int30` have **no host IPv4 address** assigned (`ip -br addr show | grep virbr-`).

### Step 2 — Launch and Harden the Router VM (`fw01`)
Provision a lightweight Linux VM (`2 vCPU / 2 GB RAM`, e.g., Debian 12 or Alpine) attached to **all four** networks in exact NIC order:
- `eth0` -> `artex-vlan99-mgmt` (`10.99.0.2/24`)
- `eth1` -> `artex-vlan10-sim` (`172.16.10.1/24`)
- `eth2` -> `artex-vlan20-dmz` (`10.20.0.1/24`)
- `eth3` -> `artex-vlan30-int` (`10.30.0.1/24`)

Inside `fw01`, disable `proxy_arp` and redirects, enable IPv4 forwarding, and load [fw01-nftables.conf](../lab/kvm/multi-vlan-range/firewall/fw01-nftables.conf):
```bash
cat <<'EOF' | sudo tee /etc/sysctl.d/99-lab-router.conf
net.ipv4.ip_forward = 1
net.ipv4.conf.all.proxy_arp = 0
net.ipv4.conf.default.proxy_arp = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
EOF
sudo sysctl --system

sudo cp fw01-nftables.conf /etc/nftables.conf
sudo nft -c -f /etc/nftables.conf   # syntax check first
sudo systemctl enable --now nftables
```

**Mandatory Isolation Verification (run from a test VM on `VLAN 10`, `172.16.10.50`):**
```bash
ping -c 2 -W 1 10.30.0.20           # MUST fail (100% packet loss — F1 anti-proxy-ARP check)
nc -zv -w 2 10.99.0.10 9200         # MUST fail (timeout — F4 SIEM protection check)
nc -zv -w 2 10.20.0.10 80           # MUST succeed once waf01 is up (F2 DMZ ingress)
```

### Step 3 — Deploy Out-of-Band SIEM (`siem01`) & Passive NSM Sensor (`nsm01`)
1. **`siem01` (`10.99.0.10`, `VLAN 99` only, `6 vCPU / 16 GB RAM`):**
   - Run Elasticsearch `9.x` + Kibana `9.x` bound to `10.99.0.10`.
   - Pre-load the offline `36,912`-CIDR MISP scanner `ENRICH` bundle built by `scripts/compile_elastic_scanner_enrich.py` (see [Production Adaptation Pack](production_adaptation_pack.md)) so `ENRICH artex-scanner-cidr-policy` is ready on Day 1.
2. **`nsm01` (`10.99.0.20`, `4 vCPU / 8 GB RAM`):**
   - Attach **two** NICs: `eth0` on `artex-vlan99-mgmt` (`10.99.0.20/24`) for shipping telemetry to `siem01`, and `eth1` as an **unaddressed, IP-less capture NIC** attached to a dedicated dummy isolated bridge (avoiding duplicate flooded broadcast/multicast frames when mirroring with `tc mirred`, with `ip addr flush dev eth1 && ip link set eth1 promisc on arp off`).
   - Run **Suricata 7** with `rules/network/artex_edge_and_harness.rules`, **Zeek LTS** with `rules/network/artex_agentic_cadence.zeek` (`Site::local_nets+={10.20.0.0/24,10.30.0.0/24}`), and **CERT NetSA YAF + `super_mediator`** shipping ECS JSON to `10.99.0.10:9200`.
3. **Attach the Host-Side L2 SPAN Mirror (`tc mirred`):**
   ```bash
   # Find nsm01's capture interface name (e.g., vnet7) on the KVM host:
   virsh -c qemu:///system domiflist nsm01

   # Mirror all DMZ, Internal, and Sim frames onto nsm01's IP-less capture tap:
   sudo ./lab/kvm/multi-vlan-range/scripts/setup-span-mirror.sh attach <nsm01_vnet> virbr-dmz20 virbr-int30 virbr-sim10

   # Verify mirror filters are active:
   ./lab/kvm/multi-vlan-range/scripts/setup-span-mirror.sh status
   ```

### Step 4 — Deploy Target Tier VMs & Take Atomic Golden Snapshots
Provision your DMZ (`waf01` `10.20.0.10`, `web01` `10.20.0.20`) and Internal (`lnx01` `10.30.0.20`, optional `k8s01` `10.30.0.30`) VMs with Elastic Agent / Filebeat + Linux `auditd` (`99-artex-execve.rules`) shipping exclusively to `10.99.0.10:8220`/`9200`.

Immediately snapshot the clean baseline **before** running any test traffic (do **not** revert `siem01` between runs so your 30-day rolling baselines accumulate genuine multi-day benign history):
```bash
./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh snapshot clean-v1
```

### Step 5 — Run Benign Baseline -> Controlled Test -> Automated Scorecard -> Revert
1. **Generate Realistic Benign Background Noise First** (so every experiment measures **both** Recall and False-Positive Rate):
   ```bash
   python3 ./lab/kvm/benign_replay.py --target 10.20.0.10 --mode enterprise_all
   ```
2. **Run Your Controlled Detection Test** (e.g., synthetic behavioral replay, `lab/kvm/run_falsification.py`, or an authorized local-LLM test harness on `VLAN 10` pointed at `10.20.0.10`).
3. **Run the Automated Elastic ES\|QL Scorecard** (auto-discovers existing streams/indices and runs `Durable Q1/Q2/Q4/Q6`, `PassiveFlow P1–P6`, and `Rolling30d B3/B4` directly from `rules/queries/`):
   ```bash
   python3 ./lab/kvm/multi-vlan-range/scripts/scorecard.py \
     --es-url http://10.99.0.10:9200 \
     --index-suffix lab \
     --lookback "24 hours" \
     --out-md quarantine/lab_scorecard.md \
     --out-json quarantine/lab_scorecard.json
   ```
4. **Optionally Build an Offline `JA4`/`JA4H` Catalog** from `nsm01`'s rotating PCAPs:
   ```bash
   python3 ./scripts/build_ja4_catalog.py --pcap-dir quarantine/nsm01_pcaps --out-md quarantine/ja4_catalog.md
   ```
5. **Revert Range VMs Back to `clean-v1`:**
   ```bash
   ./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh revert clean-v1
   ```

---

## 4. Phase 2 Expansion & Proxmox VE Portability Notes

- **Phase 2 Windows AD / ADCS Expansion:** Attach `dc01` (`10.30.0.10`) and `ca01` (`10.30.0.11`) onto `artex-vlan30-int` with Sysmon + Windows Security `4688`/`4768`/`4886`/`4887` shipping to `siem01` (`10.99.0.10`) to validate Durable ES\|QL **Q6 (`ADCS_ESC1_SAN_MISMATCH` + `KERBEROS_USER_PKINIT`)** end-to-end.
- **Proxmox VE Users:** Because Proxmox runs KVM underneath, reuse the exact same `fw01-nftables.conf`, `scorecard.py`, and 4-bridge design (`vmbr10`, `vmbr20`, `vmbr30`, `vmbr99` with no Proxmox host IP on `vmbr10`–`vmbr30`), replacing `setup-span-mirror.sh` with Open vSwitch port mirroring (`ovs-vsctl -- --id=@m create Mirror ...`) if using OVS bridges.
- **Teardown:** Run `sudo ./lab/kvm/multi-vlan-range/scripts/setup-span-mirror.sh detach` followed by `./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh net-down`.
