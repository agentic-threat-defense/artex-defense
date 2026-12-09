# Multi-VLAN Isolated KVM Defensive Detection Lab Kit

Strictly non-routed 4-VLAN KVM/libvirt scaffolding for building an out-of-band SIEM & passive NSM detection-engineering lab (`Elastic 9.x` + `Zeek` + `Suricata` + `YAF`).

For the full step-by-step launch walkthrough, architecture diagram, firewall verification tests, and Proxmox adaptation notes, see **[docs/kvm_multi_vlan_lab_guide.md](../../../docs/kvm_multi_vlan_lab_guide.md)**.

## Quick Start
```bash
# 1. Verify KVM tooling & zero-<forward> network isolation invariants
./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh check

# 2. Bring up the 4 isolated libvirt bridges
./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh net-up

# 3. Mirror DMZ/Internal/Sim bridges onto nsm01's IP-less passive capture tap
sudo ./lab/kvm/multi-vlan-range/scripts/setup-span-mirror.sh attach <nsm01_vnet> virbr-dmz20 virbr-int30 virbr-sim10

# 4. Snapshot range VMs before each replay experiment (keep siem01 history intact!)
./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh snapshot clean-v1

# 5. Run automated Elastic ES|QL detection scorecard against siem01
python3 ./lab/kvm/multi-vlan-range/scripts/scorecard.py \
  --es-url http://10.99.0.10:9200 \
  --index-suffix lab \
  --lookback "24 hours"

# 6. Revert range VMs to clean-v1
./lab/kvm/multi-vlan-range/scripts/lab-range-ctl.sh revert clean-v1
```
