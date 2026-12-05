---
name: netutils-lan-radar
description: Discover LAN and cross-VLAN hosts, correlate ARP/mDNS/SSDP/UPnP XML/NetBIOS NBSTAT/TCP liveness/PTR/SNMP switch ports, persist lan_devices history, separate Physical Hardware from Containers & VMs, inspect network_info & ip_subnet_calc, diff snapshots, and verify Wake-on-LAN with recipe_wake_verify.
---

# `netutils-lan-radar`

Operational playbook for Layer 2/Layer 3 LAN & cross-VLAN inventory, Physical Hardware vs Containers & VMs device classification, change detection, local adapter/subnet inspection, and Wake-on-LAN verification.

## Core Tools

| Tool | Scope | Purpose |
| :--- | :--- | :--- |
| `recipe_lan_radar` | Fused L2/L3/L7 | Full LAN/cross-VLAN sweep fusing ARP, OUI, PTR, mDNS, `UPnP XML`, UDP 137 `NetBIOS NBSTAT`, TCP open/RST `tcp_probe` liveness, SNMP, and SQLite `lan_devices` (`first_seen`/`last_seen`) |
| `arp_neighbor_sweep` | L2 Neighbor Table | Scans active subnet / kernel ARP cache for IP-to-MAC bindings |
| `mdns_ssdp_discover` | L7 Multicast & Name | Discovers mDNS (`_services._dns-sd`), SSDP/`UPnP XML` metadata, and UDP 137 `NetBIOS NBSTAT` device names |
| `tcp_port_scan` | L4 Service Probe | Concurrent TCP connect scan with expanded `homelab` preset (`common`, `homelab`, `web`, `iot`) |
| `dns_reverse_batch` | L7 Resolution | Concurrent reverse PTR lookup for discovered IP lists |
| `snmp_switch_port` | L2 Switch Fabric | Correlates MAC addresses to switch MAC tables, ports, VLANs, and LLDP neighbors |
| `network_info` | Host L2/L3 Posture | Inspects local interfaces, IPv4/IPv6 CIDRs, MACs, gateways, DNS servers, and route context |
| `ip_subnet_calc` | L3 Subnet Math | Computes CIDR network, broadcast, wildcard, usable range, host count, and subnet splits |
| `recipe_diff_snapshot` | Drift Detection | Compares current LAN inventory against a saved baseline snapshot |
| `recipe_wake_verify` | Power + Readiness | Sends WOL magic packet and polls ARP/ICMP/TCP until host is online |
| `manage_saved_destinations` | Persistent Bookmarks | Saves discovered hosts (`mac`, `category`, `pinned`) for 1-click Wake & monitoring |

## Standard LAN Sweep Workflow

1. **Full Fused Sweep**: Run `recipe_lan_radar` (with `style: "default"` or `"quick"` for mobile) to aggregate `arp_neighbor_sweep`, OUI vendor lookup, `dns_reverse_batch`, bounded `mdns_ssdp_discover` (`UPnP XML` + UDP 137 `NetBIOS NBSTAT`), cross-VLAN TCP open/RST (`tcp_probe`) liveness scanning, optional `snmp_switch_port`, and `lan_devices` `first_seen`/`last_seen` persistence.
2. **Physical Port Mapping & Adapter Context**: Use `network_info` and `ip_subnet_calc` to confirm local interface CIDRs, and call `snmp_switch_port` to locate the exact physical switch interface, MAC table entry, and upstream LLDP link for any rogue or misbehaving device.
3. **`/web` Studio Local Network, `Info` Grid & Row Detail Inspector**: In the `/web` Operator Studio Left Tool Rail, **`Info`** visualizes live subnet occupancy via the **256-dot Subnet Occupancy Grid**, **`IP Calculator`** renders visual CIDR splits, and **`Local Network`** displays **Physical Hardware** vs **Containers & VMs** (`Container / VM MAC`) with `first_seen`/`last_seen`, NetBIOS/UPnP names, 1-click **`Ping`**, **`Ports`**, physical-only **`Wake`**, **`Save`**, and **Row Detail Inspector** pivots.

## Physical Hardware vs Containers & VMs Grouping

`mcp-adv-netutils` inspects IEEE 802 MAC bit 1 (the locally administered bit) to separate physical hardware from containers and virtual interfaces:

- **`[PHYSICAL]` (Universally Administered — Physical Hardware)**:
  - Bit 1 of the first octet is `0` (second hex nibble is `0, 1, 4, 5, 8, 9, C, D`).
  - Matched against the embedded IEEE OUI registry (e.g., Synology, Ubiquiti, Apple, Intel, Realtek).
- **`[CONTAINER/VM]` (Locally Administered — Containers & VMs)**:
  - Bit 1 of the first octet is `1` (second hex nibble is `2, 3, 6, 7, A, B, E, F`).
  - Explicitly flags Docker bridge/veth MACs (`02:42:...`) and randomized/hypervisor MACs so container churn never pollutes physical hardware alerts.

## Before / After Snapshot Diffing (`recipe_diff_snapshot`)

Use `recipe_diff_snapshot` before maintenance windows, firmware upgrades, or security audits:

1. Capture or reference a `baseline` snapshot.
2. Re-run `recipe_diff_snapshot` after the change or on a nightly schedule.
3. Inspect the 3 delta markers:
   - `[+] ADDED`: New IP/MAC appeared on the LAN (verify if expected new host vs unauthorized device).
   - `[-] REMOVED`: Previously present host is offline or moved.
   - `[~] CHANGED`: Same IP with a new MAC (DHCP lease handoff / NIC swap / ARP conflict) or same MAC with a new IP/hostname/port.

## Wake-on-LAN + Verification (`recipe_wake_verify`)

Never assume `wol_wake` succeeded just because UDP broadcast bytes left the socket. Use `recipe_wake_verify`:

1. Targets a **Physical Hardware** MAC address (never a Container / VM MAC)—either passed directly, chosen from **Saved Destinations** Wake MAC chips in `/web`, or triggered via the **Local Network** row **`Wake`** action.
2. Sends the 102-byte Magic Packet (`6x 0xFF` + `16x MAC`) on the subnet broadcast IP.
3. Polls L2 ARP, L3 ICMP/TCP fallback, and optional service port until the node reports ready or times out.
