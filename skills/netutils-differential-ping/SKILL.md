---
name: netutils-differential-ping
description: Triage network outages, packet loss, MTU blackhole conditions, regional reachability, throughput, and lag under load (bufferbloat) using recipe_diff_ping, recipe_path_autopsy (Path Quality & MTU), mtu_path_probe, traceroute, mtr_path_quality, geo_ping, iperf3_probe, and opt-in wan_speed_test, including 30-hop IP_RECVERR multi-path (ECMP) discovery, protocol (auto|udp|icmp|tcp), ICMP->TCP 443/80->UDP auto-fallback, parallel per-TTL waves, and ICMP rate-limited transit vs destination loss interpretation.
---

# `netutils-differential-ping`

Operational playbook for isolating *where* a network outage, regional reachability anomaly, throughput bottleneck, lag under load (bufferbloat) spike, or latency regression originates across local hardware, LAN gateway, VPN/WAN uplink, and global vantage points.

## Core Tools

| Tool | Purpose |
| :--- | :--- |
| `recipe_diff_ping` | 4-stage differential reachability ladder + TCP RST/SYN-ACK + ARP check (`reference_host` optional; legacy `canary` alias supported) |
| `recipe_path_autopsy` | **Path Quality & MTU** — combined 30-hop quality, multi-path (ECMP) route trace (`protocol: auto\|udp\|icmp\|tcp`), and MTU path diagnosis |
| `mtu_path_probe` | DF-bit path MTU discovery across `1500`, `1492`, `1420`, and `1280` bytes |
| `traceroute` | 30-hop `IP_RECVERR` + multi-path (ECMP) parallel per-TTL path discovery with `protocol: auto\|udp\|icmp\|tcp` and `ICMP -> TCP 443/80 -> UDP` auto-fallback |
| `mtr_path_quality` | 30-hop multi-sample per-hop loss, multi-path (ECMP) responder aggregation, RTT (`min`/`avg`/`max`), jitter, `silent_transit_hops`, and `dest_loss_pct` analysis |
| `geo_ping` | Distributed regional `ping`, `http`, `dns`, or `traceroute` via Globalping probes (`world`, `North America`, `Europe`, `Asia-Pacific`, `South America`, `Oceania`) |
| `iperf3_probe` | Pure-Go ESnet iPerf3 TCP/UDP throughput, retransmits, jitter, and packet loss client (Deadbolt-protected, `1–15s` cap, `1–8` streams) |
| `wan_speed_test` | Opt-in manual WAN download/upload speed test with simultaneous idle vs. loaded latency and lag under load (bufferbloat) grading (`A+`..`F`, Deadbolt-protected) |

## Outage Triage Ladder (`recipe_diff_ping`)

Run `recipe_diff_ping` first on any "host unreachable" or "internet is slow" report. It evaluates 4 deterministic stages plus L2/L4 corroboration:

```text
[1] Local Adapter -> [2] LAN Gateway -> [3] WireGuard/WAN Peer -> [4] Public DNS + Target
```

Plus side-checks:
- **ARP Neighbor Check**: Verifies L2 MAC resolution for the gateway and local targets (`REACHABLE` / `STALE` / `FAILED`).
- **TCP RST / SYN-ACK Probe**: Tests L4 reachability when ICMP Echo is filtered.

### Fault Isolation Matrix

| Failing Stage | Likely Root Cause | Next Action |
| :--- | :--- | :--- |
| **[1] Local Adapter** | Container/host interface down, missing route, or namespace isolation | Inspect local link/routes (`network_info`); verify `cap_net_raw` or socket permissions |
| **[2] LAN Gateway** | Switch link flap, bad cable, VLAN mismatch, or ARP failure | Check ARP state; run `recipe_lan_radar` / `snmp_switch_port` |
| **[3] WireGuard/WAN Peer** | Tunnel handshake expired, ISP modem drop, or tunnel MTU mismatch | Run `mtu_path_probe` (`1420` vs `1500`) and `mtr_path_quality` |
| **[4] Public DNS OK, Target FAIL** | Remote host down, firewall drop, or target-specific port block | Compare ICMP vs TCP SYN-ACK/RST; run `recipe_path_autopsy` or `geo_ping` |
| **[4] Public DNS FAIL & Target FAIL** | Upstream ISP transit outage or DNS/egress blockage | Run `mtr_path_quality` toward your WAN reference host to locate the hop drop |

## Interpreting `probe_mode` & `protocol`

### Reachability Ladder (`ping` / `recipe_diff_ping`)
- **`probe_mode: "icmp"`**: Native ICMP Echo Request/Reply succeeded. RTT reflects L3 network latency without TCP handshake overhead.
- **`probe_mode: "tcp_fallback"`**: ICMP was blocked, rate-limited, or unavailable (`cap_net_raw` absent or host/WAN firewall drops Echo). The probe fell back to TCP connect timing (`SYN` -> `SYN-ACK` or `RST`):
  - `SYN-ACK` proves host + service port are alive.
  - `RST` proves the host L3/L4 stack is reachable even though the specific port is closed.
  - Timeout across both `icmp` and `tcp_fallback` indicates a silent firewall drop, dead host, or upstream routing black hole.

### Path Probing (`traceroute` / `mtr_path_quality` / `recipe_path_autopsy`)
Path tools support up to **30 hops** via Linux `IP_RECVERR` error queues and multi-path (ECMP) responder aggregation, accept **`protocol: "auto" | "udp" | "icmp" | "tcp"`**, perform smart **`ICMP -> TCP 443/80 -> UDP` auto-fallback** in `auto` mode, and report the active mode in `probe_mode`:
- **`"icmp"`**: Native ICMP Echo probes (preferred when unblocked).
- **`"tcp_443"` / `"tcp_80"`**: TCP SYN path probes against port `443` or `80` when ICMP is filtered by intermediate firewalls or NAT edges.
- **`"udp"`**: Classic high-port UDP probes when both ICMP and TCP path probing are blocked.

## MTU Blackhole Triage (`mtu_path_probe`)

Run `mtu_path_probe` whenever small pings succeed (`64B`) but TLS handshakes, SSH sessions, or large HTTP responses stall:

- **`1500`**: Standard Ethernet / unencapsulated LAN + clean WAN path.
- **`1492`**: PPPoE WAN framing overhead (`8` bytes).
- **`1420`**: WireGuard / IPv4 tunnel overhead (`80` bytes).
- **`1280`**: Minimum IPv6 / conservative VPN fallback.

If `1500` fails with DF set while `1420` or `1280` passes, this indicates an **MTU blackhole (fragmentation blocked)** along a tunnel or WAN edge.

## Deep Path Diagnosis (`traceroute`, `mtr_path_quality`, & `recipe_path_autopsy`)

1. **30-Hop `IP_RECVERR`, Parallel Per-TTL Waves & Multi-Path (ECMP) Aggregation**:
   - `traceroute`, `mtr_path_quality`, and `recipe_path_autopsy` probe up to **30 hops** in parallel per-TTL waves using Linux `IP_RECVERR` unprivileged error queues and **multi-path (ECMP) responder aggregation**.
   - Each probe uses a **unique per-hop / per-cycle `(ID, Seq)` tuple** for conntrack isolation so NAT gateways and stateful firewalls do not collide or misattribute replies across cycles.
   - In `protocol: "auto"`, probes automatically step down **`ICMP -> TCP 443 -> TCP 80 -> UDP`** (`probe_mode`: `"icmp"`, `"tcp_443"`, `"tcp_80"`, `"udp"`), or operators can pin `"udp"`, `"icmp"`, or `"tcp"` directly.
2. **ICMP Rate-Limited Transit Routers vs Genuine End-to-End Packet Loss**:
   - Intermediate `*` hops where the destination is still cleanly reached reflect **`(ICMP rate-limited)`** transit routers—tracked in **`silent_transit_hops`**—and do **not** indicate downstream packet loss.
   - Evaluate **`dest_loss_pct`** for actual end-to-end health: genuine destination loss **`>= 20%`** triggers **`WARN` / `FAIL`**, while isolated intermediate loss that vanishes at hop `N+1..dst` is benign.
3. **Consolidated Path Quality & MTU**: Run `recipe_path_autopsy` when you need a single consolidated report combining differential stages, 30-hop multi-path (ECMP) hop loss/jitter, and MTU ceiling—use `style: "quick"` (`<= 40` cols) for mobile or `style: "rich"` (`76` cols) for desktop review, or inspect the Hop Ledger & Row Detail Inspector in `/web`.

## Wave 2 Regional Vantage, Throughput & Lag Under Load

### Distributed Geo-Ping (`geo_ping`)
- Executes remote `type: "ping" | "http" | "dns" | "traceroute"` measurements from Globalping vantage points (`region`: `world`, `North America`, `Europe`, `Asia-Pacific`, `South America`, `Oceania`, or explicit `locations`, default `limit: 6`) to separate local ISP glitches from global origin outages.
- Targets **public internet endpoints only** (private/CGNAT/loopback targets are denied by `TargetGuard`).
- Anonymous Globalping quotas work out of the box; set optional non-secret `GLOBALPING_TOKEN` (or `NETUTILS_GLOBALPING_TOKEN`) for higher rate limits (`authenticated: true`).

### Pure-Go iPerf3 Throughput (`iperf3_probe`)
- Native ESnet iPerf3 v3.x TCP/UDP control + data plane client (`port: 5201` default, `protocol: "tcp" | "udp"`, `reverse` download toggle, `parallel: 1..8`, `bandwidth_mbps` for UDP, `duration_seconds` strictly capped at **`1–15s`**).
- **Deadbolt-protected** (`unlock_netutils` required when `PASS_HASH` is set) and rejected from cron schedules unless `allow_cron: true` is explicitly configured.

### Opt-In WAN Speed & Lag Under Load (`wan_speed_test`)
- **Explicit manual trigger** (Deadbolt-protected; rejected from cron unless `allow_cron: true`): measures idle RTT baseline (`unloaded_rtt`), simultaneous multi-stream download + latency probing (`download_loaded_rtt`, `download_bloat_ms`), and simultaneous upload + latency probing (`upload_loaded_rtt`, `upload_bloat_ms`).
- Computes **`bufferbloat_grade`** from peak median added lag: **`A+`** (`< 5 ms`), **`A`** (`< 30 ms`), **`B`** (`< 60 ms`), **`C`** (`< 200 ms`, `WARN`), **`D`** (`< 400 ms`, `WARN`), **`F`** (`>= 400 ms`, `FAIL`).
