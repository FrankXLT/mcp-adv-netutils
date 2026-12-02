# Advanced Network Utilities (`mcp-adv-netutils`) v2.4.0
<!-- mcp-name: io.github.FrankXLT/mcp-adv-netutils -->

[![Docker Image](https://img.shields.io/badge/docker-ghcr.io%2Ffrankxlt%2Fmcp--adv--netutils-blue?logo=docker)](https://github.com/FrankXLT/mcp-adv-netutils/pkgs/container/mcp-adv-netutils)
[![Project Showcase](https://img.shields.io/badge/OAW%20Projects-Overview%20%7C%20Demo%20%7C%20Docs-2563eb)](https://projects.oaworkbench.org/mcp-adv-netutils/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Advanced Network Utilities** (`mcp-adv-netutils`) is a pure-Go (`CGO_ENABLED=0`) [Model Context Protocol (MCP)](https://modelcontextprotocol.io/introduction) server, scheduled cron monitor, and embedded 4-theme **Network Studio (`/web`)** engineered for Layer 1–Layer 7 diagnostics across home labs, multi-VLAN infrastructure, and container hosts.

> **Interactive Showcase & Guides**: Visit [**projects.oaworkbench.org/mcp-adv-netutils/**](https://projects.oaworkbench.org/mcp-adv-netutils/) for the live zero-backend `?demo=1` Network Studio (`./demo/`) and searchable plain-language guides (`./docs/`), or read [docs/WORKFLOWS.md](docs/WORKFLOWS.md) for the complete `WF-01..WF-08` behavioral baseline.

---

## What's New in v2.4.0

- **v2.4.0 — Auto (`HTTP + HTTPS`) Redirect Check, Host-First Command Bar & Unified Combobox**:
  - **Concurrent Redirect & TLS Verification**: **Website and TLS** defaults to **`Auto (HTTP + HTTPS)`**, probing port `80` (`http.ErrUseLastResponse` first-hop redirect capture) and port `443` (waterfall + X.509 cert) in parallel from a bare hostname/IP (`301 -> HTTPS` reports Healthy, cleartext `200 OK` without redirect warns, broken HTTPS redirects fail, and closed optional ports stay clean without false alarms).
  - **Host-First Input & Unified Combobox**: Backend host/IP extraction (`ExtractHostOrIP`/`ExtractHostAndPort`) keeps bare targets clean when switching tools (`Ping`, `DNS Lookup`, `Traceroute`, `Port Scanner`), while `/web` and `/demo/` pair starred **Saved Destinations** above up to `15` normalized **Recent Hosts & IPs** (`GET /api/destinations`, dismiss, Clear Recents, CIDR scoping, `Path / Port` composer, single inline validation, and clean `<wbr>` Inspector URL wrapping).
- **Wave 1 — Pure-Go Foundation, Security & 8 Diagnostic Recipes**: Single static `CGO_ENABLED=0` Go binary inside a single-layer Alpine container (`USER netutils`, `setcap cap_net_raw+ep`, zero Node.js / zero `supergateway`) serving `--stdio`, Streamable HTTP, `/sse`, `/web`, and `/healthz`; Two-Doorway access + Thirty-Minute Passphrase Deadbolt (`PASS_HASH`) + `TargetGuard`; pure-Go WAL SQLite (`netutils_jobs.db`, `?mode=ro` readers) with 30-day job retention and Two-Tick Alert Hysteresis (`watchlist.yaml`); plus **8 Diagnostic Recipes** (`recipe_*`), **5 bundled skills (`skills/`)**, and Three-Tier ASCII formatting (`default` `72c`, `quick` `<= 40c`, `rich` `76c`, `json` `< 18.5 KB`).
- **Wave 2 — Distributed Geo-Ping, Pure-Go iPerf3, WAN Bufferbloat & 20-View Network Studio**: Adds **`geo_ping`** (Globalping regional probes across 6 regions), Deadbolt-protected **`iperf3_probe`** (`1–15s` cap, `1–8` streams), and opt-in **`wan_speed_test`** with **`A+`** (`< 5 ms`) through **`F`** (`>= 400 ms`) loaded bufferbloat grading and dual-band Apache ECharts waveforms—bringing the suite to **38 registered MCP tools** and expanding `/web` to **20 interactive views** (`32×8` `/24` tonal Micro-LED strip, horizontal path schematic, inline timing whiskers, Master-Detail `List | Chart | Split`, `IP Calculator` visual split bar, and node-grouped Watcher with HTTP/TLS/body assertions and 30-day `cron_incidents`).
- **Wave 3 — Unified OAW Docs Portal, High-DPI Studio Plates, SVG Architecture & Scoped Search**: Unified **10-chapter grouped OAW `Docs` reader** compiled directly from repository sources, sanitized high-DPI Network Studio plates on **`Overview`** & **`Docs`**, inline **SVG architecture diagram**, **`38px` sticky mobile chapter subbar** + bottom chapter pager, **Scoped-First `Ctrl+K` global search** (`This Space` + `All OAW`), synchronized **`oaw_theme_v99`** 4-theme storage (`Pure White`, `Warm Paper`, `Dark`, `Dark Paper`), and shared Supporters footer.

---

## MCP Tool Suite

`mcp-adv-netutils` v2.4.0 provides **`38` registered MCP tools** (`15` Core & Utility + `8` Active L2–L7 Probes + `8` Diagnostic Recipes + `7` Digest, Cron, Destinations & Deadbolt controls: `1` digest renderer, `4` Cron, Destinations & Archive, and `2` Deadbolt session controls `unlock_netutils` and `lock_netutils`).

### 1. Hardened Core & Utility Tools (15)

| Tool | Layer | Capabilities & v2.4.0 Hardening |
| :--- | :--- | :--- |
| **`mac_vendor_lookup`** | L2 | Embedded `39,800+` IEEE OUI lookup; separates physical `[UAA]` from Docker/VM `[LAA]` (`02:42:...`) |
| **`ping`** | L3 | Per-call Echo ID/sequence isolation, IPv4/IPv6 TTL control messages, explicit `icmp` vs `tcp_fallback` |
| **`traceroute`** | L3 | 30-hop `IP_RECVERR` + ECMP multi-path probing, `protocol: auto\|udp\|icmp\|tcp` (`ICMP -> TCP 443/80 -> UDP` fallback), bounded hop PTR lookups, `"--"` target guard |
| **`tcp_port_scan`** | L4 | Concurrent TCP connect scan with named presets (`common`, expanded `homelab`, `web`, `iot`; default `common`) |
| **`dns_reverse_batch`** | L7 | Concurrent reverse PTR resolution capped at `256` validated IPs per call |
| **`wol_wake`** | L2 | Sends standard 102-byte UDP Wake-on-LAN Magic Packet frames (`port` `7` or `9`) |
| **`local_dns_query`** | L7 | Queries OS-configured local resolvers with `AUTO` parallel sweep (`A\|AAAA\|CNAME\|MX\|NS\|TXT\|SOA`), `ParsedSOA`, `RawText`, and `RecordTimings` |
| **`remote_dns_query`** | L7 | Queries Cloudflare and Google DNS-over-HTTPS (DoH) with `AUTO` parallel multi-record sweep, `ParsedSOA`, `RawText`, and `RecordTimings` |
| **`resolve_hostname`** | L7 | Resolves IPv4, IPv6, or dual-stack host addresses |
| **`whois_query`** | L7 | Domain registration metadata lookup via WHOIS |
| **`http_ping`** | L7 | HTTP timing waterfall (`dns`, `conn`, `tls`, `ttfb`, `total`) with optional assertions (`http_method`, `expected_status`, `min_tls_days`, `body_contains`, `body_regex`) |
| **`tls_certificate_check`** | L7 | Verifies against `x509.SystemCertPool()` + wire intermediates; supports `Ed25519` keys |
| **`network_info`** | L2/L3 | Inspects host network interfaces, active IPv4/IPv6 CIDRs, MACs, gateways, DNS servers, and adapter state |
| **`ip_subnet_calc`** | L3 | Computes CIDR network, broadcast, wildcard, usable host range, capacity, supernet, and subnet splits |
| **`geo_ping`** | L3/L7 | Distributed regional `ping`, `http`, `dns`, or `traceroute` via Globalping probes (public internet endpoints only; optional `GLOBALPING_TOKEN`) |

### 2. Active L2–L7 Diagnostic Probes (8)

| Tool | Layer | Description |
| :--- | :--- | :--- |
| **`arp_neighbor_sweep`** | L2 | OS/ARP neighbor discovery (`mdlayher/arp`) enriched with OUI vendors and UAA/LAA flags |
| **`mtu_path_probe`** | L3 | Probes `1500` / `1492` / `1420` / `1280` DF frames to catch tunnel and WAN fragmentation black holes |
| **`mtr_path_quality`** | L3 | 30-hop parallel per-TTL wave MTR (`IP_RECVERR`, ECMP responder tracking, `protocol: auto\|udp\|icmp\|tcp`), trailing-hop trim, and `silent_transit_hops` vs. `dest_loss_pct` separation |
| **`mdns_ssdp_discover`** | L7 | Bounded mDNS (`hashicorp/mdns`), SSDP/UPnP XML device metadata fetch, and UDP 137 `NetBIOS NBSTAT` local discovery |
| **`split_dns_audit`** | L7 | Side-by-side comparison of internal local DNS vs. external DoH answers (`AUTO` multi-record parity, `ParsedSOA`, and `RecordTimings`) |
| **`snmp_switch_port`** | L2 | Read-only SNMP (`gosnmp`) switch port, VLAN, and MAC FDB correlation |
| **`iperf3_probe`** | L4 | Pure-Go ESnet iPerf3 TCP/UDP throughput, retransmits, jitter, and loss probe (Deadbolt-protected, `1–15s` cap, `1–8` streams) |
| **`wan_speed_test`** | L4/L7 | Opt-in manual WAN download/upload speed test with simultaneous idle vs. loaded latency bufferbloat grading (`A+`..`F`, Deadbolt-protected) |

### 3. Diagnostic Recipes, Digest, Cron, Destinations & Deadbolt Tools (15)

| Category | Tools | Purpose |
| :--- | :--- | :--- |
| **Diagnostic Recipes (8)** | `recipe_diff_ping`, `recipe_diff_dns`, `recipe_diff_http`, `recipe_diff_snapshot`, `recipe_host_card`, `recipe_lan_radar`, `recipe_path_autopsy`, `recipe_wake_verify` | Coordinated multi-probe differential ladders (`recipe_path_autopsy` with 30-hop `IP_RECVERR` ECMP + `auto\|udp\|icmp\|tcp`), fused UAA/LAA LAN sweeps (`UPnP XML` + `NetBIOS` + cross-VLAN TCP open/RST liveness + `lan_devices` history), before/after snapshot diffs (`[+]`, `[-]`, `[~]`), and WOL verification |
| **Digest Renderer (1)** | `render_run_digest` | Re-renders any persisted `job_id` into `default`/`quick`/`rich`/`json` and supports one-call historical window auditing (`window`, `since`/`until`, `target`, `tool_name`, `status`, `incidents_only`, `limit`, `window_summary`) |
| **Cron, Destinations & Archive (4)** | `get_cron_status`, `manage_cron_watchlist`, `manage_saved_destinations`, `get_job_report` | `< 5ms` `24h`/`7d`/`30d` node-grouped health strips + `recent_incidents`, `watchlist.yaml` management (`node`, `assertions`, `allow_cron` guard), `list`/`save`/`delete`/`run` saved targets (`TargetGuard` + `dest_<id>` cron sync), and 30-day `job_id` re-pulls with `expires_at` |
| **Deadbolt Session (2)** | `unlock_netutils`, `lock_netutils` | Voice-normalized SHA-256 unlock (`30m` sliding TTL) and immediate manual relock |

---

## Three-Tier ASCII Styles & Output Budgets

Every tool, Diagnostic Recipe, and cron summary supports a `style` parameter designed for clean monospace rendering across mobile phones, IDE panes, and CI automation:

| `style` | Width / Budget | Best For |
| :--- | :--- | :--- |
| **`default`** *(default)* | `72` columns exact | Chat apps, IDE terminals, and unfolded tablets (`900px`) |
| **`quick`** | `<= 40` columns, borderless | Folded phones (`390px`) with zero line wrapping |
| **`rich`** | `76` columns, boxed TUI | Desktop (`1440px+`) hop ladders, histograms, and status badges |
| **`json`** | `< 18.5 KB` wire cap | Programmatic diffing with `FAIL` and `WARN` rows sorted first |

---

## Cron Watchlist, Saved Destinations & 30-Day Job Archive

Scheduled jobs in [`watchlist.yaml`](watchlist.yaml) and monitored Saved Destinations (`dest_<id>`) run automatically in-process via `robfig/cron/v3` (`SkipIfStillRunning`) or as a one-shot external timer (`--run-watchlist-once`):

- **Default Watchlist Cadence**: `*/5m` public DNS `recipe_diff_ping`, `*/15m` `mtu_path_probe`, `*/6h` `recipe_diff_dns` and `recipe_diff_http`, plus nightly `tls_certificate_check` and `recipe_diff_snapshot`. Heavy bandwidth tools (`iperf3_probe`, `wan_speed_test`) are rejected from scheduled cron runs unless `args.allow_cron: true` is explicitly configured.
- **Node Grouping & HTTP/TLS/Body Assertions**: Group related checks by `node` and attach `assertions` (`http_method`, `expected_status`, `min_tls_days`, `body_contains`, `body_regex`) to HTTP watchlist entries and Saved Destinations.
- **Saved Destinations (`manage_saved_destinations`)**: Stores friendly targets (category, optional Wake MAC, default check, pinned toggle, `assertions`, and 5-minute monitor toggle) in SQLite (`saved_destinations`), validates targets via `TargetGuard`, supports `list` | `save` | `delete` | `run`, and syncs `dest_<id>` checks with the cron watchlist.
- **Two-Tick Alert Hysteresis & State-Change Incident Log (`cron_incidents`)**: Alerts flip only after **`>= 2` consecutive non-OK ticks**, preventing single-packet jitter from triggering false alarms, while every state transition (`OK -> WARN`, `WARN -> OK (Recovered)`) is recorded in SQLite `cron_incidents` (`30d` TTL) and surfaced in `get_cron_status` and Watcher's **Incident Log**.
- **30-Day WAL SQLite Archive (`netutils_jobs.db`)**: Pure-Go `modernc.org/sqlite` (`?mode=ro` readers) retains every manual, MCP, and incident report for `30d` (`get_job_report`), persists discovered `lan_devices` (`first_seen`/`last_seen`), down-ages healthy `*/5m` ticks across `7d -> 30d`, and runs an hourly TTL reaper with `PRAGMA incremental_vacuum` bounded by `--max-store-mb 256`.

---

## 5-Layer Security & Two-Doorway Setup

See [SECURITY.md](SECURITY.md) for full details on the 5-layer defense-in-depth architecture:

1. **Thirty-Minute Passphrase Deadbolt (`PASS_HASH`)**: Voice-normalized SHA-256 verification via `crypto/subtle.ConstantTimeCompare` with automatic `30m` relock (and optional redacted aggregate cron summaries while locked). Protects sensitive probes (`iperf3_probe`, `wan_speed_test`) and mutations.
2. **Two-Doorway Setup**:
   - **Remote Doorway (`/{PATH_SECRET}/mcp` + `/web`)**: High-entropy path secret + Deadbolt protection for mobile/remote clients.
   - **LAN-Only Doorway (`/lan/{LAN_MCP_TOKEN}/mcp` + `/sse`)**: Rejects `X-Forwarded-For` / `X-Real-IP` / `Forwarded` proxy headers and non-RFC1918 source IPs.
3. **`/web/api/*` Anti-CSRF & Anti-DNS-Rebinding**: Strict `Origin` and `Host` header validation.
4. **Central Target Guard & CLI `--` Prevention**: Enforces `--allow-cidrs` / `--deny-cidrs` on DNS-resolved IPs, unconditionally blocks `169.254.0.0/16` metadata endpoints, restricts `geo_ping` to public internet targets, and blocks leading `-` target injection.
5. **Unprivileged Container**: Runs as `USER netutils` with minimal `cap_net_raw+ep` capability—no `root`, no `Privileged: true`.

---

## Embedded Network Studio (`/web`)

Compiled directly into the Go binary (`//go:embed`), `/web` provides the 4-theme **Network Studio** (`Pure White`, `Warm Paper`, `Dark`, `Dark Paper`) with a consolidated **`Appearance ▾`** popover (themes + Comfortable `d2` / Compact `d3` spacing) and a zero-height topbar **`DEMO`** popover (`?demo=1` with one-click Return to Live Mode):

- **Pre-Unlock Gate**: Clean passphrase challenge (`Network Studio Locked`) when `PASS_HASH` is locked, with a 1-tap link to depersonalized `?demo=1` preview fixtures.
- **20-Item N1 Left Tool Rail, Joined `40px` Command Bar & Master-Detail Split**: Navigate all 20 interactive views (**`Overview`**: `Info`, `Watcher`; **`Local Network`**: `Local Network`, `Subnet Scanner`; **`Path & Ping`**: `Ping`, `Multi-Point Ping`, `Traceroute`, `Path Autopsy`, `Geo-Ping`, `iPerf3 Probe`, `WAN Speed`; **`Ports & Services`**: `Port Scanner`, `UPnP Scanner`, `Bonjour Browser`; **`Web, DNS & Tools`**: `DNS Lookup`, `Split DNS`, `Website and TLS`, `Whois`, `Wake on LAN`, `IP Calculator`) from the adaptive Left Tool Rail, launch checks from the **Joined `40px` Command Bar** (`#cmdModeSelect` mode/protocol/preset picker, target input, **Save Destination**, `Options` popover, `Run Check`), switch across the **Edge-to-Edge `1px` Hairline Master-Detail Split** (`List | Chart | Split` docking the Row Detail Inspector in the right Split pane), and monitor live status in the **Sticky Bottom Telemetry Footer**.
- **Row Detail Inspector & Built-In Utilities (`Info` + `IP Calculator`)**: Click any row across checks, hops, regional probes, iPerf3 intervals, bufferbloat phases, DNS records, or LAN devices to populate the docked **Row Detail Inspector** with 1-click diagnostic pivots (`Ping`, `Trace`, `Scan Ports`, `Whois`, physical-only `Wake on LAN`, `Split CIDR`, `Subnet Scan`, `Save Destination`); inspect live host adapters in **`Info`** with the **`32×8` Tonal Micro-LED Strip** and **Horizontal Vector Path Schematic**; and slice CIDRs visually with the **`IP Calculator`** split bar.
- **Live In-Flight Progress Card & Cancellation**: Displays real-time probe execution progress (`#runProgressCard` / `#drawerProgressCard`) with a 1-click **`Cancel`** control (`AbortController`) to abort long-running sweeps cleanly.
- **Apache ECharts Waveforms & Row-Aligned Timing Whiskers**: Standalone Apache ECharts (`renderer: 'svg'`) power continuous **Ping** packet waveforms, **iPerf3 Probe** throughput/quality charts, **WAN Speed** dual-band throughput + loaded bufferbloat waveforms, and **Watcher** `24h`/`7d`/`30d` timelines, while table views (Geo-Ping, Traceroute, `Path Autopsy`, `Multi-Point Ping`, `DNS Lookup`, `Port Scanner`, `Local Network`) render **Inline Timing Whiskers / sparkbars** aligned in each row alongside **Copy Summary** (Markdown) and **Copy Data** (TSV) export.
- **Pinned Destinations & Integrated Views**: Top **`Pinned`** bar (`Manage`, `+ Add`, `Scan Pinned`), unified `<dialog>` **Saved Destinations** manager, **Local Network** (Physical Hardware, Routed Hosts, and Containers & VMs with `lan_devices` `first_seen`/`last_seen`, NetBIOS/UPnP details, baseline diffs, and 1-click **Row Detail Inspector** pivots), and **Watcher** (`24h`/`7d`/`30d` health timeline + node-grouped `Scheduled Checks & Destination Uptime` with HTTP/TLS/body assertion pills + `Incident Log` + 30-day `Past Check Runs` opening the **Past Run Drawer** with **Run Again & Compare**).
- **Responsive Breakpoints**: `>= 40px` touch targets and `>= 16px` inputs with `0px` horizontal overflow at `390px` (phone), adaptive rail + Master-Detail Split workspace at `900px` (tablet), and full Studio workbench at `1440px+` (desktop).

---

## Bundled Agent Skills (`skills/`)

Five ready-to-use `SKILL.md` guides ship inside [`skills/`](skills):

- [`skills/netutils-ascii-display`](skills/netutils-ascii-display/SKILL.md) — Deterministic `default`/`quick`/`rich`/`json` formatting across all 38 tools and `render_run_digest`.
- [`skills/netutils-differential-ping`](skills/netutils-differential-ping/SKILL.md) — `recipe_diff_ping`, `recipe_path_autopsy`, `mtu_path_probe`, `mtr_path_quality`, `geo_ping`, `iperf3_probe`, `wan_speed_test`, 30-hop `IP_RECVERR` ECMP (`protocol: auto|udp|icmp|tcp`), and `icmp` vs. `tcp_fallback` triage.
- [`skills/netutils-lan-radar`](skills/netutils-lan-radar/SKILL.md) — `recipe_lan_radar`, ARP/mDNS/SSDP/UPnP XML/NetBIOS NBSTAT/TCP liveness/PTR/SNMP correlation, UAA vs. LAA grouping, `lan_devices` persistence, `recipe_diff_snapshot`, `network_info`, `ip_subnet_calc`, and `recipe_wake_verify`.
- [`skills/netutils-split-horizon-web`](skills/netutils-split-horizon-web/SKILL.md) — `recipe_diff_dns`, `split_dns_audit`, DNS `AUTO` parallel sweep (`ParsedSOA` + `RecordTimings`), `recipe_diff_http`, `http_ping` assertions, `recipe_host_card`, Deadbolt, and 20-view `/web` Studio.
- [`skills/netutils-cron-monitor`](skills/netutils-cron-monitor/SKILL.md) — `get_cron_status`, `manage_cron_watchlist`, `manage_saved_destinations`, `get_job_report`, node grouping, assertions, `allow_cron` guard, `cron_incidents`, Two-Tick Alert Hysteresis, and `7d -> 30d` down-aging.

---

## Deployment & Setup

### Docker Compose (Synology / Linux Docker host / Portainer GitOps Pattern)

Deploy the single-layer Alpine pure-Go image (`~41.5 MB` unpacked / `~11.4 MB` compressed, `cap_net_raw+ep` via `RUN --mount=type=bind`) with persistent 30-day SQLite storage, `NET_RAW` for ICMP/ARP probes, and native HTTP flags (zero `supergateway`, and no `runc exec` container healthchecks on Synology DSM Kernel 4.4—use external `GET /healthz` checks instead):

```yaml
services:
  mcp-netutils:
    image: ghcr.io/frankxlt/mcp-adv-netutils:latest
    container_name: mcp-netutils
    restart: unless-stopped
    init: true
    cap_add:
      - NET_RAW
    environment:
      - PASS_HASH=${PASS_HASH}
      - PATH_SECRET=${PATH_SECRET}
      - LAN_MCP_TOKEN=${LAN_MCP_TOKEN}
    command:
      - --http
      - --http-addr=:8000
      - --data-dir=/data
      - --max-store-mb=256
      - --watchlist=/app/watchlist.yaml
    volumes:
      - ./data:/data
    ports:
      - "8000:8000"
    # On Synology DSM Kernel 4.4, omit container exec healthchecks and monitor GET /healthz externally
```

### Docker CLI (`--stdio` & HTTP Modes)

```bash
# Interactive --stdio JSON-RPC mode
docker run -i --rm ghcr.io/frankxlt/mcp-adv-netutils:latest --stdio

# Native HTTP mode with persistent SQLite store and /web Studio
docker run -d \
  --name mcp-adv-netutils \
  --cap-add NET_RAW \
  -p 8000:8000 \
  -v mcp_netutils_data:/data \
  -e PASS_HASH="<sha256-hex>" \
  -e PATH_SECRET="<high-entropy-secret>" \
  -e LAN_MCP_TOKEN="<lan-token>" \
  ghcr.io/frankxlt/mcp-adv-netutils:latest \
  --http --http-addr=:8000 --data-dir=/data
```

### MCP Client Configuration

```json
{
  "mcpServers": {
    "netutils-lan": {
      "url": "http://netutils.example.internal:8000/sse"
    },
    "netutils-stdio": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/frankxlt/mcp-adv-netutils:latest", "--stdio"]
    }
  }
}
```

### MCP Registry

This server is published for the GitHub / Official MCP Registry under `mcp-name: io.github.FrankXLT/mcp-adv-netutils`.

---

## Building from Source & Testing

```bash
git clone https://github.com/FrankXLT/mcp-adv-netutils.git
cd mcp-adv-netutils

# Build static pure-Go binary (CGO_ENABLED=0)
CGO_ENABLED=0 go build -ldflags="-s -w" -o mcp-adv-netutils .

# Run offline race-enabled unit tests
go test -race ./...

# Single-shot watchlist execution (for external systemd timers)
./mcp-adv-netutils --run-watchlist-once --watchlist=./watchlist.yaml --data-dir=./data
```

---

## Documentation & Roadmap

- [**docs/WORKFLOWS.md**](docs/WORKFLOWS.md) — Common Terms Glossary and bound workflows (`WF-01`..`WF-08`) across `390px`, `900px`, and `1440px`.
- [**SECURITY.md**](SECURITY.md) — 5-Layer Security Architecture, Passphrase Deadbolt, and CIDR Target Guard.
- [**ROADMAP.md**](ROADMAP.md) — Next milestone (**Wave 4**): Deadbolt-gated on-demand BPF `SPAN`/`ERSPAN` capture -> pure-Go `parquet-go` (`72h` raw TTL + `30d` SQLite summary retention).

## Attribution & License

Originally forked from [`patrickdappollonio/mcp-netutils`](https://github.com/patrickdappollonio/mcp-netutils) and expanded into **Advanced Network Utilities** (`FrankXLT/mcp-adv-netutils`) with pure-Go single-binary transport, active L2–L7 diagnostics, Diagnostic Recipes, 30-day SQLite cron monitoring, and the embedded 4-theme Network Studio.

Licensed under the MIT License — see [LICENSE](LICENSE).

## Support

All tools here are free and open—zero paywalls, zero delivery contracts. If this project saves you time, consider tipping via [GitHub Sponsors](https://github.com/sponsors/FrankXLT).

<p align="center"><a href="https://github.com/sponsors/FrankXLT"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/FrankXLT/.github/main/sponsors-dark.svg" /><img src="https://raw.githubusercontent.com/FrankXLT/.github/main/sponsors.svg" alt="FrankXLT Supporters Hall of Fame" width="800" /></picture></a></p>
