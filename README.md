# Advanced Network Utils w/ MCP (v2.7.0)
<!-- mcp-name: io.github.FrankXLT/mcp-adv-netutils -->

Pure-Go `L2–L7` network diagnostics over **MCP (`stdio` / Streamable HTTP / `/sse`)** and **Network Studio (`/web`)** — **38 tools**, **8 Diagnostic Recipes**, **30-day SQLite history**, and a **two-tick Cron Watcher** in a ~18 MB static binary (`< 30 MB` container).

[![CI Verification](https://img.shields.io/github/actions/workflow/status/FrankXLT/mcp-adv-netutils/ci.yml?branch=main&label=CI)](https://github.com/FrankXLT/mcp-adv-netutils/actions/workflows/ci.yml)
[![GHCR & MCP Registry](https://img.shields.io/badge/ghcr.io-mcp--adv--netutils:2.7.0-blue)](https://github.com/FrankXLT/mcp-adv-netutils/pkgs/container/mcp-adv-netutils)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Sponsor: Token Tip Jar](https://img.shields.io/badge/Sponsor-Token%20Tip%20Jar-pink)](https://github.com/sponsors/FrankXLT)
[![Live Hub: Overview · Demo · Docs](https://img.shields.io/badge/OAW%20Hub-Overview%20%C2%B7%20Demo%20%C2%B7%20Docs-2563eb)](https://projects.oaworkbench.org/mcp-adv-netutils/)

## Why Advanced Network Utils w/ MCP

When a service stalls behind split-horizon DNS, a silent transit hop drops packets, or a TLS certificate drifts close to expiry, standard shells scatter the evidence across half a dozen tools (`ping`, `mtr`, `dig`, `curl`, `openssl`, `arp`, `iperf3`). Each tool speaks its own format, clips wide columns on mobile terminals, and forgets what happened ten minutes later.

**Advanced Network Utils w/ MCP** unifies all 38 L2–L7 probes inside one static pure-Go binary (`CGO_ENABLED=0`) with zero Node.js wrappers. AI assistants call structured Diagnostic Recipes over MCP (`stdio`, Streamable HTTP, or legacy `/sse`), while users inspect the exact same results visually in **Network Studio (`/web`)** across desktop, foldable, and phone viewports.

Every diagnostic run is automatically persisted to a bounded **30-day SQLite WAL store** (`netutils_jobs.db`), feeding a two-tick outage Watcher, **Saved Destinations**, and deterministic **Three-Tier ASCII** cards (`72`-col `default`, `<= 40`-col `quick`, and `76`-col `rich`) you can re-pull weeks later by `job_id`.

## Four Core Design Principles

1. **Smart Target & Dual-Vantage Diagnostics**: Enter a bare host or IP once (`api.example.com` or `192.0.2.10`). Recipes probe **HTTP + HTTPS** redirects concurrently, compare local DNS against direct-IP public DoH, walk 4-stage ICMP/TCP ladders, and separate **Physical Hardware** NICs from ephemeral **Containers & VMs**.
2. **Two-Doorway Isolation, Passkeys, Trusted Local IPs & Passphrase Deadbolt**: Separate remote `/{PATH_SECRET}/mcp` + `/web` access from RFC1918-gated `/lan/{LAN_MCP_TOKEN}/mcp` and `/sse`, block link-local metadata CIDRs (`169.254.0.0/16`) via `TargetGuard`, and guard sensitive actions with a 5-layer Deadbolt supporting one-tap **Passkeys** (`ES256` / `EdDSA` / `RS256`), **Passphrase** unlock (`15m`–`8h` configurable TTL), **Trusted Local IPs** (`--trusted-ips` / `--trusted-proxies`), and explicit **Manual Deadbolt Hold**.
3. **Network Studio, User Profile Drawer & Three-Tier Terminal Cards**: Inspect interactive ECharts waterfalls, `A+..F` lag-under-load (bufferbloat) grades, saved/recent combobox lists, and the right-edge 4-tab **User Profile** drawer (**Settings** for theme/spacing, unlock timeout, and opt-in anonymous telemetry, **Security** for Session lock, Passkeys, and Trusted Local IPs, **About** for Installed vs Latest version checks, Upgrade Container command, and Release Notes, and **Newsfeed** for cached **OAW Pulse** news & Community Stats) in `/web`, or receive crisp zero-clip `default` (`72c`), `quick` (`<=40c`), and `rich` (`76c`) ASCII reports directly inside terminal and AI chat clients.
4. **Thirty-Day SQLite Archive & Two-Tick Incident Watcher**: Pure-Go `modernc.org/sqlite` retains job history for 30 days under automatic `256 MB` cleanup, suppresses transient 1-tick blips, and logs persistent **`Alerting`** state transitions alongside per-destination uptime strips.

## Network Studio & Terminal Previews

<p>
  <img src="docs/assets/studio-http-auto-desktop.png" alt="Network Studio Website and TLS Auto HTTP and HTTPS desktop view" width="49%" />
  <img src="docs/assets/studio-combobox-desktop.png" alt="Network Studio Saved and Recent Targets combobox desktop view" width="49%" />
</p>

<details>
<summary>Open responsive 900px foldable and 390px mobile Network Studio captures</summary>

<p>
  <img src="docs/assets/studio-foldable-900.png" alt="Network Studio 900px foldable Watcher view" width="58%" />
  <img src="docs/assets/studio-mobile-390.png" alt="Network Studio 390px mobile Auto HTTP and HTTPS view" width="38%" />
</p>

</details>

```text
WEBSITE & TLS — Redirect Verified                              [OK] 39ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_diff_http | Target: example.com                            
HTTP 301 redirects to HTTPS · HTTPS 200 (TLS 1.3)                       
Protocol: HTTP + HTTPS               Verdict: Redirect Verified         
Status: OK                                                              
────────────────────────────────────────────────────────────────────────
STAT   Endpoint            Verdict          Phases    Total Cert        
────────────────────────────────────────────────────────────────────────
[OK]   http://example.com  301 → HTTPS      4/7/-/5   16ms  n/a         
[OK]   https://example.com 200 OK · TLS 1.3 4/7/14/13 39ms  valid (74d) 
```

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ WAN SPEED & LAG UNDER LOAD — Grade A                         [OK] 9600ms ║
║ Tool: wan_speed_test | Target: speed.cloudflare.com                      ║
╠══════════════════════════════════════════════════════════════════════════╣
║ Download 486.4 Mbps / Upload 118.9 Mbps — Grade A lag under load (idle   ║
║ 14.2 ms, +12.3 ms under load)                                            ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Download: 486.4 Mbps                   │ Trend:  ▁▁▅▆▅█▇▇─────────────── ║
║ Upload: 118.9 Mbps                     │ Peak:   █████████▓░░ 13.8..28.4 ║
║ Idle RTT: 14.2 ms                      │                                 ║
║ Lag Grade: A                           │                                 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   Phase    Throughput Median RTT P95 RTT Added Lag                  ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [OK]   Idle     -          14.2 ms    16.4 ms -                          ║
║ [OK]   Download 486.4 Mbps 21.8 ms    31.0 ms +7.6 ms                    ║
║ [OK]   Upload   118.9 Mbps 26.5 ms    38.2 ms +12.3 ms                   ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: ▁..█ trend  ─ none                                               ║
╚══════════════════════════════════════════════════════════════════════════╝
```

## One-Command Quickstart

```bash
docker run -d --name mcp-adv-netutils \
  --cap-add=NET_RAW -p 8000:8000 -v netutils_data:/data \
  ghcr.io/frankxlt/mcp-adv-netutils:2.7.0 --http --http-addr=:8000
```

See the [**Quickstart & MCP Client Guide**](docs/QUICKSTART.md) for `--stdio`, Claude/Gemini/Cursor client JSON blocks, and Deadbolt passphrase generation, or launch the zero-backend [**Interactive Demo**](https://projects.oaworkbench.org/mcp-adv-netutils/demo/).

## Four-Layer Documentation Map

| Layer | Chapter | Guide | Focus |
| :--- | :---: | :--- | :--- |
| **Why & First Run** | 01 | [Overview](docs/OVERVIEW.md) | Problem space, MCP + Network Studio workflow & key capabilities |
| **Why & First Run** | 02 | [Use Cases & Core Concepts](docs/CONCEPTS.md) | `Auto (HTTP + HTTPS)`, Three-Tier ASCII, Saved Destinations & Deadbolt |
| **Why & First Run** | 03 | [Quickstart & MCP Clients](docs/QUICKSTART.md) | Container/binary setup & Claude, Gemini, Cursor, VS Code wiring |
| **Workflows** | 04 | [Everyday Workflows](docs/EVERYDAY_WORKFLOWS.md) | Outage isolation, Split-DNS, LAN Radar, WAN Lag Under Load & Watcher playbooks |
| **Workflows** | 05 | [Reading Network Studio & Cards](docs/STUDIO_TOUR.md) | `1440px`/`900px`/`390px` Studio tour & reading tips & troubleshooting |
| **Architecture** | 06 | [Architecture & Security](docs/ARCHITECTURE.md) | Two-Doorway HTTP routing, Passphrase Lock, SSRF `TargetGuard` & SQLite history store |
| **Reference** | 07 | [Deployment, Docker & Watcher](docs/DEPLOYMENT.md) | Hardened Compose, NAS/proxy deployment, `watchlist.yaml` & troubleshooting |
| **Reference** | 08 | [Tools, Environment & Skills](docs/REFERENCE.md) | All 38 MCP tools, flags, env vars, ports, 5 bundled skills & 5-wave roadmap outlook |
| **Reference** | 09 | [Changelog](CHANGELOG.md) | Release history from `v2.0.0` through `v2.7.0` |

## Attribution & Sponsors

Originally inspired by [`patrickdappollonio/mcp-netutils`](https://github.com/patrickdappollonio/mcp-netutils), expanded in pure Go with 38 tools, Diagnostic Recipes, Network Studio, and persistent monitoring. Licensed under the [MIT License](LICENSE).

Support ongoing open-source diagnostics via the [**GitHub Sponsors Token Tip Jar**](https://github.com/sponsors/FrankXLT).

<p align="center"><a href="https://github.com/sponsors/FrankXLT"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/FrankXLT/.github/main/sponsors-dark.svg" /><img src="https://raw.githubusercontent.com/FrankXLT/.github/main/sponsors.svg" alt="FrankXLT Supporters Hall of Fame" width="800" /></picture></a></p>
