# Overview

**Advanced Network Utils w/ MCP** (`mcp-adv-netutils`, **v2.7.0**) is a single-binary pure-Go diagnostic server providing **38 MCP tools**, **8 multi-probe Diagnostic Recipes**, an interactive **20-view Network Studio (`/web`)**, and a **30-day SQLite incident Watcher**.

Traditional troubleshooting jumps between raw `ping`, `dig`, `curl`, `openssl`, `arp`, and `iperf3` across separate terminals while trying to explain cryptic text dumps in chat. **Advanced Network Utils w/ MCP** turns those scattered checks into one deterministic diagnostic engine built for both human users in a browser and AI clients over Model Context Protocol (`MCP`).

## What Problems It Solves

- **Outage Isolation Without Guesswork**: Separate local NIC issues, L2 gateway loss, ISP transit drops, firewall ICMP filtering, and remote host failures in a single concurrent ladder (`recipe_diff_ping` / `recipe_path_autopsy`).
- **Split-Horizon DNS & Website/TLS Drift**: Compare local router answers against public DoH (`1.1.1.1` / `8.8.8.8` over direct IP + TLS SNI) and inspect HTTP-to-HTTPS redirects alongside certificate validity under a **14-day expiry warning floor**.
- **LAN Physical Hardware vs Containers & VMs**: Merge ARP, NetBIOS (`NBSTAT`), mDNS, SSDP/UPnP XML, and cross-VLAN TCP probes while clearly tagging **Physical Hardware** endpoints separately from ephemeral **Containers & VMs**.
- **WAN Throughput & Lag Under Load (Bufferbloat)**: Measure regional reachability (`geo_ping`), multi-stream local/WAN bandwidth (`iperf3_probe`), and how much extra lag appears on calls and clicks during downloads/uploads (`wan_speed_test`, graded **`A+` to `F`**).
- **Safe Remote & Frictionless Local Access**: Expose a `PATH_SECRET` Web/MCP doorway for mobile and remote work while gating sensitive tools behind a **5-layer Deadbolt** supporting **Passphrase**, **One-Tap Passkeys** (`ES256`/`EdDSA`/`RS256` stored permanently in SQLite over HTTPS or `localhost`), and **Trusted Local IPs & Subnets** (`--trusted-ips`, `--trusted-proxies`, `+ Trust Current IP`), with configurable sliding session timeout (`15m`/`30m`/`1h`/`4h`/`8h`, default `30m`) and **Manual Deadbolt Hold** when **Lock Studio** or `lock_netutils` is invoked.

## Two Surfaces, One Diagnostic Core

| Surface | Primary Audience | Key Strengths |
| :--- | :--- | :--- |
| **Network Studio (`/web`)** | Users in desktop, foldable, and mobile browsers | `1440px` / `900px` / `390px` Quiet UI workbench, unified **User Profile** slide-over drawer (Session status, Themes & Spacing, Unlock Timeout, History Storage meter, Security, About & Changelog), Saved + Recent Targets combobox, interactive ECharts & Inline Timing Whiskers, **30-day** Watcher timeline, and one-click `?demo=1` fixtures |
| **MCP & Terminal Cards (`stdio` / `http` / `sse`)** | AI assistants (`Claude`, `Gemini`, `Cursor`) & CLI automation | **Three-Tier ASCII engine** (`default` 72-col, `quick` <=40-col mobile, `rich` 76-col boxed) + bounded `json` (<18.5 KB) with `job_id` replay via `render_run_digest` |

## Live Interactive Links

- **Try in your browser immediately**: [Interactive Live Demo (Network Studio)](https://projects.oaworkbench.org/mcp-adv-netutils/demo/)
- **Explore the 4-layer portal**: [Overview](https://projects.oaworkbench.org/mcp-adv-netutils/) · [Core Concepts](CONCEPTS.md) · [Quickstart & MCP Clients](QUICKSTART.md)
