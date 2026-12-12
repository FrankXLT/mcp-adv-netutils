# Roadmap — Advanced Network Utils w/ MCP

## [Shipped]

### NETUTILS-2-6 — Compact Profile Drawer, Deadbolt Trusted IPs & OAW Three-Route Showcase

- **Wave / Target:** v2.6.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=false
- **Summary:** Ships Deadbolt Trusted Local IP CIDR allowlists, WebAuthn passkey enrollment and unlock, manual Deadbolt lock hold, full 38-tool MCP catalog parity across Studio and CLI, and a three-route OAW Projects Showcase with static Privacy and Performance demos.
- **Deliverables:**
  - Deadbolt Trusted Local IP CIDR rules allowing scoped passwordless local LAN access while preserving remote lock enforcement.
  - WebAuthn passkey authentication and explicit manual lock hold controls in the Studio security workflow.
  - Complete 38-tool MCP catalog parity across `/web` Network Studio, `stdio`, and HTTP doorways.
  - Three-route OAW Projects Showcase (`/`, `/privacy`, `/performance`) with static, client-side interactive Privacy and Performance demonstrations.

### NETUTILS-2-7 — Rebrand to Advanced Network Utils w/ MCP, OAW Pulse Feed & Diagnostic Stats

- **Wave / Target:** v2.7.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=true
- **Summary:** Rebrands the display identity to Advanced Network Utils w/ MCP and introduces a compact 28px/24px User Profile drawer with read-only SQLite Diagnostic Stats, a CSP-safe cached OAW Pulse release feed with an Update Available badge, a Showcase `<oaw-pulse-feed>` grid, and GitHub Actions Pulse telemetry.
- **Deliverables:**
  - Display rebrand to `Advanced Network Utils w/ MCP` across Studio UI, Registry manifest, and Showcase metadata while preserving `mcp-adv-netutils` package identifiers.
  - Compact `28px`/`24px` User Profile drawer surfacing read-only SQLite Diagnostic Stats from `netutilsjobs.db`.
  - CSP-safe cached OAW Pulse release feed integration in Studio with an automatic Update Available indicator badge.
  - Interactive Showcase `<oaw-pulse-feed>` grid paired with automated GitHub Actions Pulse telemetry publishing.

## [In Progress]

### NETUTILS-2-8 — Long-Horizon Historical Trending & Watcher Apache Parquet Archives

- **Wave / Target:** v2.8.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=true
- **Summary:** Adds pure-Go Watcher daily rollups exported to columnar Apache Parquet archives tagged with `vantage_id`, running alongside hot `netutilsjobs.db` SQLite retention and powering long-horizon latency, loss, and availability trend views.
- **Deliverables:**
  - Pure-Go Watcher daily rollup job exporting compact `.parquet` archive partitions without `CGO_ENABLED=1` dependencies.
  - Embedded `vantage_id` schema column across Parquet archives to prepare multi-site time-series correlation.
  - Dual-tier retention keeping recent operational state hot in `netutilsjobs.db` while offloading multi-month trends to Parquet.
  - Long-horizon historical trend visualizations in Studio and digest queries across archived date ranges.

## [Planned]

### NETUTILS-2-9 — Deadbolt-Gated Traffic Routing, Packet Sniffing & 72h Parquet Flow Digests

- **Wave / Target:** v2.9.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=false
- **Summary:** Introduces strictly bounded, Deadbolt-gated passive packet and flow inspection, interface traffic routing visibility, and `72h` Apache Parquet flow digest summaries with zero unencrypted raw payload persistence.
- **Deliverables:**
  - Deadbolt-gated passive packet and flow capture constrained by strict duration, packet-count, and CIDR Target Guard limits.
  - Local traffic routing table and interface path visibility integrated into diagnostic workflows.
  - Automatic `72h` rolling Parquet flow digest summaries capturing header and flow metadata without storing unencrypted raw payloads.

### NETUTILS-3-0 — Hub-and-Spoke Coordinator Host & Headless Remote Nodes

- **Wave / Target:** v3.0.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=true
- **Summary:** Delivers a Hub-and-Spoke Coordinator host and lightweight `--headless` remote probe nodes connected over Tailscale or WireGuard using `vantage_id`, enabling multi-point `vantage` latency, DNS, and routing comparisons across distributed sites.
- **Deliverables:**
  - Hub-and-Spoke Coordinator mode aggregating probe schedules, job digests, and node health from remote spokes.
  - Lightweight `--headless` remote probe binary mode designed for Tailscale and WireGuard mesh topologies.
  - Unified `vantage_id` tagging enabling side-by-side multi-point `vantage` latency, split-horizon DNS, and path comparisons.

### NETUTILS-3-1 — Outside-In Internet Vantage & Scoped Authorized Security Audits

- **Wave / Target:** v3.1.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=false
- **Summary:** Combines coordinated outside-in external internet vantage checks compared against internal LAN baselines with strictly scoped, target-guarded authorized security posture audits.
- **Deliverables:**
  - Outside-in external internet vantage probes correlated directly against local LAN and mesh baselines.
  - Strictly scoped authorized security posture audits gated by Deadbolt unlock and central CIDR Target Guard allowlists.
  - Consolidated differential exposure and posture reporting across internal and external vantages.
