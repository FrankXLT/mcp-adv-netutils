# Roadmap — Advanced Network Utils w/ MCP

## [Shipped]

### NETUTILS-2-6 — Compact Profile Drawer, Deadbolt Trusted IPs & OAW Three-Route Showcase

- **Wave / Target:** v2.6.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=false
- **Summary:** Ships Deadbolt Trusted Local IP CIDR allowlists, WebAuthn passkey enrollment and unlock, manual Deadbolt lock hold, full 38-tool MCP catalog parity across Studio and CLI, and a three-route OAW Projects Showcase (`Overview`, `Interactive Demo`, `Four-Layer Docs`).
- **Deliverables:**
  - Deadbolt Trusted Local IP CIDR rules allowing scoped passwordless local LAN access while preserving remote lock enforcement.
  - WebAuthn passkey authentication and explicit manual lock hold controls in the Studio security workflow.
  - Complete 38-tool MCP catalog parity across `/web` Network Studio, `stdio`, and HTTP doorways.
  - Three-route OAW Projects Showcase (`Overview`, `Interactive Demo`, and `Four-Layer Docs`) with static client-side demonstrations and unified documentation.

### NETUTILS-2-7 — Rebrand to Advanced Network Utils w/ MCP, 4-Tab User Profile Drawer, OAW Pulse News & Community Stats

- **Wave / Target:** v2.7.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=true
- **Summary:** Rebrands the display identity to Advanced Network Utils w/ MCP and ships a right-edge 28px/24px 4-Tab User Profile Drawer (`Settings`, `Security`, `About`, `Newsfeed`) with zero tool-run counters inside the drawer, CSP-safe server-cached OAW Pulse Newsfeed & Community Pulse project stats (`/v1/metrics/public`, `/v1/pipelines/status`, distribution channels) via `GET /api/pulse`, explicit opt-in Anonymous Telemetry (`telemetry_opt_in` in SQLite `studio_settings` -> `POST /api/telemetry` -> `/v1/web-event`), a Showcase `<oaw-pulse-feed>` grid, and GitHub Actions Pulse telemetry.
- **Deliverables:**
  - Display rebrand to `Advanced Network Utils w/ MCP` across Studio UI, Registry manifest, and Showcase metadata while preserving `mcp-adv-netutils` package identifiers.
  - Right-edge `28px`/`24px` 4-Tab User Profile Drawer (`Settings`, `Security`, `About`, `Newsfeed`) with zero tool-run counters inside the drawer, `Installed` vs `Latest` version check, copyable `Upgrade Container` box, and expandable Release Notes.
  - CSP-safe server-cached **OAW Pulse** Newsfeed & **Community Pulse** project stats (`/v1/metrics/public`, `/v1/pipelines/status`, distribution channels) via `GET /api/pulse` with an automatic **Update Available** indicator badge.
  - Explicit opt-in **Anonymous Telemetry** (`telemetry_opt_in` stored in SQLite `studio_settings`, off by default, posting aggregate app events via `POST /api/telemetry` to `/v1/web-event` with `User-Agent: mcp-adv-netutils/<ver>`, never sending IPs, hostnames, targets, or scan results), alongside the Showcase `<oaw-pulse-feed>` grid and GitHub Actions Pulse publishing.

## [In Progress]

## [Planned]

### NETUTILS-2-8 — Long-Horizon Historical Trending & Watcher Apache Parquet Archives

- **Wave / Target:** v2.8.0
- **Project / Pillar:** mcp-adv-netutils | projects
- **Visibility / Pinned:** public | pinned=true
- **Summary:** Adds pure-Go Watcher daily rollups exported to columnar Apache Parquet archives tagged with `vantage_id`, running alongside hot `netutils_jobs.db` SQLite retention and powering long-horizon latency, loss, and availability trend views.
- **Deliverables:**
  - Pure-Go Watcher daily rollup job exporting compact `.parquet` archive partitions without `CGO_ENABLED=1` dependencies.
  - Embedded `vantage_id` schema column across Parquet archives to prepare multi-site time-series correlation.
  - Dual-tier retention keeping recent operational state hot in `netutils_jobs.db` while offloading multi-month trends to Parquet.
  - Long-horizon historical trend visualizations in Studio and digest queries across archived date ranges.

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
