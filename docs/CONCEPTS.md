# Use Cases & Core Concepts

Understanding five core abstractions lets you move effortlessly between **Network Studio (`/web`)**, MCP chat prompts, and scheduled automation.

## 1. Smart Target Handling & `Auto (HTTP + HTTPS)`

Rather than making users memorize whether a tool wants a bare IP, CIDR, or URL scheme, Network Studio uses a single shared target input (`#targetInput`, format hint `Hostname, IP, or URL` — starting blank in live mode for host tools and pre-filling only detected `/24` subnets on LAN/IP tools) backed by smart URL paste normalization:

- Paste `https://api.example.com:8443/health` into **Port Scanner** or **Traceroute**, and the UI extracts host `api.example.com` while populating port `8443` in **Options** automatically.
- On **Website and TLS** (`recipe_diff_http`), **Auto (`HTTP + HTTPS`)** is the default mode whenever you supply a bare host/domain: it probes `http://<host>` (checking for a `301`/`302`/`307`/`308` redirect to HTTPS without following) and `https://<host>` (measuring DNS, TCP, TLS, TTFB, Total time, cipher suite, issuer leaf, and certificate days remaining) concurrently.
- **14-Day TLS Expiry Floor**: Certificates expiring in `<= 14 days` (or below an explicit `min_tls_days` assertion) trigger `WARN` (`Cert Expiring Soon`) automatically, keeping modern 30–60 day ACME renewals green until attention is genuinely needed.

## 2. Diagnostic Recipes vs Core Probes

| Layer | Examples | When to Use |
| :--- | :--- | :--- |
| **Built-In Utilities (15)** | `network_info`, `ip_subnet_calc`, `local_dns_query`, `tls_certificate_check`, `ping`, `whois_query` | Inspecting a single protocol step, DNS record sweep (`AUTO`), or subnet math |
| **Active L2–L7 Probes (8)** | `arp_neighbor_sweep`, `mtr_path_quality`, `mtu_path_probe`, `geo_ping`, `iperf3_probe`, `wan_speed_test`, `tcp_port_scan`, `wol_wake` | Gathering raw neighbor tables, multi-region RTT (`GLOBALPING_TOKEN`), multi-path hops, or throughput and lag under load (bufferbloat) |
| **Diagnostic Recipes (8)** | `recipe_diff_ping`, `recipe_path_autopsy` (**Path Quality & MTU**), `recipe_diff_dns`, `recipe_diff_http`, `recipe_lan_radar`, `recipe_host_card`, `recipe_diff_snapshot`, `recipe_wake_verify` | Diagnosing cross-layer symptoms concurrently in one tool call |

## 3. Three-Tier Pure-Go ASCII Styles (`style`)

Every CLI and MCP tool renders deterministic monospace cards tailored to screen width and token budget:

| Style | Width / Budget | Ideal Context | Visual Rules |
| :--- | :--- | :--- | :--- |
| **`default`** | **72 columns** exact | Desktop chats & automated terminal digests | Full-width banner + continuous `═` divider, aligned column tables with protected numeric cells, compact footers |
| **`quick`** | **`<= 40` columns** | Phones (`390px` screens) & narrow sidebars | Stacked `key: value` rows, non-clipping wrapped URLs, compact subnet ranges (e.g. `198.51.100.1–.254`), `job: <id> (<exp>)` |
| **`rich`** | **76 columns** boxed | Reports & side-by-side trend reviews | Double-line `╔═╗` frame + side-by-side `Trend:` / `Health:` / `Peak:` / `Legend:` panel rendered strictly on multi-sample series (`>= 3` values) |
| **`json`** | **`< 18.5 KB`** (`18,944B`) | Machine piping & custom scripts | Full structured envelope, trimmed cleanly if row counts exceed budget, preserving summary metrics and health |

## 4. Saved Destinations, Recent Targets & Pinned Sweeps

Bookmarks persist in the `saved_destinations` table inside `netutils_jobs.db` (`manage_saved_destinations` or `/web` **Saved Destinations + Recent Hosts & IPs** combobox):

- Clicking `#targetInput` reveals **`★ Saved Destinations`** above up to **15** tool-scoped **`↺ Recent Hosts & IPs`**, filtering automatically between single hosts and CIDR blocks (`local-network`, `subnet-scan`, `ip-calc`).
- Pinning critical hosts places one-click filter chips in the top **Pinned** bar; **Scan Pinned** probes all pinned destinations sequentially with live elapsed progress.
- Every live run is stored for **30 days** (`netutils_jobs.db`, hourly cleanup capped at **256 MB** by default) so `render_run_digest` or the **Past Run** drawer can re-pull or compare historical runs side-by-side (`Run Again & Compare`).

## 5. Two-Doorway Security, Multi-Mode Deadbolt & Two-Tick Watcher

- **Two Doorways**: Remote clients authenticate on `/{PATH_SECRET}/mcp` (and `/web`), while local LAN appliances can use `/lan/{LAN_MCP_TOKEN}/mcp` or `/sse` guarded by RFC1918 source checks and proxy-header rejection. Unauthenticated `GET /healthz` exposes liveness only.
- **Multi-Mode Deadbolt (Passphrase, Passkeys & Trusted IPs)**: Supplying `PASS_HASH` locks sensitive mutation, LAN-discovery, and unredacted tools behind a clean **Passphrase** lock screen. Sessions can be unlocked via voice-normalized Passphrase (`unlock_netutils` or `/web` lock gate), **One-Tap Passkeys** (`ES256`/`EdDSA`/`RS256` stored permanently in SQLite over HTTPS or `localhost`), or **Trusted Local IPs & Subnets** (`--trusted-ips`, `--trusted-proxies`, or `+ Trust Current IP`). The sliding unlock timeout defaults to **30 minutes** and can be configured across **`15m` / `30m` / `1h` / `4h` / `8h`** inside the unified **4-tab User Profile** slide-over drawer (`Settings`: 2x2 Color Theme, Spacing, Unlock Timeout, History Storage meter `256 MB`, and opt-in Community Pulse Telemetry toggle off by default in `studio_settings` with zero IPs/targets/results shared; `Security`: Passkeys `ES256`/`EdDSA`/`RS256`, Trusted Local IPs `+ Trust Current IP`, and Manual Deadbolt Hold; `About`: `Installed` vs `Latest` version check, copyable Upgrade Container box, summary rows, quick links `Four-Layer Docs` / `GitHub` / `Report Issue`, and Release Notes; `Newsfeed`: Live Release, Community Pulse upstream pipeline health / distribution channels / public metrics or standby, and Announcements & Roadmap). Invoking **Lock Studio** or `lock_netutils` seals the session immediately and engages a **Manual Deadbolt Hold** so even trusted IPs stay locked until explicitly unlocked.
- **Two-Tick Alert Watcher**: Scheduled checks (`watchlist.yaml` or monitored Saved Destinations) ignore a single transient hiccup (`"1/2 failed"`) and raise a persistent **`Alerting`** state (with `cron_incidents` log entry) only after **two consecutive failed checks**. Newly added destinations show **`Pending`** (`Not run yet`) with blank latency and uptime until their first scheduled check runs. For operational engineering invariants (`WF-01..WF-08`), see [WORKFLOWS.md](WORKFLOWS.md).
