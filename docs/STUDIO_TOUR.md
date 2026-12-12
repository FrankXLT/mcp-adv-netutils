# Reading Network Studio & Terminal Cards

**Advanced Network Utils w/ MCP** (`mcp-adv-netutils`, **v2.7.0**) renders every probe through one shared diagnostic core for browsers and terminals: the browser-based **Network Studio** (`/web`, or `/web?demo=1` for offline preview fixtures) and the **Three-Tier Terminal Card** engine (`default`, `quick`, `rich`) returned over CLI and MCP.

This tour walks through each Studio view, responsive viewport, and terminal card tier—explaining what every signal means and what exact next step to run when a metric shifts.

## 1. Responsive Layout, Navigation & User Profile Drawer

Network Studio adapts across three calibrated breakpoints without hiding core diagnostic controls:

- **Desktop (`1440px`)**: A pinnable **20-item left rail** organized into five operational groups (**Overview**, **Local Network**, **Path & Ping**, **Ports & Services**, **Web, DNS & Tools**) paired with a **28px sticky bottom Run Summary bar** showing live `HOST`, `GATEWAY`, `ACTIVE /24` count, `WAN` exit IP, and active target context.
- **Foldable & Tablet (`900px`)**: The left rail collapses cleanly into a **48px compact icon rail** while preserving full charts, multi-column tables, and inline timing whiskers.
- **Mobile (`390px`)**: Views stack into single-column cards with a slide-out hamburger drawer, full-width target controls, and touch-friendly pinned chips.
- **Topbar User Profile Drawer (`<dialog id="userProfileDrawer">`)**: A compact `28px`/`24px` **4-tab User Profile drawer** (`Settings`, `Security`, `About`, `Newsfeed`): **Settings** (2x2 **Color Theme**, **Spacing** `d2`/`d3`, **Unlock Timeout** `15m`/`30m`/`1h`/`4h`/`8h`, **History Storage** meter `256 MB`, and **Community Pulse Telemetry** opt-in toggle off by default in `studio_settings` with zero IPs/targets/results shared via `POST /api/telemetry`), **Security** (**Session status & Lock Studio** engaging `ManualHold` until explicit passphrase or passkey unlock, `ES256`/`EdDSA`/`RS256` WebAuthn **Passkeys** on `HTTPS` or `localhost`, and **Trusted Local IPs** with **`+ Trust Current IP`**), **About** (`Installed` vs `Latest` version comparison + `Check for Updates`, copyable **Upgrade Container** box, summary rows, quick links `Four-Layer Docs` / `GitHub` / `Report Issue`, and **Release Notes**), and **Newsfeed** (`GET /api/pulse` **Live Release** + `Update Available` badge, **Community Pulse** upstream pipeline health, distribution channels, and public metrics / standby, plus **Announcements & Roadmap** with `28px` **Refresh**).

<details>
<summary>900px Foldable layout — compact 48px icon rail</summary>

![Network Studio 900px foldable layout with compact 48px icon rail](assets/studio-foldable-900.png)

</details>

<details>
<summary>390px Mobile layout — single-column stacked cards and hamburger drawer</summary>

![Network Studio 390px mobile layout with single-column stacked cards](assets/studio-mobile-390.png)

</details>

> **Practical action when it shifts:** If the bottom `28px` **Run Summary** bar shows a jump in `GATEWAY` RTT or drops `ACTIVE /24` count unexpectedly, click **Info** in the left rail (or run `network_info`) before debugging upstream hosts.

## 2. Host Info & `/24` LED Occupancy Strip

![Network Studio Info dashboard with /24 LED occupancy strip](assets/studio-info-desktop.png)

The **Info** view summarizes local host health in three linked panels:

- **Host Path & Reachability**: Traces `This Host` (`192.0.2.50`) → `Default Gateway` (`192.0.2.1`, interface `eth0`) → `Public WAN` (`203.0.113.200`) with hop RTTs and resolver status dots (`Default Gateway`, `Local DNS`, `External DNS`, `WAN Reachability`).
- **`/24` Subnet Occupancy Strip**: Renders all `256` addresses of the selected `/24` (`192.0.2.0/24`) as an interactive LED grid color-coded by state (`Available`, `< 1 ms`, `Active`, `Slow`, `Down`) with distinct outlines for `Gateway` and `This Host`.
- **Interfaces & DNS Table**: Lists active NICs (`eth0`, `docker0`), link status, IP/CIDR, MAC (`Physical Hardware` vs `02:42:*` `Container / VM` bridge), MTU, and active DNS servers (`192.0.2.1`, `203.0.113.53`).

> **Practical action when it shifts:** When a `/24` LED shifts to **Slow** or **Down**, or `Local DNS` turns amber while `External DNS` stays green, pivot to **Local Network** (`recipe_lan_radar`) for MAC/ARP attribution or **Split DNS** (`recipe_diff_dns`) to isolate local resolver stalls.

## 3. Website & TLS (`Auto HTTP + HTTPS`) & Target Combobox

![Network Studio Website and TLS Auto HTTP and HTTPS view](assets/studio-http-auto-desktop.png)

On **Website and TLS** (`recipe_diff_http`), supplying a bare domain (`example.com`) defaults to **Auto (`HTTP + HTTPS`)**:

- **Concurrent Protocol Split**: Probes `http://` without following redirects (verifying `301 → HTTPS`) alongside `https://` (`200 OK · TLS 1.3`, TTFB vs Total time, and inline timing whisker).
- **Certificate Inspector**: Displays **TLS Valid / Expiring** status, days remaining, issuer leaf, negotiated cipher (`TLSv1.3 TLS_AES_256_GCM_SHA384`), expiration timestamp, and hostname verification (`Name Match: Verified`).
- **List / Split Evidence Drawer**: Switches between full-width tables and a side-by-side **Overview / Details / Raw** pane with one-click **Copy Summary** and **Copy Data**.

![Network Studio Saved and Recent Targets combobox popover](assets/studio-combobox-desktop.png)

Clicking `#targetInput` opens the **Saved & Recent Targets** combobox:

- **Pinned Bar & `Scan Pinned`**: Top chips (`Core Gateway`, `Public API Health`, `Split DNS Check`, `Public DNS Check`) filter or launch sequential **Scan Pinned** sweeps across critical hosts.
- **Scoped History**: Lists `★ Saved Destinations` above up to **15** tool-scoped `↺ Recent Hosts & IPs`, automatically separating single hosts from CIDR ranges (`192.0.2.0/24`) on subnet views.

> **Practical action when it shifts:** If **Website and TLS** flags `WARN` (`<= 14d` cert expiry floor) or `HTTP` fails to redirect to `HTTPS`, click **Split DNS** (`recipe_diff_dns`) to confirm both local and external resolvers point to the same edge IP, then check **Path Quality & MTU** (`recipe_path_autopsy`) if TTFB climbs while TLS stays fast.

## 4. Path Quality & MTU Waterfall & Silent-Hop Folding

![Network Studio Path Quality and MTU waterfall and silent-hop view](assets/studio-traceroute-desktop.png)

**Path Quality & MTU** (`recipe_path_autopsy`) unifies hop-by-hop MTR (`P1`, `P2`, `P3`, `AVG`, `LOSS`) and Path MTU Discovery into one waterfall table:

- **Silent Transit Folding**: Consecutive non-responding transit routers collapse into a single expandable row (`3 silent transit hops (2–4) — Expand`) so intermediate ICMP rate-limiting never buries the real bottleneck.
- **Per-Hop Timing Whiskers**: Each row plots probe min/avg/max spread horizontally (`TIMING`), highlighting jitter spikes and loss (`• 5.0%` at Hop 6 `198.51.100.44`) in amber or fault red.
- **Bottleneck & Path MTU Summary**: Right-hand summary isolates the first degraded hop (`Hop 6`, `Path MTU 1420 B`) so you know whether loss begins at the gateway, transit, or destination.

> **Practical action when it shifts:** If loss starts at Hop 1 (`192.0.2.1`), inspect local L2/NIC health in **Info** and **Local Network**; if **Path MTU** drops below `1500 B` with elevated Hop N loss, run **Multi-Point Ping** (`recipe_diff_ping`) or test TCP port reachability with **Port Scanner** (`tcp_port_scan`).

## 5. WAN Speed & Lag Under Load

![Network Studio WAN Speed and lag under load view](assets/studio-wanspeed-desktop.png)

**WAN Speed** (`wan_speed_test`) measures throughput and simultaneous unloaded-vs-loaded latency across three sequential phases:

- **Four-Tile Summary Strip**: Reports **Download** (`486.4 Mbps`), **Upload** (`118.9 Mbps`), **Idle Latency** (`14.2 ms`, `P95 17.8 ms`), and **Lag Under Load** (`A`, `+12.3 ms` added lag across `24` probe samples).
- **Phase Breakdown Table**: Compares `Idle Baseline`, `Download Loaded` (`+7.60 ms`), and `Upload Loaded` (`+12.3 ms`) median/P95 RTTs with inline latency bars.
- **Dual Synchronized ECharts**: Plots throughput (`Mbps`) above loaded RTT (`ms`) against the dashed `Idle Baseline` across `Idle`, `Download`, and `Upload` windows.

> **Practical action when it shifts:** If **Lag Under Load** drops to **`C`–`F`** (`>+60 ms` added lag) during upload or download saturation, switch to **iPerf3 Probe** (`iperf3_probe`) against a local or edge endpoint to separate LAN Wi-Fi/switch queueing from ISP uplink queue delays (bufferbloat).

## 6. Watcher 30-Day Timeline & Two-Tick Alerting

![Network Studio Watcher 30-day timeline and node groups](assets/studio-watcher-desktop.png)

**Watcher** turns scheduled `watchlist.yaml` checks and monitored Saved Destinations into a **30-day** availability dashboard:

- **KPI Strip**: Tracks `24h Uptime %` (`—` until scheduled ticks execute), `Active Problems` (targets currently in `Alerting`), `Saved Destinations` (`4 pinned · 5 monitored`), and `Saved History Size` (`1.8 MB of 256 MB`, dynamic `retention_days` limit).
- **Response Time & Health Timeline (`24h` / `7d` / `30d`)**: Plots `Average (ms)` vs `Peak (ms)` and `Warn / Fail` markers across 7-day raw ticks and 30-day compacted rollups.
- **Node-Grouped Watchlist & Assertions**: Groups checks by destination (`192.0.2.1`, `192.0.2.10`, `1.1.1.1`, `api.example.com`), displays assertion badges (`GET`, `HTTP 200-299`, `TLS >=14d`, `Body`), 8 real check dots (empty until polled), cadence labels (`Every 5m`, `Every 15m`, `Every 6h`), and plain status pills (`Pending`, `Healthy`, `1/2 failed`, `Alerting`).

> **Practical action when it shifts:** A **`1/2 failed`** pill marks a single transient miss—watch the next scheduled check or click the destination chip to re-run immediately. Once a target enters **`Alerting`**, open its node group to read the failing assertion (`TLS >=14d`, `Body`, or `Split DNS`) and trigger `recipe_diff_ping` or `recipe_diff_http` from the left rail.

## 7. Three-Tier Terminal Card Anatomy (`default`, `quick`, `rich`)

Every MCP tool and CLI recipe supports a `style` parameter (`default`, `quick`, `rich`, or `json`) generated by `internal/ascii` so AI chats and mobile terminals receive aligned, truncation-safe cards:

- **`[default]` (72 columns exact)**: Full-width banner + continuous `═` divider, aligned column table with protected numeric cells, and `job_id` footer for `render_run_digest` replay.
- **`[quick]` (`<= 40` columns)**: Mobile-safe stacked `key: value` rows with wrapped URLs and compact `job: <id> (<exp>)` footer.
- **`[rich]` (76 columns boxed)**: Double-line `╔═╗` frame wrapping the same data (`recipe_diff_ping [rich]` also adds a side-by-side `Trend:` / `Health:` / `Peak:` sparkline panel whenever `>= 3` samples exist).

The three cards below show the exact output of `recipe_diff_http` (`example.com`) across all three tiers:

### `[default]` — 72-Column Desktop & Chat Card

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

### `[quick]` — `<= 40`-Column Mobile & Narrow Sidebar Card

```text
[OK] WEBSITE & TLS 39ms
Tool: recipe_diff_http | Target:
example.com
────────────────────────────────────────
HTTP 301 redirects to HTTPS · HTTPS 200
(TLS 1.3)
Protocol: HTTP + HTTPS
Verdict: Redirect Verified
Status: OK
────────────────────────────────────────
[OK] http://example.com 301 → HTTPS
  4/7/-/5 16ms n/a
[OK] https://example.com
  200 OK · TLS 1.3 4/7/14/13 39ms
  valid (74d)
```

### `[rich]` — 76-Column Boxed Report Card

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ WEBSITE & TLS — Redirect Verified                              [OK] 39ms ║
║ Tool: recipe_diff_http | Target: example.com                             ║
╠══════════════════════════════════════════════════════════════════════════╣
║ HTTP 301 redirects to HTTPS · HTTPS 200 (TLS 1.3)                        ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Protocol: HTTP + HTTPS               Verdict: Redirect Verified          ║
║ Status: OK                                                               ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   Endpoint            Verdict          Phases    Total Cert         ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [OK]   http://example.com  301 → HTTPS      4/7/-/5   16ms  n/a          ║
║ [OK]   https://example.com 200 OK · TLS 1.3 4/7/14/13 39ms  valid (74d)  ║
╚══════════════════════════════════════════════════════════════════════════╝
```

> **Practical action when it shifts:** When a `[default]` or `[quick]` card flags `[WARN]` or `[FAIL]`, re-run with `style="json"` or pass the footer `job_id` to `render_run_digest` (with `style="rich"` or `style="json"`) to inspect raw phase timings and full error payloads without repeating the network probe.
