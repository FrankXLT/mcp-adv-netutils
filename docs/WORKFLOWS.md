# Advanced Network Utilities (`mcp-adv-netutils`) — User Workflows & Operational Baseline

> **Baseline Metadata**: `workflow_delta=update_existing` · **Bound Workflows**: `WF-01`, `WF-02`, `WF-03`, `WF-04`, `WF-05`, `WF-06`, `WF-07`, `WF-08`

This document defines the primary user journeys, operational workflows, responsive layout contracts, and verification invariants for **Advanced Network Utilities** (`mcp-adv-netutils`). It provides a plain-language baseline so AI assistants (Gemini Web/Mobile, Antigravity, and subagents) and human operators share an exact understanding of **who uses the server, how diagnostic ladders, Saved Destinations, and cron watchlists behave, and what safety boundaries apply across devices**.

---

## The User & Multi-Channel Operating Model

- **The Operator**: Manages multi-VLAN lab and production networks (for example, LAN, container macvlan, managed switch uplinks, and mobile WireGuard split-tunnels) from a folded phone (`390px`), unfolded foldable tablet (`900px`), or desktop browser (`1440px+`), as well as via conversational MCP clients.
- **Conversational & IDE Clients**: Issue read-only or deadbolt-gated MCP tool calls (`35` registered tools) over Streamable HTTP / SSE, remote `/{PATH_SECRET}/mcp`, or local `--stdio`, receiving deterministic monospace ASCII cards (`default`, `quick`, `rich`) or compact `json` payloads (`< 18.5 KB`).
- **The Operator Studio (`/web`, header title `"Network Studio"`)**: Embedded 4-theme web interface compiled directly into the pure-Go binary (`//go:embed`), using a 17-item adaptive Left Tool Rail, Edge-to-Edge `1px` Hairline Master-Detail Split (`List | Chart | Split` workbench docking the Row Detail Inspector in the right Split pane), Joined `40px` Command Bar (concise `<= 14`-char pickers), Sticky Bottom Telemetry Footer, standalone Apache ECharts (`renderer: 'svg'`) reserved for continuous **Ping** packet waveforms and **Watcher** timelines, row-aligned **Inline Timing Whiskers / sparkbars**, plain everyday copy (zero terminal ASCII boxes or jargon), and Saved Destinations persisted in `netutils_jobs.db`.

---

## Common Terms Glossary

- **Advanced Network Utilities**: The spelled-out display title used across the `46px` `OAW Projects` navigation bar, project switcher menu, documentation headings, and project cards (while `mcp-adv-netutils` stays strictly inside monospace code pills, image tags, and terminal commands).
- **Diagnostic Recipes & Built-In Utilities**: Coordinated multi-probe workflows (`recipe_*`) and core host utilities (`network_info`, `ip_subnet_calc`) exposed in MCP/CLI directly and grouped cleanly across `/web` (`Info`, `Watcher`, `Local Network`, `Subnet Scanner`, `IP Calculator`, and dedicated path, port, discovery, DNS, HTTP/TLS, Whois, and Wake tools), covering differential probes (`recipe_diff_ping`, `recipe_diff_dns`, `recipe_diff_http`, `recipe_diff_snapshot`) and multi-layer L2–L7 ladders (`recipe_host_card`, `recipe_lan_radar`, `recipe_path_autopsy`, `recipe_wake_verify`, plus `render_run_digest`).
- **Three-Tier ASCII Styles**: Deterministic monospace output modes (`style`) used exclusively across CLI and MCP terminal callers (`default` `72` columns exact with right-aligned status badges, `quick` `<= 40` columns borderless for `390px` mobile chat, `rich` `76` columns boxed TUI, and `json` `< 18.5 KB` wire cap with `FAIL`/`WARN` rows sorted first). (`/web` and `/demo/` replace terminal ASCII output with row-aligned timing whiskers, Ping/Watcher ECharts, `List | Chart | Split` toggles, and Markdown/TSV copy buttons.)
- **Saved Destinations**: Persistent SQLite bookmarks (`saved_destinations` table in `netutils_jobs.db`, managed via `manage_saved_destinations` or `/web`) storing a friendly name, target (`IP`, `hostname`, `CIDR`, or `URL`), category (`Core`, `Website & API`, `LAN`, `Servers & NAS`, `Containers`, `Remote`), optional MAC address, default check, pinned toggle (1-click quick bar + **Scan Pinned**), and scheduled-monitoring toggle synced with the cron watchlist.
- **Cron Watchlist**: Scheduled recurring Diagnostic Recipes and single checks defined in `watchlist.yaml` and executed in-process via pure-Go `robfig/cron/v3` (`SkipIfStillRunning`) or single-shot via `--run-watchlist-once` for `systemd` timers.
- **Retained Job Archive & LAN Device Ledger**: Pure-Go WAL SQLite database (`netutils_jobs.db` via `modernc.org/sqlite`, `?mode=ro` for readers) storing every manual, MCP, and cron incident run under a stable `job_id` with explicit `expires_at` timestamps (`30d` default retention re-pullable via `get_job_report`, `7d -> 30d` two-stage down-aging for healthy `*/5m` cron ticks, hourly TTL reaper + `PRAGMA incremental_vacuum`, and `--max-store-mb 256` **Saved History Size** cap), plus persistent `lan_devices` (`first_seen`/`last_seen`) history.
- **Alerts After 2 Failed Checks**: Stability rule (known internally as alert hysteresis) requiring at least `2` consecutive non-OK cron ticks before flipping status alerts or webhook states, preventing single-packet jitter from triggering false alarms.
- **Thirty-Minute Passphrase Deadbolt**: Voice-normalized SHA-256 passphrase lock (`PASS_HASH`, trimmed/lowercased with whitespace collapsed and dictation punctuation stripped, verified via `crypto/subtle.ConstantTimeCompare`) keeping remote HTTP MCP and `/web` fail-closed for sensitive or mutating actions until unlocked for `30m` via `unlock_netutils` (or relocked via `lock_netutils`), while allowing optional redacted aggregate cron summaries when locked.
- **Two-Doorway Setup**: Segmented transport architecture pairing the remote Deadbolt-guarded `/{PATH_SECRET}/mcp` + `/web` doorway with the LAN-only `/lan/{LAN_MCP_TOKEN}/mcp` and backward-compatible `/sse` Streamable HTTP doorway (rejecting proxy forwarding headers and non-RFC1918 peers), plus `--stdio` container mode.
- **Operator Studio (Header: `"Network Studio"`)**: Embedded 4-theme web application (`/web` with `Pure White`, `Warm Paper`, `Dark Paper`, and `Dark` themes plus Comfortable `d2` / Compact `d3` density) compiled into the Go binary (`//go:embed`) with a 17-item Left Tool Rail, Edge-to-Edge `1px` Hairline Master-Detail Split (`List | Chart | Split` workbench docking the Row Detail Inspector in the right Split pane), Joined `40px` Command Bar (concise `<= 14`-char pickers), `32×8` Tonal Micro-LED Strip, Horizontal Vector Path Schematic, Inline Timing Whiskers / sparkbars, quiet `6px` status dots, Sticky Bottom Telemetry Footer, bundled Apache ECharts (`renderer: 'svg'`, reserved strictly for continuous **Ping** packet waveforms and **Watcher** timelines), and zero-backend `?demo=1` preview opened from a zero-height topbar `DEMO` popover with one-click Return to Live Mode.

---

## Workflow 1: WF-01 — Conversational & Differential Outage Triage (`recipe_diff_ping` & Core Tools)

### User Goal
The operator notices a sluggish service, dropped tunnel, or unreachable host from mobile or IDE chat and wants an immediate, deterministic answer showing *where* packets stopped and *which direction* failed—without raw log sprawl or false negatives from ICMP-filtering hosts.

### Triggers & End-to-End Steps
1. **Trigger**: User asks in chat (*"Why is `example.com` or my tunnel unreachable?"*) or runs `recipe_diff_ping` / `recipe_path_autopsy` / core L2–L7 probes (`ping`, `traceroute`, `mtu_path_probe`, `mtr_path_quality`, `tcp_port_scan`, `tls_certificate_check`, `local_dns_query`, `remote_dns_query`, `dns_reverse_batch`, `network_info`, `ip_subnet_calc`).
2. **Parallel Differential Ladder (`recipe_diff_ping`)**:
   - Executes `[1] Local Adapter -> [2] LAN Gateway -> [3] WireGuard/WAN Peer -> [4] Public DNS + Target` in parallel alongside a TCP `RST`/`SYN-ACK` check and L2 ARP neighbor check.
   - Reports explicit `probe_mode` (`icmp` vs `tcp_fallback`), recognizing that a TCP `RST` proves bidirectional L3 routing is healthy even when `100%` of ICMP echo replies are filtered.
3. **Hardened Core Tool Execution, 30-Hop ECMP Path Probing, DNS `AUTO` Sweep & Plain-Language `/web` Views**:
   - `ping` isolates per-call Echo ID/sequence numbers and reads IPv4/IPv6 TTL control messages.
   - `traceroute` and `mtr_path_quality` reject leading `-` targets, insert `"--"`, bound concurrent hop PTR lookups, scale up to **30 hops** using Linux `IP_RECVERR` error queues and **ECMP multi-path responder aggregation**, and accept `protocol: auto|udp|icmp|tcp` (`ICMP -> TCP 443/80 -> UDP` auto-fallback).
   - `mtr_path_quality` executes fast parallel per-TTL MTR waves using unique per-hop/per-cycle `(ID, Seq)` conntrack isolation and trailing-hop trim, while separating silent CoPP transit routers (`silent_transit_hops`, `*` hops) from real destination packet loss (`dest_loss_pct`) so reached paths are never false-failed for silent transit routers.
   - `local_dns_query`, `remote_dns_query`, and `split_dns_audit` support **`AUTO` parallel multi-record sweeping** across `A|AAAA|CNAME|MX|NS|TXT|SOA`, returning structured `ParsedSOA`, `RawText`, and per-record `RecordTimings`.
   - `network_info` inspects local host interfaces, active IPv4/IPv6 CIDRs, MAC addresses, gateways, and DNS servers; `ip_subnet_calc` computes network/broadcast/wildcard/usable ranges, host capacity, supernets, and subnet splits.
   - `tcp_port_scan` supports named presets (`common`, expanded `homelab`, `web`, `iot`; default `common`) with single-resolution `DialContext`.
   - `tls_certificate_check` validates against `x509.SystemCertPool()` plus wire intermediates, supports `Ed25519` keys, and populates the leaf certificate `Issuer` in both `tls_certificate_check` (`Checked 1 HTTPS endpoint — healthy`) and `recipe_diff_http`; single-URL `recipe_diff_http` omits redundant `Endpoints` fallback boxes, while `2+` URLs render an 8-column table (`URL | Status | DNS | TCP | TLS | First Byte | Total | Issuer`) with zero `(+N more)` strings.
   - `dns_reverse_batch` caps batches at `256` validated IPs.
   - Single-tool `/web` headers report real non-zero elapsed lookup duration (`elapsed_ms` / `duration_ms`), structured charts, and plain-language tables (headers such as `Record Type | Host | Answer | TTL` and `Port | Service | State | Connect Time`) with zero raw `JSON.stringify` dumps or camelCase keys.
4. **ASCII / JSON Formatting**: Renders `default` (`72` cols exact with right-aligned `[OK]`/`[WARN]`/`[FAIL]` status badge and full untruncated `job_id`), `quick` (`<= 40` cols), `rich` (`76` cols), or `json` (`< 18.5 KB` with `FAIL`/`WARN` rows sorted first), storing the run in `netutils_jobs.db` with a `job_id`.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- **`390px` (Folded Phone)**: Callers request `style="quick"` (`<= 40` columns borderless) so monospace cards never wrap mid-row on narrow phone screens.
- **`900px` (Unfolded Tablet)**: Standard `style="default"` (`72` columns) fits cleanly inside chat panes and side-by-side panels.
- **`1440px+` (Desktop)**: `style="default"` (`72` cols) or `style="rich"` (`76` cols boxed TUI) renders full 30-hop ladders and latency bars without clipping.

### Verification Invariants
- Central CIDR target guard (`--allow-cidrs` / `--deny-cidrs`) runs on all resolved IPs and unconditionally blocks `169.254.0.0/16` cloud metadata addresses.
- `mtr_path_quality`, `traceroute`, and `recipe_path_autopsy` support up to 30 hops (`IP_RECVERR` + ECMP responders + `protocol: auto|udp|icmp|tcp`) and preserve `silent_transit_hops` vs `dest_loss_pct` separation so `*` CoPP transit hops do not trigger false path failures when destination reachability is intact.
- `style="quick"` lines never exceed `40` characters; `style="default"` never exceeds `72` columns with header status badge flush to col `72`; `style="rich"` never exceeds `76` columns; `style="json"` stays `< 18.5 KB`.
- Single-tool `/web` headers report real non-zero elapsed lookup duration (`elapsed_ms` / `duration_ms`), populated leaf TLS `Issuer` values, plain-language headers, single-URL `recipe_diff_http` without redundant `Endpoints` fallback boxes, and `2+`-URL 8-column comparison tables (`URL | Status | DNS | TCP | TLS | First Byte | Total | Issuer`) with zero `(+N more)` strings, raw `JSON.stringify`, or camelCase keys.

---

## Workflow 2: WF-02 — Fused LAN Discovery & Before/After Snapshot Diffs (`recipe_lan_radar` & `recipe_diff_snapshot`)

### User Goal
The operator wants to audit active devices on a local or cross-VLAN subnet—or capture a clean baseline before plugging in a new appliance or spinning up containers and immediately see only what was added, removed, or changed.

### Triggers & End-to-End Steps
1. **Trigger**: User asks to sweep a subnet, identify unknown MAC addresses, or compare current LAN state against a saved baseline (`recipe_lan_radar`, `arp_neighbor_sweep`, `mdns_ssdp_discover`, `snmp_switch_port`, `recipe_diff_snapshot`, `recipe_wake_verify`).
2. **Fused Multi-Protocol Discovery (`recipe_lan_radar`) & Cross-VLAN `Routed` Promotion**:
   - Combines OS/ARP neighbor discovery (`mdlayher/arp`), the embedded `39,800+` IEEE OUI registry (`//go:embed`), concurrent batch reverse DNS (`dns_reverse_batch`), bounded mDNS (`hashicorp/mdns`), SSDP + **`UPnP XML`** device description metadata, UDP 137 **`NetBIOS NBSTAT`** name/workgroup queries, opt-in cross-VLAN TCP open/refused liveness probing (`tcp_probe` when a CIDR is passed) across expanded `homelab` ports, and read-only SNMP switch port correlation (`gosnmp`).
   - **Cross-VLAN `Routed` Host Promotion & `subnet_24` LEDs**: When L2 ARP is empty across VLANs, hosts discovered via mDNS, SSDP-UPnP, NetBIOS, or TCP open/refused probes are promoted into the **`Routed`** (`Routed Hosts`) segment and plotted as `routed` dots in the `subnet_24` Micro-LED strip alongside `Physical Hardware` and `Containers & VMs`.
   - Persists discovered endpoints into SQLite `lan_devices` (`first_seen` / `last_seen` timestamps) inside `netutils_jobs.db`.
   - Separates physical hardware endpoints (`[PHYSICAL - UAA]` in CLI/MCP) from containers/VMs (`[DOCKER/VM - LAA]`, `02:42:...` in CLI/MCP; labeled **`Virtual MAC (Docker / VM)`** in `/web` `Local Network`) and **`Routed`** cross-VLAN hosts.
   - `/web` drops the redundant 4-row ARP metric fallback table when neighbor rows are absent, and equips **Bonjour Browser** / **UPnP Scanner** (`mdns_ssdp_discover`) with a client-side filter box (replacing synthetic target/star Command Bar inputs), DNS-SD label unescaping, Cast/Matter TXT friendly names (`fn`/`md`/`ty`/`model`), service deduplication, a hidden single-mode `Protocol` column, and a **`Group by Host`** toggle.
3. **Before/After Diffing (`recipe_diff_snapshot`)**:
   - Saves named snapshots in `netutils_jobs.db` and compares subsequent sweeps, highlighting only **`[+] ADDED`**, **`[-] REMOVED`**, and **`[~] CHANGED`** entries.
4. **Wake-on-LAN Verification (`recipe_wake_verify`)**:
   - Sends a 102-byte UDP magic packet (`wol_wake`) and polls ARP/TCP/ICMP liveness to confirm wake completion on physical hardware endpoints.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- **`390px`**: `style="quick"` collapses Physical vs Container/VM counts and diff markers (`[+]`, `[-]`, `[~]`) to `<= 40` columns; `/web` stacks segment filter chips (`All` / `Physical` / `Routed` / `Virtual`), discovery filter input, and **`Group by Host`** toggle cleanly.
- **`900px` & `1440px+`**: Displays grouped Physical Hardware, Routed Hosts, and Containers & VMs sections with vendor names, NetBIOS/UPnP/Cast/Matter friendly names, `first_seen`/`last_seen`, IPs, PTR hostnames, `subnet_24` `routed` LED strip dots, and switch port mappings.

### Verification Invariants
- Embedded IEEE OUI resolution requires zero outbound internet API calls.
- Cross-VLAN discovery promotes mDNS, SSDP-UPnP, NetBIOS, and TCP open/refused hosts into **`Routed`** when L2 ARP is empty, and `subnet_24` renders `routed` LED strip dots when `tcp_probe` is enabled on a CIDR sweep.
- Snapshot diffs suppress unchanged rows and isolate `[+] ADDED`, `[-] REMOVED`, and `[~] CHANGED` deltas.
- Read-only SNMP queries never issue `SNMP SET` mutations.
- `/web` `Local Network` drops the redundant 4-row ARP metric fallback table, labels locally administered containers/VMs strictly as **`Virtual MAC (Docker / VM)`**, and omits **Wake** on virtual/locally administered container rows (physical hardware rows only).
- **Bonjour Browser** / **UPnP Scanner** use a client-side filter box (without synthetic target/star controls), unescape DNS-SD names, resolve Cast/Matter `fn`/`md`/`ty`/`model` TXT friendly names, deduplicate services, hide the single-mode `Protocol` column, and support **`Group by Host`**.

---

## Workflow 3: WF-03 — Redesigned Operator Studio (`/web`) Across `390px`, `900px` & `1440px`

### User Goal
The operator opens `/web` (`"Network Studio"` header title) in a browser to navigate all 17 diagnostic tools and utilities from the Left Tool Rail, launch checks via the Joined `40px` Command Bar (with concise `<= 14`-char pickers), switch effortlessly across the Edge-to-Edge `1px` Hairline Master-Detail Split (`List | Chart | Split` workbench docking the Row Detail Inspector in the right Split pane), pivot from any Row Detail Inspector entry, inspect host adapters or CIDR splits, act directly on discovered LAN devices, or review historical check runs across mobile, foldable, and desktop screens.

### Triggers & End-to-End Steps
1. **Trigger**: User navigates to `/web` (live authenticated session) or `/web?demo=1` (zero-backend static/demo preview with sanitized sample telemetry).
2. **Pre-Unlock Gate (`PASS_HASH` Active) & Boot `?passphrase=` Scrub**:
   - Displays a distraction-free passphrase unlock screen (`Network Studio Locked`, `Locked` badge) with a 1-tap link to sanitized `?demo=1` sample mode and optional redacted aggregate cron health status.
   - If booted with a `?passphrase=` query parameter, `/web` immediately scrubs `?passphrase=` from the address bar via `history.replaceState` on boot (auto-unlocking the session if locked) so credentials never linger in browser history or bookmarks.
3. **17-Item Left Tool Rail (`N1` Adaptive), Joined `40px` Command Bar & Sticky Bottom Telemetry Footer**:
   - **Adaptive Left Tool Rail (`17` items across `5` groups)**: **`Overview`** (**`Info`**, **`Watcher`**), **`Local Network`** (**`Local Network`**, **`Subnet Scanner`**), **`Path & Ping`** (**`Ping`**, **`Multi-Point Ping`**, **`Traceroute`**, **`Path Autopsy`**), **`Ports & Services`** (**`Port Scanner`**, **`UPnP Scanner`**, **`Bonjour Browser`**), and **`Web, DNS & Tools`** (**`DNS Lookup`**, **`Split DNS`**, **`Website and TLS`**, **`Whois`**, **`Wake on LAN`**, **`IP Calculator`**). Defaults to a **`48px` Compact Icon Rail** across `900–1180px` foldable widths.
   - **Joined `40px` Command Bar & Gboard Target Normalization**: Unified `40px` top execution bar joining **`#cmdModeSelect`** (concise `<= 14`-char mode/protocol/preset picker), target input (`autocapitalize="none"`, `autocorrect="off"`, `spellcheck="false"`, `inputmode="url"`, collapsing accidental Gboard dot-spaces and lowercasing domains while preserving URL path/query case), **Save Destination** star button, **`Options`** popover (`#cmdOptionsPopover` for `Port Group`/custom ports, `Max Hops`, `Wake` MAC chips, `IP Calculator` split/supernet fields, and `Local Network` filter/segment/baseline controls), **`List | Chart | Split`** workbench view toggle, and **`Run Check`** trigger.
   - **Sticky Bottom Telemetry Footer**: Persistent status strip displaying active target, Deadbolt lock state, store size, and quick summary telemetry inside a **`100dvh` viewport-locked** shell with `env(safe-area-inset-bottom)` clearance.
4. **Clickable Hero KPI Triage Strip (`4` Keyboard-Accessible Cards inside `Watcher`)**:
   - Bounded gauge card strictly for **`24h Uptime %`** (`0–100%`, single-line title preventing `"%"` wrap on narrow screens; displays **`—`** with subtext **`No scheduled checks yet`** when `0 / 0` scheduled checks exist so an unconfigured store never looks like an outage). Clicking opens **`Watcher`** and scrolls to **`Scheduled Checks & Destination Uptime`**.
   - Trackless interactive `.va-kpi-card` shortcuts for unbounded metrics: **`Active Problems`** (opens **`Watcher`** -> **`Scheduled Checks & Destination Uptime`**), **`Saved Destinations`** (opens the unified **Saved Destinations** `<dialog>` manager, or **`+ Add Destination`** if none exist), and **`Saved History Size`** (`X.X MB of 256 MB`, opens **`Watcher`** -> **`Past Check Runs`**).
5. **Workspace Views (`Info`, `Watcher`, `Local Network`, `IP Calculator`, Diagnostic Tools) & Master-Detail Inspector**:
   - **`Info`**: Displays live `network_info` host interfaces, gateways, DNS servers, a **`32×8` Tonal Micro-LED Strip** mapping active vs. unused addresses across the local `/24`, and a **Horizontal Vector Path Schematic** summarizing local gateway and DNS path topology.
   - **`IP Calculator`**: Interactive `ip_subnet_calc` workbench with CIDR input, split/supernet controls in `Options`, network/broadcast/wildcard/usable range cards, and a **visual split bar** for dividing subnets cleanly.
   - **Pinned Bar & Diagnostic Tool Workspaces (`Path & Ping`, `Ports & Services`, `Web, DNS & Tools`)**:
     - Top **`Pinned`** bar (`#pinnedBarCard`) with **`Manage`**, **`+ Add`**, and **`Scan Pinned`** directly above the Joined `40px` Command Bar.
     - Selecting any tool in the 17-item N1 Left Rail updates **`#cmdModeSelect`** (for example, `ICMP Echo` / `TCP 80/443` / `HTTP Probe` for Ping, `Auto` / `UDP` / `ICMP` / `TCP` for Traceroute, `AUTO` record sweep for DNS Lookup, `HTTP + TLS` / `TLS Only` / `HTTP Only` for Website and TLS, `Wake & Verify` / `Magic Packet` for Wake on LAN) and context-specific **`Options`** (`#cmdOptionsPopover`), while unified native `<dialog>` **Saved Destinations** management eliminates duplicate destination sections on the workspace canvas.
     - Plain-sentence verdict headers across single tools reporting real non-zero elapsed lookup duration (`elapsed_ms` / `duration_ms`), quiet `6px` status dots and **Inline Timing Whiskers / sparkbars** aligned in each table row (replacing standalone categorical ECharts side boxes across Traceroute, `Path Autopsy`, `Multi-Point Ping`, `DNS Lookup`, and `Port Scanner`), plain-language tables (`Record Type | Host | Answer | TTL`, `Port | Service | State | Connect Time`, 30-hop ECMP hop-by-hop tables), single-URL `recipe_diff_http` omitting redundant `Endpoints` fallback boxes (`2+` URLs render 8-column tables with zero `(+N more)` strings), populated leaf TLS `Issuer`, standalone Apache ECharts (`renderer: 'svg'`) reserved strictly for continuous **Ping** packet waveforms (`ping`) and **Watcher** timelines, **`List | Chart | Split`** toggle (docking the Row Detail Inspector in the right Split pane inside `100dvh` viewport-locked panes), **`Copy Summary`** (Markdown), and **`Copy Data`** (TSV).
     - **Wave 1 Per-Tool Refinements**:
       - **Multi-Point Ping (`recipe_diff_ping`)**: Runs `3` probes per stage with sequential `1..N` numbering, includes the **`WAN Reference`** stage, trims `Min`/`Max` columns at `900–1180px`, and displays a **`SENT` / `RECV`** summary footer.
       - **Traceroute (`traceroute`)**: Renders unclipped IPv4 responder cells alongside the resolved probe protocol (`ICMP`/`TCP`/`UDP`) and final-hop RTT.
       - **Port Scanner (`tcp_port_scan`)**: Sorts Open ports first with an **`Open` / `All`** filter chip, mutes Closed rows, draws `0-to-RTT` single-sample timing bars, hides the `Banner` column when empty, and highlights **`Fastest Open Port`**.
       - **DNS Lookup & Split DNS (`local_dns_query`, `remote_dns_query`, `split_dns_audit`)**: Distinguishes **`NODATA`** vs **`NXDOMAIN`**, bootstraps public DoH directly via IP (`1.1.1.1`/`1.0.0.1` and `8.8.8.8`/`8.8.4.4:443` with TLS SNI), and surfaces **`PUBLIC-UNREACHABLE`** (`Split Detected: Unknown`) with a single collapsed shared error banner when public DoH is blocked.
       - **Whois (`whois_query`)**: Deduplicates EPP status codes and nameservers case-insensitively.
       - **Bonjour Browser & UPnP Scanner (`mdns_ssdp_discover`)**: Uses a client-side filter box (replacing synthetic target/star controls), unescapes DNS-SD labels, resolves Cast/Matter TXT friendly names (`fn`/`md`/`ty`/`model`), deduplicates services, hides the single-mode `Protocol` column, and supports **`Group by Host`**.
     - Live in-flight Progress Card (`#runProgressCard` on the main workspace and `#drawerProgressCard` inside the Past Run Drawer) with elapsed timer and abortable **`Cancel`** (`AbortController`).
   - **Edge-to-Edge `1px` Hairline Master-Detail Split & Row Detail Inspector**: Uses an edge-to-edge `1px` hairline master-detail split (`100dvh` viewport-locked with `env(safe-area-inset-bottom)` clearance) docking the **Row Detail Inspector** in the right Split pane. Clicking any table row (checks, hops, DNS answers, or LAN devices) populates the docked inspector with parsed metadata and 1-click diagnostic pivots (**Ping**, **Trace**, **Scan Ports**, **Whois**, physical-only **Wake on LAN**, **Split CIDR**, **Subnet Scan**, **Save Destination**).
   - **`Local Network` & `Subnet Scanner`**: Searchable, filterable inventory (`All` / `Physical Hardware` / `Containers & VMs` / `Routed` / `Changed`) with built-in baseline selector (`Save Baseline` / `Compare`) in `Options`, `lan_devices` `first_seen`/`last_seen` timestamps, `UPnP XML` / `NetBIOS` labels, `routed` LED strip dots in `subnet_24` (`tcp_probe`), **Inline Timing Whiskers / sparkbars**, quiet `6px` status dots, hardware vendor names (**`Virtual MAC (Docker / VM)`** on virtual interfaces), open-port badges, and 1-click **Row Detail Inspector** pivots (**Ping**, **Trace**, **Scan Ports**, **Whois**, **Wake on LAN** on physical hardware rows only, **Save Destination**).
   - **`Watcher`**: Chart-header `24h` / `7d` / `30d` window switcher with proportional `type: "time"` X-axis (`window_start` / `window_end`), `>= 15%` Peak headroom, integer count ticks (`minInterval: 1`), latency curves scoped to comparable latency checks, `UPTIME —` when zero targets are monitored, **`Scheduled Checks & Destination Uptime`** (deduplicating matching `(target, check)` rows, plain status labels `Healthy`, `1 failed check`, `Alerting` with quiet `6px` status dots and Inline Timing Whiskers / per-row sparkbars, or `+ Enable 5-Min Monitoring` empty state), and **`Past Check Runs`** (dropping the raw `Run` column) opening Unified Archive View modals (`<dialog>` Past Run Drawer) with **Run Again & Compare** (`OK → WARN` arrows) and `#drawerProgressCard` cancellation.
6. **Consolidated `Appearance ▾` & Zero-Height Topbar `DEMO` Popovers**:
   - Topbar `Appearance ▾` popover consolidates all 4 themes (`Pure White`, `Warm Paper`, `Dark Paper`, `Dark`), `Comfortable` (`d2`) / `Compact` (`d3`) density toggles persisted in `localStorage`, and the 30-minute session lock trigger, dynamically re-skinning all active ECharts SVG plots.
   - In `?demo=1` sample mode, the locked `28px` single-line topbar **`DEMO` badge pill** opens a popover with sample-mode status and a one-click **Return to Live Mode** action while hiding the duplicate header `Live Mode` button across all viewports.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- **`390px` (Folded Phone)**: Adaptive Left Tool Rail collapses cleanly to a mobile drawer/bar with `>= 44px` tap targets while topbar `DEMO` remains a crisp `28px` single-line pill (`Live Mode` button hidden) and schematic center node shortens to `Gateway` (`< 480px`); Joined `40px` Command Bar (`#cmdModeSelect`) pickers stay concise (`<= 14` chars) with Gboard target normalization (`autocapitalize="none"`, `autocorrect="off"`, `spellcheck="false"`, `inputmode="url"`, dot-space collapsing, domain lowercasing preserving path/query case); KPI cards stack in 2 columns with single-line `24h Uptime %` headers and `—` on unconfigured stores; `100dvh` viewport-locked panes and bottom sheets respect `env(safe-area-inset-bottom)` clearance with `0px` horizontal overflow.
- **`900px` (Unfolded Tablet, `900–1180px`)**: Defaults to the **`48px` Compact Icon Rail** + Edge-to-Edge `1px` Hairline Master-Detail Split (`100dvh` viewport-locked) with `List | Chart | Split` controls, single-line verdict subheader (`Overview` inspector carries full narrative prose), Joined `40px` Command Bar, and docked Row Detail Inspector in the right Split pane; between `900px` and `1180px` Split view, raw `P1`, `P2`, and `P3` columns auto-hide on Traceroute and Path Autopsy and `Min`/`Max` columns trim on Multi-Point Ping (staying accessible inside the row `Overview` inspector) for `0px` inner horizontal overflow.
- **`1440px+` (Desktop)**: Renders the full 17-item Left Tool Rail, full-width square `32×8` Tonal Micro-LED Strip (`box-shadow`-only rings flush across its pane), Edge-to-Edge `1px` Hairline Master-Detail Split (`100dvh` viewport-locked `Split` view docking the Row Detail Inspector with `Overview` narrative alongside row-aligned timing whiskers), Joined `40px` Command Bar, and Sticky Bottom Telemetry Footer cleanly across all 4 themes with zero horizontal overflow or clipping.

### Verification Invariants
- Zero `#asciiOutput` blocks, zero `#styleSelect` dropdowns, zero `#quickChecksBar` duplicate quick-pills, and zero `#savedDestinationsSection` duplicate sections appear on the workspace canvas in `/web` or `/demo/`.
- Booting with `?passphrase=` immediately scrubs the parameter via `history.replaceState` (auto-unlocking if locked); target inputs enforce Gboard normalization (`autocapitalize="none"`, `autocorrect="off"`, `spellcheck="false"`, `inputmode="url"`, dot-space collapsing, domain lowercasing preserving path/query case).
- Topbar displays `"Network Studio"` (`"Network Studio Locked"` when gated); `Info` renders the full-width square `32×8` Tonal Micro-LED Strip (`box-shadow`-only rings) and Horizontal Vector Path Schematic (shortening to `Gateway` `< 480px`); Joined `40px` Command Bar (`#cmdModeSelect`) keeps picker labels `<= 14` chars; `900–1180px` defaults to the `48px` Compact Icon Rail; panes lock to `100dvh` with `env(safe-area-inset-bottom)` clearance; `?demo=1` renders the locked `28px` topbar `DEMO` popover with one-click Return to Live Mode and hides `#lockModeBtn`.
- `#runProgressCard` and `#drawerProgressCard` display live elapsed timers and abortable `Cancel` controls across **Run Check**, **Scan Pinned**, **Scan Network**, **Run Now**, and **Run Again & Compare**; standalone ECharts are reserved strictly for continuous **Ping** packet waveforms (`ping`) and **Watcher** timelines, while Traceroute, `Path Autopsy`, `Multi-Point Ping`, `DNS Lookup`, and `Port Scanner` render row-aligned **Inline Timing Whiskers / sparkbars** alongside the docked Row Detail Inspector in the right Split pane (zero standalone categorical ECharts side boxes).
- Split DNS uses Direct-IP DoH bootstrap (`1.1.1.1`/`1.0.0.1`, `8.8.8.8`/`8.8.4.4:443` with TLS SNI), reports `PUBLIC-UNREACHABLE` (`Split Detected: Unknown`) with a single collapsed shared error banner when unreachable, and distinguishes `NODATA` vs `NXDOMAIN`; Whois deduplicates EPP statuses/NS case-insensitively; Port Scanner defaults Open-first (`Open`/`All` chip, muted Closed rows, `0-to-RTT` single-sample bars, hidden empty `Banner`, `Fastest Open Port`); Traceroute renders unclipped IPv4 cells, resolved protocol (`ICMP`/`TCP`/`UDP`), and final-hop RTT; Multi-Point Ping runs `3` probes/stage (`1..N`, `WAN Reference`, `Min`/`Max` trimmed at `900–1180px`, `SENT`/`RECV` footer).
- Plain everyday operator copy is enforced across `/web` and `/demo/` (zero internal placeholder badges, raw hysteresis fractions, `(+N more)` truncation strings, `JSON.stringify` dumps, or camelCase keys); tables use quiet `6px` status dots and Inline Timing Whiskers / sparkbars, diff transitions use clean `OK → WARN` arrows, and TLS checks display populated leaf `Issuer`.
- **Wake on LAN** inspector pivots are omitted on **`Virtual MAC (Docker / VM)`** / locally administered container rows (physical hardware rows only).
- On a fresh store (`0 / 0` scheduled checks), `24h Uptime %` renders `—` with `"No scheduled checks yet"` (never `0.0%`), the Watcher header shows `UPTIME —`, and `Scheduled Checks` renders its actionable empty state with `+ Enable 5-Min Monitoring`.
- `Average RTT` legend marker swatch matches the plotted dark-indigo dots (`--chart-2`) across all 4 themes.
- `/web/api/*` enforces strict `Origin` / same-origin and `Host` allowlist validation (anti-CSRF and anti-DNS-rebinding).
- `verify_visual_contract.py` + `audit_quiet_html.py --strict-drift` pass at `390px`, `900px`, and `1440px` across locked, unlocked, and `?demo=1` states with `0` blocklist regressions.

---

## Workflow 4: WF-04 — Three-Route OAW Projects Showcase (`Overview`, `Demo`, `Docs`)

### User Goal
A visitor opens the public project portal (`https://projects.oaworkbench.org/mcp-adv-netutils/`) to understand what **Advanced Network Utilities** checks in everyday plain language, try the interactive `/demo/` without deploying a container, or consult searchable documentation and Docker/Linux setup instructions.

### Triggers & End-to-End Steps
1. **Trigger**: User visits `./` (`Overview`), `./demo/`, or `./docs/` on the OAW Projects site.
2. **Route Structure**:
   - **`./` (`Overview`)**: Written in plain everyday operator language (what it checks: LAN/Wi-Fi slowdowns, DNS mismatches, TLS expiration, Wake-on-LAN, Saved Destinations, 30-day scheduled history) without compiler or kernel internals in the hero; links straight to interactive `./demo/` and setup `./docs/`.
   - **`./demo/` (`Demo`)**: Hosts the static zero-backend interactive `"Network Studio"` synced to `v2.2.1` (bundling `./studio_rail.css`, `./studio_overlays.css`, `./studio_visuals.js`, `./studio_rail.js`, `./studio_inspector.js`, `./studio_home_views.js`, and `./studio_progress.js` directly into `/demo/` alongside `../assets/oaw_topbar.css` and `../assets/site.js`, while `./` and `./docs/` cache-bust `oaw_topbar.css`, `site.css`, and `site.js` with `?v=2.2.1`) powered by self-contained vendored `echarts.min.js`, `quiet-evidence-bundle`, and sanitized sample snapshots/Saved Destinations—including the 17-item N1 Left Rail (`Overview`: `Info`, `Watcher`, plus 15 tool views), Edge-to-Edge `1px` Hairline Master-Detail Split (`List | Chart | Split` workbench docking the Row Detail Inspector in the right Split pane with 1-click pivots), Joined `40px` Command Bar (`#cmdModeSelect` with `<= 14`-char pickers), Sticky Bottom Telemetry Footer, `Info` `32×8` Tonal Micro-LED Strip + Horizontal Vector Path Schematic, `IP Calculator` visual split bar, consolidated `Appearance ▾` popover + zero-height topbar `DEMO` popover (with one-click Return to Live Mode), `#runProgressCard`/`#drawerProgressCard` with `Cancel`, standalone ECharts reserved strictly for continuous **Ping** packet waveforms and **Watcher** timelines, row-aligned **Inline Timing Whiskers / sparkbars** across Traceroute, `Multi-Point Ping`, `DNS Lookup`, and `Port Scanner` tables (zero standalone categorical ECharts side boxes), top `Pinned` bar (`Manage`, `+ Add`, `Scan Pinned`), unified `<dialog>` manager, clickable KPI triage cards, quiet `6px` status dots, plain watchlist labels (`Healthy`, `Alerting`), non-zero `duration_ms` tool headers, structured DNS/HTTP tables (zero `(+N more)` strings), and matching `Average RTT` legend swatches.
   - **`./docs/` (`Docs`)**: Searchable plain-language reference covering Quickstart, all `35` registered MCP tools (`network_info`, `ip_subnet_calc`, `manage_saved_destinations`, and `render_run_digest` window auditing included), Operator Studio (`/web` & `./demo/`), Docker & Linux container internals (`CGO_ENABLED=0`, `cap_net_raw+ep`, SQLite `WAL`), Cron & 30d Retention, Two-Doorway Security, and Skills.
3. **Locked-In `46px` Project Bar**: Across `Overview`, `Live Demo`, and `Docs`, the sticky `46px` project bar displays **`Advanced Network Utilities`** completely without `...` truncation at `390px`, `900px`, and `1440px+` (respecting the `>= 11px` font floor), while mobile `<pre>` code Copy buttons sit cleanly clear of code text on `390px` and `412px` viewports.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- **`390px` / `412px`**: Single-row sticky `46px` bar displays **`Advanced Network Utilities`** without `...` truncation (`>= 11px` font floor); Copy buttons on code blocks never overlap code text; cards and docked inspector collapse cleanly with `0px` horizontal overflow.
- **`900px` & `1440px+`**: Topbar displays full **`Advanced Network Utilities`** label untruncated across `Overview`, `Live Demo`, and `Docs`; multi-column overview, Edge-to-Edge `1px` Hairline Master-Detail Split demo workbench, and `270px` docs sidebar align cleanly.

### Verification Invariants
- Automated CI privacy checks (`scripts/build_github_showcase.py --check`) verify `0` private local-domain hostnames, private LAN IPs, real MAC addresses, or secrets leak across all `3` routes and every generated file in `build/gh-pages/` (including `demo/vendor/`).
- Public `./demo/` stays 1:1 synced with live `internal/webui/assets/` (`v2.2.1`), bundling all modular Studio CSS/JS assets (including `studio_visuals.js`) directly without query params while applying `?v=2.2.1` cache-busting to `oaw_topbar.css`, `site.css`, and `site.js` on Overview (`./`) and Docs (`./docs/`).
- Display headings and the `46px` project bar render **`Advanced Network Utilities`** untruncated across `390px`/`900px`/`1440px+` (`>= 11px` font floor), while `mcp-adv-netutils` stays inside monospace code pills and CLI snippets.

---

## Workflow 5: WF-05 — Native Go Container, GHCR, Official MCP Registry & Live Deployment

### User Goal
The operator builds, publishes, and deploys `mcp-adv-netutils` (`v2.2.1`) as a compact single-layer pure-Go Alpine container with zero Node.js/`supergateway` wrapper, preserving backward-compatible LAN `/sse` clients while enabling `/web`, `/healthz`, Saved Destinations, and persistent 30-day SQLite storage.

### Triggers & End-to-End Steps
1. **Trigger**: Code merges to `develop`/`main` or a version tag (`v2.2.1`) triggers CI/release, or the operator deploys the container stack on an appliance/NAS host (e.g., Synology `ds1821+` via `portainer-gitops`).
2. **Pure-Go Container & Registry Packaging**:
   - Multi-stage `Dockerfile` builds `CGO_ENABLED=0` static binary (`17` MB range + single-layer `RUN --mount=type=bind` + `setcap cap_net_raw+ep` so the binary is never duplicated across layers!) running as `USER netutils` with `LABEL io.modelcontextprotocol.server.name="io.github.FrankXLT/mcp-adv-netutils"`.
   - `server.json` (`2025-12-11` schema, `2.2.1`), `README.md` (`mcp-name: io.github.FrankXLT/mcp-adv-netutils` ownership marker), and GitHub Actions workflows run `go test -race ./...`, `--stdio` 35-tool JSON-RPC smoke checks, multi-arch Buildx GHCR pushes (`ghcr.io/frankxlt/mcp-adv-netutils`), and Cosign-verified `mcp-publisher` OIDC registry releases.
3. **Two-Doorway Live Stack Configuration**:
   - Native Go HTTP flags expose remote `/{PATH_SECRET}/mcp` + `/web` alongside LAN-only `/lan/{LAN_MCP_TOKEN}/mcp`, backward-compatible LAN `/sse` Streamable HTTP, and unauthenticated `GET /healthz` for uptime monitors.
   - Persistent volume mount (`/data`) stores `netutils_jobs.db`, paired with `cap_add: [NET_RAW]` and zero `runc exec` container healthchecks on older NAS kernels.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- `GET /healthz` and `/web` readiness verified across `390px`/`900px`/`1440px` after container startup.

### Verification Invariants
- Single-copy `Dockerfile` binary layer verified with `cap_net_raw+ep` intact and exact measured image size documented in `README.md` / `site/docs/`.
- `go test -race ./...`, `--stdio` 35-tool JSON-RPC smoke tests, and `v2.2.1` release checks pass alongside verified `server.json` (`2.2.1`) and `README.md` `mcp-name: io.github.FrankXLT/mcp-adv-netutils` registry metadata prior to GHCR/Registry publication.
- Remote and LAN doorways enforce proxy-header rejection and RFC1918 source checks on `/lan/*` and `/sse`.

---

## Workflow 6: WF-06 — Saved Destinations, Pinned Quick Sweeps & Watchlist Sync (`manage_saved_destinations`)

### User Goal
The operator saves everyday hosts, routers, NAS appliances, public sites, and physical Wake-on-LAN targets once—pinning key targets for 1-click sweeps, launching checks without re-typing IPs/MACs, promoting newly discovered LAN devices into persistent bookmarks, and toggling scheduled cron monitoring on or off from a single place.

### Triggers & End-to-End Steps
1. **Trigger**: Operator clicks **`+ Add`** in the top **`Pinned`** bar or **`+ Add Destination`** in the `<dialog>` manager, clicks the **Save Destination** star button in the Joined `40px` Command Bar, clicks **Save Destination** in the **Row Detail Inspector** pivot bar on any LAN device or check row, clicks **`Manage`** in the **`Pinned`** bar or the **`Saved Destinations`** KPI card in **`Watcher`**, clicks **`+ Enable 5-Min Monitoring`** from an empty `Scheduled Checks` panel, clicks a pinned pill or **`Scan Pinned`**, or calls MCP tool `manage_saved_destinations(action="list|save|delete|run")`.
2. **Persistence & Sync (`netutils_jobs.db` + `cronmon.Scheduler`)**:
   - `saved_destinations` SQLite table stores `id`, `name`, `target`, `category` (`Core|Website & API|LAN|Servers & NAS|Containers|Remote`), optional `mac`, `default_check`, `pinned`, `monitor_enabled`, and `monitor_schedule`.
   - Validation runs target strings through central `TargetGuard` so blocked metadata CIDRs cannot be bookmarked or scanned.
   - Toggling `monitor_enabled` on a Saved Destination automatically adds, updates, resumes, or removes the corresponding deterministic entry in the cron watchlist (`Scheduler.ManageWatchlist`), while `Scheduled Checks & Destination Uptime` deduplicates matching `(target, check)` rows between `watchlist.yaml` and monitored Saved Destinations.
3. **One-Click Pinned Bar, Unified `<dialog>` Manager, Wake Picker & Smooth Result Focus**:
   - Pinned destinations, **`Manage`**, **`+ Add`**, and **`Scan Pinned`** sit in `#pinnedBarCard` right above the Joined `40px` Command Bar; clicking **`Scan Pinned`** executes the default check for every pinned destination and displays a consolidated verdict strip.
   - Full **Saved Destinations** table management & editing live inside one unified native `<dialog>` manager modal (opened via **`Manage`**, **`+ Add`**, or **`Watcher`**'s **`Saved Destinations`** KPI card)—zero duplicate `#savedDestinationsSection` blocks on the workspace canvas.
   - Starting any check from **`Pinned`**, the `<dialog>` manager, or a **Row Detail Inspector** pivot smoothly focuses the Result Card with live `#runProgressCard` progress.
   - Selecting **`Wake on LAN`** in the Left Tool Rail (`Wake & Verify` / `Magic Packet` in `#cmdModeSelect`) shows Saved Destinations with physical hardware MAC addresses as 1-click chips inside **`Options`** (`#cmdOptionsPopover`) so no MAC needs manual re-entry.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- **`390px`**: **`Pinned`** bar (`Manage`, **`+ Add`**, **`Scan Pinned`**) wraps cleanly with `>= 44px` touch targets; the native `<dialog>` manager presents stacked cards with `Run`, `Edit`, `Pin`, and `Monitor` controls.
- **`900px` & `1440px+`**: Displays the **`Pinned`** quick-launch bar (**`Manage`**, **`+ Add`**, **`Scan Pinned`**) above the Joined `40px` Command Bar, opening the unified `<dialog>` manager modal on demand.

### Verification Invariants
- `manage_saved_destinations` is registered in both MCP (`35` total tools) and `/web/api/destinations` (guarded by `TargetGuard` + Deadbolt).
- Zero duplicate `#savedDestinationsSection` blocks appear on the workspace canvas; all full-table management and editing happens inside the unified `<dialog>` manager modal.
- Matching `(target, check)` entries between `watchlist.yaml` and monitored Saved Destinations deduplicate cleanly in `Scheduled Checks & Destination Uptime`.
- Sanitized `?demo=1` and static `/demo/` Saved Destinations never contain RFC1918 IPs, real MACs, or private local-domain hostnames.

---

## Workflow 7: WF-07 — Scheduled Cron Watchlists, Alerts After 2 Failed Checks & 30-Day Retained Job Re-Pulls

### User Goal
The operator wants continuous background visibility into WAN/tunnel reachability, MTU black holes, split-horizon DNS drift, TLS expiration, and nightly ARP inventory changes—without noisy single-packet false alerts or unbounded SQLite growth, plus one-call historical window auditing and interactive visual comparison between past and live runs.

### Triggers & End-to-End Steps
1. **Trigger**: Scheduled jobs in `watchlist.yaml` (or synced monitored Saved Destinations) fire automatically via in-process `robfig/cron/v3` (`SkipIfStillRunning`) or external `--run-watchlist-once` systemd timer, or the user calls `get_cron_status`, `manage_cron_watchlist`, `get_job_report`, or `render_run_digest`, clicks the **`24h Uptime %`**, **`Active Problems`**, or **`Saved History Size`** KPI cards, or opens **`Watcher`** in `/web`.
2. **Watchlist Execution, Empty States & Alerts After 2 Failed Checks**:
   - Default watchlist cadence runs `*/5m` public DNS `recipe_diff_ping`, `*/15m` `mtu_path_probe`, `*/6h` `recipe_diff_dns` and `recipe_diff_http`, plus nightly `tls_certificate_check` and `recipe_diff_snapshot`.
   - Status alerts flip only after **`>= 2` consecutive non-OK ticks**; `Scheduled Checks & Destination Uptime` deduplicates matching `(target, check)` rows between `watchlist.yaml` and monitored Saved Destinations, displaying plain status labels (**`Healthy`**, **`1 failed check`**, **`Alerting`**) and per-row spark-bar colors (`OK` green, `WARN` amber, `FAIL` red).
   - On a fresh store where `0 / 0` scheduled checks have run (zero monitored targets), the Watcher header displays **`UPTIME —`**, **`24h Uptime %`** renders **`—`** with subtext **`No scheduled checks yet`** (never `0.0%`), and **`Scheduled Checks & Destination Uptime`** renders an actionable empty state with **`+ Enable 5-Min Monitoring`** opening the unified `<dialog>` destination editor with 5-minute monitoring pre-selected.
3. **30-Day Retained Job Archive & Down-Aging (`netutils_jobs.db`)**:
   - Every run writes a stable `job_id`, plain-sentence `summary`, and `expires_at` (`30d` default for manual runs, recipes, and incident reports).
   - High-frequency healthy `*/5m` cron ticks undergo **`7d -> 30d` two-stage down-aging** to retain incident fidelity while keeping database footprint under `--max-store-mb 256` (`Saved History Size`).
   - An hourly TTL reaper deletes expired rows and executes `PRAGMA incremental_vacuum`.
4. **One-Call Historical Time-Window Auditing (`render_run_digest`)**:
   - In addition to single-`job_id` re-rendering, `render_run_digest` supports single-call historical window auditing over `netutils_jobs.db` using `window` (`1h` / `6h` / `24h` / `7d` / `30d`), explicit `since` / `until` bounds, and filters (`target`, `tool_name`, `status`, `incidents_only`, `limit`), returning aggregated `window_summary` trend counts and status breakdowns across `default`, `quick`, `rich`, or `json` output modes.
5. **Watcher Proportional Time-Series Scaling, Past Check Runs & Unified Archive View Modals**:
   - `get_cron_status(period="24h"|"7d"|"30d")` returns `< 5ms` cached ASCII sparklines/bars in CLI/MCP, and feeds structured `window_start`/`window_end` time-series points to the `/web` Watcher chart-header **`24h` / `7d` / `30d`** window switcher.
   - The Watcher ECharts timeline uses a proportional **`type: "time"`** X-axis bounded by `window_start` and `window_end`, enforces **`>= 15%` Peak headroom** on the Y-axis, renders integer check-count ticks (**`minInterval: 1`**), and scopes latency curves strictly to **comparable latency checks** so non-latency checks do not distort millisecond trends.
   - On Day-1 stores where history spans `< 2` days, `/web` auto-selects the `24h` range (plotting individual per-run points when `< 4` hourly buckets exist) and displays plain Day-1 copy (`N check runs saved — enable 5-minute monitoring on any destination for continuous uptime tracking`).
   - Outlier-resilient timeline scaling caps extreme multi-second spikes on the plotted Y-axis while preserving `>= 15%` Peak headroom and exact millisecond values in chart tooltips and **Past Check Runs**.
   - **`Past Check Runs`** drops the raw `Run` (`job_id`) column in favor of plain `Check | Destination | Status | Summary | Recorded` columns; clicking any row opens a **Unified Archive View** modal (`<dialog>` Past Run Drawer) that reuses the studio's unified detail ledger/visualizers—retiring legacy non-Ping modal ECharts and redundant bottom KPI cards—alongside **Run Again & Compare** (`OK → WARN` arrows) and `#drawerProgressCard` cancellation.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- **`390px`**: `get_cron_status(style="quick")` and `render_run_digest(style="quick")` fit sparklines, window summaries, and alert badges inside `<= 40` cols; `/web` stacks the Watcher chart-header `24h`/`7d`/`30d` timeline, `UPTIME —` or live uptime header, Scheduled Checks empty state or uptime rows, and Past Check Runs stacked cards cleanly with `0px` horizontal overflow.
- **`900px` & `1440px+`**: Renders full `24h`/`7d`/`30d` proportional `type: "time"` ECharts timelines (`window_start`/`window_end`, `>= 15%` Peak headroom, `minInterval: 1`), per-destination strips, and Unified Archive View modal side-by-side comparisons.

### Verification Invariants
- Single transient non-OK tick increments streak without flipping alert status (`streak == 1 -> pending`, `streak >= 2 -> ALERT`); `Scheduled Checks & Destination Uptime` uses plain labels (`Healthy`, `1 failed check`, `Alerting`, never raw internal hysteresis fractions), per-row spark-bar colors (`OK` green, `WARN` amber, `FAIL` red), and `(target, check)` deduplication.
- `render_run_digest` time-window queries (`window`: `1h`/`6h`/`24h`/`7d`/`30d`, `since`/`until`, `target`, `tool_name`, `status`, `incidents_only`, `limit`) return accurate `window_summary` counts within the `style` column and `< 18.5 KB` `json` wire budgets.
- Fresh stores with zero monitored targets (`0 / 0` scheduled checks) display **`UPTIME —`** in the Watcher header, **`—`** (`No scheduled checks yet`) on `24h Uptime %`, and the `+ Enable 5-Min Monitoring` empty state on `Scheduled Checks`.
- Watcher chart-header `24h`/`7d`/`30d` timelines plot a proportional `type: "time"` X-axis (`window_start`/`window_end`), preserve `>= 15%` Peak headroom, enforce integer count ticks (`minInterval: 1`), scope latency curves strictly to comparable latency checks, auto-select `24h` on Day-1 (`< 2` days history), and display plain Day-1 copy (`N check runs saved — ...`) without placeholder status jargon.
- `Past Check Runs` omits the raw `Run` column, reports plain everyday sentences without meaningless `0.00 ms` averages on `100%` packet loss, and opens **Unified Archive View** modals that retire legacy non-Ping modal ECharts and bottom KPI cards; single-tool live verdicts report real non-zero elapsed lookup duration (`elapsed_ms` / `duration_ms`).
- SQLite readers open with `?mode=ro` under WAL mode; hourly reaper + `--max-store-mb 256` cap prevents unbounded disk growth.

---

## Workflow 8: WF-08 — Bundled Agent Skills & Future Wave 4 Capture Roadmap

### User Goal
AI coding and operations agents need concise, deterministic behavioral playbooks so they format CLI/MCP ASCII output verbatim, interpret `icmp` vs `tcp_fallback` accurately, separate UAA vs LAA hardware, manage cron/Saved Destinations, respect the Deadbolt, and understand the upcoming passive capture roadmap.

### Triggers & End-to-End Steps
1. **Trigger**: An agent loads one of the 5 bundled skills under `skills/*/SKILL.md` before invoking `mcp-adv-netutils` tools, or an operator reviews `ROADMAP.md` for Wave 4 milestones.
2. **5 Bundled Agent Skills (`skills/`)**:
   - `skills/netutils-ascii-display/SKILL.md`: Enforces `default` (`72c`), `quick` (`<= 40c`), `rich` (`76c`), `json` (`< 18.5 KB`) formatting for terminal/MCP callers, verbatim fenced output blocks, and `render_run_digest` single-job re-rendering plus time-window auditing.
   - `skills/netutils-differential-ping/SKILL.md`: Guides outage triage using `recipe_diff_ping`, `recipe_path_autopsy`, `mtu_path_probe`, `traceroute`, and `mtr_path_quality`, including 30-hop `IP_RECVERR` ECMP, `protocol: auto|udp|icmp|tcp`, and `icmp` vs `tcp_fallback` interpretation.
   - `skills/netutils-lan-radar/SKILL.md`: Guides `recipe_lan_radar`, ARP/mDNS/SSDP/`UPnP XML`/UDP 137 `NetBIOS NBSTAT`/cross-VLAN TCP open-RST `tcp_probe`/PTR/SNMP correlation, `lan_devices` persistence, Physical vs Container/VM separation, `network_info`, `ip_subnet_calc`, `recipe_diff_snapshot`, and `recipe_wake_verify`.
   - `skills/netutils-split-horizon-web/SKILL.md`: Guides `recipe_diff_dns`, `split_dns_audit`, DNS `AUTO` parallel multi-record sweep (`ParsedSOA`, `RecordTimings`), `recipe_diff_http`, `recipe_host_card`, Deadbolt (`unlock_netutils` / `lock_netutils`), and `/web` Operator Studio triage.
   - `skills/netutils-cron-monitor/SKILL.md`: Guides `get_cron_status` (`24h`/`7d`/`30d`), `manage_cron_watchlist`, `manage_saved_destinations`, `get_job_report` (`30d` retention / `expires_at`), alerts after 2 failed checks, and `7d -> 30d` down-aging.
3. **Wave 4 Roadmap Alignment (`ROADMAP.md`)**:
   - Documents the next milestone: Deadbolt-gated, bounded on-demand BPF `SPAN`/`ERSPAN` passive packet capture streaming via pure-Go `parquet-go` with **`72h` raw `.parquet` TTL** and **`30d` SQLite summary retention** in `netutils_jobs.db`.

### Responsive Form Factor Behavior (`390px` / `900px` / `1440px`)
- Skills explicitly instruct agents to choose `style="quick"` (`<= 40` cols) for mobile clients (`390px`) and `style="default"`/`"rich"` for tablet/desktop (`900px`/`1440px+`), keeping verbatim fenced code blocks readable without wrapping.

### Verification Invariants
- All 5 `skills/*/SKILL.md` files match implemented tool names (`35` total MCP tools), flags, and security boundaries (`PASS_HASH`, `169.254.0.0/16` block).
- Wave 4 passive capture remains cleanly scoped to `ROADMAP.md` (not claimed as active in `v2.2.0` runtime).
