# Changelog

All notable changes to Advanced Network Utils w/ MCP are recorded here, following the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Release dates come from the git tag history.

## [Unreleased]

## [2.7.0] - 2026-12-12

### Added
- **OAW Pulse Newsfeed, Community Pulse Stats & Opt-In Anonymous Telemetry (`GET /api/pulse`, `POST /api/telemetry`)**: CSP-safe server-cached `GET /api/pulse` OAW Pulse release feed (5m TTL, 3500ms timeout, silent offline changelog fallback, and an **Update Available** badge when `releases_behind > 0`), live upstream pipeline status, distribution channels, and public metrics (`metrics` / `pipelines`), paired with explicit opt-in aggregate app telemetry (`telemetry_opt_in` stored in SQLite `studio_settings`, off by default, posting via `POST /api/telemetry` to `/v1/web-event` with `User-Agent: mcp-adv-netutils/<ver>` and never sending IPs, targets, or scan results) plus Showcase `<oaw-pulse-feed>` grid.
- **About Version Banner & Container Upgrade**: `Installed` vs `Latest` check (`Check for Updates`), copyable `Upgrade Container` box, quick links, and expandable Release Notes.
- **Multi-Wave Roadmap & Release Telemetry**: Added multi-wave `IRS-PULSE-03` `ROADMAP.md` (`NETUTILS-2-6`..`NETUTILS-3-1`) and GitHub Actions `PULSE_INGEST_TOKEN` / `PULSE_RELEASE_TOKEN` release telemetry.

### Changed
- **Display Rebrand to `Advanced Network Utils w/ MCP`**: Updated display branding across `server.json`, MCP server title, Showcase, Docs, `social-preview`, and Network Studio `<title>` & About header while preserving `mcp-adv-netutils` slug compatibility.
- **4-Tab AGY Nexus User Profile Drawer (`Settings`, `Security`, `About`, `Newsfeed`)**: Redesigned the right-edge User Profile Drawer with single-row `28px` outer track / `24px` nested active pills across `390px`, `900px`, and `1440px` viewports, single-row horizontal `Spacing` / `Unlock Timeout` rows, and zero tool-run counters inside the drawer.

## [2.6.0] - 2026-12-09

### Added
- **One-Tap Passkey Unlock (`ES256` / `EdDSA` / `RS256`)**: Pure-Go WebAuthn + CBOR verification (`CGO_ENABLED=0`), permanent SQLite storage (exempt from 30-day retention reaper), dynamic RP ID scoped to validated host, HTTP localhost vs HTTPS eligibility, and Signal API sync alongside Passphrase and `unlock_netutils`.
- **Trusted Local IPs & Manual Deadbolt Hold**: Added `--trusted-ips` / `NETUTILS_TRUSTED_IPS` and `--trusted-proxies` / `NETUTILS_TRUSTED_PROXIES` right-to-left header resolution (blocking header spoofing from untrusted peers and rejecting `0.0.0.0/0` & `::/0`), live SQLite management with `+ Trust Current IP`, and explicit Lock Studio / `lock_netutils` Manual Deadbolt Hold overriding trusted IPs until re-unlocked.
- **Right-Edge User Profile Slide-Over Drawer**: Unified top-bar **User Profile** trigger opening a `<dialog>` right-edge drawer containing User Session status & countdown, Color Theme & Spacing, Unlock Timeout (`15m`/`30m`/`1h`/`4h`/`8h`) + Saved History Storage meter, Passkeys & Trusted Local IPs management, and About & Changelog.

### Changed
- **Clean User, User Profile & Passphrase Wording**: Standardized UI, Showcase, and documentation on `User`, `User Profile`, and `Passphrase`.

## [2.5.1] - 2026-12-07

### Added
- **Self-Hosted Unsplit Monospace WOFF2 Fonts**: Bundled single unsplit `JetBrains Mono` v2.304 WOFF2 fonts (`Regular`, `SemiBold`, `Bold`, `600/1000` uniform cell advance across ASCII, punctuation, arrows, Box Drawing, and Block Elements) across `site/assets/fonts/`, `demo/fonts/`, and `/web/fonts/` with explicit `font/woff2` MIME support and `font-variant-ligatures: none`, removing external Google Fonts CDN monospace subsets so `76`-column `rich` boxes align straight across mobile (`390px`), foldable (`900px`), and desktop (`1440px`) viewports.
- **38-Tool Go-Generated ASCII Catalog**: Added deterministic Go sample fixtures for all 38 MCP tools across `default` (`72c`), `quick` (`<=40c`), and `rich` (`76c`) tiers, wired collapsible terminal previews for every tool in `docs/REFERENCE.md`, added a `Path Quality & MTU` terminal preview in `docs/EVERYDAY_WORKFLOWS.md`, and bumped version parity to `2.5.1`.

### Changed
- **Plain-Language Scrub ("Lag Under Load" & Operational Clarity)**: Updated user-facing **Network Studio** labels, Go terminal cards (`WAN SPEED & LAG UNDER LOAD`, `Lag Grade`, `Added Lag`, `4-Stage Path & Port Check`, `Result` / `Local Differs` / `Public Differs`, `Port` / `Status`, `IP Address` / `Hostname`, `Multi-Path`), error payloads (`"network studio locked"`), `Overview` cards, and all 9 documentation guides while preserving JSON wire keys (`bufferbloat_grade`, `download_bloat_ms`, `upload_bloat_ms`, `SPLIT-LOCAL` wire status, and `recipe_path_autopsy`).

## [2.5.0] - 2026-12-05

### Added
- **Four-Layer Editorial Documentation (`docs/*.md`)**: Reorganized project documentation into nine focused standalone guides across four layers (`OVERVIEW.md`, `CONCEPTS.md`, `QUICKSTART.md`, `EVERYDAY_WORKFLOWS.md`, `STUDIO_TOUR.md`, `ARCHITECTURE.md`, `DEPLOYMENT.md`, `REFERENCE.md`, and `CHANGELOG.md`), synced `1:1` into the `/docs/` web reader and federated `/search-index.json`.
- **Depersonalized Studio & Real Wave 1 Terminal Showcase**: Added fresh metadata-stripped `1440px`, `900px`, and `390px` Network Studio PNG captures under `docs/assets/` and `site/assets/`, paired with verbatim zero-clip `default` (`72`-col), `quick` (`<= 40`-col), and `rich` (`76`-col) ASCII cards generated directly from the pure-Go renderer.
- **Unified Three-Tier Pure-Go ASCII Engine**: Added full-width `72`-column `default` headers with continuous horizontal dividers (removing the col-41 divider seam), series-only `rich` visualizations (`Trend:`/`Health:`/`Peak:`/`Legend:` omitted on 2-row static checks), unified 5-column Website & TLS table (`Endpoint | Verdict | Phases | Total | Cert`), protected numeric columns, non-clipping `<= 40`-col `quick` wrapping, and the **14-day TLS expiry warning floor** (`<= 14d` or `< min_tls_days`).

### Changed
- **Path Quality & MTU & Plain User Labels**: Renamed **Path Quality & MTU** (`Check Path` in Network Studio, `PATH QUALITY & MTU` in terminal cards) while preserving `recipe_path_autopsy` MCP wire compatibility and `#tool=path-autopsy` routes; removed synthetic inspector narrative blocks; standardized `Physical Hardware` vs. `Container / VM MAC` classifications, `Run Summary` footer, `Jitter`, `MAC Table`, `WAN reference host`, `(ICMP rate-limited)`, and `Healthy` / `1/2 failed` / `Alerting` state labels.
- **OAW Website (`site/`) & Concise Narrative `README.md`**: Reworked `README.md` into a concise ~115-line front door and aligned `site/index.html` (`Overview`) and `site/docs/` with the calm four-layer OAW editorial layout, inline CSS-token schematics, and `?v=2.5.0` cache-busted assets.
- **Version Parity**: Bumped server, CLI, `server.json`, `social-preview.svg`/`png`, bundled `skills/`, and `docs/WORKFLOWS.md` from `2.4.0` to `2.5.0`.

### Fixed
- **Clean Live Target Inputs & `/24` Prefill**: Cleared hardcoded RFC 5737 / `1.1.1.1` pre-fills in unlocked live Network Studio mode; **Local Network**, **Subnet Scanner**, and **IP Calculator** pre-fill solely from the host's detected primary `/24` subnet while all other tools start blank with format placeholders and open the **Saved + Recent Targets** combobox on tap (`?demo=1` retains sanitized RFC 5737 defaults).
- **Honest Watchlist Provenance, Unified Thresholds & Schedule Preservation**: Unpolled monitored destinations render `Pending` (`Not run yet`) with `8` empty dots, `— / — ms`, and `24h Uptime % = —`; restricted `8`-check history dots and `Avg / Peak Time` strictly to recorded scheduled cron runs without copying average to peak; preserved existing `monitor_schedule` expressions when editing Saved Destinations (`Every 5m`, `Every 15m`, `Every 6h`, `Daily 03:00`); displayed dynamic runtime retention/cap labels (`30d limit`); aligned Studio Website & TLS badges (`14`-day warning floor + `min_tls_days`), WAN Speed rows (`60 ms` / `400 ms`), and `Run Summary` probe/packet counts to backend measurements.

## [2.4.0] - 2026-12-02

### Added
- **Concurrent `Auto (HTTP + HTTPS)` Redirect & TLS Check (`Website and TLS` / `recipe_diff_http`)**: Probes unencrypted `HTTP` (port `80`, capturing first-hop redirects via `http.ErrUseLastResponse`) and `HTTPS` (port `443` waterfall + X.509 certificate verification) in parallel from a bare hostname or IP (`internal/recipes/http_auto.go`, `internal/http_ping/redirect.go`), reporting `301 -> HTTPS` as Healthy, cleartext `200 OK` without redirect as Warning, broken `HTTP -> HTTPS` redirects into a closed HTTPS port as Failed, and closed optional ports cleanly without false alarms (`Port 80 closed` / `Port 443 closed`).
- **Unified `Saved + Recent Targets` Combobox & `recent_targets` API**: Extended `GET /api/destinations` (`internal/webui/destinations_api.go`) with Deadbolt-gated normalized `recent_targets` (`internal/store/recent_targets.go`) and added `studio_target_combobox.js` (`role="combobox"` / `role="listbox"`, `★` Saved Destinations above up to `15` `↺` Recent Hosts & IPs with human-readable check labels, left-edge alignment across `1440px`/`900px`/`390px`, CIDR vs. host scoping, smart URL paste decomposition, `×` dismiss, and Clear Recents).

### Changed
- **Host-First Target Bar & Inline Validation**: Simplified **Website and TLS** to the single left mode selector (`Auto (HTTP + HTTPS)` default plus `HTTPS + TLS Only`, `HTTP Only`, and `TLS Certificate`), keeping the conditional `HTTPS | HTTP` scheme toggle on HTTP-capable `Ping`/`Geo-Ping` modes with an optional `Path / Port` composer; unified empty-target validation to a single inline prompt (`Enter a destination host or IP.`) while clearing stale results.
- **Version Bump & Release Parity**: Updated server, CLI, `server.json`, GitHub showcase (`V2.4.0`, `?v=2.4.0`), `skills/`, `docs/WORKFLOWS.md`, and tests from `2.3.0` to `2.4.0`.

### Fixed
- **Backend Host/IP & IPv6 Extraction**: Added `security.ExtractHostOrIP` and `security.ExtractHostAndPort` across host-only dispatchers (`internal/dispatch/`) while preserving CIDRs via `netip.ParsePrefix`, plus IPv6 bracketing and schemeless `host:port/path` parsing (`internal/http_ping/`, `internal/geoping/`, `internal/recipes/`).
- **Inspector URL Wrapping & Responsive Polish**: Added semantic `<wbr>` boundaries at `/` and `.` in the Row Detail Inspector (`studio_inspector.js`) and verified `<= 2px` combobox alignment and `0px` horizontal overflow across `1440px`, `900px`, and `390px`.

## [2.3.0] - 2026-12-01

### Added
- **20-View Network Studio (`/web`)**: Embedded 4-theme Network Studio with `32x8` `/24` tonal Micro-LED matrix (`Info`), horizontal vector path schematic, WAN Speed dual-band bufferbloat ECharts (`A+`..`F` grading), 30-hop Traceroute inline timing whiskers, Geo-Ping regional bars (`geo_ping`), `iperf3_probe` TCP/UDP throughput charts, Path Autopsy, Multi-Point Ping, and node-grouped Watcher with HTTP/TLS/body/latency assertions and 30-day `cron_incidents`.
- **38 MCP Tools, 8 Diagnostic Recipes & 5 Bundled Skills (`skills/`)**: Added `geo_ping`, `iperf3_probe`, and `wan_speed_test` alongside 8 coordinated Diagnostic Recipes (`recipe_*`) and 5 ready-to-use `SKILL.md` playbooks in `skills/`.
- **Two-Doorway Security, Deadbolt & TargetGuard**: Remote doorway (`/{PATH_SECRET}/mcp` + `/web`) and LAN-only doorway (`/lan/{LAN_MCP_TOKEN}/mcp` + `/sse`), Thirty-Minute Passphrase Deadbolt (`PASS_HASH` / `PASSHASH`), anti-CSRF `Origin`/`Host` checks, and centralized `TargetGuard` CIDR/metadata enforcement.
- **Pure-Go WAL SQLite & Cron Watchlist**: `modernc.org/sqlite` WAL archive (`netutils_jobs.db`, `?mode=ro` readers) retaining 30 days of job reports and `lan_devices` history, plus `watchlist.yaml` cron monitoring with alerts after 2 failed checks and `dest_<id>` Saved Destinations sync.
- **Unified OAW Docs Portal & Wave 3 Showcase**: Unified 10-chapter grouped OAW `Docs` reader compiled from repository sources, inline SVG architecture diagram, sanitized HiDPI Network Studio screenshots on `Overview` & `Docs`, `38px` sticky mobile chapter subbar + bottom chapter pager, Scoped-First `Ctrl+K` search (`This Space` + `All OAW` via `search-index.json`), and shared GitHub Sponsors footer.

### Changed
- **Version Bump**: Updated server and CLI version from `2.2.1` to `2.3.0` (`main.go`, `internal/server/server.go`).
- **Three-Tier ASCII Styles**: Standardized deterministic formatting across `default` (72-col exact), `compact` (30-col) / `quick` (<= 40-col), `summary` / `rich` (76-col), and `json` (< 18.5 KB).
- **Synchronized 4-Theme Storage**: Unified `Pure White`, `Warm Paper`, `Dark`, and `Dark Paper` theme persistence across `oaw_theme_v99`, `quiet-ui-site-theme`, and `netutils_theme`.
- **Social Preview Asset**: Updated `1280x640` `social-preview.png` badge copy (`V2.3.0`, `38 MCP Tools`).

### Fixed / Hardened
- Cross-platform pure-Go probe stability and bounded execution timeouts across active ICMP/TCP/UDP/DNS/HTTP diagnostics.
- Strict Quiet UI `--strict-drift` zero-raw-hex audit across embedded `/web` and showcase pages.
- Verified `0px` horizontal overflow across `1440px`, `900px`, and `390px` responsive breakpoints.

## [2.2.1] - 2026-11-28

### Fixed
- Resolved all 18 golangci-lint v2.15 findings from CI (gocritic, gofumpt, ireturn, musttag, nilerr, nilnil, perfsprint, staticcheck, unused) with no behavior change.

## [2.2.0] - 2026-11-28

### Added
- `network_info` and `ip_subnet_calc` tools, bringing the suite to 35 registered MCP tools.
- 30-hop traceroute and MTR using Linux `IP_RECVERR`, with every load-balanced (ECMP) router at each hop and an optional `protocol` of `auto`, `udp`, `icmp`, or `tcp`.
- Parallel DNS `AUTO` lookup (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`) with TTLs, parsed SOA fields, and per-record timings.
- Combined LAN discovery with UPnP XML, NetBIOS names, refused-port detection across VLANs, and a persistent device ledger with first-seen and last-seen times.

### Changed
- Network Studio redesigned across all 17 tools: a Left Tool Rail with three modes, a joined 40px command bar, hairline master-detail panes with a docked row inspector, a 32x8 subnet LED strip, a host-to-gateway-to-WAN path diagram, and timing whiskers inside table rows.
- The DEMO badge in the top bar opens a popover with a one-click return to live mode; the full-width sample banner is gone.
- Documentation, the Overview, Live Demo, and Docs pages now use one consistent set of names and counts.

## [2.1.0]

### Added
- Parallel ICMP and TCP route tracing.
- Progress card with cancel, and an Appearance menu in Network Studio.
- Digest windows for `render_run_digest`.
- Community standards files.

### Fixed
- golangci-lint v2.15 findings; dispatch summary builders unified.

## [2.0.1]

### Fixed
- Live audit findings, UX polish, single-tool views, and duplicate watchlist entries.
- gocritic `hugeParam` findings in the web handler.

## [2.0.0]

### Changed
- Release metadata, showcase assets, and publish workflow hardening.

### Fixed
- golangci-lint v2.15 gosec findings; traceroute installed on Ubuntu CI runners.

[Unreleased]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.7.0...HEAD
[2.7.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.5.1...v2.6.0
[2.5.1]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.5.0...v2.5.1
[2.5.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/FrankXLT/mcp-adv-netutils/releases/tag/v2.0.0
