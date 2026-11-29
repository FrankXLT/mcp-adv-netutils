# Changelog

All notable changes to Advanced Network Utilities are recorded here, following the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Release dates come from the git tag history.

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

[2.2.1]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/FrankXLT/mcp-adv-netutils/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/FrankXLT/mcp-adv-netutils/releases/tag/v2.0.0
