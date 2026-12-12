(function (globalScope) {
  "use strict";

  const VERSION = "2.7.0";

  const ENTRIES = [
    {
      version: "2.7.0",
      title: "4-Tab User Profile Drawer, OAW Pulse Community Stats & Anonymous Telemetry",
      highlights: [
        "4-Tab AGY Nexus Profile Drawer: Single-row 28px/24px navigation across Settings, Security, About, and Newsfeed with inline update checks and one-click upgrade copy.",
        "Live OAW Pulse & Community Pulse Cards: Real-time release status, upstream pipeline summary, distribution channels, and public aggregate metrics via /api/pulse with offline fallback.",
        "Opt-In Anonymous Usage Telemetry: Privacy-first anonymous app telemetry disabled by default (Local-Only posture) with Demo Read-Only protection.",
        "Unified Display Rebrand & Showcase Sync: Standardized Advanced Network Utils w/ MCP UI branding and synced Showcase visual plates while preserving mcp-adv-netutils wire keys."
      ]
    },
    {
      version: "2.6.0",
      title: "Passkeys, Trusted Local IPs & User Profile",
      highlights: [
        "One-Tap Passkeys: ES256, EdDSA, and RS256 WebAuthn credentials stored in SQLite with dynamic RP ID resolution.",
        "Trusted Local IPs & Manual Deadbolt Hold: Anti-spoof trusted proxy headers, Env + Saved CIDR allowlists, and explicit lock deadbolt override.",
        "User Profile Slide-Over Drawer: Settings, Unlock Timeout, Storage Meter, Security controls, and About & Changelog.",
        "Clean User Naming: Standardized user-facing terminology around User, User Profile, and Passphrase."
      ]
    },
    {
      version: "2.5.1",
      title: "Self-Hosted Fonts, 38-Tool Catalog & Plain Labels",
      highlights: [
        "Self-Hosted Unsplit Monospace WOFF2 Fonts: Bundled JetBrains Mono v2.304 across /web/fonts/, /demo/fonts/, and site/assets/fonts/ for straight 76-column alignment.",
        "38-Tool Go-Generated ASCII Catalog: Deterministic fixtures across default (72c), quick (<=40c), and rich (76c) tiers.",
        "Plain-Language Clarity: Updated Network Studio and terminal labels ('Lag Under Load', '4-Stage Path & Port Check') while preserving wire keys."
      ]
    },
    {
      version: "2.5.0",
      title: "Four-Layer Docs, Three-Tier ASCII Engine & Honest Watchlist",
      highlights: [
        "Four-Layer Editorial Docs: Nine standalone guides synced into /docs/ and federated search.",
        "Unified Three-Tier Pure-Go ASCII Engine: Continuous 72-col headers, series-only rich charts, 5-column Website & TLS table, and 14-day TLS expiry warning floor.",
        "Path Quality & MTU & Plain User Labels: Renamed Check Path / Path Quality & MTU while preserving MCP wire compatibility and standardized state labels.",
        "Clean Live Inputs & Honest Watchlist: Primary /24 prefill only where needed, Pending unpolled state, strict cron-only history dots, and preserved schedules."
      ]
    },
    {
      version: "2.4.0",
      title: "Auto HTTP+HTTPS, Target Combobox & Host Validation",
      highlights: [
        "Concurrent Auto (HTTP + HTTPS) Check: Parallel port 80 redirect capture and port 443 TLS waterfall in Website and TLS.",
        "Saved + Recent Targets Combobox: Up to 15 recent hosts/IPs paired with saved destinations, smart URL paste decomposition, and CIDR scoping.",
        "Host-First Target Bar & IPv6 Polish: Inline validation, schemeless host:port/path extraction, and responsive zero-overflow inspector wrapping."
      ]
    },
    {
      version: "2.3.0",
      title: "20-View Network Studio, 38 MCP Tools & WAL SQLite",
      highlights: [
        "20-View Network Studio: Embedded 4-theme UI with 32x8 subnet LED strip, WAN Speed bufferbloat ECharts, Geo-Ping, iPerf3, Traceroute, and Watcher.",
        "38 MCP Tools & 8 Diagnostic Recipes: Added geo_ping, iperf3_probe, and wan_speed_test alongside coordinated recipes and 5 bundled skills.",
        "Two-Doorway Security, Deadbolt & TargetGuard: Remote and LAN doorways, 30-minute Passphrase Deadbolt, CSRF origin checks, and CIDR TargetGuard.",
        "Pure-Go WAL SQLite & Cron Watchlist: 30-day job archive, device ledger, and scheduled alerting with unified 4-theme persistence."
      ]
    },
    {
      version: "2.2.1",
      title: "CI Lint & Static Analysis Cleanup",
      highlights: [
        "Resolved all 18 golangci-lint v2.15 findings (gocritic, gofumpt, ireturn, musttag, nilerr, nilnil, perfsprint, staticcheck, unused) with no behavior change."
      ]
    },
    {
      version: "2.2.0",
      title: "Studio Redesign, 30-Hop ECMP Traceroute & LAN Ledger",
      highlights: [
        "Added network_info and ip_subnet_calc tools, bringing the suite to 35 registered MCP tools.",
        "30-hop traceroute and MTR via Linux IP_RECVERR with ECMP router paths across auto, udp, icmp, and tcp.",
        "Parallel DNS AUTO lookup (A, AAAA, CNAME, MX, NS, TXT, SOA) and combined LAN discovery with persistent first-seen/last-seen ledger.",
        "Redesigned 17-tool Studio with Left Tool Rail, joined 40px command bar, docked row inspector, and inline timing whiskers."
      ]
    },
    {
      version: "2.1.0",
      title: "Parallel Tracing, Progress Card & Digest Windows",
      highlights: [
        "Parallel ICMP and TCP route tracing with a cancellable Studio progress card and Appearance menu.",
        "Added digest windows for render_run_digest, community standards files, and unified dispatch summary builders."
      ]
    },
    {
      version: "2.0.1",
      title: "Live Audit Polish & Web Handler Fixes",
      highlights: [
        "Addressed live audit UX findings, single-tool views, duplicate watchlist entries, and web handler hugeParam lint findings."
      ]
    },
    {
      version: "2.0.0",
      title: "v2.0.0 Release & CI Security Hardening",
      highlights: [
        "Hardened release metadata, showcase assets, publish workflows, and golangci-lint gosec findings."
      ]
    }
  ];

  const api = {
    VERSION,
    CHANGELOG: ENTRIES,
    ENTRIES,
    entries: () => ENTRIES.slice(),
    latest: () => ENTRIES[0] || null
  };

  globalScope.StudioChangelog = api;
  globalScope.NetUtilsChangelog = api;
})(typeof window !== "undefined" ? window : globalThis);
