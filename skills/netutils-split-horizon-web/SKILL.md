---
name: netutils-split-horizon-web
description: Diagnose split-horizon DNS (including AUTO parallel multi-record sweeps with ParsedSOA and RecordTimings), internal vs external HTTP/TLS endpoints with http_ping assertions (http_method, expected_status, min_tls_days, body_contains, body_regex), host cards, multi-mode Passphrase Deadbolt (Passphrase, One-Tap Passkeys, Trusted Local IPs & Subnets, configurable unlock timeout, Manual Deadbolt Hold via unlock_netutils/lock_netutils), and 20-view /web Network Studio + User Profile drawer workflows.
---

# `netutils-split-horizon-web`

Operational playbook for verifying split-horizon DNS resolution, comparing internal vs edge HTTP/TLS paths with strict HTTP/TLS/body assertions, inspecting host cards, and using deadbolt-gated diagnostics and the `/web` Network Studio.

## Core Tools

| Tool | Purpose |
| :--- | :--- |
| `recipe_diff_dns` | Compares local OS/LAN DNS resolution against external DoH resolvers |
| `split_dns_audit` | Audits record parity (`AUTO` across `A\|AAAA\|CNAME\|MX\|NS\|TXT\|SOA`), `ParsedSOA`, `RecordTimings`, and split-horizon drift |
| `local_dns_query` / `remote_dns_query` | Queries local resolvers or DoH with `AUTO` parallel multi-record sweep, `ParsedSOA`, `RawText`, and `RecordTimings` |
| `recipe_diff_http` | Compares internal/direct HTTP path vs external/reverse-proxy edge path |
| `tls_certificate_check` | Inspects TLS leaf + intermediate chain, expiry countdown, SANs, and issuer |
| `http_ping` | Measures granular latency waterfall (`dns`, `conn`, `tls`, `ttfb`, `total`) with optional HTTP/TLS/body assertions |
| `recipe_host_card` | Builds a unified L2–L7 diagnostic card for a single host or service |
| `unlock_netutils` | Unlocks the Passphrase Deadbolt for gated operations (clears any Manual Deadbolt Hold) |
| `lock_netutils` | Immediately re-locks the Passphrase Deadbolt and engages Manual Deadbolt Hold |

## Split-Horizon DNS & Web Triage Workflow

### 1. DNS Parity & `AUTO` Parallel Sweep (`recipe_diff_dns`, `split_dns_audit`, `local_dns_query`, `remote_dns_query`)
- Run `recipe_diff_dns` when a hostname works on LAN but fails externally (or routes via hairpin NAT instead of local RFC1918 IP).
- Expected split-horizon result:
  - **Local resolver**: Private LAN / reverse-proxy IP (RFC1918) with clean PTR alignment.
  - **External DoH**: Public WAN / edge IP.
- Pass record type `AUTO` to execute a parallel multi-record sweep across **`A | AAAA | CNAME | MX | NS | TXT | SOA`**, inspecting structured **`ParsedSOA`**, raw zone output (`RawText`), and per-record **`RecordTimings`** to catch stale internal overrides, unexpected `NXDOMAIN`, or missing `AAAA` records causing Happy Eyeballs stalls.

### 2. HTTP & TLS Comparison + Assertions (`recipe_diff_http`, `http_ping`, `tls_certificate_check`)
- Run `recipe_diff_http` to compare direct LAN backend behavior vs public HTTPS ingress:
  - Pinpoints whether slowness is inside `dns`, `conn` (TCP), `tls` (handshake/OCSP), or `ttfb` (upstream app processing).
  - Surfaces status mismatches (e.g., `200 OK` internally vs `502 Bad Gateway` / `403` at reverse proxy).
- Enforce endpoint assertions on `http_ping` (and scheduled HTTP/TLS watchlist checks):
  - `http_method`: Override HTTP method (e.g., `GET`, `HEAD`).
  - `expected_status`: Exact code, comma list, or range (e.g., `"200"`, `"200-299"`).
  - `min_tls_days`: Minimum remaining TLS certificate validity days (triggers failure/alert if expiring sooner).
  - `body_contains`: Substring required in the HTTP response body.
  - `body_regex`: RE2 regex that the HTTP response body must match.
- Run `tls_certificate_check` to catch expiring ACME/Let's Encrypt certs, missing SAN entries, or mismatched internal vs edge leaf certificates.

### 3. Single-Host Summary (`recipe_host_card`)
- Call `recipe_host_card` for an end-to-end snapshot of a single server or appliance (DNS resolution, ping/TCP status, open service ports, TLS summary, and MAC/OUI if on LAN).

## Passphrase Deadbolt, Passkeys & Trusted IPs (`unlock_netutils` / `lock_netutils`)

Sensitive or active-mutation operations (e.g., `iperf3_probe`, `wan_speed_test`, deadbolt-gated scans, watchlist edits, Saved Destination mutations, or privileged actions when `PASS_HASH` is configured) require an active unlock window or a trusted source:

1. **Unlock (Passphrase, One-Tap Passkey, or Trusted Local IP)**:
   - **Passphrase**: Call `unlock_netutils` with the passphrase (or enter it in the `/web` lock screen under **Passphrase**). Input is **voice-normalized** (trimmed, case/punctuation/whitespace normalized for spoken dictation compatibility) and verified via SHA-256 + `crypto/subtle.ConstantTimeCompare` against `PASS_HASH`.
   - **One-Tap Passkeys**: Over HTTPS or `localhost`, users can enroll WebAuthn passkeys (`ES256`, `EdDSA`, or `RS256`) stored permanently in SQLite and unlock the Studio in one tap.
   - **Trusted Local IPs & Subnets**: Clients matching `--trusted-ips` (including forwarded client IPs via `--trusted-proxies`, or added via **`+ Trust Current IP`** in the **User Profile** drawer) unlock automatically unless a **Manual Deadbolt Hold** is active.
2. **Window & Locked Behavior**: Once verified, the deadbolt stays open for the configured sliding unlock timeout (default **30 minutes**, configurable across **`15m` / `30m` / `1h` / `4h` / `8h`** in the **User Profile** drawer) before automatically re-locking. While locked, `/web` displays the clean **Passphrase** lock screen (with 1-tap access to `?demo=1` offline fixtures and enrolled Passkey unlock when available) plus optional redacted aggregate cron status.
3. **Manual Lock & Deadbolt Hold**: Call `lock_netutils` or click **Lock Studio** in the **User Profile** drawer immediately after completing sensitive operations—this re-locks the session and engages a **Manual Deadbolt Hold** so even Trusted Local IPs remain locked until explicitly unlocked again.

## `/web` Network Studio Usage (v2.7.0 Workbench & 20-View Left Rail)

- `/web` serves the built-in 4-theme Quiet UI **Network Studio** (`Pure White`, `Warm Paper`, `Dark`, `Dark Paper`) structured around a **20-item Left Tool Rail** (including **`Geo-Ping`**, **`iPerf3 Probe`**, and **`WAN Speed`** under `Path & Ping`), **Smart `40px` Command Bar** with unified **Saved + Recent Targets Combobox** (with `Path / Port` composer and conditional `HTTPS | HTTP` scheme toggle on `Ping`/`Geo-Ping`), **Website and TLS** defaulting to concurrent **`Auto (HTTP + HTTPS)`** redirect + TLS verification, **`List | Chart | Split`** workbench view toggle, **Sticky Bottom Run Summary Footer**, **`Info` `32×8` Tonal Micro-LED Strip**, and **`IP Calculator` visual split bar**.
- **Compact `28px`/`24px` 4-Tab User Profile Slide-Over Drawer**: Consolidates all user, session, upgrade, and telemetry controls into a compact right-edge topbar **User Profile** drawer (`28px` outer track / `24px` active pill segmented tabs) with four tabs: **`Settings`** (**Themes & Spacing**, **Unlock Timeout** `15m`/`30m`/`1h`/`4h`/`8h`, **History Storage** meter, and **Community Pulse Telemetry** opt-in toggle), **`Security`** (**Session** status with **Lock Studio** / Manual Deadbolt Hold, One-Tap Passkeys, and Trusted Local IPs with **`+ Trust Current IP`**), **`About`** (`Installed` vs `Latest` version comparison banner with **Check for Updates**, copyable **Upgrade Container** box, quick links, and expandable Release Notes), and **`Newsfeed`** (cached **OAW Pulse** Newsfeed, **Community Stats**, live upstream pipeline status, and **Update Available** badge).
- **Apache ECharts SVG & Row Detail Inspector**: Inspect interactive **Ping** waveforms, **`iPerf3 Probe`** throughput/retransmit/jitter charts, **`WAN Speed`** dual-band throughput + lag under load (bufferbloat) (`A+`..`F`) waveforms, and `24h`/`7d`/`30d` **Watcher** timelines; click any row (including **`Geo-Ping`** regional probes or **`Watcher`** incident transitions) to open the **Row Detail Inspector** for 1-click diagnostic pivots, export results via **Copy Summary** or **Copy Data** (TSV), pin targets to the **Pinned Destinations** bar (**Scan Pinned**), and open any 30-day entry in the **Past Run Drawer** to **Run Again & Compare** side-by-side.
- **CSRF & DNS-Rebinding Protection**: All `/web/api/*` endpoints enforce strict `Origin` and `Host` header validation. Access `/web` using the configured server hostname rather than mismatched or proxied `Host` headers.
