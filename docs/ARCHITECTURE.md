# System Architecture & Security

**Advanced Network Utils w/ MCP** (`mcp-adv-netutils`, **v2.7.0**) compiles to a single static pure-Go binary (`CGO_ENABLED=0`, Go 1.26) with zero runtime external dependencies. Embedded Quiet UI assets (`//go:embed all:assets`), a pure-Go SQLite WAL engine (`modernc.org/sqlite`), **38 MCP tools**, **8 concurrent Diagnostic Recipes**, and a background **Two-Tick Watcher** all run inside one process with strict transport, SSRF, and passphrase boundaries.

## 1. Two-Doorway HTTP Topology & Single-Binary Core

In `--http` mode (`:8000` default), `internal/transport` isolates untrusted remote clients behind a capability secret from local workstation/LAN automation and unauthenticated liveness checks, while `--stdio` mode runs pure JSON-RPC over `stdin`/`stdout` with diagnostics pinned to `stderr`.

<svg role="img" aria-label="Two-Doorway HTTP Topology, 5-Layer Deadbolt, and Pure-Go Diagnostic Core" viewBox="0 0 1000 330" width="100%" xmlns="http://www.w3.org/2000/svg">
  <title>Two-Doorway HTTP Topology, 5-Layer Deadbolt, and Pure-Go Diagnostic Core</title>
  <defs>
    <marker id="topo-acc" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--acc)" />
    </marker>
    <marker id="topo-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--ok)" />
    </marker>
    <marker id="topo-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--warn)" />
    </marker>
  </defs>
  <rect x="2" y="2" width="996" height="326" rx="10" fill="var(--bg-card)" stroke="var(--border)" stroke-width="1.5" />
  <rect x="2" y="2" width="996" height="4" rx="2" fill="var(--acc)" />
  <text x="22" y="30" font-family="sans-serif" font-size="13" font-weight="700" fill="var(--txt)">TWO-DOORWAY HTTP TOPOLOGY &amp; PURE-GO DIAGNOSTIC CORE (CGO_ENABLED=0)</text>
  <text x="972" y="30" text-anchor="end" font-family="monospace" font-size="10.5" fill="var(--muted)">Single Static Binary · 38 MCP Tools</text>

  <rect x="20" y="52" width="234" height="84" rx="8" fill="var(--bg-soft)" stroke="var(--acc)" stroke-width="1.5" />
  <text x="34" y="74" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">Remote Doorway &amp; Studio</text>
  <text x="34" y="93" font-family="monospace" font-size="10.5" fill="var(--muted)">/{PATH_SECRET}/mcp</text>
  <text x="34" y="110" font-family="monospace" font-size="10.5" fill="var(--muted)">/web + /web/api/*</text>
  <text x="34" y="126" font-family="sans-serif" font-size="10" fill="var(--muted)">32+ char secret · Deadbolt gated</text>

  <rect x="20" y="148" width="234" height="84" rx="8" fill="var(--bg-soft)" stroke="var(--ok)" stroke-width="1.5" />
  <text x="34" y="170" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">LAN &amp; Stdio Doorways</text>
  <text x="34" y="189" font-family="monospace" font-size="10.5" fill="var(--muted)">/lan/{LAN_MCP_TOKEN}/mcp</text>
  <text x="34" y="206" font-family="monospace" font-size="10.5" fill="var(--muted)">/sse (compat) · --stdio</text>
  <text x="34" y="222" font-family="sans-serif" font-size="10" fill="var(--muted)">Proxy-header reject · Peer IP check</text>

  <rect x="20" y="244" width="234" height="68" rx="8" fill="var(--bg-soft)" stroke="var(--border)" stroke-width="1.5" />
  <text x="34" y="266" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">Liveness Probe</text>
  <text x="34" y="285" font-family="monospace" font-size="10.5" fill="var(--muted)">GET /healthz (no-store)</text>
  <text x="34" y="301" font-family="sans-serif" font-size="10" fill="var(--muted)">Status + Deadbolt state only</text>

  <rect x="278" y="52" width="268" height="260" rx="10" fill="var(--bg-soft)" stroke="var(--acc)" stroke-width="1.5" />
  <text x="292" y="75" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">Transport &amp; 5-Layer Deadbolt</text>

  <rect x="292" y="86" width="240" height="64" rx="6" fill="var(--bg-card)" stroke="var(--border)" />
  <text x="304" y="106" font-family="sans-serif" font-size="11" font-weight="700" fill="var(--txt)">Host, Origin &amp; CORS Guards</text>
  <text x="304" y="123" font-family="monospace" font-size="10" fill="var(--muted)">ValidateWebRequest / LANDoorway</text>
  <text x="304" y="139" font-family="monospace" font-size="10" fill="var(--muted)">CSP self · Sec-Fetch-Site</text>

  <rect x="292" y="160" width="240" height="80" rx="6" fill="var(--bg-card)" stroke="var(--warn)" />
  <text x="304" y="180" font-family="sans-serif" font-size="11" font-weight="700" fill="var(--txt)">Passphrase &amp; Session Gate</text>
  <text x="304" y="197" font-family="monospace" font-size="10" fill="var(--muted)">PASS_HASH · Passkeys · Trusted IPs</text>
  <text x="304" y="213" font-family="monospace" font-size="10" fill="var(--muted)">HttpOnly; SameSite=Strict</text>
  <text x="304" y="229" font-family="monospace" font-size="10" fill="var(--muted)">5-try 30s Lockout · Epoch</text>

  <rect x="292" y="250" width="240" height="52" rx="6" fill="var(--bg-card)" stroke="var(--border)" />
  <text x="304" y="270" font-family="sans-serif" font-size="11" font-weight="700" fill="var(--txt)">Redacted Locked Mode</text>
  <text x="304" y="287" font-family="monospace" font-size="10" fill="var(--muted)">401 /web/api · Cron Summary</text>

  <rect x="570" y="52" width="206" height="122" rx="8" fill="var(--bg-card)" stroke="var(--ok)" stroke-width="1.5" />
  <text x="584" y="74" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">Dispatch &amp; Recipes</text>
  <text x="584" y="94" font-family="monospace" font-size="10" fill="var(--muted)">internal/dispatch</text>
  <text x="584" y="112" font-family="monospace" font-size="10" fill="var(--muted)">internal/recipes (8)</text>
  <text x="584" y="130" font-family="monospace" font-size="10" fill="var(--muted)">internal/probe (L2-L7)</text>
  <text x="584" y="148" font-family="sans-serif" font-size="10" fill="var(--muted)">Bounded errgroup concurrency</text>

  <rect x="570" y="188" width="206" height="124" rx="8" fill="var(--bg-card)" stroke="var(--border)" stroke-width="1.5" />
  <text x="584" y="210" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">Studio &amp; ASCII Tiers</text>
  <text x="584" y="230" font-family="monospace" font-size="10" fill="var(--muted)">//go:embed all:assets</text>
  <text x="584" y="248" font-family="monospace" font-size="10" fill="var(--muted)">default 72c · quick &lt;=40c</text>
  <text x="584" y="266" font-family="monospace" font-size="10" fill="var(--muted)">rich 76c · json &lt;18.5KB</text>
  <text x="584" y="284" font-family="sans-serif" font-size="10" fill="var(--muted)">Quiet UI · Zero CDN</text>

  <rect x="800" y="52" width="176" height="122" rx="8" fill="var(--bg-soft)" stroke="var(--border)" stroke-width="1.5" />
  <text x="814" y="74" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">SSRF TargetGuard</text>
  <text x="814" y="94" font-family="monospace" font-size="10" fill="var(--muted)">169.254.0.0/16</text>
  <text x="814" y="112" font-family="monospace" font-size="10" fill="var(--muted)">fd00:ec2::254/128</text>
  <text x="814" y="130" font-family="monospace" font-size="10" fill="var(--muted)">Allow / Deny CIDRs</text>
  <text x="814" y="148" font-family="sans-serif" font-size="10" fill="var(--muted)">Pinned DialContext</text>

  <rect x="800" y="188" width="176" height="124" rx="8" fill="var(--bg-soft)" stroke="var(--border)" stroke-width="1.5" />
  <text x="814" y="210" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">SQLite WAL &amp; Cron</text>
  <text x="814" y="230" font-family="monospace" font-size="10" fill="var(--muted)">modernc.org/sqlite</text>
  <text x="814" y="248" font-family="monospace" font-size="10" fill="var(--muted)">?mode=ro Readers</text>
  <text x="814" y="266" font-family="monospace" font-size="10" fill="var(--muted)">30d TTL · 256MB Cap</text>
  <text x="814" y="284" font-family="sans-serif" font-size="10" fill="var(--muted)">2-Tick Watcher</text>

  <line x1="254" y1="94" x2="276" y2="94" stroke="var(--acc)" stroke-width="1.8" marker-end="url(#topo-acc)" />
  <line x1="254" y1="190" x2="276" y2="190" stroke="var(--ok)" stroke-width="1.8" marker-end="url(#topo-ok)" />
  <line x1="546" y1="115" x2="568" y2="115" stroke="var(--ok)" stroke-width="1.8" marker-end="url(#topo-ok)" />
  <line x1="546" y1="248" x2="568" y2="248" stroke="var(--acc)" stroke-width="1.8" marker-end="url(#topo-acc)" />
  <line x1="776" y1="113" x2="798" y2="113" stroke="var(--warn)" stroke-width="1.8" marker-end="url(#topo-warn)" />
  <line x1="776" y1="249" x2="798" y2="249" stroke="var(--acc)" stroke-width="1.8" marker-end="url(#topo-acc)" />
</svg>

### Two-Doorway Routing (`internal/transport/http_server.go`)

| Route / Mode | Auth Token & Derivation | Network & Header Boundary |
| :--- | :--- | :--- |
| **`/{PATH_SECRET}/mcp`** | `PATH_SECRET` (`>= 32` chars, constant-time SHA-256 check) | Exposed behind TLS reverse proxy; permissive MCP CORS (`Access-Control-Allow-Origin: *`); `DoorwayRemote` enforces Deadbolt |
| **`/lan/{LAN_MCP_TOKEN}/mcp`** | Explicit `LAN_MCP_TOKEN` or HMAC-SHA256 derived from `PATH_SECRET` (`mcp-adv-netutils:lan-doorway-v1`), or ephemeral 16-byte startup token | `ValidateLANDoorwayRequest` rejects all `X-Forwarded-*`, `Forwarded`, `Via`, and `CF-*` proxy headers, non-loopback/non-private peer IPs, untrusted `Host`/`Origin` headers, and cross-host LAN origins |
| **`/sse`** (optional `--sse-compat`) | Same LAN doorway guard as `/lan/.../mcp` | Disabled (`404`) unless `--sse-compat` / `--sse` is enabled for legacy local Streamable HTTP clients |
| **`/web` & `/web/api/*`** | `netutils_session` cookie (via passphrase, WebAuthn Passkey, or Trusted Local IP auto-unlock) or `X-Netutils-Passphrase` | Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `ValidateWebRequest` host allowlist + CSRF origin/fetch-metadata checks |
| **`GET /healthz`** | Unauthenticated | Returns `status`, `version`, and non-sensitive Deadbolt flags (`enabled`, `unlocked`, `locked_out`) with `Cache-Control: no-store` |

## 2. Five-Layer Deadbolt, Passkeys & Trusted Local IPs

When `PASS_HASH` (`NETUTILS_PASS_HASH`, a 64-character lowercase SHA-256 hex digest) is configured, sensitive operations fail closed until unlocked via passphrase, WebAuthn Passkey, or a matching Trusted Local IP:

1. **Constant-Time Passphrase & Cooldown (`internal/security/deadbolt.go`)**: `VerifyPassphrase` normalizes spoken/typed inputs (`[a-z0-9]`, stripping punctuation/wrapper phrases across `1..10` contiguous token spans) and evaluates digests via `crypto/subtle.ConstantTimeCompare`. Five consecutive failures trigger exponential cooldown starting at `30s` (`2^5` shift cap).
2. **Sliding TTL, `UnlockEpoch` & `ManualHold` Persistence**: Default TTL is `1800s` (`30m`, clamped `>= 300s` floor, and configurable per profile in Studio across `15m`/`30m`/`1h`/`4h`/`8h`). Every `IsUnlocked()` check slides `unlockedAt` forward and persists `.deadbolt_state.json` atomically; `Lock()` or TTL expiration rotates `UnlockEpoch` so prior tokens/cookies become invalid immediately. Invoking **Lock Studio** or `lock_netutils` also persists **`ManualHold`** in `.deadbolt_state.json`, suspending Trusted Local IP auto-unlock until a user explicitly unlocks with a passphrase or passkey.
3. **Pure-Go WebAuthn Passkeys (`internal/security/cbor.go`, `webauthn.go`) & Trusted Local IPs (`trusted_ips.go`)**: Registered passkeys (`ES256`, `EdDSA`, `RS256` verified via an embedded CBOR subset) bind to a dynamic RP ID (`HTTPS` hostname or `localhost` / loopback) and persist permanently in SQLite (`webauthn_credentials`). Trusted Local IPs (`--trusted-ips` / `NETUTILS_TRUSTED_IPS` plus SQLite `trusted_ips`) support automatic session unlock when `ManualHold` is clear; `--trusted-proxies` (`NETUTILS_TRUSTED_PROXIES`) walks `X-Forwarded-For` **right-to-left** to defeat client-IP spoofing, and both lists reject wildcard `0.0.0.0/0` and `::/0` prefixes.
4. **Host, Origin, CORS & CSRF Guard (`internal/transport/guards.go`)**: `ValidateWebRequest` rejects duplicate `Host`, `Origin`, `Sec-Fetch-Site`, `X-Forwarded-Host`, and `X-Forwarded-Proto` headers, enforces `NETUTILS_ALLOWED_HOSTS` when set, and blocks cross-site/cross-origin `POST`/`PUT`/`DELETE` mutations.
5. **Hardened `netutils_session` Cookie & Studio Auth APIs (`internal/webui/handler.go`)**: Signed with `HMAC-SHA256(expires:epoch)` using an ephemeral or configured 32-byte key (`HttpOnly: true`, `SameSite: Strict`, adaptive `Secure` over HTTPS). Auth/profile endpoints include `/web/api/profile`, `/web/api/trusted-ips`, `/web/api/trusted-ips/current`, `/web/api/passkeys*`, `/web/api/pulse` (`GET /api/pulse` fetching upstream `/v1/feed`, `/v1/pricing`, `/v1/metrics/public`, and `/v1/pipelines/status` with `5m` TTL, `3500ms` timeout, CSP `'self'` compliance, and silent offline fallback), and `POST /web/api/telemetry` (`POST /api/telemetry` proxying strictly opt-in anonymous feature events to `/v1/web-event` with `User-Agent: mcp-adv-netutils/<ver>` and strict target allowlist).
6. **Redacted Locked Mode & Doorway Scoping**: While locked, `/web/api/*` diagnostic endpoints return `401 Unauthorized` (with optional summary-only Watcher status if `NETUTILS_ALLOW_LOCKED_CRON_SUMMARY=true`), and `DoorwayRemote` blocks sensitive/LAN-discovery/active-bandwidth MCP tools (`iperf3_probe`, `wan_speed_test`, `wol_wake`) until `unlock_netutils` succeeds, while trusted `--stdio` and `/lan/.../mcp` clients bypass Deadbolt.

## 3. SSRF `TargetGuard`, Two-Tick Watcher & 30-Day SQLite WAL Store

Every probe target passes through `TargetGuard` before opening sockets, while scheduled checks stream through `cronmon` into a dual-pool SQLite WAL store.

<svg role="img" aria-label="SSRF TargetGuard, Two-Tick Watcher Alerting, and 30-Day SQLite WAL Store" viewBox="0 0 1000 284" width="100%" xmlns="http://www.w3.org/2000/svg">
  <title>SSRF TargetGuard, Two-Tick Watcher Alerting, and 30-Day SQLite WAL Store</title>
  <defs>
    <marker id="pipe-acc" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--acc)" />
    </marker>
    <marker id="pipe-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--ok)" />
    </marker>
    <marker id="pipe-fault" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 1 1 L 9 5 L 1 9 z" fill="var(--fault)" />
    </marker>
  </defs>
  <rect x="2" y="2" width="996" height="280" rx="10" fill="var(--bg-card)" stroke="var(--border)" stroke-width="1.5" />
  <rect x="2" y="2" width="996" height="4" rx="2" fill="var(--ok)" />
  <text x="22" y="30" font-family="sans-serif" font-size="13" font-weight="700" fill="var(--txt)">SSRF TARGETGUARD, TWO-TICK WATCHER ALERTING &amp; 30-DAY SQLITE WAL STORE</text>
  <text x="972" y="30" text-anchor="end" font-family="monospace" font-size="10.5" fill="var(--muted)">Anti-Rebinding · 2-Tick Filter · 256 MB Cleanup</text>

  <rect x="20" y="54" width="294" height="206" rx="8" fill="var(--bg-soft)" stroke="var(--fault)" stroke-width="1.5" />
  <text x="36" y="77" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">1. SSRF TargetGuard</text>
  <text x="36" y="99" font-family="monospace" font-size="10.5" fill="var(--muted)">SanitizeTarget (no - / ? \)</text>
  <text x="36" y="119" font-family="monospace" font-size="10.5" fill="var(--muted)">Deny 169.254.0.0/16</text>
  <text x="36" y="139" font-family="monospace" font-size="10.5" fill="var(--muted)">Deny fd00:ec2::254/128</text>
  <text x="36" y="159" font-family="monospace" font-size="10.5" fill="var(--muted)">blockPrivate + Allow/Deny CIDRs</text>
  <text x="36" y="179" font-family="monospace" font-size="10.5" fill="var(--muted)">Single DNS Lookup + Direct Dial</text>
  <text x="36" y="205" font-family="sans-serif" font-size="10.5" fill="var(--muted)">Blocks DNS rebinding &amp; metadata</text>
  <text x="36" y="223" font-family="sans-serif" font-size="10.5" fill="var(--muted)">on all probes &amp; cron webhooks</text>

  <rect x="353" y="54" width="294" height="206" rx="8" fill="var(--bg-card)" stroke="var(--warn)" stroke-width="1.5" />
  <text x="369" y="77" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">2. Two-Tick Watcher (cronmon)</text>
  <text x="369" y="99" font-family="monospace" font-size="10.5" fill="var(--muted)">watchlist.yaml Hot-Reload</text>
  <text x="369" y="119" font-family="monospace" font-size="10.5" fill="var(--ok)">0/2 non-OK -&gt; Healthy</text>
  <text x="369" y="139" font-family="monospace" font-size="10.5" fill="var(--warn)">1/2 non-OK -&gt; 1/2 failed</text>
  <text x="369" y="159" font-family="monospace" font-size="10.5" fill="var(--fault)">&gt;=2 non-OK -&gt; Alerting (Flip)</text>
  <text x="369" y="179" font-family="monospace" font-size="10.5" fill="var(--muted)">cron_incidents + Webhook POST</text>
  <text x="369" y="205" font-family="sans-serif" font-size="10.5" fill="var(--muted)">Suppresses single-tick noise</text>
  <text x="369" y="223" font-family="sans-serif" font-size="10.5" fill="var(--muted)">Evaluates HTTP/TLS/Body/DNS</text>

  <rect x="686" y="54" width="290" height="206" rx="8" fill="var(--bg-soft)" stroke="var(--acc)" stroke-width="1.5" />
  <text x="702" y="77" font-family="sans-serif" font-size="12" font-weight="700" fill="var(--txt)">3. SQLite WAL Store (30d)</text>
  <text x="702" y="99" font-family="monospace" font-size="10.5" fill="var(--muted)">netutils_jobs.db (WAL mode)</text>
  <text x="702" y="119" font-family="monospace" font-size="10.5" fill="var(--muted)">RW Writer + ?mode=ro Readers</text>
  <text x="702" y="139" font-family="monospace" font-size="10.5" fill="var(--muted)">7d Raw Ticks -&gt; Daily Rollups</text>
  <text x="702" y="159" font-family="monospace" font-size="10.5" fill="var(--muted)">30d TTL · Hourly 256 MB Cleanup</text>
  <text x="702" y="179" font-family="monospace" font-size="10.5" fill="var(--muted)">saved_destinations + recents</text>
  <text x="702" y="205" font-family="sans-serif" font-size="10.5" fill="var(--muted)">Replays any job_id via digest</text>
  <text x="702" y="223" font-family="sans-serif" font-size="10.5" fill="var(--muted)">Evicts non-incidents at 90% cap</text>

  <line x1="314" y1="157" x2="351" y2="157" stroke="var(--fault)" stroke-width="1.8" marker-end="url(#pipe-fault)" />
  <line x1="647" y1="157" x2="684" y2="157" stroke="var(--ok)" stroke-width="1.8" marker-end="url(#pipe-ok)" />
</svg>

- **SSRF & DNS Rebinding Protection (`internal/security/target_guard.go`)**: `SanitizeTarget` rejects leading `-`, whitespace, control bytes, and URL delimiters (`/` `\` `?` `#`). `ValidateHostOrIP` and `DialContext` resolve hostnames **once**, verify every returned IP against mandatory cloud metadata blocks (`169.254.0.0/16`, `fd00:ec2::254/128`), optional `blockPrivate` ranges, and `NETUTILS_ALLOW_CIDRS` / `NETUTILS_DENY_CIDRS`, then dial the validated IP directly without a second DNS lookup.
- **30-Day Dual-Pool SQLite WAL Store (`internal/store/job_store.go`, `auth_store.go`, `retention.go`)**: Uses pure-Go `modernc.org/sqlite` with one serialized writer handle and a separate read-only `?mode=ro&_query_only=true` reader pool for concurrent Studio and `render_run_digest` queries. The hourly cleanup compacts healthy `OK` cron ticks older than `7 days` (`HealthyTickDetailWindow`) into `cron_daily_rollups`, deletes expired `30d` jobs, and evicts oldest non-incident rows if database size exceeds `256 MB` (`DefaultMaxStoreMB`), while permanent auth/settings tables (`webauthn_credentials`, `trusted_ips`, `studio_settings`) remain exempt from the 30-day retention reaper.
- **Two-Tick Watcher Scheduler (`internal/cronmon/`)**: Hot-reloads `watchlist.yaml` alongside monitored `saved_destinations`, runs HTTP/TLS/body RE2/DNS assertions on schedule, and only flips `ActiveAlert` (`Alerting` + `cron_incidents` record + `TargetGuard`-protected webhook POST) after two consecutive failed checks.

## 4. Go Package Layout

| Package / Entrypoint | Key Responsibilities |
| :--- | :--- |
| **`main.go`** | CLI flags, environment config (`PATH_SECRET`, `PASS_HASH`, `NETUTILS_*`), SQLite/Deadbolt initialization, `--stdio` / `--http` / `--run-watchlist-once` lifecycle |
| **`internal/transport`** | Two-Doorway HTTP router (`/{PATH_SECRET}/mcp`, `/lan/{LAN_MCP_TOKEN}/mcp`, `/sse`, `/web`, `/healthz`), proxy-header & CSRF/Host guards (`guards.go`) |
| **`internal/server`** | `mcp-go` server wiring, 38 declarative tool schemas (`toolspecs.go`), doorway context & Deadbolt enforcement |
| **`internal/dispatch`** | Concurrent tool execution, Deadbolt & `TargetGuard` checks, saved/recent destination history, and card/JSON formatting |
| **`internal/recipes`** | 8 concurrent multi-probe Diagnostic Recipes (`diff_ping`, `path_autopsy` / Path Quality & MTU, `diff_dns`, `diff_http` Auto, `lan_radar`, `host_card`, `diff_snapshot`, `wake_verify`) & digest replay |
| **`internal/ascii`** | Deterministic Three-Tier monospace renderer (`default` 72c, `quick` `<=40c`, `rich` 76c boxed), aligned tables, and sparklines |
| **`internal/probe`** | Active L2–L7 probes (ARP sweep, mDNS/SSDP/NBSTAT/SNMP, Linux `IP_RECVERR` MTR/MTU, subnet scan, split-DNS DoH, host info) |
| **`internal/security`** | `Deadbolt` (SHA-256 phrase normalization, sliding TTL, `ManualHold`, lockout), pure-Go WebAuthn Passkeys (`cbor.go`, `webauthn.go`: `ES256`/`EdDSA`/`RS256`), Trusted Local IPs (`trusted_ips.go`: right-to-left proxy resolution, `0.0.0.0/0` & `::/0` rejection), and `TargetGuard` (`DialContext`) |
| **`internal/store`** | `modernc.org/sqlite` WAL store (`netutils_jobs.db`), `?mode=ro` reader pool (`CountLANDevicesBySegment` and history/job queries), `saved_destinations`, `recent_targets`, `cron_incidents`, permanent `auth_store.go` tables (`webauthn_credentials`, `trusted_ips`, `studio_settings`), and hourly `256 MB` cleanup |
| **`internal/cronmon`** | `watchlist.yaml` hot-reload scheduler, HTTP/TLS/body assertion evaluator, Two-Tick Alert Filtering, and guarded webhook dispatcher |
| **`internal/webui`** | Embedded Quiet UI SPA (`//go:embed all:assets`, including self-hosted `assets/fonts/` `JetBrains Mono` WOFF2), `/web/api/*` endpoints (`/profile`, `/trusted-ips*`, `/passkeys*`, `/web/api/pulse` (`GET /api/pulse` fetching upstream `/v1/feed`, `/v1/pricing`, `/v1/metrics/public`, and `/v1/pipelines/status` with `5m` TTL, `3500ms` timeout, CSP `'self'` compliance, silent offline fallback & `Update Available` badge), and `POST /web/api/telemetry` (`POST /api/telemetry` proxying strictly opt-in anonymous feature events to `/v1/web-event` with `User-Agent: mcp-adv-netutils/<ver>` and strict target allowlist)), compact `28px`/`24px` **4-tab User Profile drawer** (`<dialog id="userProfileDrawer">`: `Settings`, `Security`, `About`, `Newsfeed`), `netutils_session` HMAC cookies, demo fixture endpoint, and Watcher timeseries builder |

Leaf protocol packages (`internal/ping`, `internal/dns`, `internal/tls`, `internal/http_ping`, `internal/traceroute`, `internal/iperf3`, `internal/speedtest`, `internal/port_scan`, `internal/mac_lookup`, `internal/ipcalc`, `internal/geoping`, `internal/whois`, `internal/wol`, `internal/resolver`, `internal/response`, `internal/utils`) supply focused, single-purpose pure-Go primitives consumed by `internal/probe`, `internal/recipes`, and `internal/dispatch`.
