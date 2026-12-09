# Deployment, Docker & Cron Watcher

`mcp-adv-netutils` v2.6.0 ships as a single static pure-Go binary (`CGO_ENABLED=0`) and a minimal Alpine runtime image (`ghcr.io/frankxlt/mcp-adv-netutils:2.6.0`, non-root `USER netutils` UID/GID `1000`, `setcap cap_net_raw+ep`). It supports stdio MCP mode (default), `--http` Two-Doorway + `/web` Network Studio mode, and `--run-watchlist-once` CLI execution.

## Production Docker Compose

Deploy with persistent `/data` storage, `NET_RAW` capability for raw ICMP/ARP probes, `init: true` for clean signal reaping, and a bounded memory limit:

```yaml
services:
  mcp-adv-netutils:
    image: ghcr.io/frankxlt/mcp-adv-netutils:2.6.0
    container_name: mcp-adv-netutils
    init: true
    restart: unless-stopped
    mem_limit: 256m
    cap_add:
      - NET_RAW
    ports:
      - "8000:8000"
    volumes:
      - ./data:/data
      # Optional: mount a custom watchlist (otherwise /app/watchlist.yaml seeds /data/watchlist.yaml)
      # - ./watchlist.yaml:/data/watchlist.yaml:ro
    environment:
      NETUTILS_DATA_DIR: /data
      PATH_SECRET: "${PATH_SECRET}"               # >= 32 chars to enable /{PATH_SECRET}/mcp
      LAN_MCP_TOKEN: "${LAN_MCP_TOKEN}"           # Optional; derived from PATH_SECRET if omitted
      PASS_HASH: "${PASS_HASH}"                   # 64-char normalized SHA-256 hex digest (omit to disable Deadbolt)
      NETUTILS_TTL_SECONDS: "1800"                # Sliding unlock window (min 300s)
      NETUTILS_ALLOWED_HOSTS: "netutils.example.com"
      NETUTILS_TRUSTED_IPS: ""                    # Optional pre-trusted client IPs/CIDRs (no 0.0.0.0/0 or ::/0)
      NETUTILS_TRUSTED_PROXIES: ""                # Optional proxy CIDRs for right-to-left X-Forwarded-For resolution
      NETUTILS_ALLOW_CIDRS: "192.0.2.0/24,198.51.100.0/24"
      NETUTILS_DENY_CIDRS: "169.254.0.0/16"
      GLOBALPING_TOKEN: "${GLOBALPING_TOKEN:-}"   # Optional higher Globalping quota
    command:
      - --http
      - --http-addr=:8000
      - --data-dir=/data
      - --max-store-mb=256
```

### Why No `runc exec` Container Healthcheck

Older NAS Linux kernels and lightweight container runtimes can experience cgroup/PID leakage or stalled `runc exec` invocations when Docker runs periodic in-container `HEALTHCHECK` commands. Keep `healthcheck:` omitted from `docker-compose.yml` and point your external monitor, NAS watchdog, or reverse proxy at the built-in unauthenticated HTTP health endpoint instead:

```bash
curl -fsS http://127.0.0.1:8000/healthz
```

`/healthz` returns `200 OK` JSON with `status`, `version`, `deadbolt` state (`enabled`, `unlocked`, `locked_out`), `watchlist_items`, and SQLite `store` statistics (`jobs`, `incidents`, `cron_items`, `size_bytes`).

## Reverse Proxy & Two-Doorway Pattern

`mcp-adv-netutils` separates remote untrusted ingress from local network access using two distinct HTTP doorways:

| Doorway / Mount | Purpose | Auth & Guardrails | Deadbolt Enforcement |
| :--- | :--- | :--- | :--- |
| `/{PATH_SECRET}/mcp` | Remote Streamable HTTP MCP | Requires `len(PATH_SECRET) >= 32`; constant-time SHA-256 token check; CORS `*` enabled | Enforced when `PASS_HASH` is configured |
| `/web` & `/web/api/*` | Network Studio UI & REST API | Anti-DNS-rebinding `Host` / `X-Forwarded-Host` allowlist (`NETUTILS_ALLOWED_HOSTS`) + `Origin` / `Sec-Fetch-Site` anti-CSRF checks | Enforced via passphrase, WebAuthn Passkey, or Trusted Local IP unlock & HMAC session cookie (honors `ManualHold`) |
| `/lan/{LAN_MCP_TOKEN}/mcp` | Internal-only LAN MCP doorway | Rejects proxy forwarding headers (`X-Real-IP`, `Forwarded`, `CF-Connecting-IP`, etc.); requires loopback/private peer IP & trusted local `Host`/`Origin` | Bypassed (`DoorwayLAN`) |
| `/sse` (`--sse-compat`) | Legacy LAN Streamable HTTP alias | Same strict zero-trust LAN doorway checks as `/lan/{LAN_MCP_TOKEN}/mcp`; disabled unless `--sse-compat` or `--sse` is set | Bypassed (`DoorwayLAN`) |

### Reverse Proxy Rules (TLS Terminator)

1. Expose only `/{PATH_SECRET}/mcp` and `/web` (plus `/web/`) through your TLS reverse proxy (`example.com`). Do **not** proxy `/lan/*` or `/sse`.
2. Forward a clean `Host` header (matching `NETUTILS_ALLOWED_HOSTS` / `--allowed-hosts`) and, if rewriting hosts, set a single `X-Forwarded-Host` and `X-Forwarded-Proto: https`. Duplicate `Host`, `Origin`, `Sec-Fetch-Site`, `X-Forwarded-Host`, or `X-Forwarded-Proto` headers are rejected with `403 Forbidden`.
3. When running behind a reverse proxy and using **Trusted Local IPs** (`--trusted-ips` / `NETUTILS_TRUSTED_IPS`, or `+ Trust Current IP` in the User Profile drawer), configure `--trusted-proxies` / `NETUTILS_TRUSTED_PROXIES` with your proxy CIDR (for example `127.0.0.1/32` or your Docker bridge subnet). `X-Forwarded-For` is resolved **right-to-left** to defeat client-IP spoofing, and wildcard `0.0.0.0/0` or `::/0` entries are rejected on both flags.
4. **WebAuthn Passkeys** (`ES256`, `EdDSA`, `RS256`) dynamically bind their RP ID to the request origin and require `HTTPS` (or `localhost` / loopback), so ensure your TLS terminator forwards `X-Forwarded-Proto: https` and `X-Forwarded-Host`.
5. Keep `PATH_SECRET` at least 32 characters (`openssl rand -hex 24`). If `LAN_MCP_TOKEN` is omitted, it is deterministically derived from `PATH_SECRET` (or generated ephemerally at startup if both are unset).

Example Nginx server block forwarding only remote MCP and Network Studio traffic:

```nginx
server {
    listen 443 ssl http2;
    server_name netutils.example.com;

    location /web {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location ~ ^/[A-Za-z0-9_-]{32,}/mcp$ {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_buffering off;
    }
}
```

## Pure-Go Binary & systemd Deployment

Build a completely static `CGO_ENABLED=0` binary (matching the `Dockerfile` build flags) and grant `cap_net_raw+ep` so non-root execution can send raw ICMP Echo and ARP probes:

```bash
CGO_ENABLED=0 GOOS=linux go build \
  -ldflags="-s -w -X main.version=2.6.0" \
  -trimpath -tags netgo \
  -o /usr/local/bin/mcp-adv-netutils .

sudo setcap cap_net_raw+ep /usr/local/bin/mcp-adv-netutils
```

When raw ICMP sockets are unavailable or `CAP_NET_RAW` is missing, `ping` automatically falls back to TCP SYN-ACK probing (`probe_mode: tcp_fallback`), and `traceroute`, `mtr_path_quality`, and `recipe_path_autopsy` (`protocol: auto`) automatically fall back across `ICMP -> TCP 443/80 -> UDP`.

Example `/etc/systemd/system/mcp-adv-netutils.service`:

```ini
[Unit]
Description=Advanced Network Utilities MCP Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=netutils
Group=netutils
ExecStart=/usr/local/bin/mcp-adv-netutils --http --http-addr=127.0.0.1:8000 --data-dir=/var/lib/mcp-adv-netutils --max-store-mb=256
EnvironmentFile=/etc/mcp-adv-netutils/env
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

## Cron Watchlist (`watchlist.yaml`) & Retention

When `--watchlist` / `NETUTILS_WATCHLIST` is not explicitly set in HTTP mode, `mcp-adv-netutils` seeds a writable `watchlist.yaml` inside `--data-dir` from `/app/watchlist.yaml` (or `./watchlist.yaml`) so edits via `manage_cron_watchlist`, `manage_saved_destinations`, or `/web` persist across container restarts.

```yaml
version: 1
webhook_url: "https://hooks.example.com/netutils-alerts"
items:
  - key: edge-https-health
    schedule: "*/5 * * * *"
    tool: http_ping
    target: "https://app.example.com/healthz"
    node: edge-gateway
    enabled: true
    timeout_seconds: 15
    assertions:
      http_method: GET
      expected_status: "200-299"
      min_tls_days: 14
      body_contains: "ok"
      body_regex: "^\\{\"status\":\"ok\""

  - key: wan-throughput-audit
    schedule: "0 4 * * 0"
    tool: iperf3_probe
    target: "203.0.113.10"
    node: wan-uplink
    enabled: true
    args:
      allow_cron: true
      duration_seconds: 5
      parallel: 2
```

Key watchlist and storage mechanics:

- **Node Grouping (`node`)**: Group watchlist entries and Saved Destinations (`dest_<id>`) under a site or host label using `node` (or `assertions.node`); when omitted, `DeriveNodeGroup` extracts the host from `target`. `get_cron_status` and `/web` aggregate health rollups per node.
- **HTTP/TLS/Body Assertions**: `assertions` supports `http_method`, `expected_status` (code, comma list, or range such as `200-299`), `min_tls_days` (e.g., `14` days minimum validity), `body_contains`, and `body_regex` (RE2).
- **`allow_cron: true` Bandwidth Guard**: Heavy bandwidth tools (`iperf3_probe` and `wan_speed_test`) are blocked from scheduled cron execution by `ValidateWatchItemPolicy` unless `args.allow_cron: true` (boolean) is explicitly configured.
- **Two-Tick Alert Filtering**: Alerts and `webhook_url` notifications fire only after `>= 2` consecutive failed checks (`WARN` or `FAIL`), suppressing single-tick transient jitter. Subsequent consecutive failed checks do not emit duplicate alert webhooks until recovery (`OK`).
- **Store TTL, Down-Aging & Automatic Cleanup**: Stored jobs in `netutils_jobs.db` default to a **30-day (`30d`) TTL**. An hourly background cleanup (`StartReaper`) compacts healthy non-incident 5-minute cron rows older than **7 days (`7d`)** into daily rollups (`7d -> 30d` down-aging), deletes expired rows, enforces `--max-store-mb` (default `256` MiB) by evicting oldest non-incident rows while preserving active incidents within TTL, and runs incremental vacuum. Permanent auth and profile tables (`webauthn_credentials`, `trusted_ips`, `studio_settings` in `internal/store/auth_store.go`) are exempt from the 30-day retention reaper.

## Operational Troubleshooting

| Symptom / Signal | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ping` reports `probe_mode: tcp_fallback` or trace skips raw ICMP | Missing `CAP_NET_RAW` (`cap_add: [NET_RAW]` or `setcap cap_net_raw+ep`) or unprivileged container policy | Add `cap_add: [NET_RAW]` in Compose or run `setcap cap_net_raw+ep` on the binary; TCP SYN-ACK fallback keeps reachability working automatically. |
| `geo_ping` returns HTTP `429` rate limit | Unauthenticated Globalping API burst quota exhausted | Set `GLOBALPING_TOKEN` (or `NETUTILS_GLOBALPING_TOKEN`) in the container or service environment to use authenticated limits. |
| `/web` stays in **LOCKED** mode or returns `401` | Deadbolt `PASS_HASH` is enabled and session is locked, expired, or held via `ManualHold` | Unlock with a passphrase or registered WebAuthn Passkey in `/web` UI, call `unlock_netutils` via MCP, or append `?passphrase=...` once (client JS auto-strips `?passphrase=` via `history.replaceState`). Note that **Lock Studio** / `lock_netutils` sets `ManualHold` until explicit passphrase/passkey unlock. |
| Passkey registration or sign-in unavailable | WebAuthn requires an `HTTPS` origin or `localhost` / loopback | Access `/web` over `localhost` or a TLS reverse proxy forwarding `X-Forwarded-Proto: https` and `X-Forwarded-Host`. |
| Trusted Local IP auto-unlock skipped behind proxy | Reverse proxy IP not listed in `--trusted-proxies` (`NETUTILS_TRUSTED_PROXIES`) | Add your proxy CIDR to `NETUTILS_TRUSTED_PROXIES` so `X-Forwarded-For` is resolved right-to-left (never use `0.0.0.0/0` or `::/0`). |
| `/web` returns `429` (`locked_out: true`) | 5 consecutive failed Deadbolt passphrase attempts | Wait for exponential lockout cooldown (starts at `30s`, doubling per failed attempt). |
| Cron tab hidden while `/web` is locked | Default Deadbolt policy hides cron summaries until unlocked | Set `NETUTILS_ALLOW_LOCKED_CRON_SUMMARY=true` to expose read-only cron health summaries when locked. |
| `/web` or `/web/api/*` returns `403 Forbidden` behind proxy | `Host`, `X-Forwarded-Host`, or `Origin` fails `ValidateWebRequest` | Add your proxy hostname to `NETUTILS_ALLOWED_HOSTS` / `--allowed-hosts` and forward a clean single `Host` header. |
| `/lan/{token}/mcp` returns `403 Forbidden` | Request arrived via reverse proxy or non-private peer IP | Access `/lan/{token}/mcp` directly on the local network without `X-Real-IP` / `Forwarded` headers; use `/{PATH_SECRET}/mcp` behind proxies. |
