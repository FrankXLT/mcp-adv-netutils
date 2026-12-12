# Quickstart & MCP Client Setup

Get **Advanced Network Utils w/ MCP (v2.7.0)** running in two minutes over Docker or a native Go binary, wire up your AI client, and run your first diagnostics. Licensed under the MIT License.

## 1. Generate Credentials

Before exposing HTTP or `/web` Network Studio, generate:

1. **`PASS_HASH`** — a 64-character lowercase SHA-256 hex digest of your normalized (`[a-z0-9]`, lowercase) passphrase for Deadbolt unlocks and `/web` Studio login.
2. **`PATH_SECRET`** — at least 32 characters (48 hex chars shown) for the Remote MCP doorway `/{PATH_SECRET}/mcp`.
3. **`LAN_MCP_TOKEN`** — optional explicit token for `/lan/{LAN_MCP_TOKEN}/mcp` (if omitted, derived via HMAC-SHA256 from `PATH_SECRET`).

```bash
# 1) Generate 64-char SHA-256 PASS_HASH matching NormalizePhrase ([a-z0-9] lowercased)
printf '%s' 'replace with strong passphrase' | tr -dc 'a-zA-Z0-9' | tr '[:upper:]' '[:lower:]' | sha256sum | cut -d' ' -f1

# 2) Generate PATH_SECRET (>= 32 chars) and LAN_MCP_TOKEN
openssl rand -hex 24
openssl rand -hex 24
```

Omit `PASS_HASH` to disable Deadbolt during local loopback testing; whenever `PASS_HASH` is set, it must be the 64-character lowercase SHA-256 hex digest of your normalized (`[a-z0-9]`) passphrase.

## 2. Start the Server

### Option A: 2-Minute Docker Run (Recommended)

Use `ghcr.io/frankxlt/mcp-adv-netutils:2.7.0` with `NET_RAW` for ICMP ping/traceroute and a persistent `/data` volume for the SQLite job store, Passkeys, and Deadbolt state:

```bash
docker run -d \
  --name mcp-adv-netutils \
  --restart unless-stopped \
  --cap-add=NET_RAW \
  -p 8000:8000 \
  -v netutils_data:/data \
  -e PASS_HASH='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' \
  -e PATH_SECRET='replace_with_48_char_hex_path_secret_from_openssl' \
  -e LAN_MCP_TOKEN='replace_with_48_char_hex_lan_token_from_openssl' \
  -e NETUTILS_TTL_SECONDS=1800 \
  ghcr.io/frankxlt/mcp-adv-netutils:2.7.0 \
  --http --http-addr :8000
```

Verify the container is healthy:

```bash
curl -fsS http://127.0.0.1:8000/healthz
```

Open Network Studio in your browser at `http://127.0.0.1:8000/web/`. Unlock via the clean **Passphrase** lock screen, enroll **One-Tap Passkeys** (`ES256`/`EdDSA`/`RS256` in SQLite over HTTPS or `localhost`), or allow local networks via `--trusted-ips` / **`+ Trust Current IP`**, then manage Session status (**Lock Studio** with **Manual Deadbolt Hold**), Themes & Spacing, Unlock Timeout (`15m`/`30m`/`1h`/`4h`/`8h`), History Storage meter, Security, and About & Changelog from the unified **User Profile** slide-over drawer.

### Option B: Native Go Binary (`--stdio` & `--http`)

Install v2.7.0 directly with Go:

```bash
go install github.com/FrankXLT/mcp-adv-netutils@v2.7.0
```

Run in **stdio** mode (default; ideal for local desktop clients):

```bash
./mcp-adv-netutils --stdio --data-dir ./data
```

Or start the **Two-Doorway HTTP server** and `/web` Network Studio:

```bash
PASS_HASH='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' \
PATH_SECRET='replace_with_48_char_hex_path_secret_from_openssl' \
LAN_MCP_TOKEN='replace_with_48_char_hex_lan_token_from_openssl' \
./mcp-adv-netutils --http --http-addr :8000 --data-dir ./data
```

Key flags & routes:

- `--stdio` — JSON-RPC MCP over stdin/stdout (default when `--http` is not set).
- `--http` & `--http-addr :8000` — HTTP transport + `/web` Network Studio.
- `--trusted-ips` — comma-separated local IPs or CIDRs that bypass the Deadbolt lock gate automatically (unless **Manual Deadbolt Hold** is engaged via **Lock Studio** or `lock_netutils`).
- `--trusted-proxies` — comma-separated reverse-proxy IPs or CIDRs trusted for forwarded client IP headers when evaluating `--trusted-ips`.
- `/{PATH_SECRET}/mcp` — Remote doorway (requires `PATH_SECRET` >= 32 characters; put behind TLS reverse proxy).
- `/lan/{LAN_MCP_TOKEN}/mcp` — LAN doorway for local-network / loopback clients (RFC 1918, loopback, or ULA sources).
- `--sse-compat` (or legacy `--sse`) — enables optional `/sse` Streamable HTTP route on the LAN doorway.
- `/healthz` — unauthenticated JSON health check.

## 3. MCP Client Configurations

### Claude Desktop (`stdio`)

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "adv-netutils": {
      "command": "/usr/local/bin/mcp-adv-netutils",
      "args": ["--stdio", "--data-dir", "/var/lib/mcp-adv-netutils"],
      "env": {
        "PASS_HASH": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "NETUTILS_TTL_SECONDS": "1800"
      }
    }
  }
}
```

### Gemini CLI / Antigravity (`mcp_config.json`)

For remote access behind an HTTPS reverse proxy (`https://netutils.example.com/{PATH_SECRET}/mcp`), or direct local/LAN access (`http://192.0.2.10:8000/lan/{LAN_MCP_TOKEN}/mcp`):

```json
{
  "mcpServers": {
    "adv-netutils-remote": {
      "serverUrl": "https://netutils.example.com/YOUR_PATH_SECRET/mcp"
    },
    "adv-netutils-lan": {
      "serverUrl": "http://192.0.2.10:8000/lan/YOUR_LAN_MCP_TOKEN/mcp"
    }
  }
}
```

Use one entry (remote or LAN) matching where your AI client runs.

### Cursor (`~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "adv-netutils": {
      "url": "https://netutils.example.com/YOUR_PATH_SECRET/mcp"
    }
  }
}
```

For local stdio inside Cursor instead of HTTP:

```json
{
  "mcpServers": {
    "adv-netutils": {
      "command": "mcp-adv-netutils",
      "args": ["--stdio"],
      "env": {
        "PASS_HASH": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "adv-netutils": {
      "type": "http",
      "url": "https://netutils.example.com/YOUR_PATH_SECRET/mcp"
    }
  }
}
```

## 4. First Three Verification Prompts

Once your client connects, run these three prompts in order to confirm read-only discovery, HTTP/TLS recipes, and Deadbolt session unlocking:

1. **Inspect local interfaces and routing (safe while locked):**
   > Run `network_info` and summarize the active interfaces, default gateway, and configured DNS resolvers.

2. **Verify HTTP redirect and TLS certificate health:**
   > Run `recipe_diff_http` with `url="example.com"` and report the redirect verdict, HTTP status, and TLS certificate remaining days.

3. **Test the Deadbolt `unlock_netutils` flow:**
   > Call `unlock_netutils` to unlock target-sensitive diagnostics for this session, then run `recipe_lan_radar` on `192.0.2.0/24` (or your test CIDR) and report Physical Hardware vs Container / VM devices.

Unlock state slides for `NETUTILS_TTL_SECONDS` (default `1800`s / 30 minutes, configurable across `15m`/`30m`/`1h`/`4h`/`8h` in the **User Profile** drawer) and automatically re-locks when idle, while **Lock Studio** or `lock_netutils` engages a **Manual Deadbolt Hold** immediately. For day-to-day diagnostic recipes and Studio workflows, continue to [Everyday Workflows](EVERYDAY_WORKFLOWS.md).
