# Tools, Environment & Bundled Skills

`mcp-adv-netutils` v2.5.0 registers **38 MCP tools** in `internal/server/toolspecs.go`. Every tool accepts the optional `style` parameter (`default`, `quick`, `rich`, or `json`; defaults to `default`) and enforces `TargetGuard` CIDR allow/deny rules.

## Registered MCP Tools (38)

### Core & Utility (15)

| Tool | Required Params | Optional Params & Notes |
| :--- | :--- | :--- |
| `local_dns_query` | `domain` | `record_type` (`A` default; supports `AUTO` parallel multi-record sweep + all standard DNS types) |
| `remote_dns_query` | `domain` | `record_type` (`A` default; DoH via Google/Cloudflare or `--remote-server-address`; supports `AUTO`) |
| `whois_query` | `domain` | WHOIS registration lookup (supports `--custom-whois-server`) |
| `resolve_hostname` | `hostname` | `ip_version` (`ipv4` \| `ipv6` \| `both`, default `ipv4`) |
| `mac_vendor_lookup` | `mac` | IEEE OUI lookup (`39,800+` embedded OUIs) + Physical Hardware vs Container / VM MAC detection |
| `dns_reverse_batch` | `ips` | Comma-separated IP list; `timeout_ms` (default `3000`) |
| `ip_subnet_calc` | — | `cidr`, `split_prefix`, `subnets_count`, `supernet_cidrs` (IPv4/IPv6 inspect, split, summarize) |
| `network_info` | — | `include_wan` (`true`), `subnet_cidr`, `run_quick_probes` (`true`); host interfaces, gateway, DNS |
| `split_dns_audit` | `domain` | `record_types` (string array, e.g. `["A","AAAA","TXT"]`); compares local vs remote DoH |
| `ping` | `target` | `count` (`4`); raw ICMP Echo with automatic TCP SYN-ACK fallback (`probe_mode: tcp_fallback`) |
| `tls_certificate_check` | `domain` | `port` (`443`), `include_chain` (`true`), `check_expiry` (`true`), `server_name` (SNI override) |
| `http_ping` | `url` | `method` (`GET`), `count` (`1`), `expected_status`, `min_tls_days`, `body_contains`, `body_regex` |
| `traceroute` | `target` | `max_hops` (`30`), `timeout_seconds` (`2`), `protocol` (`auto` \| `udp` \| `icmp` \| `tcp`; `ICMP->TCP->UDP` fallback) |
| `tcp_port_scan` | `target` | `ports` (`common` preset, ranges, or CSV), `timeout_ms` (`1000`) |
| `wol_wake` | `mac` | `broadcast_ip` (`255.255.255.255`), `port` (`9`); sends Wake-on-LAN Magic Packet |

### Active L2–L7 Probes (8)

| Tool | Required Params | Optional Params & Notes |
| :--- | :--- | :--- |
| `arp_neighbor_sweep` | — | `cidr`, `interface`, `active_probe`, `resolve_ptr`, `timeout_ms` |
| `mtu_path_probe` | `target` | `min_mtu` (`576`), `max_mtu` (`1500`), `protocol` (`udp` \| `icmp`, default `udp`); binary-search DF probe |
| `mtr_path_quality` | `target` | `max_hops` (`30`), `cycles`, `timeout_ms`, `protocol` (`auto` \| `udp` \| `icmp` \| `tcp`); ICMP rate-limited transit separation |
| `mdns_ssdp_discover` | — | `protocol` (`both` \| `mdns` \| `ssdp`), `service`, `timeout_ms` (`2000`), `max_results` (`100`) |
| `snmp_switch_port` | `target` | `port` (`161`), `version` (`2c` \| `3`), `community`, `username`, `auth_proto`/`auth_pass`, `priv_proto`/`priv_pass`, `mode` (`summary` \| `interfaces` \| `fdb` \| `lldp` \| `all`), `max_entries` (`128`; switch MAC table & port stats) |
| `geo_ping` | `target` | `type` (`ping` \| `http` \| `dns` \| `traceroute`), `region`, `locations`, `limit` (`6`), `protocol`, `port`, `record_type`, `path` |
| `iperf3_probe` | `target` | `port` (`5201`), `protocol` (`tcp` \| `udp`), `duration_seconds` (`1-15`, default `5`), `parallel` (`1-8`, default `1`), `reverse`, `bandwidth_mbps` (`10`); Deadbolt-protected |
| `wan_speed_test` | — | `target`, `download_url`, `upload_url`, `probe_url`, `duration_seconds` (`2-12`, default `4`), `parallel` (`1-6`, default `3`), `probe_interval_ms` (`100`); bufferbloat grading, Deadbolt-protected |

### Diagnostic Recipes (8)

| Tool | Required Params | Optional Params & Notes |
| :--- | :--- | :--- |
| `recipe_diff_ping` | `target` | `gateway`, `wireguard_peer`, `reference_host` (`canary` alias supported), `count`; 4-stage comparative reachability ladder |
| `recipe_diff_dns` | `domain` | `record_types`; compares local DNS, remote DoH, and OS resolver behavior |
| `recipe_diff_http` | `url` | `compare_urls`, `method` (`GET`), `count`, `auto_scheme` (concurrent HTTP redirect + HTTPS TLS check) |
| `recipe_diff_snapshot` | `baseline` | `cidr`, `save_as`; diffs current LAN ARP neighbors against a stored baseline |
| `recipe_host_card` | `target` | `port_preset`, `check_snmp`, `snmp_params`; fused L2–L7 host summary card |
| `recipe_lan_radar` | — | `cidr`, `active_arp`, `resolve_ptr`, `discover_services`, `tcp_probe`, `netbios`; splits Physical Hardware vs Container / VM MACs |
| `recipe_path_autopsy` | `target` | `max_hops` (`30`), `cycles`; **Path Quality & MTU** combining DNS, ping, path MTU, MTR quality, and traceroute |
| `recipe_wake_verify` | `mac`, `target` | `broadcast_ip` (`255.255.255.255`), `port` (`9`), `wait_seconds` (`15`), `ports`; sends WoL + polls readiness |

### Digest, Cron, Destinations & Deadbolt (7)

| Tool | Required Params | Optional Params & Notes |
| :--- | :--- | :--- |
| `render_run_digest` | — | `job_ids`, `window` (`1h` \| `6h` \| `24h` \| `7d` \| `30d`), `since`, `until`, `target`, `tool_name`, `status` (`OK` \| `WARN` \| `FAIL`), `incidents_only`, `limit` (`25`, max `100`) |
| `get_cron_status` | — | `period` (`24h` \| `7d` \| `30d`, default `30d`); node-grouped watchlist health & incident log |
| `manage_cron_watchlist` | `action` | `action` (`list` \| `add` \| `update` \| `remove` \| `pause` \| `resume` \| `run_now`), `key`, `schedule`, `tool`, `target`, `args`, `enabled`, `timeout_seconds`, `node`, `assertions` |
| `manage_saved_destinations` | `action` | `action` (`list` \| `save` \| `delete` \| `run`), `id`, `name`, `target`, `category`, `mac`, `default_check` (`recipe_diff_ping`), `pinned`, `monitor_enabled`, `monitor_schedule` (`*/5 * * * *`), `assertions` |
| `get_job_report` | `job_id` | Re-fetches an archived SQLite job record (`30d` TTL) and renders in requested `style` |
| `unlock_netutils` | `passphrase` | Unlocks Deadbolt passphrase protection for the sliding TTL window (`NETUTILS_TTL_SECONDS`) |
| `lock_netutils` | — | Immediately re-locks Deadbolt protection |

## Three-Tier ASCII Output Contract

Implemented in `internal/ascii/renderer.go`:

| `style` | Width / Cap | Layout & Behavior |
| :--- | :--- | :--- |
| `default` | **72 cols exact** | Continuous full-width banner header + continuous `═` divider, aligned status badges, metrics, and table rows. |
| `quick` | **`<= 40` cols** | Borderless mobile-friendly layout (`─` dividers, hanging indentation) + compact `job: <id> (<exp>)` footer. |
| `rich` | **76 cols exact** | Boxed Unicode TUI (`╔═...═╗`). Side-by-side `Trend:` / `Health:` / `Peak:` / `Legend:` visuals render **only** when `>= 3` valid series samples exist (`hasSeriesSpark` / `hasSeriesHealth`) and visuals are not suppressed. |
| `json` | **`< 18,944` bytes** | Structured `ReportCard` JSON strictly capped under `18,944` bytes (`18.5 KB`), with `FAIL`/`WARN` rows sorted first and `truncated`/`omitted_rows` indicators when trimmed. |

`render_run_digest` supports both explicit `job_ids` re-rendering and single-call historical window auditing (`window`, `since`/`until`, `target`, `tool_name`, `status`, `incidents_only`, `limit`), returning a severity-sorted digest card plus `window_summary` covering all matching jobs.

## CLI Flags & Environment Variables

Grounded in `main.go`:

| CLI Flag | Default | Env Var | Purpose |
| :--- | :--- | :--- | :--- |
| `--stdio` | `true` (default mode) | — | Run JSON-RPC MCP server over stdin/stdout |
| `--http` | `false` | — | Start Two-Doorway HTTP server and `/web` Operator Studio |
| `--http-addr` / `--listen` | `:8000` | — | HTTP listen address (`--listen` is a backward-compatible alias) |
| `--sse-compat` / `--sse` | `false` | — | Enable legacy LAN `/sse` route (`--sse` also enables `--http`) |
| `--sse-port` | `8000` | — | HTTP port override when `--sse` is used without `--http-addr`/`--listen` |
| `--run-watchlist-once` | `false` | — | Run enabled watchlist items once, print `default` ASCII card, and exit |
| `--data-dir` | `/data` (HTTP) | `NETUTILS_DATA_DIR` | SQLite `netutils_jobs.db` and `.deadbolt_state.json` directory |
| `--watchlist` | `watchlist.yaml` | `NETUTILS_WATCHLIST` | Path to YAML cron watchlist (falls back to `/app/watchlist.yaml`) |
| `--max-store-mb` | `256` | — | Maximum SQLite job store size in MiB (`0` resets to `256`) |
| `--allow-cidrs` | `""` | `NETUTILS_ALLOW_CIDRS` | Comma-separated allowlist CIDRs (merged with env) |
| `--deny-cidrs` | `169.254.0.0/16` | `NETUTILS_DENY_CIDRS` | Comma-separated denylist CIDRs (merged with env) |
| `--allowed-hosts` | `""` | `NETUTILS_ALLOWED_HOSTS` | Comma-separated permitted `Host` values for `/web` (merged with env) |
| `--ttl-seconds` | `1800` | `NETUTILS_TTL_SECONDS` | Deadbolt sliding unlock TTL in seconds (clamped to `>= 300s` when enabled) |
| `--remote-server-address` | `""` | — | Custom DNS-over-HTTPS server address |
| `--custom-whois-server` | `""` | — | Custom WHOIS server address |
| `--timeout` | `5s` | — | Timeout for DNS queries |
| `--ping-timeout` | `5s` | — | Timeout for ping operations |
| `--ping-count` | `4` | — | Default ping packet count |
| `--http-ping-timeout` | `10s` | — | Timeout for HTTP ping operations |
| `--http-ping-count` | `1` | — | Default HTTP ping request count |
| `--tls-timeout` | `10s` | — | Timeout for TLS certificate checks |
| — | `""` | `PATH_SECRET` / `NETUTILS_PATH_SECRET` | Remote doorway secret (`>= 32` chars enables `/{PATH_SECRET}/mcp`) |
| — | derived / random | `LAN_MCP_TOKEN` / `NETUTILS_LAN_MCP_TOKEN` | LAN doorway token for `/lan/{LAN_MCP_TOKEN}/mcp` |
| — | `""` | `PASS_HASH` / `NETUTILS_PASS_HASH` | 64-char normalized SHA-256 hex digest (omit to disable Deadbolt) |
| — | `false` | `NETUTILS_ALLOW_LOCKED_CRON_SUMMARY` | Allow read-only `get_cron_status` and cron summary while Deadbolt is locked |
| — | `""` | `GLOBALPING_TOKEN` / `NETUTILS_GLOBALPING_TOKEN` | Optional Globalping API token for higher `geo_ping` rate limits |

## HTTP Endpoints & Ports

Default listener: `:8000` (`--http-addr`).

| Endpoint | Method(s) | Auth / Guardrail | Description |
| :--- | :--- | :--- | :--- |
| `/healthz` | `GET`, `HEAD` | Unauthenticated | Returns JSON health, version, Deadbolt status, watchlist item count, and SQLite store stats |
| `/{PATH_SECRET}/mcp` | `POST`, `GET`, `DELETE`, `OPTIONS` | Constant-time `PATH_SECRET` (`>= 32` chars) + Deadbolt | Remote Streamable HTTP MCP doorway with CORS `*` |
| `/lan/{LAN_MCP_TOKEN}/mcp` | `POST`, `GET`, `DELETE`, `OPTIONS` | `LAN_MCP_TOKEN` + private/loopback peer + no proxy headers | Internal-only LAN MCP doorway (bypasses Deadbolt) |
| `/sse` | `POST`, `GET`, `DELETE`, `OPTIONS` | Requires `--sse-compat` / `--sse` + LAN doorway guards | Legacy LAN Streamable HTTP compatibility endpoint |
| `/web` & `/web/` | `GET`, `HEAD` | `Host` / `Origin` anti-DNS-rebinding (`NETUTILS_ALLOWED_HOSTS`) | Embedded `/web` Operator Studio (`/web` redirects to `/web/`) |
| `/web/api/*` | `GET`, `POST`, `PUT`, `DELETE` | Same-origin / `Sec-Fetch-Site` + Deadbolt session cookie | Studio API: `status`, `info`, `unlock`, `lock`, `run`, `cron`, `jobs`, `jobs/{id}`, `watchlist`, `destinations`, `destinations/{id}`, `scan-pinned`, `demo_snapshot` |

## Bundled Agent Skills (`skills/*/SKILL.md`)

| Skill | Focus & Primary Tools |
| :--- | :--- |
| `netutils-ascii-display` | Deterministic `default` (72c), `quick` (`<=40c`), `rich` (76c), and `json` (`<18.5 KB`) formatting plus `render_run_digest` window audits. |
| `netutils-differential-ping` | Outage, loss, MTU, and throughput triage via `recipe_diff_ping`, `recipe_path_autopsy`, `mtu_path_probe`, `traceroute`, `mtr_path_quality`, `geo_ping`, `iperf3_probe`, and `wan_speed_test`. |
| `netutils-lan-radar` | L2–L7 LAN & cross-VLAN inventory via `recipe_lan_radar`, `arp_neighbor_sweep`, `mdns_ssdp_discover`, `tcp_port_scan`, `dns_reverse_batch`, `snmp_switch_port`, `network_info`, `ip_subnet_calc`, `recipe_diff_snapshot`, and `recipe_wake_verify`. |
| `netutils-split-horizon-web` | Split-horizon DNS & edge HTTP/TLS diagnostics via `recipe_diff_dns`, `split_dns_audit`, `local_dns_query`, `remote_dns_query`, `recipe_diff_http`, `tls_certificate_check`, `http_ping`, `recipe_host_card`, `unlock_netutils`, and `lock_netutils`. |
| `netutils-cron-monitor` | Scheduled watchlist & Saved Destinations operations via `get_cron_status`, `manage_cron_watchlist`, `manage_saved_destinations`, `get_job_report`, and `render_run_digest` (2-tick alert state & `7d->30d` down-aging). |

## Wave 4 Roadmap Outlook (Future / Not Active in v2.5.0)

Per `ROADMAP.md`, **Wave 4** is a planned future milestone and is **not active in v2.5.0**:

- **On-Demand BPF `SPAN` / `ERSPAN` Capture**: Time-, packet-, and CIDR-bounded passive packet capture over mirrored `SPAN` ports or GRE `ERSPAN` streams gated by Deadbolt (`unlock_netutils`).
- **Pure-Go `parquet-go` Flow Writer**: Streams L2–L7 headers and flow metadata into columnar `.parquet` files while preserving `CGO_ENABLED=0` static builds.
- **Dual-Tier Retention**: Raw `.parquet` capture files expire after `72h`, while flow summaries and anomaly aggregates remain queryable for `30d` in `netutils_jobs.db` via `get_job_report` and `render_run_digest`.
