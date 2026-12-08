---
name: netutils-cron-monitor
description: Monitor scheduled watchlist checks and saved destinations across the 38-tool suite with get_cron_status (24h/7d/30d), manage_cron_watchlist, manage_saved_destinations (list/save/delete/run + dest_<id> watchlist sync + node/assertions), get_job_report (30d retention and expires_at), render_run_digest (1-call historical window auditing & window_summary), node grouping, HTTP/TLS/body assertions, allow_cron bandwidth guards, cron_incidents state-change log, Two-Tick Alert Filtering, and 7d-to-30d down-aging.
---

# `netutils-cron-monitor`

Operational playbook for operating the `mcp-adv-netutils` scheduled watchlist daemon, managing Saved Destinations, configuring node-grouped HTTP/TLS/body assertions, reviewing uptime rollups and state-change incident logs, auditing historical time windows, and inspecting job report retention.

## Core Tools

| Tool | Purpose |
| :--- | :--- |
| `get_cron_status` | Returns node-grouped watchlist health, `recent_incidents` (`incident_log`), and `24h`/`7d`/`30d` rollups |
| `manage_cron_watchlist` | Lists, adds, updates, pauses, resumes, runs, or removes scheduled checks (`node`, `assertions`, `allow_cron` guard) |
| `manage_saved_destinations` | `list` \| `save` \| `delete` \| `run` persisted targets with `dest_<id>` cron watchlist sync and `assertions` (`node`, HTTP/TLS/body) |
| `get_job_report` | Fetches full stored execution details (`30d` retention + `expires_at` countdown) |
| `render_run_digest` | Re-renders a stored `job_id` or runs 1-call historical time-window audits (`window_summary`) |

## Reviewing Scheduled Health (`get_cron_status`)

Call `get_cron_status` with the desired rollup window:
- **`24h`**: Immediate operational view—active incidents, recent latency deltas, and consecutive failure counts.
- **`7d`**: Short-term stability trends—catches nightly flaps, certificate renewal warnings, or intermittent WAN jitter.
- **`30d`**: Monthly SLA/uptime rollup—inspects long-term reliability using compacted healthy tick history.

Use `style: "quick"` (`<= 40` cols) on mobile or `style: "default"` / `"rich"` for desktop triage.

## Node Grouping, HTTP/TLS/Body Assertions & State-Change Incident Log

1. **Node Grouping (`node`)**:
   - Both `watchlist.yaml` items and `manage_saved_destinations` (`assertions.node`) accept an optional `node` identifier (falling back to the target hostname/IP when omitted) so related checks on the same server or site group cleanly in **`Scheduled Checks & Destination Uptime`**.
2. **HTTP, TLS & Body Assertions (`assertions`)**:
   - Attach `assertions` to HTTP/HTTPS watchlist items (`manage_cron_watchlist`) or Saved Destinations (`manage_saved_destinations`):
     - `http_method`: Override method (`GET`, `HEAD`).
     - `expected_status`: Expected code, list, or range (e.g., `"200"`, `"200-299"`).
     - `min_tls_days`: Minimum remaining TLS certificate validity days.
     - `body_contains`: Substring required in response body.
     - `body_regex`: RE2 regex matched against response body.
   - Failing any configured assertion marks the check non-OK so Two-Tick Alert Filtering and `cron_incidents` track it automatically.
3. **Opt-In Guard for Bandwidth Tools (`allow_cron: true`)**:
   - Heavy bandwidth tools (`iperf3_probe`, `wan_speed_test`) are **explicit manual triggers** and are rejected from `watchlist.yaml` and `manage_cron_watchlist` unless `args.allow_cron: true` (boolean) is explicitly configured.
4. **State-Change Incident Log (`cron_incidents` / `recent_incidents`)**:
   - Every transition across alert states (e.g., `OK -> WARN`, `WARN -> FAIL`, `WARN -> OK (Recovered)`) is recorded in SQLite **`cron_incidents`** (bounded to `30d` TTL alongside `netutils_jobs.db`), surfaced in `get_cron_status` (`recent_incidents`) and `/web` Watcher's **Incident Log** (`incident_log`), with clickable `job_id` rows opening the Past Run Drawer.

## Historical Time-Window Auditing & Trend Summaries (`render_run_digest`)

`render_run_digest` supports **1-call historical time-window auditing** across `netutils_jobs.db` without pulling individual job reports one by one:

- **Time Window Parameters**:
  - `window`: `"1h"`, `"6h"`, `"24h"`, `"7d"`, or `"30d"`.
  - `since` / `until` *(optional)*: Explicit bounds in RFC3339 or Unix seconds.
- **Filter & Pagination Parameters**:
  - `target`: Substring match against the target host/URL/CIDR.
  - `tool_name`: Filter to a specific diagnostic tool.
  - `status`: `"OK"`, `"WARN"`, or `"FAIL"`.
  - `incidents_only`: Set `true` to return only non-OK runs.
  - `limit`: Rows in the returned digest list (default `25`, max `100`).
- **Aggregate `window_summary`**: Computes **pass rate %**, **total matching count**, **`avg`/`min`/`max` duration**, **top failing/warning targets**, and **per-tool breakdown** across **ALL matching rows** in 1 MCP call (even when `limit` caps the row list).
- **Output & Payload Budgets**: Strictly bounded to **`< 18.5 KB`** in `"json"` mode, **`72c`** (`default`), **`<=40c`** (`quick`), and **`76c`** (`rich`).

## Two-Tick Alert Filtering

To eliminate alert fatigue from single-packet WAN blips or transient container restarts, `mcp-adv-netutils` enforces **Two-Tick Alert Filtering**:

- **Never run yet**: Newly scheduled targets stay in **`Pending`** (`Not run yet`) with blank uptime and 8 empty history segments until their first scheduled run completes.
- **1st failed check**: Recorded as `1/2 failed` / soft pending anomaly (`consecutive_failures = 1`). **No alert is emitted.**
- **`>= 2` consecutive failed checks**: Escalates state to **`Alerting`** (`FAIL`), confirming a persistent condition rather than single-probe jitter.
- **Recovery**: A subsequent `OK` tick resets the consecutive non-OK counter, restores **`Healthy`**, and logs the recovery transition in `cron_incidents`.

When triaging a `WARN` in `get_cron_status`, check whether it is a single-tick blip (`1/2 failed`) or an active `Alerting` streak before escalating.

## Inspecting Detailed Runs (`get_job_report`)

1. Locate the `job_id` from `get_cron_status`, `render_run_digest`, `cron_incidents`, or recipe output.
2. Call `get_job_report` to retrieve the full persisted diagnostic output, timestamps, and status history.
3. Note the **`30d` retention window** and **`expires_at` countdown**:
   - Job reports are stored in SQLite (`netutils_jobs.db`) for **30 days** (`30d`).
   - `expires_at` indicates exactly how much time remains before automatic TTL pruning removes the record.
   - Re-render any stored `job_id` into a different display format (`default`, `quick`, `rich`, `json`) using `render_run_digest`.

## `7d -> 30d` Healthy Tick Down-Aging

To keep `netutils_jobs.db` compact without losing SLA history:
- Granular per-tick healthy (`OK`) records are kept for **`7 days`**.
- After **7 days (`7d -> 30d`)**, healthy ticks are **down-aged** into rolled-up aggregate summaries (pass count, min/avg/max latency) retained through the full **30-day** window.
- Non-OK (`WARN` / `FAIL`) diagnostic records and `cron_incidents` transitions retain full failure context throughout the 30-day retention lifecycle.

## Managing Checks & Saved Destinations (`manage_cron_watchlist` & `manage_saved_destinations`)

- **`manage_cron_watchlist`**: Inspect loaded `watchlist.yaml` entries, pause noisy checks during planned maintenance, or add/update probe schedules with `node` and `assertions`.
- **`manage_saved_destinations`**: Manage persistent `saved_destinations` rows in `netutils_jobs.db` (`action`: `list` | `save` | `delete` | `run`):
  - Enforces `TargetGuard` CIDR/scheme validation on every saved target (`IP`, `hostname`, `CIDR`, or `URL`).
  - When `monitor_enabled` is toggled on, automatically creates/updates a matching `dest_<id>` entry (`*/5 * * * *` default) in the cron watchlist (propagating `node` and `assertions`); toggling off or deleting removes `dest_<id>` from the schedule.
  - Supports optional `mac` (Wake MAC), `category`, `default_check`, `pinned` flags, and `assertions` used by the `/web` Pinned Destinations bar, **Scan Pinned** sweep, and node-grouped Watcher.
  - Mutations (`save`, `delete`, and watchlist edits) require unlocking the Thirty-Minute Passphrase Deadbolt via `unlock_netutils` when `PASS_HASH` is configured.
