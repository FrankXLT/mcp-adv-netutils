# Everyday Workflows

Repeatable diagnostic workflows using **Advanced Network Utils w/ MCP (v2.7.0)** MCP recipes and `/web` Network Studio. Every ASCII card below is captured verbatim in **default** (72 columns), **quick** (`<= 40` columns), or **rich** (76-column boxed) mode.

## 1. Website & TLS Triage

Use `recipe_diff_http` (or Studio's **Auto (HTTP + HTTPS)** toggle) to verify that plain HTTP cleanly redirects to HTTPS (`301`/`308`), measure `DNS/TCP/TLS/TTFB` phases, and enforce the **14-day TLS certificate expiry floor**.

- **Pass (`OK`)** — `http://example.com` returns `301 → HTTPS` and `https://example.com` completes `TLS 1.3` with a valid certificate (`74d` remaining):

```text
WEBSITE & TLS — Redirect Verified                              [OK] 39ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_diff_http | Target: example.com                            
HTTP 301 redirects to HTTPS · HTTPS 200 (TLS 1.3)                       
Protocol: HTTP + HTTPS               Verdict: Redirect Verified         
Status: OK                                                              
────────────────────────────────────────────────────────────────────────
STAT   Endpoint            Verdict          Phases    Total Cert        
────────────────────────────────────────────────────────────────────────
[OK]   http://example.com  301 → HTTPS      4/7/-/5   16ms  n/a         
[OK]   https://example.com 200 OK · TLS 1.3 4/7/14/13 39ms  valid (74d) 
```

For narrow mobile terminals or compact chat cards, pass `style="quick"` (`<= 40` columns):

```text
[OK] WEBSITE & TLS 39ms
Tool: recipe_diff_http | Target:
example.com
────────────────────────────────────────
HTTP 301 redirects to HTTPS · HTTPS 200
(TLS 1.3)
Protocol: HTTP + HTTPS
Verdict: Redirect Verified
Status: OK
────────────────────────────────────────
[OK] http://example.com 301 → HTTPS
  4/7/-/5 16ms n/a
[OK] https://example.com
  200 OK · TLS 1.3 4/7/14/13 39ms
  valid (74d)
```

- **Warning (`WARN`)** — when a certificate drops below 14 days remaining (here `11d` on `api.example.com`), `recipe_diff_http` flags `[WARN]` before expiry causes an outage:

```text
WEBSITE & TLS — Cert Expiring Soon                           [WARN] 37ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_diff_http | Target: api.example.com                        
TLS certificate expires in 11d (minimum 14d)                            
Protocol: HTTP + HTTPS               Verdict: Cert Expiring Soon        
Status: WARN                                                            
────────────────────────────────────────────────────────────────────────
STAT   Endpoint        Verdict            Phases    Total Cert          
────────────────────────────────────────────────────────────────────────
[WARN] https://api.ex… Cert Expiring Soon 4/7/14/11 36ms  expiring (11d)
[OK]   http://api.exa… 301 → HTTPS        4/7/-/4   15ms  n/a           
```

![Network Studio Auto HTTP and HTTPS desktop view](assets/studio-http-auto-desktop.png)

## 2. Split-Horizon DNS Comparison

When internal clients resolve a hostname differently than public resolvers, compare your system resolver against public DNS-over-HTTPS using `recipe_diff_dns`, or run `local_dns_query(record_type="AUTO")` to sweep `A`, `AAAA`, `CNAME`, `MX`, `TXT`, and `NS` in a single call.

- **Default 72-column audit** (`app.example.com` shows `Local Differs` (`SPLIT-LOCAL` in wire JSON) on `A`/`AAAA` while `TXT`/`MX` match):

```text
DIFF DNS AUDIT — Local vs Public DoH                         [WARN] 34ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_diff_dns | Target: app.example.com                         
app.example.com: SPLIT-DETECTED (4 record types checked)                
Audit Status: SPLIT-DETECTED         Split DNS: true                    
────────────────────────────────────────────────────────────────────────
STAT   Type Result        Local                Remote                   
────────────────────────────────────────────────────────────────────────
[WARN] A    Local Differs 192.0.2.10           203.0.113.10             
[WARN] AAAA Local Differs 2001:db8:1::10       2001:db8:2::10           
[OK]   TXT  Match         v=spf1 -all          v=spf1 -all              
[OK]   MX   Match         10 mail.example.com. 10 mail.example.com.     
• System resolver: IPv4=[192.0.2.10] IPv6=[2001:db8:1::10]              
```

- **Quick (`<= 40`-column) view** for fast inline triage:

```text
[WARN] DIFF DNS AUDIT 34ms
Tool: recipe_diff_dns | Target:
app.example.com
────────────────────────────────────────
app.example.com: SPLIT-DETECTED (4
record types checked)
Audit Status: SPLIT-DETECTED
Split DNS: true
────────────────────────────────────────
[WARN] A Local Differs 192.0.2.10
  203.0.113.10
[WARN] AAAA Local Differs 2001:db8:1::10
  2001:db8:2::10
[OK] TXT Match v=spf1 -all v=spf1 -all
[OK] MX Match 10 mail.example.com.
  10 mail.example.com.
• System resolver: IPv4=[192.0.2.10]
  IPv6=[2001:db8:1::10]
```

## 3. Path & Outage Localization

Isolate where packet loss or latency spikes start with `recipe_diff_ping`. It probes a **4-stage ladder** — `[1] Local Adapter` (`127.0.0.1`), `[2] Gateway` (with ARP neighbor check), optional `[3] WG/WAN Peer`, `[4] WAN Reference` (`203.0.113.1`), and `[5] Target` (`api.example.com`) — plus TCP `:80`/`:443` SYN-ACK checks when ICMP is filtered.

- **Default 72-column ladder**:

```text
DIFF PING LADDER — 4-Stage Path & Port Check                   [OK] 48ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_diff_ping | Target: api.example.com                        
All probed path hops healthy                                            
Target IP: 198.51.100.10             ARP Cache: 3                       
Trend: ▁▁▄▆█───────────────────  Health: ███████·················       
────────────────────────────────────────────────────────────────────────
STAT   Stage         Address     Mode Loss% RTT     Detail              
────────────────────────────────────────────────────────────────────────
[OK]   [1] Local Ad… 127.0.0.1   icmp 0%    0.18ms  3/3 ok              
[OK]   [2] Gateway   192.0.2.1   icmp 0%    1.42ms  3/3 ok arp=00:00:5e…
[OK]   [3] WG/WAN P… 198.51.100… icmp 0%    11.65ms 3/3 ok              
[OK]   [4] WAN Refe… 203.0.113.1 icmp 0%    18.30ms 3/3 ok              
[OK]   [5] Target    api.exampl… icmp 0%    24.85ms 3/3 ok              
[OK]   TCP Check     :80         tcp  -     22.14ms SYN-ACK             
[OK]   TCP Check     :443        tcp  -     23.40ms SYN-ACK             
```

- **Rich 76-column ladder** (`style="rich"`, adding Peak distribution & Legend):

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ DIFF PING LADDER — 4-Stage Path & Port Check                   [OK] 48ms ║
║ Tool: recipe_diff_ping | Target: api.example.com                         ║
╠══════════════════════════════════════════════════════════════════════════╣
║ All probed path hops healthy                                             ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Target IP: 198.51.100.10               │ Trend:  ▁▁▄▆█────────────────── ║
║ ARP Cache: 3                           │ Health: ███████················ ║
║                                        │ Peak:   █████▓░░░░░░░ 0.2..24.9 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   Stage         Address     Mode Loss% RTT     Detail               ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [OK]   [1] Local Ad… 127.0.0.1   icmp 0%    0.18ms  3/3 ok               ║
║ [OK]   [2] Gateway   192.0.2.1   icmp 0%    1.42ms  3/3 ok arp=00:00:5e… ║
║ [OK]   [3] WG/WAN P… 198.51.100… icmp 0%    11.65ms 3/3 ok               ║
║ [OK]   [4] WAN Refe… 203.0.113.1 icmp 0%    18.30ms 3/3 ok               ║
║ [OK]   [5] Target    api.exampl… icmp 0%    24.85ms 3/3 ok               ║
║ [OK]   TCP Check     :80         tcp  -     22.14ms SYN-ACK              ║
║ [OK]   TCP Check     :443        tcp  -     23.40ms SYN-ACK              ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: █ OK  · empty  ▁..█ trend  ─ none                                ║
╚══════════════════════════════════════════════════════════════════════════╝
```

### Path Quality & MTU (`recipe_path_autopsy`)

When the target stage degrades while local and WAN reference hops stay clean, escalate to `recipe_path_autopsy` (**Path Quality & MTU** in Network Studio). It combines 30-hop path quality, hop loss and jitter trend bars, and Path MTU discovery into a single terminal report:

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ PATH QUALITY & MTU — MTR + Path MTU + Trace                 [WARN] 164ms ║
║ Tool: recipe_path_autopsy | Target: 203.0.113.10                         ║
╠══════════════════════════════════════════════════════════════════════════╣
║ Path quality & MTU for 203.0.113.10 (203.0.113.10): status WARN,         ║
║ MTU=1500 (WG=1420)                                                       ║
╟──────────────────────────────────────────────────────────────────────────╢
║ IP: 203.0.113.10                       │ Trend:  ▁▃█▆─────────────────── ║
║ Probe Mode: icmp_recverr               │ Health: ██▒█··················· ║
║ Dest Loss: 0%                          │ Peak:   ██████▓░░░░░░ 1.1..28.4 ║
║ Silent Transit: 0                      │                                 ║
║ Loss Hops: 1                           │                                 ║
║ Blackhole: false                       │                                 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   Hop IP            Loss% AvgMs Jitter Flag                         ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [WARN] 3   198.51.100.25 20%   28.40 14.20  loss                         ║
║ [OK]   1   192.0.2.1     0%    1.10  0.30   ok                           ║
║ [OK]   2   198.51.100.1  0%    9.20  1.80   ok                           ║
║ [OK]   4   203.0.113.10  0%    21.30 2.40   ok                           ║
╟──────────────────────────────────────────────────────────────────────────╢
║ • Path MTU=1500 WG=1420 blackhole=false                                  ║
║ • Traceroute hops=4 reached=true                                         ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: █ OK  ▒ WARN  · empty  ▁..█ trend  ─ none                        ║
╚══════════════════════════════════════════════════════════════════════════╝
```

![Network Studio Path Quality and MTU desktop view](assets/studio-traceroute-desktop.png)

## 4. Physical Hardware vs Containers & VMs in LAN Discovery

`recipe_lan_radar` sweeps a local CIDR (`192.0.2.0/24`) and separates **Physical Hardware** MACs (`[PHYSICAL]`, e.g. `00:00:5e:00:53:*`) from **Containers & VMs** (`[CONTAINER/VM]`, e.g. `02:42:00:00:02:*`), alongside advertised mDNS services (here finding 4 devices: 2 physical hardware, 2 containers & VMs, and 1 service):

```text
LAN RADAR — Physical vs Container / VM                        [OK] 112ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_lan_radar | Target: 192.0.2.0/24                           
LAN Radar: 4 device(s) (2 physical, 2 container/VM, 0 routed), 1        
service(s)                                                              
Physical: 2                          Container/VM: 2                    
Routed: 0                            Devices: 4                         
Services: 1                                                             
────────────────────────────────────────────────────────────────────────
STAT   Group        IP       MAC          Vendor / Service              
────────────────────────────────────────────────────────────────────────
[OK]   [PHYSICAL]   192.0.2… 00:00:5e:00… gw.example.com                
[OK]   [PHYSICAL]   192.0.2… 00:00:5e:00… nas.example.com (open=[22 80 …
[INFO] [CONTAINER/… 192.0.2… 02:42:00:00… web-c1 (_http._tcp.local) (op…
[INFO] [CONTAINER/… 192.0.2… 02:42:00:00… api-c2.example.com            
[INFO] [SERVICE - … 192.0.2… :80          web-c1 (_http._tcp.local)     
```

## 5. WAN Speed & Lag Under Load

Measure raw throughput alongside **latency under load** using `wan_speed_test` (`style="rich"` shown below), then pair it with `geo_ping` (multi-region reachability) or `iperf3_probe` (LAN/WAN point-to-point throughput) to separate router queue lag from local Wi-Fi or LAN congestion (lag under load / bufferbloat):

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ WAN SPEED & LAG UNDER LOAD — Grade A                         [OK] 9600ms ║
║ Tool: wan_speed_test | Target: speed.cloudflare.com                      ║
╠══════════════════════════════════════════════════════════════════════════╣
║ Download 486.4 Mbps / Upload 118.9 Mbps — Grade A lag under load (idle   ║
║ 14.2 ms, +12.3 ms under load)                                            ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Download: 486.4 Mbps                   │ Trend:  ▁▁▅▆▅█▇▇─────────────── ║
║ Upload: 118.9 Mbps                     │ Peak:   █████████▓░░ 13.8..28.4 ║
║ Idle RTT: 14.2 ms                      │                                 ║
║ Lag Grade: A                           │                                 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   Phase    Throughput Median RTT P95 RTT Added Lag                  ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [OK]   Idle     -          14.2 ms    16.4 ms -                          ║
║ [OK]   Download 486.4 Mbps 21.8 ms    31.0 ms +7.6 ms                    ║
║ [OK]   Upload   118.9 Mbps 26.5 ms    38.2 ms +12.3 ms                   ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: ▁..█ trend  ─ none                                               ║
╚══════════════════════════════════════════════════════════════════════════╝
```

![Network Studio WAN Speed and lag under load desktop view](assets/studio-wanspeed-desktop.png)

## 6. Continuous Watchlist & Two-Tick Alerts

Track critical endpoints over 24-hour windows using `watchlist.yaml`, `manage_saved_destinations`, and `get_cron_status`. Watchlist checks apply **two-tick alert filtering** so a single transient blip stays at `1/2 failed` (`Pending: 1`) without paging, while two consecutive failed checks escalate to `Alerting` (`[FAIL]`):

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ CRON WATCHLIST — 24h                                         [FAIL] 18ms ║
║ Tool: get_cron_status | Target: 24h                                      ║
╠══════════════════════════════════════════════════════════════════════════╣
║ 3 checks (24h): 1 alerting, 1 pending.                                   ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Checks: 3                              │ Health: ███████████▒█!········· ║
║ Alerts: 1                              │                                 ║
║ Pending: 1                             │                                 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   KEY        TOOL         TARGET    STATE      DETAIL               ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [FAIL] relay-path recipe_diff… 198.51.1… Alerting   2/2 probes failed (… ║
║ [WARN] api-tls    tls_certifi… api.exam… 1/2 failed Cert expires in 14d… ║
║ [OK]   gw-ping    ping         192.0.2.1 Healthy    3/3 ok, avg 0.62ms   ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: █ OK  ▒ WARN  ! FAIL  · empty                                    ║
╚══════════════════════════════════════════════════════════════════════════╝
```

![Network Studio Watcher timeline desktop view](assets/studio-watcher-desktop.png)

Use `manage_saved_destinations` to bookmark frequent hosts (`198.51.100.44`, `api.example.com`, `192.0.2.1`) for quick Studio reruns, and run `--run-watchlist-once` in CI or cron jobs to execute all enabled watchlist entries and exit with an ASCII summary.

## 7. User Profile, Passkeys & Trusted Local IPs

When Deadbolt (`PASS_HASH`) is enabled, open the topbar **4-tab User Profile** slide-over drawer (`<dialog id="userProfileDrawer">`: `Settings`, `Security`, `About`, `Newsfeed`) in `/web` Network Studio to manage daily access and preferences without leaving the active view:

- **One-Click Trusted Local IP (`Security`)**: Click **`+ Trust Current IP`** in the `Security` tab (or pre-seed `--trusted-ips` / `NETUTILS_TRUSTED_IPS`) so your workstation automatically unlocks future `/web` visits. Behind a reverse proxy, set `--trusted-proxies` (`NETUTILS_TRUSTED_PROXIES`) so client IPs resolve right-to-left without spoofing.
- **WebAuthn Passkeys (`Security`)**: Over `HTTPS` or `localhost`, register hardware keys or platform biometrics (`ES256`, `EdDSA`, `RS256`) under **Passkeys** for passwordless Studio unlock.
- **Settings, About & Newsfeed**: In **Settings**, tune the **2x2 Color Theme**, **Spacing**, **Unlock Timeout** (`15m`, `30m`, `1h`, `4h`, `8h`), inspect the **History Storage** meter (`256 MB`), and optionally enable the **Community Pulse Telemetry** opt-in toggle (off by default in `studio_settings`; zero IPs, targets, or results shared). In **About**, compare `Installed` vs `Latest` (`Check for Updates`), copy the **Upgrade Container** box, and view summary rows, quick links (`Four-Layer Docs`, `GitHub`, `Report Issue`), and **Release Notes**. In **Newsfeed**, check **Live Release**, **Community Pulse** (upstream pipeline health, distribution channels, public metrics / standby), and **Announcements & Roadmap** (`28px` **Refresh**).
- **Explicit Lock (`ManualHold`)**: Clicking **Lock Studio** in **Security** (or calling `lock_netutils` over MCP) rotates the session epoch and persists `ManualHold`, ensuring Trusted Local IP auto-unlock stays paused until a user explicitly unlocks via passphrase or passkey.

