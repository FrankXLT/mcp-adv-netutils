# Everyday Workflows

Six repeatable diagnostic workflows using **Advanced Network Utilities (v2.5.0)** MCP recipes and `/web` Operator Studio. Every ASCII card below is captured verbatim in **default** (72 columns), **quick** (`<= 40` columns), or **rich** (76-column boxed) mode.

## 1. Website & TLS Triage

Use `recipe_diff_http` (or Studio's **Auto (HTTP + HTTPS)** toggle) to verify that plain HTTP cleanly redirects to HTTPS (`301`/`308`), measure `DNS/TCP/TLS/TTFB` phases, and enforce the **14-day TLS certificate expiry floor**.

- **Pass (`OK`)** — `http://example.com` returns `301 → HTTPS` and `https://example.com` completes `TLS 1.3` with a valid certificate (`74d` remaining):

```text
WEBSITE & TLS — Redirect Verified                              [OK] 39ms
════════════════════════════════════════════════════════════════════════
Tool: diff_http | Target: example.com                                   
HTTP 301 redirects to HTTPS · HTTPS 200 (TLS 1.3)                       
Protocol: HTTP + HTTPS               Verdict: Redirect Verified         
Status: OK                                                              
────────────────────────────────────────────────────────────────────────
STAT   Endpoint            Verdict          Phases    Total Cert        
────────────────────────────────────────────────────────────────────────
[OK]   http://example.com  301 → HTTPS      4/7/-/5   16ms  n/a         
[OK]   https://example.com 200 OK · TLS 1.3 4/7/14/13 39ms  valid (74d) 
────────────────────────────────────────────────────────────────────────
job_id: job-20261205-140000-dh04 | expires_in: 29d                      
```

For narrow mobile terminals or compact chat cards, pass `style="quick"` (`<= 40` columns):

```text
[OK] WEBSITE & TLS 39ms
Tool: diff_http | Target: example.com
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
────────────────────────────────────────
job: job-20261205-140000-dh04 (29d)
```

- **Warning (`WARN`)** — when a certificate drops below 14 days remaining (here `11d` on `api.example.com`), `recipe_diff_http` flags `[WARN]` before expiry causes an outage:

```text
WEBSITE & TLS — Cert Expiring Soon                           [WARN] 37ms
════════════════════════════════════════════════════════════════════════
Tool: diff_http | Target: api.example.com                               
TLS certificate expires in 11d                                          
Protocol: HTTP + HTTPS               Verdict: Cert Expiring Soon        
Status: WARN                                                            
────────────────────────────────────────────────────────────────────────
STAT   Endpoint        Verdict            Phases    Total Cert          
────────────────────────────────────────────────────────────────────────
[WARN] https://api.ex… Cert Expiring Soon 4/7/14/11 36ms  expiring (11d)
[OK]   http://api.exa… 301 → HTTPS        4/7/-/4   15ms  n/a           
────────────────────────────────────────────────────────────────────────
job_id: job-20261205-140210-dh09 | expires_in: 29d                      
```

![Network Studio Auto HTTP and HTTPS desktop view](assets/studio-http-auto-desktop.png)

## 2. Split-Horizon DNS Comparison

When internal clients resolve a hostname differently than public resolvers, compare your system resolver against public DNS-over-HTTPS using `recipe_diff_dns`, or run `local_dns_query(record_type="AUTO")` to sweep `A`, `AAAA`, `CNAME`, `MX`, `TXT`, and `NS` in a single call.

- **Default 72-column audit** (`nas.example.com` shows `SPLIT-LOCAL` on `A` while `AAAA` matches):

```text
DIFF DNS AUDIT — Local vs Public DoH                         [WARN] 16ms
════════════════════════════════════════════════════════════════════════
Tool: diff_dns | Target: nas.example.com                                
nas.example.com: SPLIT-DNS (3 record types checked)                     
Audit Status: SPLIT-DNS              Split DNS: true                    
────────────────────────────────────────────────────────────────────────
STAT   Type  Classification Local        Remote                         
────────────────────────────────────────────────────────────────────────
[WARN] A     SPLIT-LOCAL    192.0.2.10   203.0.113.44                   
[OK]   AAAA  MATCH          2001:db8::10 2001:db8::10                   
[OK]   CNAME MATCH          -            -                              
• System resolver: IPv4=[192.0.2.10] IPv6=[2001:db8::10]                
────────────────────────────────────────────────────────────────────────
job_id: job-20261205-140500-dd05 | expires_in: 29d                      
```

- **Quick (`<= 40`-column) view** for fast inline triage:

```text
[WARN] DIFF DNS AUDIT 16ms
Tool: diff_dns | Target: nas.example.com
────────────────────────────────────────
nas.example.com: SPLIT-DNS (3 record
types checked)
Audit Status: SPLIT-DNS
Split DNS: true
────────────────────────────────────────
[WARN] A SPLIT-LOCAL 192.0.2.10
  203.0.113.44
[OK] AAAA MATCH 2001:db8::10
  2001:db8::10
[OK] CNAME MATCH - -
• System resolver: IPv4=[192.0.2.10]
  IPv6=[2001:db8::10]
────────────────────────────────────────
job: job-20261205-140500-dd05 (29d)
```

## 3. Path & Outage Localization

Isolate where packet loss or latency spikes start with `recipe_diff_ping`. It probes a **4-stage ladder** — `[1] Local Adapter` (`127.0.0.1`), `[2] Gateway` (with ARP neighbor check), `[3] WAN Reference` (`1.1.1.1`), and `[4] Target` (`198.51.100.44`) — plus TCP `:80`/`:443` SYN-ACK checks when ICMP is filtered.

- **Default 72-column ladder**:

```text
DIFF PING LADDER — Hop-by-Hop + TCP L3                         [OK] 42ms
════════════════════════════════════════════════════════════════════════
Tool: diff_ping | Target: 198.51.100.44                                 
All probed path hops healthy                                            
Target IP: 198.51.100.44             ARP Cache: 6                       
Trend: ▁▁▅█────────────────────  Health: ██████··················       
────────────────────────────────────────────────────────────────────────
STAT   Stage         Address    Mode Loss% RTT     Detail               
────────────────────────────────────────────────────────────────────────
[OK]   [1] Local Ad… 127.0.0.1  icmp 0%    0.04ms  3/3 ok               
[OK]   [2] Gateway   192.0.2.1  icmp 0%    0.45ms  3/3 ok arp=00:00:5e:…
[OK]   [3] WAN Refe… 1.1.1.1    icmp 0%    11.40ms 3/3 ok               
[OK]   [4] Target    198.51.10… tcp  0%    18.70ms 3/3 ok               
[OK]   TCP Check     :80        tcp  -     18.40ms SYN-ACK              
[OK]   TCP Check     :443       tcp  -     19.10ms SYN-ACK              
────────────────────────────────────────────────────────────────────────
job_id: job-20261205-140800-dp02 | expires_in: 29d                      
```

- **Rich 76-column ladder** (`style="rich"`, adding Peak distribution & Legend):

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ DIFF PING LADDER — Hop-by-Hop + TCP L3                         [OK] 42ms ║
║ Tool: diff_ping | Target: 198.51.100.44                                  ║
╠══════════════════════════════════════════════════════════════════════════╣
║ All probed path hops healthy                                             ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Target IP: 198.51.100.44               │ Trend:  ▁▁▅█─────────────────── ║
║ ARP Cache: 6                           │ Health: ██████················· ║
║                                        │ Peak:   ████▓░░░░░░░ 0.04..18.7 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   Stage         Address    Mode Loss% RTT     Detail                ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [OK]   [1] Local Ad… 127.0.0.1  icmp 0%    0.04ms  3/3 ok                ║
║ [OK]   [2] Gateway   192.0.2.1  icmp 0%    0.45ms  3/3 ok arp=00:00:5e:… ║
║ [OK]   [3] WAN Refe… 1.1.1.1    icmp 0%    11.40ms 3/3 ok                ║
║ [OK]   [4] Target    198.51.10… tcp  0%    18.70ms 3/3 ok                ║
║ [OK]   TCP Check     :80        tcp  -     18.40ms SYN-ACK               ║
║ [OK]   TCP Check     :443       tcp  -     19.10ms SYN-ACK               ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: █ OK  · empty  ▁..█ trend  ─ none                                ║
║ job_id: job-20261205-140800-dp02 | expires_in: 29d                       ║
╚══════════════════════════════════════════════════════════════════════════╝
```

When stage `[4]` degrades while stages `[1]`–`[3]` stay clean, escalate to `recipe_path_autopsy` (or Studio's Path Autopsy view) for per-hop traceroute, ASN ownership, and loss localization.

![Network Studio Path Autopsy desktop view](assets/studio-traceroute-desktop.png)

## 4. Physical vs Container LAN Discovery

`recipe_lan_radar` sweeps a local CIDR (`192.0.2.0/24`) and classifies discovered MAC addresses into **Physical UAA** (Universally Administered Addresses such as `00:00:5e:00:53:*`) versus **Docker/VM LAA** (Locally Administered Addresses such as `02:42:00:00:02:*`), alongside advertised mDNS services:

```text
LAN RADAR — UAA Physical vs LAA Virtual                        [OK] 61ms
════════════════════════════════════════════════════════════════════════
Tool: lan_radar | Target: 192.0.2.0/24                                  
LAN Radar: 4 device(s) (3 physical UAA, 1 docker/VM LAA, 0 routed), 1   
service(s)                                                              
Physical UAA: 3                      Docker/VM LAA: 1                   
Routed: 0                            Devices: 4                         
Services: 1                                                             
────────────────────────────────────────────────────────────────────────
STAT   Group             IP         MAC               Vendor / Service  
────────────────────────────────────────────────────────────────────────
[OK]   [PHYSICAL - UAA]  192.0.2.1  00:00:5e:00:53:01 gw-core.example   
[OK]   [PHYSICAL - UAA]  192.0.2.10 00:00:5e:00:53:10 nas-01.example    
[OK]   [PHYSICAL - UAA]  192.0.2.21 00:00:5e:00:53:21 edge-ap.example   
[INFO] [DOCKER/VM - LAA] 192.0.2.99 02:42:00:00:02:63 container-veth    
[INFO] [SERVICE - MDNS]  192.0.2.10 :0                Storage NAS-01    
────────────────────────────────────────────────────────────────────────
job_id: job-20261205-141000-lr03 | expires_in: 29d                      
```

## 5. WAN Speed & Loaded Bufferbloat

Measure raw throughput alongside **latency under load** using `wan_speed_test` (`style="rich"` shown below), then pair it with `geo_ping` (multi-region reachability) or `iperf3_probe` (LAN/WAN point-to-point throughput) to separate ISP queue bloat from local link saturation:

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ WAN SPEED & BUFFERBLOAT — Grade A                            [OK] 9600ms ║
║ Tool: wan_speed_test | Target: speed.cloudflare.com                      ║
╠══════════════════════════════════════════════════════════════════════════╣
║ Download 486.4 Mbps / Upload 118.9 Mbps — bufferbloat grade A (idle 14.2 ║
║ ms, +12.3 ms max bloat)                                                  ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Download: 486.4 Mbps                   │ Trend:  ▁▁▁▃▅▆▅▅▇█▇▇─────────── ║
║ Upload: 118.9 Mbps                     │ Peak:   █████████░░░ 13.8..28.4 ║
║ Idle RTT: 14.2 ms                      │                                 ║
║ Bloat Grade: A                         │                                 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   Phase    Throughput Median RTT P95 RTT Bloat                      ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [OK]   Idle     -          14.2 ms    17.8 ms -                          ║
║ [OK]   Download 486.4 Mbps 21.8 ms    29.4 ms +7.6 ms                    ║
║ [OK]   Upload   118.9 Mbps 26.5 ms    36.2 ms +12.3 ms                   ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: ▁..█ trend  ─ none                                               ║
║ job_id: job-20261205-141200-ws01 | expires_in: 29d                       ║
╚══════════════════════════════════════════════════════════════════════════╝
```

![Network Studio WAN Speed and bufferbloat desktop view](assets/studio-wanspeed-desktop.png)

## 6. Continuous Watchlist & Two-Tick Alerts

Track critical endpoints over 24-hour windows using `watchlist.yaml`, `manage_saved_destinations`, and `get_cron_status`. Watchlist checks apply **two-tick hysteresis (`2/2`)** so a single transient blip raises `1/2 warn` (`Pending: 1`) without paging, while two consecutive failures escalate to `2/2 alert` (`[FAIL]`):

```text
╔══════════════════════════════════════════════════════════════════════════╗
║ CRON WATCHLIST — 24h                                         [FAIL] 14ms ║
║ Tool: get_cron_status | Target: 24h                                      ║
╠══════════════════════════════════════════════════════════════════════════╣
║ 3 checks (24h): 1 active alert(s), 1 pending.                            ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Checks: 3                              │ Health: ███▒██!················ ║
║ Alerts: 1                              │                                 ║
║ Pending: 1                             │                                 ║
╟──────────────────────────────────────────────────────────────────────────╢
║ STAT   KEY        TOOL      TARGET          HYST      DETAIL             ║
║ ──────────────────────────────────────────────────────────────────────── ║
║ [FAIL] relay-path diff_ping 198.51.100.44   2/2 alert loss 25%           ║
║ [WARN] api-tls    diff_http api.example.com 1/2 warn  TLS 11d            ║
║ [OK]   gw-ping    ping      192.0.2.1       0/2 clear 0.42ms             ║
╟──────────────────────────────────────────────────────────────────────────╢
║ Legend: █ OK  ▒ WARN  ! FAIL  · empty                                    ║
║ job_id: job-20261205-141800-cr04 | expires_in: 29d                       ║
╚══════════════════════════════════════════════════════════════════════════╝
```

![Network Studio Watcher timeline desktop view](assets/studio-watcher-desktop.png)

Use `manage_saved_destinations` to bookmark frequent hosts (`198.51.100.44`, `api.example.com`, `192.0.2.1`) for quick Studio reruns, and run `--run-watchlist-once` in CI or cron jobs to execute all enabled watchlist entries and exit with an ASCII summary.
