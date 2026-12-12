# Tools, Environment & Bundled Skills

`mcp-adv-netutils` v2.7.0 registers **38 MCP tools** in `internal/server/toolspecs.go`. Every tool accepts the optional `style` parameter (`default`, `quick`, `rich`, or `json`; defaults to `default`) and enforces `TargetGuard` CIDR allow/deny rules.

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

<details>
<summary>Sample Terminal Output — <code>local_dns_query</code></summary>

```text
LOCAL DNS QUERY — A                                            [OK] 14ms
════════════════════════════════════════════════════════════════════════
Tool: local_dns_query | Target: api.example.com                         
Returned 2 A records for api.example.com (203.0.113.10, 203.0.113.11)   
Rcode: NOERROR                       Answers: 2                         
Resolver: 192.0.2.53:53              Elapsed: 4.8ms                     
────────────────────────────────────────────────────────────────────────
STAT   Name            Type TTL Data                                    
────────────────────────────────────────────────────────────────────────
[OK]   api.example.com A    300 203.0.113.10                            
[OK]   api.example.com A    300 203.0.113.11                            
```

</details>

<details>
<summary>Sample Terminal Output — <code>remote_dns_query</code></summary>

```text
REMOTE DNS QUERY (DoH) — AAAA                                  [OK] 28ms
════════════════════════════════════════════════════════════════════════
Tool: remote_dns_query | Target: api.example.com                        
Returned 1 AAAA record for api.example.com (2001:db8::10)               
Rcode: NOERROR                       Answers: 1                         
Resolver: https://dns.example.net/…  Elapsed: 18.4ms                    
────────────────────────────────────────────────────────────────────────
STAT   Name            Type TTL Data                                    
────────────────────────────────────────────────────────────────────────
[OK]   api.example.com AAAA 300 2001:db8::10                            
```

</details>

<details>
<summary>Sample Terminal Output — <code>whois_query</code></summary>

```text
WHOIS QUERY                                                   [OK] 140ms
════════════════════════════════════════════════════════════════════════
Tool: whois_query | Target: example.com                                 
Retrieved domain registration details for example.com (5 fields)        
Bytes: 200                           Fields: 5                          
────────────────────────────────────────────────────────────────────────
STAT   Field       Value                                                
────────────────────────────────────────────────────────────────────────
[OK]   Registrar   Example Registrar, LLC                               
[OK]   Expires     2027-08-13T04:00:00Z                                 
[OK]   Name Server ns1.example.com                                      
[OK]   Name Server ns2.example.com                                      
[OK]   Status      clientTransferProhibited                             
```

</details>

<details>
<summary>Sample Terminal Output — <code>resolve_hostname</code></summary>

```text
RESOLVE HOSTNAME — both                                         [OK] 9ms
════════════════════════════════════════════════════════════════════════
Tool: resolve_hostname | Target: api.example.com                        
Resolved api.example.com to 2 IPv4 and 1 IPv6 addresses                 
IPv4: 2                              IPv6: 1                            
────────────────────────────────────────────────────────────────────────
STAT   Family Address                                                   
────────────────────────────────────────────────────────────────────────
[OK]   IPv4   203.0.113.10                                              
[OK]   IPv4   203.0.113.11                                              
[OK]   IPv6   2001:db8::10                                              
```

</details>

<details>
<summary>Sample Terminal Output — <code>mac_vendor_lookup</code></summary>

```text
MAC VENDOR LOOKUP — [PHYSICAL]                                  [OK] 1ms
════════════════════════════════════════════════════════════════════════
Tool: mac_vendor_lookup | Target: 00:00:5E:00:53:01                     
00:00:5E:00:53:01 belongs to ICANN / IANA Documentation (Physical       
Hardware)                                                               
MAC: 00:00:5E:00:53:01               OUI: 00:00:5E                      
Type: Physical Hardware              Vendor: ICANN / IANA Documentation 
```

</details>

<details>
<summary>Sample Terminal Output — <code>dns_reverse_batch</code></summary>

```text
REVERSE DNS BATCH                                              [OK] 22ms
════════════════════════════════════════════════════════════════════════
Tool: dns_reverse_batch | Target: 192.0.2.10,192.0.2.20,203.0.113.10    
Resolved reverse names for 3 of 3 IP addresses                          
IPs: 3                               Resolved: 3                        
────────────────────────────────────────────────────────────────────────
STAT   IP Address   Hostname                                            
────────────────────────────────────────────────────────────────────────
[OK]   192.0.2.10   gw.example.net                                      
[OK]   192.0.2.20   nas.example.net                                     
[OK]   203.0.113.10 api.example.com                                     
```

</details>

<details>
<summary>Sample Terminal Output — <code>ip_subnet_calc</code></summary>

```text
IP / SUBNET CALCULATOR — IPv4 /24                               [OK] 1ms
════════════════════════════════════════════════════════════════════════
Tool: ip_subnet_calc | Target: 192.0.2.0/24                             
192.0.2.0/24 (Documentation): 254 usable hosts -> 4 child subnets       
Canonical: 192.0.2.0/24              Range: 192.0.2.1–.254 (254)        
Scope: Documentation                 Usable: 254                        
────────────────────────────────────────────────────────────────────────
STAT   Property        Value                Detail                      
────────────────────────────────────────────────────────────────────────
[OK]   Network         192.0.2.0            192.0.2.0/24                
[OK]   Mask / Wildcard 255.255.255.0        0.0.0.255                   
[OK]   Usable Range    192.0.2.1–.254       254 / 256                   
[INFO] Reverse DNS     2.0.192.in-addr.arpa Class C                     
[INFO] Hex / Int       0xc0000200           3221225984                  
[OK]   Broadcast       192.0.2.255          Documentation               
[INFO] Child #1        192.0.2.0/26         192.0.2.1–.62 (62)          
[INFO] Child #2        192.0.2.64/26        192.0.2.65–.126 (62)        
[INFO] Child #3        192.0.2.128/26       192.0.2.129–.190 (62)       
[INFO] Child #4        192.0.2.192/26       192.0.2.193–.254 (62)       
```

</details>

<details>
<summary>Sample Terminal Output — <code>network_info</code></summary>

```text
HOST & NETWORK INFO — linux/amd64                              [OK] 32ms
════════════════════════════════════════════════════════════════════════
Tool: network_info | Target: 192.0.2.0/24                               
netbox.example.net (linux/amd64): gw=192.0.2.1 wan=203.0.113.1 active=6 
Gateway: 192.0.2.1                   WAN IP: 203.0.113.1                
/24 Active: 6                        DNS: 192.0.2.53, 198.51.100.53     
────────────────────────────────────────────────────────────────────────
STAT   Kind  Name    Address       Detail                               
────────────────────────────────────────────────────────────────────────
[OK]   IFACE eth0    192.0.2.10/24 up mtu=1500                          
[OK]   PROBE Gateway 192.0.2.1     reachable (0.48ms)                   
```

</details>

<details>
<summary>Sample Terminal Output — <code>split_dns_audit</code></summary>

```text
SPLIT DNS AUDIT — SPLIT-DETECTED                             [WARN] 48ms
════════════════════════════════════════════════════════════════════════
Tool: split_dns_audit | Target: intranet.example.com                    
Local and public DNS answers differ for intranet.example.com across 2   
record types                                                            
Overall: SPLIT-DETECTED              Split: true                        
────────────────────────────────────────────────────────────────────────
STAT   Type Result        Local        Remote                           
────────────────────────────────────────────────────────────────────────
[WARN] A    Local Differs 192.0.2.40   203.0.113.40                     
[OK]   AAAA Match         2001:db8::40 2001:db8::40                     
```

</details>

<details>
<summary>Sample Terminal Output — <code>ping</code></summary>

```text
PING — icmp                                                  [OK] 1820ms
════════════════════════════════════════════════════════════════════════
Tool: ping | Target: api.example.com                                    
Reachable — 5 of 5 packets returned in 13.60 ms average (min 11.40 ms,  
max 16.80 ms)                                                           
IP: 203.0.113.10                     Loss: 0%                           
Avg RTT: 13.60ms                                                        
Trend: ▂▁█▄▄───────────────────  Health: █████···················       
────────────────────────────────────────────────────────────────────────
STAT   Seq Mode RTTms TTL Detail                                        
────────────────────────────────────────────────────────────────────────
[OK]   1   icmp 12.10 56  12.10ms                                       
[OK]   2   icmp 11.40 56  11.40ms                                       
[OK]   3   icmp 16.80 56  16.80ms                                       
[OK]   4   icmp 13.90 56  13.90ms                                       
[OK]   5   icmp 13.80 56  13.80ms                                       
```

</details>

<details>
<summary>Sample Terminal Output — <code>tls_certificate_check</code></summary>

```text
TLS CERTIFICATE CHECK — TLSv1.3                                [OK] 64ms
════════════════════════════════════════════════════════════════════════
Tool: tls_certificate_check | Target: api.example.com                   
Valid TLSv1.3 certificate for api.example.com — expires in 74 days      
Cipher: TLS_AES_128_GCM_SHA256       Chain: true                        
Expires: 74d                                                            
────────────────────────────────────────────────────────────────────────
STAT   Subject            Issuer                         Exp            
────────────────────────────────────────────────────────────────────────
[OK]   CN=api.example.com CN=Example R3, O=Example Trust 74d            
[OK]   CN=Example R3      CN=Example Root CA             840d           
```

</details>

<details>
<summary>Sample Terminal Output — <code>http_ping</code></summary>

```text
HTTP PING — GET                                               [OK] 295ms
════════════════════════════════════════════════════════════════════════
Tool: http_ping | Target: https://api.example.com/health                
HTTP 200 responded in 51.2 ms average (3 of 3 requests succeeded)       
Success: 3/3                         Avg Total: 51.2ms                  
TTFB: 46.8ms                                                            
Trend: █▁▃─────────────────────  Health: ███·····················       
────────────────────────────────────────────────────────────────────────
STAT   Seq Code Total TTFB Detail                                       
────────────────────────────────────────────────────────────────────────
[OK]   1   200  53.0  48.1 200 OK                                       
[OK]   2   200  49.8  45.2 200 OK                                       
[OK]   3   200  50.8  47.1 200 OK                                       
```

</details>

<details>
<summary>Sample Terminal Output — <code>traceroute</code></summary>

```text
TRACEROUTE — ICMP                                             [OK] 420ms
════════════════════════════════════════════════════════════════════════
Tool: traceroute | Target: edge.example.net                             
Reached edge.example.net in 3 hops via icmp (14.2 ms final hop)         
Mode: ICMP                           Resolved IP: 198.51.100.20         
Hops: 3                              Reached: true                      
Trend: ▁▅█─────────────────────  Health: ███·····················       
────────────────────────────────────────────────────────────────────────
STAT   Hop IP            Host                 Avg                       
────────────────────────────────────────────────────────────────────────
[OK]   1   192.0.2.1     gw.example.net       0.65ms                    
[OK]   2   198.51.100.1  isp-core.example.net 8.42ms                    
[OK]   3   198.51.100.20 edge.example.net     14.20ms                   
```

</details>

<details>
<summary>Sample Terminal Output — <code>tcp_port_scan</code></summary>

```text
TCP PORT SCAN                                                 [OK] 185ms
════════════════════════════════════════════════════════════════════════
Tool: tcp_port_scan | Target: web.example.com                           
Found 3 open TCP ports on web.example.com (22, 80, 443)                 
IP: 203.0.113.20                     Scanned: 4                         
Open: 3                                                                 
────────────────────────────────────────────────────────────────────────
STAT   Port State  Service  RTT                                         
────────────────────────────────────────────────────────────────────────
[OK]   22   open   ssh      1.42ms                                      
[OK]   80   open   http     1.18ms                                      
[OK]   443  open   https    1.25ms                                      
[INFO] 8080 closed http-alt 1.10ms                                      
```

</details>

<details>
<summary>Sample Terminal Output — <code>wol_wake</code></summary>

```text
WAKE-ON-LAN                                                     [OK] 6ms
════════════════════════════════════════════════════════════════════════
Tool: wol_wake | Target: 00:00:5E:00:53:99                              
Wake packet sent to 00:00:5E:00:53:99 via 192.0.2.255:9                 
MAC: 00:00:5E:00:53:99               Broadcast: 192.0.2.255             
Port: 9                                                                 
────────────────────────────────────────────────────────────────────────
STAT   MAC           Destinati… Outcome                                 
────────────────────────────────────────────────────────────────────────
[OK]   00:00:5E:00:… 192.0.2.2… Wake packet sent to 00:00:5E:00:53:99 v…
```

</details>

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
| `wan_speed_test` | — | `target`, `download_url`, `upload_url`, `probe_url`, `duration_seconds` (`2-12`, default `4`), `parallel` (`1-6`, default `3`), `probe_interval_ms` (`100`); lag-under-load (bufferbloat) grading, Deadbolt-protected |

<details>
<summary>Sample Terminal Output — <code>arp_neighbor_sweep</code></summary>

```text
ARP NEIGHBOR SWEEP — active                                   [OK] 310ms
════════════════════════════════════════════════════════════════════════
Tool: arp_neighbor_sweep | Target: 192.0.2.0/24                         
Found 3 active local devices (2 physical hardware, 1 containers or VMs) 
Physical: 2                          Container/VM: 1                    
────────────────────────────────────────────────────────────────────────
STAT   Group          IP         MAC               Vendor               
────────────────────────────────────────────────────────────────────────
[OK]   [PHYSICAL]     192.0.2.1  00:00:5e:00:53:01 gw.example.net       
[OK]   [PHYSICAL]     192.0.2.20 00:00:5e:00:53:20 nas.example.net      
[INFO] [CONTAINER/VM] 192.0.2.50 02:42:00:00:02:50 app-pod.example.net  
```

</details>

<details>
<summary>Sample Terminal Output — <code>mtu_path_probe</code></summary>

```text
MTU PATH PROBE — icmp_df                                      [OK] 185ms
════════════════════════════════════════════════════════════════════════
Tool: mtu_path_probe | Target: vpn.example.com                          
Maximum path packet size is 1500 bytes to vpn.example.com (WireGuard    
safe: 1420 bytes)                                                       
MTU: 1500                            WG Safe: 1420                      
Blackhole: false                                                        
Trend: ▁▄█─────────────────────                                         
────────────────────────────────────────────────────────────────────────
STAT   WireMTU Payload RTT     Outcome                                  
────────────────────────────────────────────────────────────────────────
[OK]   1280    1252    11.40ms ok                                       
[OK]   1420    1392    12.10ms ok                                       
[OK]   1500    1472    12.80ms ok                                       
```

</details>

<details>
<summary>Sample Terminal Output — <code>mtr_path_quality</code></summary>

```text
MTR PATH QUALITY — icmp                                      [OK] 2150ms
════════════════════════════════════════════════════════════════════════
Tool: mtr_path_quality | Target: api.example.com                        
Reached api.example.com in 3 hops via icmp (0% dest loss)               
Cycles: 10                           Hops: 3                            
Reached: true                                                           
Trend: ▁▅█─────────────────────  Health: ███·····················       
────────────────────────────────────────────────────────────────────────
STAT   Hop IP           Loss% Avg   Jitter                              
────────────────────────────────────────────────────────────────────────
[OK]   1   192.0.2.1    0%    0.62  0.14                                
[OK]   2   198.51.100.1 0%    8.15  0.65                                
[OK]   3   203.0.113.10 0%    14.30 1.12                                
```

</details>

<details>
<summary>Sample Terminal Output — <code>mdns_ssdp_discover</code></summary>

```text
mDNS / SSDP DISCOVER — BOTH                                  [OK] 1250ms
════════════════════════════════════════════════════════════════════════
Tool: mdns_ssdp_discover                                                
Discovered 2 advertised local services                                  
Protocol: both                       Services: 2                        
────────────────────────────────────────────────────────────────────────
STAT   Proto IP         Port Service                                    
────────────────────────────────────────────────────────────────────────
[INFO] MDNS  192.0.2.20 445  nas.example.net                            
[INFO] SSDP  192.0.2.30 8200 media.example.net                          
```

</details>

<details>
<summary>Sample Terminal Output — <code>snmp_switch_port</code></summary>

```text
SNMP SWITCH PORT — sw-core.example.net                        [OK] 112ms
════════════════════════════════════════════════════════════════════════
Tool: snmp_switch_port | Target: sw-core.example.net                    
Read 3 switch ports and 2 learned MAC entries on sw-core.example.net    
UpTime: 42d 07h 15m                  Ifaces: 3                          
MAC Table: 2                                                            
────────────────────────────────────────────────────────────────────────
STAT   Port Name    Status Speed                                        
────────────────────────────────────────────────────────────────────────
[WARN] 3    Gi1/0/3 down   0Mbps                                        
[OK]   1    Gi1/0/1 up     1000Mbps                                     
[OK]   2    Gi1/0/2 up     2500Mbps                                     
```

</details>

<details>
<summary>Sample Terminal Output — <code>geo_ping</code></summary>

```text
REGIONAL GEO-PING — ping · world                             [OK] 1340ms
════════════════════════════════════════════════════════════════════════
Tool: geo_ping | Target: cdn.example.com                                
Reachable from 3 of 3 probes (world) — 28.4 ms avg (min 11.2 ms, max    
54.6 ms)                                                                
Probes: 3                            Reachable: 3/3                     
Avg RTT: 28.4 ms                     Auth: public                       
────────────────────────────────────────────────────────────────────────
STAT   Region Location      ASN     Status RTT     Detail               
────────────────────────────────────────────────────────────────────────
[OK]   NA     Ashburn, US   AS64512 OK     11.2 ms 11.2 ms              
[OK]   EU     Frankfurt, DE AS64513 OK     19.4 ms 19.4 ms              
[OK]   AP     Tokyo, JP     AS64514 OK     54.6 ms 54.6 ms              
```

</details>

<details>
<summary>Sample Terminal Output — <code>iperf3_probe</code></summary>

```text
IPERF3 THROUGHPUT — TCP upload                               [OK] 5040ms
════════════════════════════════════════════════════════════════════════
Tool: iperf3_probe | Target: iperf.example.net                          
Measured 938.42 Mbps TCP upload to iperf.example.net:5201 (4 streams, 0 
retransmits)                                                            
Throughput: 938.42 Mbps              Direction: upload                  
Streams: 4                           Retrans: 0                         
Trend: ▁█▃▆▃───────────────────                                         
────────────────────────────────────────────────────────────────────────
STAT   Sec  Mbps   Bytes     Retrans                                    
────────────────────────────────────────────────────────────────────────
[OK]   0-1s 934.40 111.39 MB 0                                          
[OK]   1-2s 943.20 112.44 MB 0                                          
[OK]   2-3s 936.80 111.68 MB 0                                          
[OK]   3-4s 940.80 112.15 MB 0                                          
[OK]   4-5s 936.90 111.68 MB 0                                          
```

</details>

<details>
<summary>Sample Terminal Output — <code>wan_speed_test</code></summary>

```text
WAN SPEED & LAG UNDER LOAD — Grade A                         [OK] 9600ms
════════════════════════════════════════════════════════════════════════
Tool: wan_speed_test | Target: speed.cloudflare.com                     
Download 486.4 Mbps / Upload 118.9 Mbps — Grade A lag under load (idle  
14.2 ms, +12.3 ms under load)                                           
Download: 486.4 Mbps                 Upload: 118.9 Mbps                 
Idle RTT: 14.2 ms                    Lag Grade: A                       
Trend: ▁▁▅▆▅█▇▇────────────────                                         
────────────────────────────────────────────────────────────────────────
STAT   Phase    Throughput Median RTT P95 RTT Added Lag                 
────────────────────────────────────────────────────────────────────────
[OK]   Idle     -          14.2 ms    16.4 ms -                         
[OK]   Download 486.4 Mbps 21.8 ms    31.0 ms +7.6 ms                   
[OK]   Upload   118.9 Mbps 26.5 ms    38.2 ms +12.3 ms                  
```

</details>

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

<details>
<summary>Sample Terminal Output — <code>recipe_diff_ping</code></summary>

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

</details>

<details>
<summary>Sample Terminal Output — <code>recipe_diff_dns</code></summary>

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

</details>

<details>
<summary>Sample Terminal Output — <code>recipe_diff_http</code></summary>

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

</details>

<details>
<summary>Sample Terminal Output — <code>recipe_diff_snapshot</code></summary>

```text
DIFF SNAPSHOT — ARP Neighbor Delta                           [WARN] 42ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_diff_snapshot | Target: office-lan                         
Baseline "office-lan" diff: +1 added, -0 removed, ~1 changed            
Baseline: office-lan                 +/-/~: +1 / -0 / ~1                
────────────────────────────────────────────────────────────────────────
STAT   Diff    IP      MAC         Vendor      Detail                   
────────────────────────────────────────────────────────────────────────
[WARN] [+] AD… 192.0.… 00:00:5e:0… Example Sw… new neighbor detected    
[WARN] [~] CH… 192.0.… 00:00:5e:0… Example Wo… MAC 00:00:5e:00:53:20 ->…
• Subnet CIDR: 192.0.2.0/24                                             
```

</details>

<details>
<summary>Sample Terminal Output — <code>recipe_host_card</code></summary>

```text
HOST CARD (L2-L7) — Full-Stack Inspection                      [OK] 86ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_host_card | Target: srv-web.example.net                    
Host srv-web.example.net (198.51.100.20): ping=OK, 3 open port(s)       
IP: 198.51.100.20                    Status: OK                         
────────────────────────────────────────────────────────────────────────
STAT   Layer   Check                  Result             Detail         
────────────────────────────────────────────────────────────────────────
[OK]   L2 ARP  00:00:5e:00:53:20      Physical Hardware  Example Server…
[OK]   L3 Ping 198.51.100.20          icmp               loss=0% rtt=1.…
[OK]   L4 TCP  3 open                 22,80,443          -              
[OK]   L6 TLS  TLS 1.3                TLS_AES_256_GCM_S… valid=true exp…
[OK]   L7 HTTP https://srv-web.examp… 1/1 ok             total=18.4ms   
```

</details>

<details>
<summary>Sample Terminal Output — <code>recipe_lan_radar</code></summary>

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

</details>

<details>
<summary>Sample Terminal Output — <code>recipe_path_autopsy</code></summary>

```text
PATH QUALITY & MTU — MTR + Path MTU + Trace                 [WARN] 164ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_path_autopsy | Target: 203.0.113.10                        
Path quality & MTU for 203.0.113.10 (203.0.113.10): status WARN,        
MTU=1500 (WG=1420)                                                      
IP: 203.0.113.10                     Probe Mode: icmp_recverr           
Dest Loss: 0%                        Silent Transit: 0                  
Loss Hops: 1                         Blackhole: false                   
Trend: ▁▃█▆────────────────────  Health: ██▒█····················       
────────────────────────────────────────────────────────────────────────
STAT   Hop IP            Loss% AvgMs Jitter Flag                        
────────────────────────────────────────────────────────────────────────
[WARN] 3   198.51.100.25 20%   28.40 14.20  loss                        
[OK]   1   192.0.2.1     0%    1.10  0.30   ok                          
[OK]   2   198.51.100.1  0%    9.20  1.80   ok                          
[OK]   4   203.0.113.10  0%    21.30 2.40   ok                          
• Path MTU=1500 WG=1420 blackhole=false                                 
• Traceroute hops=4 reached=true                                        
```

</details>

<details>
<summary>Sample Terminal Output — <code>recipe_wake_verify</code></summary>

```text
WAKE & VERIFY — WoL + Readiness Poll                         [OK] 1850ms
════════════════════════════════════════════════════════════════════════
Tool: recipe_wake_verify | Target: 192.0.2.42                           
Host 192.0.2.42 ready via icmp+tcp/22 in 1850ms (2 attempt(s))          
MAC: 00:00:5e:00:53:42               Wake-to-Ready: 1850ms              
────────────────────────────────────────────────────────────────────────
STAT   Phase      Target            Channel       Outcome               
────────────────────────────────────────────────────────────────────────
[OK]   WoL Packet 00:00:5e:00:53:42 192.0.2.255:9 sent                  
[OK]   Readiness  192.0.2.42        icmp+tcp/22   1850ms (2 tries)      
```

</details>

### Digest, Cron, Destinations & Deadbolt (7)

| Tool | Required Params | Optional Params & Notes |
| :--- | :--- | :--- |
| `render_run_digest` | — | `job_ids`, `window` (`1h` \| `6h` \| `24h` \| `7d` \| `30d`), `since`, `until`, `target`, `tool_name`, `status` (`OK` \| `WARN` \| `FAIL`), `incidents_only`, `limit` (`25`, max `100`) |
| `get_cron_status` | — | `period` (`24h` \| `7d` \| `30d`, default `30d`); node-grouped watchlist health & incident log |
| `manage_cron_watchlist` | `action` | `action` (`list` \| `add` \| `update` \| `remove` \| `pause` \| `resume` \| `run_now`), `key`, `schedule`, `tool`, `target`, `args`, `enabled`, `timeout_seconds`, `node`, `assertions` |
| `manage_saved_destinations` | `action` | `action` (`list` \| `save` \| `delete` \| `run`), `id`, `name`, `target`, `category`, `mac`, `default_check` (`recipe_diff_ping`), `pinned`, `monitor_enabled`, `monitor_schedule` (`*/5 * * * *`), `assertions` |
| `get_job_report` | `job_id` | Re-fetches an archived SQLite job record (`30d` TTL) and renders in requested `style` |
| `unlock_netutils` | `passphrase` | Unlocks Deadbolt passphrase protection for the sliding TTL window (`NETUTILS_TTL_SECONDS`) and clears `ManualHold` |
| `lock_netutils` | — | Immediately re-locks Deadbolt protection and persists `ManualHold` (pausing Trusted Local IP auto-unlock until explicit unlock) |

<details>
<summary>Sample Terminal Output — <code>render_run_digest</code></summary>

```text
DIAGNOSTIC RUN DIGEST — Stored Job Summary                   [FAIL] 29ms
════════════════════════════════════════════════════════════════════════
Tool: render_run_digest | Target: 24h                                   
Consolidated 28 job(s): 25 OK, 2 WARN, 1 FAIL (2 incident(s))           
Matched: 28                          Pass Rate: 89.3%                   
OK / WARN / FAIL: 25 / 2 / 1         Avg / Max Dur: 296ms / 1420ms      
Trend: █▁▂▁▁▁▆▁▁▁▁▃▁▁▁▆▁▁▁▆▁▁▁▃  Health: !▒▒█████████████████████       
────────────────────────────────────────────────────────────────────────
STAT   Job ID  Tool        Target       Summary                   Dur   
────────────────────────────────────────────────────────────────────────
[FAIL] job-001 recipe_dif… 203.0.113.20 Target unreachable acros… 1420ms
[WARN] job-002 recipe_dif… app.example… app.example.com: SPLIT-D… 44ms  
[WARN] job-003 recipe_pat… 203.0.113.10 Hop 3 partial loss (20%)… 188ms 
[OK]   job-004 recipe_dif… https://app… HTTP 301 -> HTTPS 200 OK… 64ms  
[OK]   job-005 recipe_hos… srv-web.exa… Host srv-web.example.net… 95ms  
[OK]   job-006 recipe_lan… 192.0.2.0/24 LAN Radar: 4 device(s), … 126ms 
[OK]   job-007 recipe_dif… api.example… All probed path hops hea… 67ms  
[OK]   job-008 recipe_wak… 192.0.2.42   Host 192.0.2.42 ready vi… 978ms 
[OK]   job-009 recipe_dif… https://app… HTTP 301 -> HTTPS 200 OK… 64ms  
[OK]   job-010 recipe_hos… srv-web.exa… Host srv-web.example.net… 95ms  
[OK]   job-011 recipe_lan… 192.0.2.0/24 LAN Radar: 4 device(s), … 126ms 
[OK]   job-012 recipe_dif… api.example… All probed path hops hea… 67ms  
[OK]   job-013 recipe_wak… 192.0.2.42   Host 192.0.2.42 ready vi… 978ms 
[OK]   job-014 recipe_dif… https://app… HTTP 301 -> HTTPS 200 OK… 64ms  
[OK]   job-015 recipe_hos… srv-web.exa… Host srv-web.example.net… 95ms  
[OK]   job-016 recipe_lan… 192.0.2.0/24 LAN Radar: 4 device(s), … 126ms 
[OK]   job-017 recipe_dif… api.example… All probed path hops hea… 67ms  
[OK]   job-018 recipe_wak… 192.0.2.42   Host 192.0.2.42 ready vi… 978ms 
[OK]   job-019 recipe_dif… https://app… HTTP 301 -> HTTPS 200 OK… 64ms  
[OK]   job-020 recipe_hos… srv-web.exa… Host srv-web.example.net… 95ms  
[OK]   job-021 recipe_lan… 192.0.2.0/24 LAN Radar: 4 device(s), … 126ms 
[OK]   job-022 recipe_dif… api.example… All probed path hops hea… 67ms  
[OK]   job-023 recipe_wak… 192.0.2.42   Host 192.0.2.42 ready vi… 978ms 
[OK]   job-024 recipe_dif… https://app… HTTP 301 -> HTTPS 200 OK… 64ms  
[OK]   job-025 recipe_hos… srv-web.exa… Host srv-web.example.net… 95ms  
[OK]   job-026 recipe_lan… 192.0.2.0/24 LAN Radar: 4 device(s), … 126ms 
[OK]   job-027 recipe_dif… api.example… All probed path hops hea… 67ms  
[OK]   job-028 recipe_wak… 192.0.2.42   Host 192.0.2.42 ready vi… 978ms 
• Problem targets: 203.0.113.20 (1F/0W), app.example.com (0F/1W),       
  203.0.113.10 (0F/1W)                                                  
• Tools: recipe_diff_ping 6 (1F/0W), recipe_diff_dns 1 (0F/1W),         
  recipe_path_autopsy 1 (0F/1W)                                         
```

</details>

<details>
<summary>Sample Terminal Output — <code>get_cron_status</code></summary>

```text
CRON WATCHLIST — 24h                                         [FAIL] 18ms
════════════════════════════════════════════════════════════════════════
Tool: get_cron_status | Target: 24h                                     
3 checks (24h): 1 alerting, 1 pending.                                  
Checks: 3                            Alerts: 1                          
Pending: 1                                                              
Health: ███████████▒█!··········                                        
────────────────────────────────────────────────────────────────────────
STAT   KEY        TOOL         TARGET    STATE      DETAIL              
────────────────────────────────────────────────────────────────────────
[FAIL] relay-path recipe_diff… 198.51.1… Alerting   2/2 probes failed (…
[WARN] api-tls    tls_certifi… api.exam… 1/2 failed Cert expires in 14d…
[OK]   gw-ping    ping         192.0.2.1 Healthy    3/3 ok, avg 0.62ms  
```

</details>

<details>
<summary>Sample Terminal Output — <code>manage_cron_watchlist</code></summary>

```text
CRON WATCHLIST MANAGER — list                                  [OK] 12ms
════════════════════════════════════════════════════════════════════════
Tool: manage_cron_watchlist                                             
Watchlist action "list": 3 item(s)                                      
Action: list                         Items: 3                           
────────────────────────────────────────────────────────────────────────
STAT   Key        Schedule     Tool                Target        State  
────────────────────────────────────────────────────────────────────────
[WARN] relay-path */15 * * * * recipe_diff_ping    198.51.100.10 paused 
[OK]   gw-ping    */5 * * * *  ping                192.0.2.1     enabled
[OK]   api-tls    0 * * * *    tls_certificate_ch… api.example.… enabled
```

</details>

<details>
<summary>Sample Terminal Output — <code>manage_saved_destinations</code></summary>

```text
SAVED DESTINATIONS — list                                       [OK] 8ms
════════════════════════════════════════════════════════════════════════
Tool: manage_saved_destinations                                         
Saved destinations list: 3 item(s)                                      
Action: list                         Items: 3                           
────────────────────────────────────────────────────────────────────────
STAT   ID      Name       Target                 Check        Flags     
────────────────────────────────────────────────────────────────────────
[OK]   dst-gw  Core Gate… 192.0.2.1              ping         pinned,mo…
[OK]   dst-api API Health https://api.example.c… recipe_diff… pinned,mo…
[INFO] dst-nas Storage H… nas.example.net        recipe_host… -         
```

</details>

<details>
<summary>Sample Terminal Output — <code>get_job_report</code></summary>

```text
HTTP PING — GET                                               [OK] 295ms
════════════════════════════════════════════════════════════════════════
Tool: http_ping | Target: https://api.example.com/health                
HTTP 200 responded in 51.2 ms average (3 of 3 requests succeeded)       
Success: 3/3                         Avg Total: 51.2ms                  
TTFB: 46.8ms                                                            
Trend: █▁▃─────────────────────  Health: ███·····················       
────────────────────────────────────────────────────────────────────────
STAT   Seq Code Total TTFB Detail                                       
────────────────────────────────────────────────────────────────────────
[OK]   1   200  53.0  48.1 200 OK                                       
[OK]   2   200  49.8  45.2 200 OK                                       
[OK]   3   200  50.8  47.1 200 OK                                       
────────────────────────────────────────────────────────────────────────
job_id: job-example-001 | expires_in: 30d                               
```

</details>

<details>
<summary>Sample Terminal Output — <code>unlock_netutils</code></summary>

```text
DEADBOLT SECURITY — UNLOCKED                                    [OK] 2ms
════════════════════════════════════════════════════════════════════════
Tool: unlock_netutils                                                   
Deadbolt unlocked (expires 2026-12-07T12:15:00Z)                        
Enabled: true                        Unlocked: true                     
TTL(s): 900                          Remaining(s): 899                  
────────────────────────────────────────────────────────────────────────
STAT   Attribute       Value                                            
────────────────────────────────────────────────────────────────────────
[OK]   State           UNLOCKED                                         
[INFO] Failed Attempts 0                                                
[INFO] Locked Out      false                                            
```

</details>

<details>
<summary>Sample Terminal Output — <code>lock_netutils</code></summary>

```text
DEADBOLT SECURITY — LOCKED                                      [OK] 1ms
════════════════════════════════════════════════════════════════════════
Tool: lock_netutils                                                     
deadbolt locked                                                         
Enabled: true                        Unlocked: false                    
TTL(s): 900                          Remaining(s): 0                    
────────────────────────────────────────────────────────────────────────
STAT   Attribute       Value                                            
────────────────────────────────────────────────────────────────────────
[OK]   State           LOCKED                                           
[INFO] Failed Attempts 0                                                
[INFO] Locked Out      false                                            
```

</details>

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
| `--http` | `false` | — | Start Two-Doorway HTTP server and `/web` Network Studio |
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
| `--trusted-ips` | `""` | `NETUTILS_TRUSTED_IPS` | Comma-separated trusted client IPs/CIDRs for `/web` auto-unlock (merged with env; rejects `0.0.0.0/0` & `::/0`) |
| `--trusted-proxies` | `""` | `NETUTILS_TRUSTED_PROXIES` | Comma-separated trusted proxy CIDRs for right-to-left `X-Forwarded-For` resolution (merged with env; rejects `0.0.0.0/0` & `::/0`) |
| `--ttl-seconds` | `1800` | `NETUTILS_TTL_SECONDS` | Deadbolt sliding unlock TTL in seconds (clamped to `>= 300s` when enabled; Studio profile overrides: `15m`/`30m`/`1h`/`4h`/`8h`) |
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
| `/web` & `/web/` | `GET`, `HEAD` | `Host` / `Origin` anti-DNS-rebinding (`NETUTILS_ALLOWED_HOSTS`) | Embedded `/web` Network Studio (`/web` redirects to `/web/`) |
| `/web/api/*` | `GET`, `POST`, `PUT`, `PATCH`, `DELETE` | Same-origin / `Sec-Fetch-Site` + Deadbolt session cookie (passphrase, WebAuthn Passkey, or Trusted Local IP) | Studio API: `status`, `info`, `unlock`, `lock`, `profile`, `trusted-ips`, `trusted-ips/current`, `trusted-ips/{id}`, `passkeys*` (`register/options`, `register/verify`, `login/options`, `login/verify`, `{id}`), `run`, `cron`, `jobs`, `jobs/{id}`, `watchlist`, `destinations`, `destinations/{id}`, `scan-pinned`, `demo_snapshot` |

## Bundled Agent Skills (`skills/*/SKILL.md`)

| Skill | Focus & Primary Tools |
| :--- | :--- |
| `netutils-ascii-display` | Deterministic `default` (72c), `quick` (`<=40c`), `rich` (76c), and `json` (`<18.5 KB`) formatting plus `render_run_digest` window audits. |
| `netutils-differential-ping` | Outage, loss, MTU, and throughput triage via `recipe_diff_ping`, `recipe_path_autopsy`, `mtu_path_probe`, `traceroute`, `mtr_path_quality`, `geo_ping`, `iperf3_probe`, and `wan_speed_test`. |
| `netutils-lan-radar` | L2–L7 LAN & cross-VLAN inventory via `recipe_lan_radar`, `arp_neighbor_sweep`, `mdns_ssdp_discover`, `tcp_port_scan`, `dns_reverse_batch`, `snmp_switch_port`, `network_info`, `ip_subnet_calc`, `recipe_diff_snapshot`, and `recipe_wake_verify`. |
| `netutils-split-horizon-web` | Split-horizon DNS & edge HTTP/TLS diagnostics via `recipe_diff_dns`, `split_dns_audit`, `local_dns_query`, `remote_dns_query`, `recipe_diff_http`, `tls_certificate_check`, `http_ping`, `recipe_host_card`, `unlock_netutils`, and `lock_netutils`. |
| `netutils-cron-monitor` | Scheduled watchlist & Saved Destinations operations via `get_cron_status`, `manage_cron_watchlist`, `manage_saved_destinations`, `get_job_report`, and `render_run_digest` (2-tick alert state & `7d->30d` down-aging). |

## Multi-Wave Roadmap Outlook (Future / Not Active in v2.7.0)

Per `ROADMAP.md` (`IRS-PULSE-03` multi-wave roadmap), the following four upcoming waves are planned future milestones and are **not active in `v2.7.0` runtime**:

- **`NETUTILS-2-8` (`v2.8.0` — Long-Horizon Historical Trending & Watcher Apache Parquet Archives)**: Pure-Go Watcher daily rollups exported to columnar `.parquet` archive partitions carrying an embedded `vantage_id` schema column (preserving `CGO_ENABLED=0` static builds), paired with dual-tier retention keeping recent operational state hot in `netutils_jobs.db` while powering multi-month latency, loss, and availability trends.
- **`NETUTILS-2-9` (`v2.9.0` — Deadbolt-Gated Traffic Routing, Packet Sniffing & `72h` Parquet Flow Digests)**: Strictly bounded, Deadbolt-gated (`unlock_netutils`) passive packet and flow capture constrained by duration, packet-count, and CIDR Target Guard limits, local traffic routing table and interface path visibility, and automatic `72h` rolling Apache Parquet flow digest summaries with zero unencrypted raw payload persistence.
- **`NETUTILS-3-0` (`v3.0.0` — Hub-and-Spoke Coordinator Host & `--headless` Remote Nodes)**: Hub-and-Spoke Coordinator mode aggregating probe schedules, job digests, and node health from lightweight `--headless` remote probe nodes over Tailscale or WireGuard mesh topologies using unified `vantage_id` tagging for multi-point `vantage` latency, split-horizon DNS, and routing comparisons.
- **`NETUTILS-3-1` (`v3.1.0` — Outside-In Internet Vantage & Scoped Authorized Security Audits)**: Coordinated outside-in external internet vantage probes compared directly against internal LAN and mesh baselines alongside strictly scoped authorized security posture audits gated by Deadbolt unlock and central CIDR Target Guard allowlists.
