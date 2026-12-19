# 🏆 Premium Config Hunter v3.2 — report

**Internet profile: pakistan-4g-telenor-ufone**

Run finished 2026-12-19 01:34 UTC in 236.2 minutes (you chose 300 minutes; testing stops early enough to always leave time to write these files).

> **Minutes budget (private repo, GitHub Free):** both of your workflows share ONE pool of 2,000 free minutes/month. A weekly 180-minute hunt uses ~720/month; 60 minutes every 2 days uses ~900/month. Do NOT run 180 minutes daily on a private repo (~5,400/month).

## How the score works

Score /100 = measured backend quality first: real sites opened 18 (8 small pages, no Google/Cloudflare, failures squared) + repeated real delay 27 (6 fresh requests THROUGH the proxy: success rate, median and p95 -- the sing-box urltest / xray-knife way, never TCP ping) + browsing feel 10 + 2 MB carry download 13 (Hetzner speed file through the backend, not Cloudflare talking to itself) + reliability 10 + jitter 3 + loaded latency 4 + transport 4 + age 4 + trust 2, and only then route-from-Pakistan 5 for general configs. Custom-IP configs get NO route points and no floor: they are ranked by measured quality alone, and the main custom list is hard-gated (real sites good, 5/6 real requests, sane median/p95, parallel connections, 1.5MB+ carried at 2 Mbps+) -- except CloudFront custom configs, where the tests only rank and label good/ok/weak/unmeasured so a proven-working one is never gated into an empty file. TCP connect is only a dead-endpoint prefilter and is not in the score. The runner is not in Pakistan or on Telenor/Ufone, so no SIM ping is invented; unmeasured scores low.

- **sources_fetched:** 4536
- **transport_found_tcp:** 175461
- **dropped_unsupported_transport:** 4216101
- **dropped_non_ws:** 4216101
- **ss_plain_found_excluded_custom:** 23586
- **transport_found_ws:** 201669
- **transport_found_grpc:** 24740
- **transport_found_xhttp:** 19841
- **xhttp_found_deferred:** 19841
- **transport_found_httpupgrade:** 6498
- **ss_v2ray_ws_found:** 220
- **transport_found_kcp:** 136
- **transport_found_http:** 758
- **transport_found_other:** 295
- **sources_failed:** 323
- **ss_xray_native_deferred:** 55
- **ss_simple_obfs_found_excluded_custom:** 224
- **transport_found_quic:** 10
- **catalog_urls_found:** 4222
- **ss_other_deferred:** 4
- **unique_configs_harvested:** 233665
- **previously_known_configs:** 450
- **brand_new_configs:** 233215
- **custom_ip_target:** 200
- **custom_ip_working:** 269
- **tcp_servers_unique:** 108430
- **tcp_servers_unprobed:** 0
- **tcp_reachable_configs:** 124873
- **tcp_reachable:** 124873
- **spare_time_candidates_probed:** 16381
- **alive_after_3_rounds:** 393
- **dead_endpoints_marked:** 35231
- **spare_time_speed_measured:** 68
- **transport_variant_bases:** 12
- **transport_variant_tried_early_data:** 12
- **transport_variant_tried_httpupgrade_exp:** 6
- **transport_variant_tried_alt_port:** 12
- **transport_variant_proven_early_data:** 12
- **transport_variant_proven_alt_port:** 12
- **transport_variant_wins_early_data:** 1
- **finalists_still_alive_at_end:** 623
- **mode:** everything
- **elapsed_minutes:** 236.2
- **chosen_duration_minutes:** 300
- **internet_profile:** pakistan-4g-telenor-ufone
- **pakistan_4g_phone_shortlist:** 20
- **site_good:** 579
- **site_weak:** 32
- **site_restricted:** 51
- **site_unmeasured:** 0
- **restricted_kept_out_of_top20:** 0
- **premium_S_or_A:** 569
- **long_lived_30d_alive:** 234
- **custom_ip_premium:** 227
- **custom_ip_quality_gated:** 127
- **custom_cdn:** auto
- **cloudfront_found:** 335
- **cloudfront_working:** 0
- **cloudfront_good:** 0
- **cloudfront_ok:** 0
- **cloudfront_weak:** 0
- **cloudfront_unmeasured:** 0
- **cdn_mismatch_corrections:** 0
- **custom_addresses_detected:** Counter({'cloudflare': 1})
- **custom_ip_in_main_list:** 51
- **custom_ip_target_met:** NO

## Transports (v3.2, measured not assumed)

| Transport | Found unique | Working | Best real-delay median |
|---|---:|---:|---:|
| WS | 201669 | 556 | 47 ms |
| HTTPUPGRADE | 6498 | 45 | 431 ms |
| GRPC | 24740 | 56 | 196 ms |
| H2 | 758 | 5 | 277 ms |
| XHTTP | 19841 | 0 | - |

XHTTP/SplitHTTP is counted but not exported: official sing-box cannot really test it, and an untested config is never called working. Transport A/B variants (early data, one alternate Cloudflare port, a tiny HTTPUpgrade experiment) appear only with an AB- label after beating a fresh base control in real traffic; the stats above show tried/proven/wins. A WebSocket server does not generally become HTTPUpgrade by changing the client -- the server must support it.

## Shadowsocks (v3.2, realistic)

Plain SS found and excluded from custom address: 23586; simple-obfs excluded: 224; v2ray-plugin WebSocket found: 220, working: 0, proven via custom address: 0; Xray-native deferred: 55; xray-plugin deferred: 0; other SS plugin forms deferred: 4. Plain SS has no SNI/Host for a shared CDN to route on. Only v2ray-plugin WebSocket can be swapped, and only after real traffic proves it. SIP003 is TCP-only, so SS plugin UDP is not promised.

## Real-site + quality test (v3.2)

662 finalists were asked to open 8 small real pages on different companies/networks (no Google, no Cloudflare): 579 good, 32 weak, 51 RESTRICTED (under half opened -- kept out of premium and the phone top 20 while alternatives exist). GitHub is not in Pakistan and not on Telenor/Ufone, so a site can still behave differently on your SIM; this catches backends that only really reach Google/Cloudflare.

Custom-IP configs are ordered best-browsing first: 229/269 opened the real sites well, median browsing 118 ms from the runner (not Pakistan CDN latency).


## Top 30 (real traffic tested through sing-box)

| # | Tier | Proto | Sites | Browsing | Runner latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |
|---|------|-------|-------|----------|---------|--------|------|--------|------|----|-----|------|-------|
| 1 | S-PREMIUM | vless | 8/8 | 87ms | 229ms | 149ms | 0% | 52 | 14.14 Mbps | - | 45d | US AS13335 | 96.7 |
| 2 | S-PREMIUM | vless | 8/8 | 113ms | 382ms | 467ms | 0% | 56 | 13.38 Mbps | - | 30d | SG AS132203 | 96.7 |
| 3 | S-PREMIUM | vless | 8/8 | 79ms | 143ms | 166ms | 0% | 65 | 14.25 Mbps | - | 45d | US AS13335 | 96.6 |
| 4 | S-PREMIUM | vless | 8/8 | 90ms | 248ms | 139ms | 0% | 60 | 14.12 Mbps | - | 45d | US AS13335 | 96.6 |
| 5 | S-PREMIUM | vless | 8/8 | 86ms | 257ms | 134ms | 0% | 51 | 13.62 Mbps | - | 45d | US AS13335 | 96.5 |
| 6 | S-PREMIUM | vless | 8/8 | 128ms | 299ms | 153ms | 0% | 89 | 13.82 Mbps | - | 30d | US AS13335 | 96.5 |
| 7 | S-PREMIUM | vless | 8/8 | 81ms | 197ms | 281ms | 0% | 66 | 14.22 Mbps | - | 45d | DE AS16509 | 96.3 |
| 8 | S-PREMIUM | vless | 8/8 | 509ms | 567ms | 429ms | 0% | 435 | 18.28 Mbps | - | 30d | DE AS13335 | 96.2 |
| 9 | S-PREMIUM | vless | 8/8 | 95ms | 176ms | 161ms | 0% | 70 | 13.54 Mbps | - | 45d | US AS13335 | 96.1 |
| 10 | S-PREMIUM | vless | 8/8 | 88ms | 191ms | 152ms | 0% | 60 | 13.54 Mbps | - | 30d | US AS13335 | 96.1 |
| 11 | S-PREMIUM | vless | 8/8 | 90ms | 207ms | 74ms | 0% | 64 | 13.47 Mbps | - | 45d | US AS36352 | 96.0 |
| 12 | S-PREMIUM | vless | 8/8 | 94ms | 118ms | 186ms | 0% | 60 | 13.98 Mbps | - | 45d | US AS13335 | 95.9 |
| 13 | S-PREMIUM | vless | 8/8 | 70ms | 171ms | 162ms | 0% | 88 | 13.38 Mbps | - | 45d | US AS13335 | 95.8 |
| 14 | S-PREMIUM | vless | 8/8 | 160ms | 205ms | 188ms | 0% | 53 | 14.26 Mbps | - | 30d | DE AS213520 | 95.8 |
| 15 | S-PREMIUM | vless | 8/8 | 87ms | 208ms | 133ms | 0% | 58 | 13.6 Mbps | - | 30d | US AS13335 | 95.6 |
| 16 | S-PREMIUM | vless | 8/8 | 75ms | 189ms | 194ms | 0% | 53 | 14.34 Mbps | - | 45d | US AS13335 | 95.6 |
| 17 | S-PREMIUM | vless | 8/8 | 90ms | 183ms | 439ms | 0% | 70 | 14.3 Mbps | - | 30d | SG AS132203 | 95.5 |
| 18 | S-PREMIUM | vless | 8/8 | 120ms | 243ms | 364ms | 0% | 66 | 14.11 Mbps | - | 45d | US AS13335 | 95.5 |
| 19 | S-PREMIUM | vless | 8/8 | 80ms | 263ms | 206ms | 0% | 60 | 14.12 Mbps | - | 45d | US AS13335 | 95.5 |
| 20 | S-PREMIUM | vless | 8/8 | 89ms | 284ms | 76ms | 0% | 71 | 12.62 Mbps | - | 30d | US AS36352 | 95.3 |
| 21 | S-PREMIUM | vless | 8/8 | 75ms | 101ms | 186ms | 0% | 77 | 14.34 Mbps | - | 45d | DE AS31898 | 95.1 |
| 22 | S-PREMIUM | vless | 8/8 | 180ms | 279ms | 365ms | 0% | 168 | 13.96 Mbps | - | 45d | US AS13335 | 95.1 |
| 23 | S-PREMIUM | vless | 8/8 | 90ms | 251ms | 104ms | 0% | 63 | 13.74 Mbps | - | 30d | US AS13335 | 94.9 |
| 24 | S-PREMIUM | vless | 8/8 | 78ms | 92ms | 202ms | 0% | 60 | 14.04 Mbps | - | 30d | DE AS57043 | 94.8 |
| 25 | S-PREMIUM | vless | 8/8 | 89ms | 253ms | 94ms | 0% | 72 | 14.04 Mbps | - | 45d | US AS13335 | 94.8 |
| 26 | S-PREMIUM | vless | 8/8 | 82ms | 118ms | 477ms | 0% | 76 | 14.23 Mbps | - | 45d | SG AS132203 | 94.7 |
| 27 | S-PREMIUM | vless | 8/8 | 73ms | 194ms | 149ms | 0% | 79 | 13.65 Mbps | - | 30d | US AS13335 | 94.6 |
| 28 | S-PREMIUM | vless | 8/8 | 126ms | 146ms | 144ms | 0% | 67 | 14.0 Mbps | - | 30d | US AS13335 | 94.5 |
| 29 | S-PREMIUM | vless | 8/8 | 83ms | 100ms | 199ms | 0% | 81 | 14.19 Mbps | - | 45d | US AS13335 | 94.5 |
| 30 | S-PREMIUM | vless | 8/8 | 78ms | 176ms | 251ms | 0% | 47 | 13.7 Mbps | - | 30d | US AS13335 | 94.5 |

'-' means not measured (e.g. upload endpoint refused, or the download finished before a loaded-latency probe could run) — never invented.

## 🇵🇰 The last test can only happen on your phone

Import **`pakistan_4g_top20.txt`** (20 configs, mixed hosts/countries/protocols) -- not the whole harvest. GitHub is not in Pakistan and is not on Telenor or Ufone, so it can prove a server is alive, steady and on a good route from Pakistan, but it cannot measure your SIM's routing, signal or congestion.

1. On **Telenor** data (Wi-Fi off), URL-test the list 2-3 times. Keep the ones that succeed every time, not the one lucky lowest ping.
2. Switch to **Ufone** and do the same. The winner can genuinely be different on each SIM.
3. Use your top 3-5 stable ones. If Hysteria2 is dead or crawling on one SIM but Shadowsocks/WS works, that SIM is shaping UDP -- just use the TCP ones there.
4. Ignore the Runner latency column when comparing countries: a big number for Singapore means far from GitHub, not far from you.


## Custom IP target

**Target: 200 custom-IP configs. Got: 51 in the main list (127 passed the strict quality gate; 269 proven working in total, in custom_ip_all_working.txt) — target met: NO ❌** (227 of them are S-PREMIUM/A premium. Non-CloudFront stays strict, except a detected-Cloudflare safety net labelled CLOUDFLARE-WEAK; CloudFront tiers below fill in order, labelled, and nothing untested or original-address is ever used.)

Custom main list by host class: {'pages.dev': 25, 'custom-domain': 21, 'workers.dev': 5}; by port: {443: 6, 2087: 3, 2096: 10, 8443: 5, 2053: 13, 2083: 14}; distinct backend hosts: 51. Order is phone-shape first (explicit Host, WS/HTTPUpgrade, 443 TLS SNI = Host or 80 plain; host class neutral), one config per backend. custom_phone_first.txt is the short shape-interleaved test list; runner-proven is not phone-proven, so test on each SIM soon after the run.

**CloudFront: 335 origins found, 0 proven working, so `cloudfront_configs.txt` is honestly empty.** No untested, original-address or non-CloudFront config was put in to fake it. Public CloudFront WebSocket origins are rare, and none that were found worked through the custom address this run.

Custom variants tried by origin CDN: {'unknown': 118286, 'cloudflare': 19416}. Proven working by origin CDN: {'unknown': 142, 'cloudflare': 127}. Each address only tried servers matching its detected CDN; unknown addresses kept your selection. Detected-Cloudflare lists that the strict gate would have emptied include their best proven-working configs after the gated ones, labelled CLOUDFLARE-WEAK.

CDN option: **auto**. Origins by evidence: {'unknown': 194938, 'cloudflare': 38392, 'cloudfront': 335} ({'cloudflare:headers': 105, 'cloudflare:suffix': 38285, 'cloudfront:headers': 1, 'cloudfront:suffix': 334, 'cloudflare:dns': 2}). CloudFront mode tries only evidence-backed CloudFront origins on ports 80/443.

| Custom IP | Detected CDN (evidence) | Hunted | Reachable? | Variants tested | Working | Premium |
|---|---|---|---|---|---|---|
| 104.16.252.55 | cloudflare (official ranges) | cloudflare | yes | 137702 | 269 | 227 |

**Why short:** not enough CDN-fronted configs in this harvest worked through that IP.

**Exact next settings to try:** mode `custom-ip-focus`, duration `180` (or `300` if your minutes allow), custom-IP target as-is, and add a second known-good CDN IP in the same box (comma-separated) — or lower the target to `20` for a quick win. Type just the IP, e.g. `104.16.1.1` — no `https://`, no port, no path.


## Source yield (fetched → unique → tested → premium)

| Source | Fetched | Extracted | New unique | Tested | Premium |
|--------|---------|-----------|------------|--------|---------|
| https://raw.githubusercontent.com/cfifBOOM/vpn-sub/sub/ru-vpn-full.txt | 1 | 16339 | 2060 | 2783 | 317 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_16_direct.txt | 1 | 75692 | 3095 | 21342 | 290 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_configs.txt | 1 | 75692 | 0 | 21342 | 290 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all.txt | 1 | 67094 | 435 | 26605 | 266 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/cdn-ws-grpc.txt | 1 | 42599 | 0 | 26597 | 265 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/cdn-ws-grpc_base64.txt | 1 | 85198 | 0 | 26597 | 265 |
| https://raw.githubusercontent.com/arg9244/V2R-Subs/HEAD/subs/mix.txt | 1 | 34086 | 4204 | 13540 | 265 |
| https://raw.githubusercontent.com/rzhy1/11/master/sub/sub_merge_base64.txt | 1 | 51376 | 301 | 2092 | 237 |
| https://raw.githubusercontent.com/EPODONIOSz/ARISTON/data/nodes.txt | 1 | 92195 | 10620 | 27846 | 225 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all_base64.txt | 1 | 106528 | 0 | 19882 | 223 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/protocols/vless.txt | 1 | 45412 | 0 | 18088 | 211 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/protocols/vless_base64.txt | 1 | 90824 | 0 | 18088 | 211 |
| https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/data/output/all.txt | 1 | 57882 | 2230 | 11237 | 203 |
| https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt | 2 | 137250 | 0 | 22968 | 199 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/HEAD/output/configs.txt | 1 | 29446 | 7681 | 13818 | 186 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/main/output/configs.txt | 1 | 29446 | 0 | 13818 | 186 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/HEAD/output/configs_base64.txt | 1 | 58892 | 0 | 13818 | 186 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/main/output/configs_base64.txt | 1 | 58892 | 0 | 13818 | 186 |
| https://raw.githubusercontent.com/q31r/Qode-free-v2ray-proxy/main/nodes_full.txt | 1 | 27554 | 771 | 14826 | 185 |
| https://raw.githubusercontent.com/q31r/Qode/main/nodes_full.txt | 1 | 27554 | 0 | 14826 | 185 |

**586 source(s) produced 0 premium configs from 20+ tested this run.** They are automatically moved to the back of the queue next run (deprioritised, not deleted). If a source you added yourself stays at zero for several runs, you can delete its line from hunter/sources.txt:
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/ss.txt
- https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/port_8080.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-90.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-85.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-91.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-84.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-92.txt
- https://raw.githubusercontent.com/myominn062-svg/mk-studio-vpn-service/main/countries/NL.sub.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-96.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-2.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-89.txt
- https://raw.githubusercontent.com/lorenzazy7kenyon/free-vpn-subscriptions/main/output/by-country/v2ray-base64-US.txt
- https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/refs/heads/main/configs/Netherlands.txt

> Latency/speed were measured from the GitHub runner (usually US/EU), so your latency from home will differ — use the ranking, then re-test the top few in your own client. Free public configs can see your traffic metadata: never use them for banking or logins you care about.