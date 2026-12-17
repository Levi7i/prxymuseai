# 🏆 Premium Config Hunter v3.0 — report

**Internet profile: pakistan-4g-telenor-ufone**

Run finished 2026-12-17 14:34 UTC in 167.9 minutes (you chose 180 minutes; testing stops early enough to always leave time to write these files).

> **Minutes budget (private repo, GitHub Free):** both of your workflows share ONE pool of 2,000 free minutes/month. A weekly 180-minute hunt uses ~720/month; 60 minutes every 2 days uses ~900/month. Do NOT run 180 minutes daily on a private repo (~5,400/month).

## How the score works

Score /100 = measured backend quality first: real sites opened 18 (8 small pages, no Google/Cloudflare, failures squared) + repeated real delay 27 (6 fresh requests THROUGH the proxy: success rate, median and p95 -- the sing-box urltest / xray-knife way, never TCP ping) + browsing feel 10 + 2 MB carry download 13 (Hetzner speed file through the backend, not Cloudflare talking to itself) + reliability 10 + jitter 3 + loaded latency 4 + transport 4 + age 4 + trust 2, and only then route-from-Pakistan 5 for general configs. Custom-IP configs get NO route points and no floor: they are ranked by measured quality alone, and the main custom list is hard-gated (real sites good, 5/6 real requests, sane median/p95, parallel connections, 1.5MB+ carried at 2 Mbps+) -- except CloudFront custom configs, where the tests only rank and label good/ok/weak/unmeasured so a proven-working one is never gated into an empty file. TCP connect is only a dead-endpoint prefilter and is not in the score. The runner is not in Pakistan or on Telenor/Ufone, so no SIM ping is invented; unmeasured scores low.

- **sources_fetched:** 4511
- **ss_plain_found_excluded_custom:** 22901
- **transport_found_tcp:** 172455
- **dropped_unsupported_transport:** 3991460
- **dropped_non_ws:** 3991460
- **transport_found_ws:** 200281
- **transport_found_grpc:** 24646
- **transport_found_xhttp:** 20088
- **xhttp_found_deferred:** 20088
- **transport_found_httpupgrade:** 6517
- **transport_found_w...:** 3
- **transport_found_...:** 2
- **transport_found_ws...:** 2
- **ss_v2ray_ws_found:** 220
- **transport_found_http:** 814
- **transport_found_tcp@soskeynets:** 1
- **transport_found_tcp,udp:** 1
- **sources_failed:** 333
- **ss_simple_obfs_found_excluded_custom:** 224
- **ss_xray_native_deferred:** 55
- **transport_found_tcp#🎡90@oneclickvpnkeys:** 1
- **transport_found_kcp:** 136
- **transport_found_udp:** 3
- **transport_found_quic:** 10
- **transport_found_tcp#\u0001f3a190@oneclickvpnkeys:** 1
- **transport_found_grpc#2🎗️@oneclickvpnkeys:** 1
- **transport_found_tcp#🎗️100@oneclickvpnkeys:** 1
- **transport_found_tcp#1⛑️@oneclickvpnkeys:** 1
- **transport_found_tcp#3👝@oneclickvpnkeys:** 1
- **transport_found_γçª:** 1
- **transport_found_h:** 1
- **transport_found_wsoliver:** 2
- **transport_found_telegram:@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu:** 2
- **transport_found_telegram:@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu/@configfu:** 4
- **transport_found_vless:** 32
- **transport_found_trojan:** 2
- **transport_found_wse=telegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmr:** 1
- **transport_found_tcp#v2  19:** 1
- **transport_found_wsfreenettirunited:** 1
- **transport_found_tcp#🎗️87@oneclickvpnkeys:** 1
- **transport_found_tcpe=:** 2
- **transport_found_tcp#🎗️83@oneclickvpnkeys:** 1
- **transport_found_tcp#🎗️84@oneclickvpnkeys:** 1
- **transport_found_tcp#🎗️98@oneclickvpnkeys:** 1
- **transport_found_tcptelegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplus:** 1
- **transport_found_tcp@oliver:** 1
- **transport_found_tcp#📪83@oneclickvpnkeysvless://eeb6823cb9264ea2866a5542edd26e59@celestara.biz:443?encryption=none:** 1
- **transport_found_tcp#1🎗️@oneclickvpnkeys:** 1
- **transport_found_tcp#🎗️96@oneclickvpnkeysvless://cd74b63351fd41d2a23c806ab08e2916@95.163.232.183:443?encryption=none:** 1
- **transport_found_tcptelegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz:** 2
- **transport_found_tcp#🎗️83@oneclickvpnkeysvless://7b188eeab08f42c2bac7d3b0e74218b8@147.182.212.232:56565?encryption=none:** 1
- **transport_found_tcp@freenettir:** 12
- **transport_found_telegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplus:** 1
- **transport_found_tcp#📪83@oneclickvpnkeys:** 1
- **transport_found_tcp#🎗️96@oneclickvpnkeys:** 1
- **transport_found_tcp#🎗️90@oneclickvpnkeys:** 1
- **transport_found_telegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/v2rayplusz/@v2rayplusz/@v2rayplusz:** 3
- **catalog_urls_found:** 4203
- **transport_found_tcp#3🔥@oneclickvpnkeys:** 1
- **transport_found_tcp#2⛑️@oneclickvpnkeys:** 1
- **transport_found_tcp#🪆89@oneclickvpnkeys:** 1
- **transport_found_tcp¬e=voltnetwork:** 1
- **transport_found_tcp#3🔥@oneclickvpnkeysvless://607801acdbdd4938a167129015d9978e@91.192.81.214:443?encryption=none:** 1
- **transport_found_tcp#⛑️97@oneclickvpnkeys:** 1
- **transport_found_tcp#2🐊@oneclickvpnkeys:** 1
- **transport_found_tcp#⛑️96@oneclickvpnkeys:** 1
- **transport_found_tcp#⛑️98@oneclickvpnkeys:** 1
- **transport_found_tcp#🎡88@oneclickvpnkeys:** 1
- **transport_found_tcp#💡94@oneclickvpnkeysvless://352ff568f9714613bf4892997a5d44ed@23.95.222.127:8443?encryption=none:** 1
- **transport_found_tcp#5🐲@oneclickvpnkeys:** 1
- **transport_found_tcp#🎡85@oneclickvpnkeys:** 1
- **transport_found_tcp#🎡85@oneclickvpnkeystrojan://02cd3bac2a784dbb82b96b64084ddd8e@107.150.105.84:54657?allowinsecure=1#🎡86@oneclickvpnkeystrojan://02cd3bac2a784dbb82b96b64084ddd8e@us01.duotg.top:46292?allowinsecure=1#🎡87@oneclickvpnkeysvless://9d9a048b3aea4b3eb1061106bf301feb@54.251.9.130:24146?encryption=none:** 1
- **transport_found_tcp#5🐲@oneclickvpnkeyshysteria2://umndu7jgfyujpvjvm2sw9hl0rryljngzvwru2hzwehyzkkrx@hold.wwwinternetvideo.click:443/?insecure=1:** 1
- **transport_found_t…:** 1
- **transport_found_tcp%232%f0%9f%90%8a%40oneclickvpnkeysvless%3a%2f%2fd342d11ed4244583b36e524ab1f0afa4%40185.113.223.183%3a8443%3fed%3d2560:** 1
- **transport_found_tcp?type=tcp:** 1
- **transport_found_tcp#2🐊@oneclickvpnkeysvless://d342d11ed4244583b36e524ab1f0afa4@185.113.223.183:8443?ed=2560:** 2
- **transport_found_tcp#📟66@oneclickvpnkeysvless://4b1f802a10044ab18f8aa44c0cb70f87@202.61.246.28:443?encryption=none:** 2
- **transport_found_…:** 2
- **transport_found_tcp…:** 1
- **transport_found_grpc#3🎗️@oneclickvpnkeys:** 1
- **transport_found_tc…:** 1
- **transport_found_ws%@freev2configs:** 1
- **transport_found_tcp%23%f0%9f%8e%97%ef%b8%8f100%40oneclickvpnkeys:** 1
- **transport_found_tcpe=voltnetwork:** 1
- **transport_found_tcpvless://1a67126cb9c44e78b96eeabd4002ab0c@9vn9y5jkil2l.faterehan.ir:443?security=reality:** 1
- **transport_found_grpc=@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2@ghalagyann2:** 1
- **transport_found_grpc=@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann:** 1
- **transport_found_grpcâ¬e=telegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmr:** 1
- **transport_found_grpcãâ¬e=telegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmr:** 1
- **transport_found_ws=@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann@ghalagyann:** 4
- **transport_found_w:** 4
- **transport_found_w…:** 2
- **transport_found_tcp%2523%25f0%259f%258e%2597%25ef%25b8%258f100%2540oneclickvpnkeys:** 1
- **transport_found_tcp#🌟36@oneclickvpnkeysvless://ac0c2945b75811f1818154db13ea7d40@201.51.21.201:443?encryption=none:** 1
- **transport_found_:** 4
- **transport_found_tcp#🪆86@oneclickvpnkeysvless://d46b4fca23524557a6d5e8c45b27618c@201.24.124.99:4100?encryption=none:** 1
- **transport_found_‏telegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplus:** 1
- **transport_found_tcp‏telegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplus:** 1
- **transport_found_grpc=@oxirvpn,@oxirvpn,@oxirvpn,@oxirvpn:** 1
- **transport_found_grpc=:** 1
- **transport_found_wγçª:** 1
- **transport_found_xhttp@freenettir:** 11
- **transport_found_@iproxyem:** 1
- **transport_found_wshttps://t.me/vipv2rayngnp:** 1
- **transport_found_tcp#🪐28@oneclickvpnkeysvless://bb0f1ed0029840a1adb11f5d6ab33d54@193.202.10.2:40443?encryption=none:** 1
- **transport_found_ws@vpnconectd:** 1
- **transport_found_grpc@freenettir:** 1
- **transport_found_ws%20:** 5
- **transport_found_tcp@freenettir [🌶]:** 1
- **transport_found_ws@freeneetir 🪷:** 1
- **transport_found_ws@freenettir:** 2
- **transport_found_tcp@freeneetir:** 1
- **transport_found_tcp@freeneetir 🌶️:** 1
- **transport_found_grpcق:** 1
- **transport_found_xhttpâ¬e=@freeonlinevpn:** 2
- **ss_other_deferred:** 4
- **transport_found_tcp#💡90@oneclickvpnkeys:** 1
- **transport_found_tcpvless://8ca5cbd3ec164728bedc2bc0d82f0922@94.242.55.42:443?security=reality:** 1
- **transport_found_tcp@nebulavpnx:** 5
- **transport_found_tcp@freeneetir ğÿœ¶ï¸�:** 1
- **transport_found_tcp@freenettir🪩:** 2
- **transport_found_xhttp@freenettir🪩:** 1
- **transport_found_tcpfreenettirthe:** 2
- **transport_found_tcp👉🆔freenettir📡🇳🇱®️the netherlands©️amsterdam🅿️ping:53ms:** 1
- **transport_found_xhttpe=@freeonlinevpn:** 1
- **transport_found_xhttpe=@vpnine1:** 1
- **transport_found_tcp¬e=:** 1
- **transport_found_tcpe=telegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmr:** 2
- **transport_found_tcp#4⛳@oneclickvpnkeys:** 1
- **transport_found_tcp#4⛳@oneclickvpnkeysvless://e48241934f54453bd03788368e85ef0e@104.25.161.29:443?encryption=none:** 1
- **transport_found_tcpfreenettirunited:** 2
- **transport_found_tcp👉🆔freenettir📡🇬🇧®️united kingdom©️london🅿️ping:34.59ms:** 1
- **transport_found_tcptrojan://6c86241530d248138e4942e99a0bd415@104.16.72.70:443?path=/usgllc:** 1
- **transport_found_w…</div>:** 1
- **transport_found_xhttpl:** 1
- **transport_found_tcpconfigprxy:** 1
- **transport_found_unixedit تلگرام:** 1
- **transport_found_tcpâ¬e=telegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmr:** 3
- **transport_found_tcp4:** 1
- **transport_found_ws%@zorexvpn:** 1
- **transport_found_ws%f0%9f%92%9b%40v2raybaaz%7c%20%d8%aa%d9%84%da%af%d8%b1%d8%a7%d9%85%d9%85%d9%88%d9%86%20%f0%9f%a4%8d:** 4
- **transport_found_grpc%f0%9f%92%9b%40v2raybaaz%7c%20%d8%aa%d9%84%da%af%d8%b1%d8%a7%d9%85%d9%85%d9%88%d9%86%20%f0%9f%a4%8d:** 1
- **transport_found_tcpعضویت  freeneetir@:** 2
- **transport_found_tcp%20:** 6
- **transport_found_tcp@freeneetir🔮:** 1
- **transport_found_n:** 1
- **transport_found_xhttp%40v2raybaaz:** 1
- **transport_found_hhttpupgrade:** 1
- **transport_found_grpc=none:** 1
- **transport_found_grp:** 1
- **transport_found_wws:** 2
- **transport_found_wsoliversoul:** 1
- **transport_found_graph:** 2
- **transport_found_tcp:443:** 5
- **transport_found_httpupgrade@freeneetir 🥝:** 1
- **transport_found_tcp@v2raybaaz:** 1
- **transport_found_tcp@freeneetir 🍋‍🟩:** 1
- **transport_found_tcp@freeneetir 🎱:** 1
- **transport_found_grpc@freenettir🪩:** 1
- **transport_found_httpupgrade@freenettir:** 1
- **transport_found_tcp@freeneetir 🎲:** 1
- **transport_found_auto:** 19
- **transport_found_grpce=telegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmrtelegram@raiv2mmr:** 1
- **transport_found_grpcr♡ya:** 1
- **transport_found_tcpfreenettirjapanshinagawa:** 1
- **transport_found_â€telegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplus:** 1
- **transport_found_tcpâ€telegram:@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplusz/@v2rayplus:** 1
- **transport_found_t.me/entrynet:** 1
- **transport_found_tcp𝗝𝗼𝗶𝗻 ➠ @migekeh | کانال ما 🫆:** 1
- **transport_found_tcp%40v2raybaaz:** 1
- **transport_found_xh:** 1
- **transport_found_ws%f0%9f%87%a8%f0%9f%87%a6%20%40v2raybaaz:** 1
- **transport_found_tcp@vpnbaz:** 1
- **transport_found_wsعضویت  freeneetir@:** 1
- **transport_found_ws @vpnbaz🌼:** 1
- **transport_found_ws@vpnbaz🍁:** 1
- **transport_found_xh...:** 1
- **transport_found_noi3ez🪽:** 1
- **unique_configs_harvested:** 232258
- **previously_known_configs:** 293
- **brand_new_configs:** 231965
- **custom_ip_target:** 100
- **custom_ip_working:** 88
- **tcp_servers_unique:** 108179
- **tcp_servers_unprobed:** 108179
- **tcp_reachable_configs:** 0
- **tcp_reachable:** 232258
- **alive_after_3_rounds:** 270
- **dead_endpoints_marked:** 9538
- **finalists_still_alive_at_end:** 254
- **elapsed_minutes:** 167.9
- **chosen_duration_minutes:** 180
- **internet_profile:** pakistan-4g-telenor-ufone
- **pakistan_4g_phone_shortlist:** 20
- **site_good:** 197
- **site_weak:** 34
- **site_restricted:** 66
- **site_unmeasured:** 61
- **restricted_kept_out_of_top20:** 0
- **premium_S_or_A:** 164
- **long_lived_30d_alive:** 0
- **custom_ip_premium:** 55
- **custom_ip_quality_gated:** 51
- **custom_cdn:** auto
- **cloudfront_found:** 317
- **cloudfront_working:** 0
- **cloudfront_good:** 0
- **cloudfront_ok:** 0
- **cloudfront_weak:** 0
- **cloudfront_unmeasured:** 0
- **cdn_mismatch_corrections:** 0
- **custom_addresses_detected:** Counter({'cloudflare': 1})
- **custom_ip_in_main_list:** 45
- **custom_ip_target_met:** NO

## Transports (v3.0, measured not assumed)

| Transport | Found unique | Working | Best real-delay median |
|---|---:|---:|---:|
| WS | 200281 | 278 | 96 ms |
| HTTPUPGRADE | 6517 | 21 | 418 ms |
| GRPC | 24646 | 54 | 223 ms |
| H2 | 814 | 5 | 161 ms |
| XHTTP | 20088 | 0 | - |

XHTTP/SplitHTTP is counted but not exported: official sing-box cannot really test it, and an untested config is never called working. Transport A/B variants (early data, one alternate Cloudflare port, a tiny HTTPUpgrade experiment) appear only with an AB- label after beating a fresh base control in real traffic; the stats above show tried/proven/wins. A WebSocket server does not generally become HTTPUpgrade by changing the client -- the server must support it.

## Shadowsocks (v3.0, realistic)

Plain SS found and excluded from custom address: 22901; simple-obfs excluded: 224; v2ray-plugin WebSocket found: 220, working: 0, proven via custom address: 0; Xray-native deferred: 55; xray-plugin deferred: 0; other SS plugin forms deferred: 4. Plain SS has no SNI/Host for a shared CDN to route on. Only v2ray-plugin WebSocket can be swapped, and only after real traffic proves it. SIP003 is TCP-only, so SS plugin UDP is not promised.

## Real-site + quality test (v3.0)

297 finalists were asked to open 8 small real pages on different companies/networks (no Google, no Cloudflare): 197 good, 34 weak, 66 RESTRICTED (under half opened -- kept out of premium and the phone top 20 while alternatives exist). GitHub is not in Pakistan and not on Telenor/Ufone, so a site can still behave differently on your SIM; this catches backends that only really reach Google/Cloudflare.

Custom-IP configs are ordered best-browsing first: 66/88 opened the real sites well, median browsing 197 ms from the runner (not Pakistan CDN latency).


## Top 30 (real traffic tested through sing-box)

| # | Tier | Proto | Sites | Browsing | Runner latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |
|---|------|-------|-------|----------|---------|--------|------|--------|------|----|-----|------|-------|
| 1 | S-PREMIUM | vless | 8/8 | 123ms | 206ms | 234ms | 0% | 94 | 14.06 Mbps | - | 0d | DE AS20473 | 92.0 |
| 2 | S-PREMIUM | vless | 8/8 | 133ms | 164ms | 171ms | 0% | 105 | 12.43 Mbps | - | 0d | US AS139341 | 91.8 |
| 3 | S-PREMIUM | vless | 8/8 | 127ms | 258ms | 185ms | 0% | 103 | 12.96 Mbps | - | 0d | US AS13335 | 91.7 |
| 4 | S-PREMIUM | vless | 8/8 | 122ms | 254ms | 222ms | 0% | 237 | 13.46 Mbps | - | 1d | US AS13335 | 91.4 |
| 5 | S-PREMIUM | vmess | 8/8 | 526ms | 524ms | 16ms | 0% | 513 | 12.88 Mbps | - | 1d | DE AS24940 | 91.3 |
| 6 | S-PREMIUM | vless | 8/8 | 240ms | 370ms | 5ms | 0% | 373 | 16.81 Mbps | - | 0d | NL AS30058 | 91.2 |
| 7 | S-PREMIUM | vless | 8/8 | 129ms | 200ms | 234ms | 0% | 122 | 12.73 Mbps | - | 0d | US AS13335 | 90.8 |
| 8 | S-PREMIUM | vmess | 8/8 | 529ms | 532ms | 207ms | 0% | 498 | 12.99 Mbps | - | 0d | DE AS24940 | 90.7 |
| 9 | S-PREMIUM | vmess | 8/8 | 432ms | 418ms | 6ms | 0% | 426 | 14.65 Mbps | - | 1d | DE AS24940 | 90.5 |
| 10 | S-PREMIUM | vless | 8/8 | 129ms | 224ms | 196ms | 0% | 112 | 12.92 Mbps | - | 0d | DE AS20473 | 90.5 |
| 11 | S-PREMIUM | vless | 8/8 | 119ms | 143ms | 215ms | 0% | 128 | 13.14 Mbps | - | 0d | DE AS41745 | 90.5 |
| 12 | S-PREMIUM | vless | 8/8 | 143ms | 191ms | 135ms | 0% | 101 | 13.52 Mbps | - | 0d | US AS13335 | 90.4 |
| 13 | S-PREMIUM | trojan | 8/8 | 151ms | 174ms | 223ms | 0% | 121 | 13.49 Mbps | - | 0d | US AS13335 | 90.3 |
| 14 | S-PREMIUM | vless | 8/8 | 125ms | 136ms | 201ms | 0% | 97 | 13.43 Mbps | - | 0d | DE AS20473 | 90.3 |
| 15 | S-PREMIUM | vless | 8/8 | 243ms | 250ms | 271ms | 0% | 99 | 13.29 Mbps | - | 0d | US AS13335 | 90.3 |
| 16 | S-PREMIUM | vless | 8/8 | 212ms | 199ms | 197ms | 0% | 177 | 13.48 Mbps | - | 0d | US AS13335 | 90.2 |
| 17 | S-PREMIUM | vless | 8/8 | 185ms | 237ms | 173ms | 0% | 146 | 13.32 Mbps | - | 0d | US AS13335 | 90.2 |
| 18 | S-PREMIUM | vless | 8/8 | 190ms | 246ms | 161ms | 0% | 130 | 13.08 Mbps | - | 0d | US AS13335 | 90.2 |
| 19 | S-PREMIUM | vless | 8/8 | 187ms | 180ms | 167ms | 0% | 133 | 12.27 Mbps | - | 0d | US AS13335 | 90.0 |
| 20 | S-PREMIUM | vless | 8/8 | 178ms | 264ms | 140ms | 0% | 155 | 12.98 Mbps | - | 0d | US AS13335 | 90.0 |
| 21 | S-PREMIUM | vless | 8/8 | 194ms | 194ms | 173ms | 0% | 178 | 12.75 Mbps | - | 0d | US AS13335 | 89.9 |
| 22 | S-PREMIUM | vless | 8/8 | 177ms | 380ms | 171ms | 0% | 156 | 13.07 Mbps | - | 0d | US AS13335 | 89.8 |
| 23 | S-PREMIUM | vless | 8/8 | 139ms | 239ms | 335ms | 0% | 113 | 12.5 Mbps | - | 0d | NL AS30058 | 89.8 |
| 24 | S-PREMIUM | vless | 8/8 | 178ms | 473ms | 800ms | 0% | 170 | 12.11 Mbps | - | 0d | US AS13335 | 89.7 |
| 25 | S-PREMIUM | trojan | 8/8 | 580ms | 648ms | 170ms | 0% | 620 | 13.52 Mbps | - | 0d | CH AS53667 | 89.7 |
| 26 | S-PREMIUM | vless | 8/8 | 190ms | 202ms | 158ms | 0% | 168 | 12.09 Mbps | - | 0d | US AS13335 | 89.6 |
| 27 | S-PREMIUM | vless | 8/8 | 194ms | 175ms | 180ms | 0% | 198 | 12.65 Mbps | - | 0d | US AS13335 | 89.6 |
| 28 | S-PREMIUM | vless | 8/8 | 93ms | 107ms | 240ms | 0% | 254 | 11.96 Mbps | - | 8d | DE AS20473 | 89.6 |
| 29 | S-PREMIUM | vless | 8/8 | 588ms | 685ms | 66ms | 0% | 639 | 13.43 Mbps | - | 0d | CH AS53667 | 89.6 |
| 30 | S-PREMIUM | vless | 8/8 | 109ms | 136ms | 276ms | 0% | 148 | 13.26 Mbps | - | 0d | US AS30058 | 89.6 |

'-' means not measured (e.g. upload endpoint refused, or the download finished before a loaded-latency probe could run) — never invented.

## 🇵🇰 The last test can only happen on your phone

Import **`pakistan_4g_top20.txt`** (20 configs, mixed hosts/countries/protocols) -- not the whole harvest. GitHub is not in Pakistan and is not on Telenor or Ufone, so it can prove a server is alive, steady and on a good route from Pakistan, but it cannot measure your SIM's routing, signal or congestion.

1. On **Telenor** data (Wi-Fi off), URL-test the list 2-3 times. Keep the ones that succeed every time, not the one lucky lowest ping.
2. Switch to **Ufone** and do the same. The winner can genuinely be different on each SIM.
3. Use your top 3-5 stable ones. If Hysteria2 is dead or crawling on one SIM but Shadowsocks/WS works, that SIM is shaping UDP -- just use the TCP ones there.
4. Ignore the Runner latency column when comparing countries: a big number for Singapore means far from GitHub, not far from you.


## Custom IP target

**Target: 100 custom-IP configs. Got: 45 in the main list (51 passed the strict quality gate; 88 proven working in total, in custom_ip_all_working.txt) — target met: NO ❌** (55 of them are S-PREMIUM/A premium. Non-CloudFront stays strict, except a detected-Cloudflare safety net labelled CLOUDFLARE-WEAK; CloudFront tiers below fill in order, labelled, and nothing untested or original-address is ever used.)

Custom main list by host class: {'workers.dev': 5, 'pages.dev': 4, 'custom-domain': 36}; by port: {443: 40, 8443: 1, 80: 2, 8080: 1, 2095: 1}; distinct backend hosts: 45. Order is phone-first (443 WebSocket TLS, SNI = Host, valid certificate first), one config per backend; runner-proven is not phone-proven, so test on each SIM soon after the run.

**CloudFront: 317 origins found, 0 proven working, so `cloudfront_configs.txt` is honestly empty.** No untested, original-address or non-CloudFront config was put in to fake it. Public CloudFront WebSocket origins are rare, and none that were found worked through the custom address this run.

Custom variants tried by origin CDN: {'cloudflare': 22265, 'unknown': 89189}. Proven working by origin CDN: {'cloudflare': 31, 'unknown': 57}. Each address only tried servers matching its detected CDN; unknown addresses kept your selection. Detected-Cloudflare lists that the strict gate would have emptied include their best proven-working configs after the gated ones, labelled CLOUDFLARE-WEAK.

CDN option: **auto**. Origins by evidence: {'cloudflare': 38225, 'unknown': 193716, 'cloudfront': 317} ({'cloudflare:headers': 64, 'cloudflare:suffix': 38160, 'cloudfront:suffix': 316, 'cloudfront:headers': 1, 'cloudflare:dns': 1}). CloudFront mode tries only evidence-backed CloudFront origins on ports 80/443.

| Custom IP | Detected CDN (evidence) | Hunted | Reachable? | Variants tested | Working | Premium |
|---|---|---|---|---|---|---|
| 104.16.252.55 | cloudflare (official ranges) | cloudflare | yes | 111454 | 88 | 55 |

**Why short:** the custom-IP time budget ran out before the target was reached.

**Exact next settings to try:** mode `custom-ip-focus`, duration `180` (or `300` if your minutes allow), custom-IP target as-is, and add a second known-good CDN IP in the same box (comma-separated) — or lower the target to `20` for a quick win. Type just the IP, e.g. `104.16.1.1` — no `https://`, no port, no path.


## Source yield (fetched → unique → tested → premium)

| Source | Fetched | Extracted | New unique | Tested | Premium |
|--------|---------|-----------|------------|--------|---------|
| https://raw.githubusercontent.com/rzhy1/11/master/sub/sub_merge_base64.txt | 1 | 43042 | 383 | 2651 | 123 |
| https://raw.githubusercontent.com/mheidari98/.proxy/main/all | 1 | 31176 | 1454 | 5664 | 114 |
| https://raw.githubusercontent.com/mheidari98/.proxy/refs/heads/main/all | 1 | 31176 | 0 | 5664 | 114 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all.txt | 1 | 66044 | 1919 | 22817 | 111 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/cdn-ws-grpc_base64.txt | 1 | 85498 | 0 | 22766 | 110 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/cdn-ws-grpc.txt | 1 | 42749 | 0 | 22766 | 110 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_16_direct.txt | 1 | 74429 | 3082 | 17744 | 106 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_configs.txt | 1 | 74429 | 0 | 17744 | 106 |
| https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-13.txt | 1 | 10000 | 0 | 3852 | 106 |
| https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-11.txt | 1 | 10000 | 0 | 1863 | 101 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all_base64.txt | 1 | 106402 | 0 | 16739 | 99 |
| https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt | 1 | 5611 | 914 | 1636 | 97 |
| https://raw.githubusercontent.com/nikita29a/FreeProxyList/refs/heads/main/mirror/1.txt | 1 | 5611 | 0 | 1636 | 97 |
| https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/1.txt | 1 | 5611 | 0 | 1636 | 97 |
| https://raw.githubusercontent.com/pog7x/vpn-configs/refs/heads/master/githubmirror/1.txt | 1 | 5578 | 5 | 1647 | 96 |
| https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/1.txt | 1 | 5249 | 0 | 1623 | 96 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/protocols/vless.txt | 1 | 45767 | 0 | 16906 | 94 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/protocols/vless_base64.txt | 1 | 91534 | 0 | 16906 | 94 |
| https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/data/output/all.txt | 1 | 56784 | 2502 | 10872 | 93 |
| https://raw.githubusercontent.com/mheidari98/.proxy/refs/heads/main/vless | 1 | 17020 | 0 | 3298 | 93 |

**769 source(s) produced 0 premium configs from 20+ tested this run.** They are automatically moved to the back of the queue next run (deprioritised, not deleted). If a source you added yourself stays at zero for several runs, you can delete its line from hunter/sources.txt:
- https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt
- https://raw.githubusercontent.com/Arshiacomplus/v2rayExtractor/main/mix/sub.html
- https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/splitted/trojan.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/ss.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vl.txt
- https://raw.githubusercontent.com/asgharkapk/Sub-Config-Extractor/refs/heads/main/output_configs/mixed/trojanvmess.pages.dev/cmcm_b64.yaml
- https://raw.githubusercontent.com/asgharkapk/Sub-Config-Extractor/refs/heads/main/output_configs/mixed/mahdibland/SSAggregator/sub/sub_merge_base64.txt.yaml
- https://cdn.jsdelivr.net/gh/xiaoji235/airport-free/v2ray.txt
- https://cdn.jsdelivr.net/gh/xiaoji235/airport-free/v2ray/clashnodecc.txt
- https://raw.githubusercontent.com/nikita29a/FreeProxyList/refs/heads/main/mirror/20.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-90.txt
- https://github.com/mahdibland/V2RayAggregator/raw/master/sub/sub_merge_yaml.yml
- https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/clashmeta.yaml

> Latency/speed were measured from the GitHub runner (usually US/EU), so your latency from home will differ — use the ranking, then re-test the top few in your own client. Free public configs can see your traffic metadata: never use them for banking or logins you care about.