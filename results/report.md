# 🏆 Premium Config Hunter v2.4 — report

**Internet profile: pakistan-4g-telenor-ufone**

Run finished 2026-12-15 11:47 UTC in 167.5 minutes (you chose 180 minutes; testing stops early enough to always leave time to write these files).

> **Minutes budget (private repo, GitHub Free):** both of your workflows share ONE pool of 2,000 free minutes/month. A weekly 180-minute hunt uses ~720/month; 60 minutes every 2 days uses ~900/month. Do NOT run 180 minutes daily on a private repo (~5,400/month).

## How the score works

Pakistan 4G score /100 = real sites opened 18 (8 small pages on different companies/networks, no Google, no Cloudflare; failures punished squared) + browsing feel 15 (median time-to-first-byte across those sites plus a parallel-connection burst; full marks up to 700 ms so a server is not punished for being far from GitHub) + route from Pakistan 22 + reliability 15 + jitter 6 + Cloudflare download only 7 (full at 25 Mbps) + upload 2 + loaded latency 3 + mobile-friendly transport/port 5 + proven age 4 + trust 2 + not-extremely-slow-to-answer 1. A config that opens under half the real sites is RESTRICTED: it cannot be premium and is kept out of the phone top 20 while real alternatives exist. The runner is not in Pakistan, so site results can differ on Telenor/Ufone and no Pakistan ping is invented; unmeasured scores a low neutral value.

- **sources_fetched:** 4103
- **dropped_non_ws:** 4399551
- **sources_failed:** 357
- **catalog_urls_found:** 3851
- **unique_configs_harvested:** 206115
- **previously_known_configs:** 1230
- **brand_new_configs:** 204885
- **custom_ip_target:** 200
- **custom_ip_working:** 210
- **tcp_servers_unique:** 102466
- **tcp_servers_unprobed:** 0
- **tcp_reachable_configs:** 109359
- **tcp_reachable:** 114466
- **alive_after_3_rounds:** 715
- **dead_endpoints_marked:** 11609
- **spare_time_speed_measured:** 108
- **finalists_still_alive_at_end:** 578
- **elapsed_minutes:** 167.5
- **chosen_duration_minutes:** 180
- **internet_profile:** pakistan-4g-telenor-ufone
- **pakistan_4g_phone_shortlist:** 20
- **site_good:** 515
- **site_weak:** 30
- **site_restricted:** 166
- **site_unmeasured:** 214
- **restricted_kept_out_of_top20:** 0
- **premium_S_or_A:** 474
- **long_lived_30d_alive:** 379
- **custom_ip_premium:** 59
- **custom_ip_target_met:** YES

## Real-site test (v2.4)

711 finalists were asked to open 8 small real pages on different companies/networks (no Google, no Cloudflare): 515 good, 30 weak, 166 RESTRICTED (under half opened -- kept out of premium and the phone top 20 while alternatives exist). GitHub is not in Pakistan and not on Telenor/Ufone, so a site can still behave differently on your SIM; this catches backends that only really reach Google/Cloudflare.

Custom-IP configs are ordered best-browsing first: 85/210 opened the real sites well, median browsing 146 ms from the runner (not Pakistan CDN latency).


## Top 30 (real traffic tested through sing-box)

| # | Tier | Proto | Sites | Browsing | Runner latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |
|---|------|-------|-------|----------|---------|--------|------|--------|------|----|-----|------|-------|
| 1 | S-PREMIUM | ss | 8/8 | 671ms | 646ms | 5ms | 0% | 632 | 31.8 Mbps | 7.1 | 30d | SG AS212238 | 94.1 |
| 2 | S-PREMIUM | ss | 8/8 | 677ms | 640ms | 26ms | 0% | 633 | 29.1 Mbps | 7.0 | 30d | SG AS212238 | 93.0 |
| 3 | S-PREMIUM | ss | 8/8 | 913ms | 1048ms | 8ms | 0% | 1029 | 25.9 Mbps | 6.3 | 45d | SG AS21859 | 93.0 |
| 4 | S-PREMIUM | ss | 8/8 | 651ms | 633ms | 28ms | 0% | 626 | 31.1 Mbps | 6.5 | 30d | SG AS212238 | 92.8 |
| 5 | S-PREMIUM | ss | 8/8 | 429ms | 324ms | 9ms | 0% | 321 | 61.5 Mbps | 15.1 | 45d | NL AS43350 | 90.3 |
| 6 | S-PREMIUM | ss | 8/8 | 382ms | 359ms | 12ms | 0% | 345 | 56.5 Mbps | 11.8 | 45d | NL AS47172 | 90.1 |
| 7 | S-PREMIUM | ss | 8/8 | 866ms | 1042ms | 72ms | 0% | 1037 | 28.9 Mbps | 6.9 | 45d | SG AS14061 | 90.1 |
| 8 | S-PREMIUM | hysteria2 | 8/8 | 232ms | 600ms | 11ms | 0% | 222 | 53.3 Mbps | 17.4 | 45d | NL AS30058 | 89.6 |
| 9 | S-PREMIUM | ss | 8/8 | 836ms | 1039ms | 82ms | 0% | 1041 | 29.1 Mbps | 6.3 | 45d | SG AS14061 | 89.6 |
| 10 | S-PREMIUM | ss | 8/8 | 885ms | 1041ms | 80ms | 0% | 1035 | 29.2 Mbps | 6.9 | 45d | SG AS14061 | 89.6 |
| 11 | S-PREMIUM | ss | 8/8 | 885ms | 1036ms | 85ms | 0% | 1035 | 25.7 Mbps | 6.8 | 45d | SG AS21859 | 89.2 |
| 12 | S-PREMIUM | ss | 8/8 | 842ms | 1035ms | 91ms | 0% | 1039 | 29.0 Mbps | 6.3 | 45d | SG AS14061 | 89.1 |
| 13 | S-PREMIUM | ss | 8/8 | 837ms | 1035ms | 99ms | 0% | 1025 | 28.9 Mbps | 6.9 | 45d | SG AS14061 | 88.9 |
| 14 | S-PREMIUM | ss | 8/8 | 383ms | 355ms | 4ms | 0% | 347 | 54.1 Mbps | 12.9 | 45d | NL AS47172 | 88.5 |
| 15 | S-PREMIUM | hysteria2 | 8/8 | 609ms | 883ms | 15ms | 0% | 607 | 20.7 Mbps | 6.9 | 45d | HK AS152194 | 88.4 |
| 16 | S-PREMIUM | ss | 8/8 | 347ms | 335ms | 8ms | 0% | 338 | 60.7 Mbps | 11.2 | 30d | NL AS393406 | 88.3 |
| 17 | S-PREMIUM | ss | 8/8 | 365ms | 348ms | 9ms | 0% | 328 | 61.9 Mbps | 12.6 | 30d | NL AS393406 | 88.3 |
| 18 | S-PREMIUM | ss | 8/8 | 379ms | 346ms | 8ms | 0% | 353 | 56.3 Mbps | 10.5 | 45d | NL AS47172 | 88.3 |
| 19 | S-PREMIUM | ss | 8/8 | 385ms | 379ms | 9ms | 0% | 357 | 55.2 Mbps | 12.6 | 45d | NL AS47172 | 88.3 |
| 20 | S-PREMIUM | ss | 8/8 | 397ms | 396ms | 10ms | 0% | 363 | 57.0 Mbps | 12.3 | 30d | CH AS63023 | 88.3 |
| 21 | S-PREMIUM | hysteria2 | 8/8 | 224ms | 435ms | 36ms | 0% | 202 | 63.1 Mbps | 17.6 | 45d | NL AS30058 | 88.3 |
| 22 | S-PREMIUM | ss | 8/8 | 358ms | 369ms | 11ms | 0% | 336 | 53.4 Mbps | 12.4 | 45d | NL AS47172 | 88.2 |
| 23 | S-PREMIUM | ss | 8/8 | 369ms | 363ms | 10ms | 0% | 370 | 51.0 Mbps | 12.0 | 45d | NL AS47172 | 88.2 |
| 24 | S-PREMIUM | ss | 8/8 | 368ms | 374ms | 12ms | 0% | 344 | 52.3 Mbps | 12.9 | 45d | NL AS47172 | 88.2 |
| 25 | S-PREMIUM | ss | 8/8 | 372ms | 379ms | 12ms | 0% | 328 | 48.4 Mbps | 12.6 | 45d | NL AS47172 | 88.2 |
| 26 | S-PREMIUM | ss | 8/8 | 383ms | 370ms | 14ms | 0% | 336 | 48.5 Mbps | 8.0 | 45d | NL AS47172 | 88.1 |
| 27 | S-PREMIUM | ss | 8/8 | 378ms | 373ms | 13ms | 0% | 359 | 51.8 Mbps | 12.9 | 45d | NL AS47172 | 88.1 |
| 28 | S-PREMIUM | ss | 8/8 | 369ms | 375ms | 15ms | 0% | 349 | 65.3 Mbps | 13.3 | 30d | FR AS63023 | 88.0 |
| 29 | S-PREMIUM | ss | 8/8 | 376ms | 368ms | 13ms | 0% | 371 | 47.7 Mbps | 11.9 | 30d | FR AS63023 | 88.0 |
| 30 | S-PREMIUM | ss | 8/8 | 386ms | 343ms | 14ms | 0% | 335 | 55.9 Mbps | 12.4 | 45d | NL AS47172 | 88.0 |

'-' means not measured (e.g. upload endpoint refused, or the download finished before a loaded-latency probe could run) — never invented.

## 🇵🇰 The last test can only happen on your phone

Import **`pakistan_4g_top20.txt`** (20 configs, mixed hosts/countries/protocols) -- not the whole harvest. GitHub is not in Pakistan and is not on Telenor or Ufone, so it can prove a server is alive, steady and on a good route from Pakistan, but it cannot measure your SIM's routing, signal or congestion.

1. On **Telenor** data (Wi-Fi off), URL-test the list 2-3 times. Keep the ones that succeed every time, not the one lucky lowest ping.
2. Switch to **Ufone** and do the same. The winner can genuinely be different on each SIM.
3. Use your top 3-5 stable ones. If Hysteria2 is dead or crawling on one SIM but Shadowsocks/WS works, that SIM is shaping UDP -- just use the TCP ones there.
4. Ignore the Runner latency column when comparing countries: a big number for Singapore means far from GitHub, not far from you.


## Custom IP target

**Target: 200 proven-working custom-IP configs. Got: 210 — target met: YES ✅** (59 of them are S-PREMIUM/A premium; the premium subset can be smaller than the target — working-but-slower configs still count toward the target, and the list is never padded with untested or original-address configs.)

| Custom IP | Reachable? | Variants tested | Working | Premium |
|---|---|---|---|---|
| 104.16.252.55 | yes | 33941 | 71 | 20 |
| 162.159.134.86 | yes | 33941 | 68 | 20 |
| 141.193.213.20 | yes | 33941 | 71 | 19 |


## Source yield (fetched → unique → tested → premium)

| Source | Fetched | Extracted | New unique | Tested | Premium |
|--------|---------|-----------|------------|--------|---------|
| https://raw.githubusercontent.com/rzhy1/11/master/sub/sub_merge_base64.txt | 1 | 32800 | 22 | 2809 | 417 |
| https://raw.githubusercontent.com/mheidari98/.proxy/main/all | 1 | 29812 | 767 | 9159 | 388 |
| https://raw.githubusercontent.com/mheidari98/.proxy/refs/heads/main/all | 1 | 29812 | 0 | 9159 | 388 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_16_direct.txt | 1 | 74083 | 2442 | 23070 | 350 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_configs.txt | 1 | 74083 | 0 | 23070 | 350 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all.txt | 1 | 64218 | 1897 | 30309 | 320 |
| https://raw.githubusercontent.com/cfifBOOM/vpn-sub/sub/ru-vpn-full.txt | 1 | 13712 | 1074 | 3138 | 313 |
| https://raw.githubusercontent.com/sakazxc1400-creator/free-vpn-sub/data/output/sub-full.txt | 1 | 3780 | 78 | 686 | 307 |
| https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/podpiska.txt | 1 | 1710 | 60 | 764 | 303 |
| https://raw.githubusercontent.com/rekt0ro/ProxyRift/main/subscriptions/all-base64.txt | 2 | 5652 | 91 | 771 | 275 |
| https://raw.githubusercontent.com/rekt0ro/ProxyRift/main/subscriptions/all.txt | 2 | 2826 | 3 | 771 | 275 |
| https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/nodev2ray.txt | 1 | 2489 | 0 | 1045 | 273 |
| https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt | 2 | 133088 | 0 | 27228 | 271 |
| https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt | 1 | 5079 | 598 | 1550 | 264 |
| https://raw.githubusercontent.com/nikita29a/FreeProxyList/refs/heads/main/mirror/1.txt | 1 | 5079 | 0 | 1550 | 264 |
| https://github.com/nikita29a/FreeProxyList/raw/refs/heads/main/mirror/1.txt | 1 | 5079 | 0 | 1550 | 264 |
| https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/data/output/all.txt | 1 | 55968 | 1960 | 14037 | 261 |
| https://raw.githubusercontent.com/farshid78/Free-v2ray-Configs/main/all/configs.txt | 1 | 10497 | 0 | 5810 | 256 |
| https://raw.githubusercontent.com/farshid78/Free-v2ray-Configs/main/all/configs_base64.txt | 1 | 20994 | 0 | 5810 | 256 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/mix.txt | 1 | 70425 | 263 | 8882 | 255 |

**628 source(s) produced 0 premium configs from 20+ tested this run.** They are automatically moved to the back of the queue next run (deprioritised, not deleted). If a source you added yourself stays at zero for several runs, you can delete its line from hunter/sources.txt:
- https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt
- https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/splitted/trojan.txt
- https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt
- https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/trojan.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt
- https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/trojan.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/10ium-telegram-configs-collector-mixed
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/10ium-telegram-configs-collector-mixed
- https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-20.txt
- https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/main/configs/29.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-35.txt
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/10ium-telegram-configs-collector-tls
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/10ium-telegram-configs-collector-tls

> Latency/speed were measured from the GitHub runner (usually US/EU), so your latency from home will differ — use the ranking, then re-test the top few in your own client. Free public configs can see your traffic metadata: never use them for banking or logins you care about.