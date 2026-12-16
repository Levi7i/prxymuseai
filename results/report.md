# 🏆 Premium Config Hunter v2.6 — report

**Internet profile: pakistan-4g-telenor-ufone**

Run finished 2026-12-16 03:34 UTC in 54.4 minutes (you chose 60 minutes; testing stops early enough to always leave time to write these files).

> **Minutes budget (private repo, GitHub Free):** both of your workflows share ONE pool of 2,000 free minutes/month. A weekly 180-minute hunt uses ~720/month; 60 minutes every 2 days uses ~900/month. Do NOT run 180 minutes daily on a private repo (~5,400/month).

## How the score works

Score /100 = measured backend quality first: real sites opened 18 (8 small pages, no Google/Cloudflare, failures squared) + repeated real delay 27 (6 fresh requests THROUGH the proxy: success rate, median and p95 -- the sing-box urltest / xray-knife way, never TCP ping) + browsing feel 10 + 2 MB carry download 13 (Hetzner speed file through the backend, not Cloudflare talking to itself) + reliability 10 + jitter 3 + loaded latency 4 + transport 4 + age 4 + trust 2, and only then route-from-Pakistan 5 for general configs. Custom-IP configs get NO route points and no floor: they are ranked by measured quality alone, and the main custom list is hard-gated (real sites good, 5/6 real requests, sane median/p95, parallel connections, 1.5MB+ carried at 2 Mbps+) -- except CloudFront custom configs, where the tests only rank and label good/ok/weak/unmeasured so a proven-working one is never gated into an empty file. TCP connect is only a dead-endpoint prefilter and is not in the score. The runner is not in Pakistan or on Telenor/Ufone, so no SIM ping is invented; unmeasured scores low.

- **sources_fetched:** 4393
- **dropped_non_ws:** 4739193
- **sources_failed:** 326
- **catalog_urls_found:** 4082
- **unique_configs_harvested:** 229051
- **previously_known_configs:** 1275
- **brand_new_configs:** 227776
- **custom_ip_target:** 20
- **custom_ip_working:** 0
- **tcp_servers_unique:** 110950
- **tcp_servers_unprobed:** 9233
- **tcp_reachable_configs:** 101971
- **tcp_reachable:** 130545
- **spare_time_candidates_probed:** 3185
- **alive_after_3_rounds:** 803
- **dead_endpoints_marked:** 8570
- **finalists_still_alive_at_end:** 348
- **elapsed_minutes:** 54.4
- **chosen_duration_minutes:** 60
- **internet_profile:** pakistan-4g-telenor-ufone
- **pakistan_4g_phone_shortlist:** 20
- **site_good:** 316
- **site_weak:** 18
- **site_restricted:** 21
- **site_unmeasured:** 448
- **restricted_kept_out_of_top20:** 0
- **premium_S_or_A:** 308
- **long_lived_30d_alive:** 383
- **custom_ip_premium:** 0
- **custom_ip_quality_gated:** 0
- **custom_cdn:** cloudfront
- **cloudfront_found:** 339
- **cloudfront_working:** 0
- **cloudfront_good:** 0
- **cloudfront_ok:** 0
- **cloudfront_weak:** 0
- **cloudfront_unmeasured:** 0
- **custom_ip_in_main_list:** 0
- **custom_ip_target_met:** NO

## Real-site + quality test (v2.6)

355 finalists were asked to open 8 small real pages on different companies/networks (no Google, no Cloudflare): 316 good, 18 weak, 21 RESTRICTED (under half opened -- kept out of premium and the phone top 20 while alternatives exist). GitHub is not in Pakistan and not on Telenor/Ufone, so a site can still behave differently on your SIM; this catches backends that only really reach Google/Cloudflare.


## Top 30 (real traffic tested through sing-box)

| # | Tier | Proto | Sites | Browsing | Runner latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |
|---|------|-------|-------|----------|---------|--------|------|--------|------|----|-----|------|-------|
| 1 | S-PREMIUM | vless | 8/8 | 129ms | 164ms | 460ms | 0% | 150 | 10.25 Mbps | - | 30d | SG AS13335 | 94.8 |
| 2 | S-PREMIUM | ss | 8/8 | 407ms | 381ms | 6ms | 0% | 365 | 12.77 Mbps | - | 45d | NL AS47172 | 94.5 |
| 3 | S-PREMIUM | ss | 8/8 | 388ms | 376ms | 12ms | 0% | 392 | 12.79 Mbps | - | 45d | NL AS47172 | 94.4 |
| 4 | S-PREMIUM | ss | 8/8 | 404ms | 383ms | 6ms | 0% | 374 | 12.49 Mbps | - | 45d | NL AS47172 | 94.4 |
| 5 | S-PREMIUM | ss | 8/8 | 419ms | 370ms | 30ms | 0% | 417 | 14.87 Mbps | - | 30d | FR AS63023 | 93.7 |
| 6 | S-PREMIUM | ss | 8/8 | 381ms | 339ms | 8ms | 0% | 344 | 14.33 Mbps | - | 30d | NL AS393406 | 93.5 |
| 7 | S-PREMIUM | vless | 8/8 | 161ms | 180ms | 227ms | 0% | 128 | 8.92 Mbps | - | 45d | DE AS213887 | 93.4 |
| 8 | S-PREMIUM | ss | 8/8 | 411ms | 396ms | 19ms | 0% | 391 | 13.91 Mbps | - | 30d | FR AS63023 | 93.3 |
| 9 | S-PREMIUM | ss | 8/8 | 415ms | 372ms | 10ms | 0% | 356 | 13.34 Mbps | - | 45d | NL AS47172 | 93.2 |
| 10 | S-PREMIUM | vless | 8/8 | 114ms | 160ms | 248ms | 0% | 187 | 10.61 Mbps | - | 45d | DE AS215730 | 93.1 |
| 11 | S-PREMIUM | ss | 8/8 | 409ms | 378ms | 134ms | 0% | 366 | 13.31 Mbps | - | 45d | NL AS47172 | 93.1 |
| 12 | S-PREMIUM | ss | 8/8 | 374ms | 370ms | 10ms | 0% | 371 | 13.29 Mbps | - | 45d | NL AS47172 | 93.1 |
| 13 | S-PREMIUM | ss | 8/8 | 344ms | 338ms | 13ms | 0% | 329 | 14.29 Mbps | - | 45d | ES AS56630 | 93.0 |
| 14 | S-PREMIUM | ss | 8/8 | 417ms | 382ms | 22ms | 0% | 381 | 13.19 Mbps | - | 30d | FR AS63023 | 93.0 |
| 15 | S-PREMIUM | ss | 8/8 | 414ms | 370ms | 128ms | 0% | 361 | 13.01 Mbps | - | 45d | NL AS47172 | 93.0 |
| 16 | S-PREMIUM | ss | 8/8 | 391ms | 348ms | 13ms | 0% | 363 | 13.71 Mbps | - | 30d | NL AS393406 | 93.0 |
| 17 | S-PREMIUM | ss | 8/8 | 433ms | 372ms | 6ms | 0% | 379 | 13.24 Mbps | - | 45d | NL AS47172 | 93.0 |
| 18 | S-PREMIUM | ss | 8/8 | 405ms | 372ms | 11ms | 0% | 369 | 13.03 Mbps | - | 45d | DE AS63023 | 93.0 |
| 19 | S-PREMIUM | ss | 8/8 | 401ms | 376ms | 10ms | 0% | 364 | 12.9 Mbps | - | 45d | NL AS47172 | 93.0 |
| 20 | S-PREMIUM | ss | 8/8 | 389ms | 383ms | 14ms | 0% | 348 | 13.0 Mbps | - | 45d | NL AS47172 | 93.0 |
| 21 | S-PREMIUM | vless | 8/8 | 93ms | 149ms | 369ms | 0% | 105 | 11.2 Mbps | - | 45d | SG AS13335 | 92.9 |
| 22 | S-PREMIUM | ss | 8/8 | 401ms | 379ms | 15ms | 0% | 412 | 13.07 Mbps | - | 45d | NL AS47172 | 92.9 |
| 23 | S-PREMIUM | ss | 8/8 | 397ms | 384ms | 7ms | 0% | 356 | 12.97 Mbps | - | 45d | NL AS47172 | 92.9 |
| 24 | S-PREMIUM | ss | 8/8 | 404ms | 366ms | 10ms | 0% | 391 | 12.68 Mbps | - | 45d | NL AS47172 | 92.8 |
| 25 | S-PREMIUM | ss | 8/8 | 406ms | 370ms | 11ms | 0% | 362 | 12.52 Mbps | - | 45d | NL AS47172 | 92.8 |
| 26 | S-PREMIUM | ss | 8/8 | 421ms | 385ms | 4ms | 0% | 388 | 12.66 Mbps | - | 45d | NL AS47172 | 92.8 |
| 27 | S-PREMIUM | ss | 8/8 | 393ms | 381ms | 8ms | 0% | 356 | 12.54 Mbps | - | 45d | NL AS47172 | 92.8 |
| 28 | S-PREMIUM | ss | 8/8 | 411ms | 375ms | 12ms | 0% | 377 | 12.47 Mbps | - | 45d | NL AS47172 | 92.7 |
| 29 | S-PREMIUM | ss | 8/8 | 400ms | 375ms | 12ms | 0% | 377 | 12.42 Mbps | - | 45d | NL AS47172 | 92.7 |
| 30 | S-PREMIUM | ss | 8/8 | 403ms | 386ms | 14ms | 0% | 372 | 12.48 Mbps | - | 45d | NL AS47172 | 92.7 |

'-' means not measured (e.g. upload endpoint refused, or the download finished before a loaded-latency probe could run) — never invented.

## 🇵🇰 The last test can only happen on your phone

Import **`pakistan_4g_top20.txt`** (20 configs, mixed hosts/countries/protocols) -- not the whole harvest. GitHub is not in Pakistan and is not on Telenor or Ufone, so it can prove a server is alive, steady and on a good route from Pakistan, but it cannot measure your SIM's routing, signal or congestion.

1. On **Telenor** data (Wi-Fi off), URL-test the list 2-3 times. Keep the ones that succeed every time, not the one lucky lowest ping.
2. Switch to **Ufone** and do the same. The winner can genuinely be different on each SIM.
3. Use your top 3-5 stable ones. If Hysteria2 is dead or crawling on one SIM but Shadowsocks/WS works, that SIM is shaping UDP -- just use the TCP ones there.
4. Ignore the Runner latency column when comparing countries: a big number for Singapore means far from GitHub, not far from you.


## Custom IP target

**Target: 20 custom-IP configs. Got: 0 in the main list (0 passed the strict quality gate; 0 proven working in total, in custom_ip_all_working.txt) — target met: NO ❌** (0 of them are S-PREMIUM/A premium. Non-CloudFront is never padded past the strict gate; CloudFront tiers below fill in order, labelled, and nothing untested or original-address is ever used.)

**CloudFront: 339 origins found, 0 proven working, so `cloudfront_configs.txt` is honestly empty.** No untested, original-address or non-CloudFront config was put in to fake it. Public CloudFront WebSocket origins are rare, and none that were found worked through the custom address this run.

CDN option: **cloudfront**. Origins by evidence: {'cloudflare': 38200, 'unknown': 161869, 'cloudfront': 339} ({'cloudflare:headers': 53, 'cloudflare:suffix': 38145, 'cloudfront:suffix': 336, 'cloudfront:headers': 3, 'cloudflare:dns': 2}). CloudFront mode tries only evidence-backed CloudFront origins on ports 80/443.

| Custom IP | Reachable? | Variants tested | Working | Premium |
|---|---|---|---|---|
| 104.16.252.55 | yes | 218 | 0 | 0 |

**Why short:** the whole harvested WS pool (including SNI/Host fallbacks) was tested and ran out.

**Exact next settings to try:** mode `custom-ip-focus`, duration `180` (or `300` if your minutes allow), custom-IP target as-is, and add a second known-good CDN IP in the same box (comma-separated) — or lower the target to `20` for a quick win. Type just the IP, e.g. `104.16.1.1` — no `https://`, no port, no path.


## Source yield (fetched → unique → tested → premium)

| Source | Fetched | Extracted | New unique | Tested | Premium |
|--------|---------|-----------|------------|--------|---------|
| https://raw.githubusercontent.com/rzhy1/11/master/sub/sub_merge_base64.txt | 1 | 33612 | 137 | 1065 | 281 |
| https://raw.githubusercontent.com/mheidari98/.proxy/main/all | 1 | 30616 | 116 | 3014 | 262 |
| https://raw.githubusercontent.com/mheidari98/.proxy/refs/heads/main/all | 1 | 30616 | 0 | 3014 | 262 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_16_direct.txt | 1 | 74104 | 3047 | 3250 | 257 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_configs.txt | 1 | 74104 | 0 | 3250 | 257 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all.txt | 1 | 65083 | 101 | 3810 | 244 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all_base64.txt | 1 | 100084 | 1227 | 3239 | 236 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/mix.txt | 1 | 73349 | 261 | 1942 | 235 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/mix.txt | 1 | 120120 | 0 | 1446 | 235 |
| https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt | 2 | 136486 | 0 | 3712 | 229 |
| https://raw.githubusercontent.com/cfifBOOM/vpn-sub/sub/ru-vpn-full.txt | 1 | 14538 | 1409 | 676 | 225 |
| https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/data/output/all.txt | 1 | 56152 | 3224 | 2802 | 224 |
| https://raw.githubusercontent.com/sakazxc1400-creator/free-vpn-sub/data/output/sub-full.txt | 1 | 4812 | 44 | 536 | 213 |
| https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/refs/heads/main/all_extracted_configs.txt | 1 | 31182 | 0 | 2900 | 208 |
| https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha-All-Type.txt | 1 | 30912 | 78 | 2893 | 207 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/iran-optimized_base64.txt | 1 | 38778 | 4504 | 2169 | 203 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/iran-optimized.txt | 1 | 19389 | 0 | 2169 | 203 |
| https://raw.githubusercontent.com/farshid78/Free-v2ray-Configs/main/all/configs.txt | 1 | 10446 | 0 | 1676 | 201 |
| https://raw.githubusercontent.com/farshid78/Free-v2ray-Configs/main/all/configs_base64.txt | 1 | 20892 | 0 | 1676 | 201 |
| https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs.txt | 1 | 10443 | 24 | 1675 | 200 |

**229 source(s) produced 0 premium configs from 20+ tested this run.** They are automatically moved to the back of the queue next run (deprioritised, not deleted). If a source you added yourself stays at zero for several runs, you can delete its line from hunter/sources.txt:
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-35.txt
- https://raw.githubusercontent.com/nikita29a/FreeProxyList/refs/heads/main/mirror/2.txt
- https://raw.githubusercontent.com/arg9244/V2R-Subs/HEAD/subs/1000/020.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-8.txt
- https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-27.txt
- https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-28.txt
- https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-32.txt
- https://raw.githubusercontent.com/arg9244/V2R-Subs/HEAD/subs/1000/030.txt
- https://raw.githubusercontent.com/myominn062-svg/mk-studio-vpn-service/main/countries/HK.sub.txt
- https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-35.txt
- https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ir/light.txt

> Latency/speed were measured from the GitHub runner (usually US/EU), so your latency from home will differ — use the ranking, then re-test the top few in your own client. Free public configs can see your traffic metadata: never use them for banking or logins you care about.