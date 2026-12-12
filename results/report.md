# 🏆 Premium Config Hunter v2.1 — report

Run finished 2026-12-12 20:26 UTC in 29.3 minutes (you chose 180 minutes; testing stops early enough to always leave time to write these files).

> **Minutes budget (private repo, GitHub Free):** both of your workflows share ONE pool of 2,000 free minutes/month. A weekly 180-minute hunt uses ~720/month; 60 minutes every 2 days uses ~900/month. Do NOT run 180 minutes daily on a private repo (~5,400/month).

## How the score works

Score /100 = latency 30 + download speed 25 + upload 5 + jitter 8 + reliability (successful probes / all probes, halved if the stability re-test failed) 12 + loaded-latency ratio 5 + proven age 10 + seen-in-many-sources trust 5. Upload and loaded latency score a neutral half when they could not be measured (marked '-' in the report) -- unmeasured is never faked as fast or slow.

- **sources_fetched:** 2984
- **dropped_non_ws:** 3666155
- **sources_failed:** 35
- **unique_configs_harvested:** 17591
- **previously_known_configs:** 848
- **brand_new_configs:** 16743
- **tcp_reachable:** 4779
- **alive_after_3_rounds:** 683
- **finalists_still_alive_at_end:** 140
- **elapsed_minutes:** 29.3
- **chosen_duration_minutes:** 180
- **premium_S_or_A:** 49
- **long_lived_30d_alive:** 291

## Top 30 (real traffic tested through sing-box)

| # | Tier | Proto | Latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |
|---|------|-------|---------|--------|------|--------|------|----|-----|------|-------|
| 1 | S-PREMIUM | ss | 45ms | 11ms | 0% | - | 587.4 Mbps | 119.8 | 21d | US AS16276 | 90.2 |
| 2 | S-PREMIUM | ss | 105ms | 42ms | 0% | - | 857.8 Mbps | 434.7 | 45d | US AS63023 | 86.3 |
| 3 | S-PREMIUM | ss | 127ms | 26ms | 0% | - | 954.0 Mbps | 389.5 | 45d | US AS63023 | 85.9 |
| 4 | S-PREMIUM | ss | 65ms | 14ms | 0% | - | 552.1 Mbps | 81.5 | 14d | US AS40676 | 85.2 |
| 5 | S-PREMIUM | ss | 60ms | 14ms | 0% | - | 243.2 Mbps | 157.0 | 21d | US AS16276 | 84.1 |
| 6 | S-PREMIUM | ss | 150ms | 42ms | 0% | - | 387.5 Mbps | 82.7 | 45d | US AS63023 | 82.1 |
| 7 | S-PREMIUM | ss | 61ms | 23ms | 0% | - | 194.1 Mbps | 69.1 | 30d | US AS63023 | 80.7 |
| 8 | S-PREMIUM | ss | 97ms | 10ms | 0% | - | 227.7 Mbps | 41.7 | 30d | US AS212238 | 80.5 |
| 9 | S-PREMIUM | ss | 155ms | 24ms | 0% | - | 239.0 Mbps | 46.3 | 30d | US AS63023 | 76.2 |
| 10 | S-PREMIUM | ss | 92ms | 11ms | 0% | - | 196.0 Mbps | 1.8 | 30d | US AS212238 | 76.1 |
| 11 | S-PREMIUM | ss | 133ms | 24ms | 0% | - | 206.9 Mbps | 62.5 | 30d | US AS63023 | 75.9 |
| 12 | B | ss | 64ms | 13ms | 0% | 52 | 58.3 Mbps | 109.2 | 45d | US AS21859 | 74.2 |
| 13 | S-PREMIUM | ss | 165ms | 28ms | 0% | - | 216.5 Mbps | 45.0 | 45d | US AS63023 | 73.2 |
| 14 | A | ss | 98ms | 30ms | 0% | - | 115.9 Mbps | 118.9 | 30d | US AS14061 | 72.4 |
| 15 | S-PREMIUM | ss | 142ms | 44ms | 0% | - | 228.1 Mbps | 61.3 | 21d | CA AS16276 | 72.4 |
| 16 | A | ss | 193ms | 8ms | 0% | - | 175.2 Mbps | 38.6 | 45d | CA AS14061 | 68.9 |
| 17 | A | ss | 190ms | 5ms | 0% | - | 156.5 Mbps | 52.0 | 45d | US AS212238 | 68.5 |
| 18 | A | ss | 195ms | 9ms | 0% | - | 169.9 Mbps | 40.0 | 30d | US AS63023 | 68.3 |
| 19 | A | ss | 171ms | 32ms | 0% | - | 157.2 Mbps | 34.7 | 30d | US AS63023 | 66.9 |
| 20 | S-PREMIUM | ss | 157ms | 47ms | 0% | - | 156.7 Mbps | 25.7 | 30d | US AS63023 | 66.4 |
| 21 | S-PREMIUM | ss | 160ms | 49ms | 0% | - | 156.4 Mbps | 34.7 | 45d | US AS63023 | 66.4 |
| 22 | A | ss | 121ms | 12ms | 0% | - | - Mbps | - | 30d | US AS63023 | 65.9 |
| 23 | A | ss | 121ms | 16ms | 0% | - | - Mbps | - | 45d | US AS16276 | 65.7 |
| 24 | S-PREMIUM | ss | 165ms | 48ms | 0% | - | 154.2 Mbps | 32.2 | 30d | US AS63023 | 65.7 |
| 25 | S-PREMIUM | hysteria2 | 103ms | 23ms | 0% | - | 156.2 Mbps | 90.4 | 0d | CA AS16276 | 65.4 |
| 26 | A | ss | 121ms | 19ms | 0% | - | - Mbps | - | 45d | US AS16276 | 65.4 |
| 27 | A | ss | 188ms | 24ms | 0% | - | 158.1 Mbps | 15.1 | 30d | US AS63023 | 65.4 |
| 28 | A | hysteria2 | 173ms | 7ms | 0% | - | 176.3 Mbps | 39.6 | 14d | US AS16509 | 65.3 |
| 29 | S-PREMIUM | ss | 165ms | 55ms | 0% | - | 153.0 Mbps | 33.6 | 30d | US AS63023 | 65.2 |
| 30 | A | ss | 171ms | 59ms | 0% | - | 161.5 Mbps | 32.1 | 30d | US AS63023 | 65.0 |

'-' means not measured (e.g. upload endpoint refused, or the download finished before a loaded-latency probe could run) — never invented.

## Source yield (fetched → unique → tested → premium)

| Source | Fetched | Extracted | New unique | Tested | Premium |
|--------|---------|-----------|------------|--------|---------|
| https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt | 2 | 133666 | 0 | 2883 | 47 |
| https://raw.githubusercontent.com/mheidari98/.proxy/main/all | 1 | 30058 | 45 | 1236 | 46 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/mix.txt | 1 | 71487 | 0 | 920 | 46 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/mix.txt | 1 | 116824 | 0 | 919 | 46 |
| https://raw.githubusercontent.com/rekt0ro/ProxyRift/main/subscriptions/all-base64.txt | 2 | 4806 | 5 | 521 | 46 |
| https://raw.githubusercontent.com/rekt0ro/ProxyRift/main/subscriptions/all.txt | 2 | 2403 | 0 | 521 | 46 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_configs.txt | 1 | 73529 | 2182 | 1833 | 45 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_16_direct.txt | 1 | 73529 | 0 | 1833 | 45 |
| https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/data/output/all.txt | 1 | 55604 | 648 | 1313 | 45 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all.txt | 1 | 64317 | 376 | 1202 | 45 |
| https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/refs/heads/main/all_extracted_configs.txt | 1 | 31581 | 0 | 889 | 45 |
| https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha-All-Type.txt | 1 | 31082 | 0 | 877 | 45 |
| https://raw.githubusercontent.com/cfifBOOM/vpn-sub/sub/ru-vpn-full.txt | 1 | 13144 | 484 | 758 | 45 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/split/tcp.txt | 1 | 5046 | 0 | 721 | 45 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/split/tcp.txt | 1 | 2523 | 0 | 721 | 45 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/split/ipv4.txt | 1 | 5985 | 1 | 720 | 45 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/split/ipv4.txt | 1 | 11970 | 0 | 720 | 45 |
| https://raw.githubusercontent.com/rekt0ro/ProxyRift/main/subscriptions/all-clash.yaml | 1 | 1208 | 26 | 471 | 45 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all_base64.txt | 1 | 104726 | 2000 | 1132 | 44 |
| https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs_base64.txt | 1 | 20318 | 0 | 626 | 44 |

**153 source(s) produced 0 premium configs from 20+ tested this run.** They are automatically moved to the back of the queue next run (deprioritised, not deleted). If a source you added yourself stays at zero for several runs, you can delete its line from hunter/sources.txt:
- https://raw.githubusercontent.com/free18/v2ray/main/v.txt
- https://raw.githubusercontent.com/Arshiacomplus/v2rayExtractor/main/mix/sub.html
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt
- https://raw.githubusercontent.com/thealiiakbarii-ai/VCC/main/configs/lite.txt
- https://raw.githubusercontent.com/mani-moh/pattn/master/subs/countries/cd_base64.txt
- https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/ss.txt
- https://raw.githubusercontent.com/itsyebekhe/PSG/main/config.txt
- https://raw.githubusercontent.com/mani-moh/pattn/master/subs/countries/cd.txt
- https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/tls.txt
- https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/v2ray-base64-JP.txt
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/split/countries/NL.txt
- https://raw.githubusercontent.com/itsyebekhe/PSG/refs/heads/main/subscriptions/xray/mix
- https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/mix
- https://raw.githubusercontent.com/EEvanescence/4Diana/refs/heads/main/By-country/JP.txt
- https://raw.githubusercontent.com/arg9244/V2R-Subs/HEAD/subs/1000/000.txt

> Latency/speed were measured from the GitHub runner (usually US/EU), so your latency from home will differ — use the ranking, then re-test the top few in your own client. Free public configs can see your traffic metadata: never use them for banking or logins you care about.