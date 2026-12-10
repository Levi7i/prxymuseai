# 🏆 Premium Config Hunter v2.1 — report

Run finished 2026-12-10 04:22 UTC in 67.8 minutes (you chose 180 minutes; testing stops early enough to always leave time to write these files).

> **Minutes budget (private repo, GitHub Free):** both of your workflows share ONE pool of 2,000 free minutes/month. A weekly 180-minute hunt uses ~720/month; 60 minutes every 2 days uses ~900/month. Do NOT run 180 minutes daily on a private repo (~5,400/month).

## How the score works

Score /100 = latency 30 + download speed 25 + upload 5 + jitter 8 + reliability (successful probes / all probes, halved if the stability re-test failed) 12 + loaded-latency ratio 5 + proven age 10 + seen-in-many-sources trust 5. Upload and loaded latency score a neutral half when they could not be measured (marked '-' in the report) -- unmeasured is never faked as fast or slow.

- **sources_fetched:** 2970
- **dropped_non_ws:** 3625212
- **sources_failed:** 27
- **unique_configs_harvested:** 187955
- **previously_known_configs:** 512
- **brand_new_configs:** 187443
- **custom_ip_target:** 100
- **custom_ip_working:** 123
- **tcp_reachable:** 115637
- **alive_after_3_rounds:** 792
- **finalists_still_alive_at_end:** 342
- **elapsed_minutes:** 67.8
- **chosen_duration_minutes:** 180
- **premium_S_or_A:** 400
- **long_lived_30d_alive:** 494
- **custom_ip_premium:** 21
- **custom_ip_target_met:** YES

## Top 30 (real traffic tested through sing-box)

| # | Tier | Proto | Latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |
|---|------|-------|---------|--------|------|--------|------|----|-----|------|-------|
| 1 | S-PREMIUM | ss | 57ms | 16ms | 0% | - | 170.3 Mbps | 86.4 | 30d | US AS63023 | 94.1 |
| 2 | S-PREMIUM | ss | 54ms | 24ms | 0% | - | 801.7 Mbps | 192.9 | 45d | US AS63023 | 93.6 |
| 3 | S-PREMIUM | ss | 71ms | 19ms | 0% | - | 467.9 Mbps | 140.7 | 30d | US AS14061 | 93.3 |
| 4 | S-PREMIUM | ss | 66ms | 23ms | 0% | - | 465.9 Mbps | 229.7 | 45d | US AS63023 | 93.2 |
| 5 | S-PREMIUM | ss | 166ms | 26ms | 0% | 45 | 67.7 Mbps | 53.9 | 45d | US AS16276 | 92.6 |
| 6 | S-PREMIUM | ss | 96ms | 25ms | 0% | - | 388.2 Mbps | 78.2 | 45d | US AS63023 | 91.9 |
| 7 | S-PREMIUM | ss | 107ms | 42ms | 0% | 90 | 57.0 Mbps | 57.5 | 45d | US AS16276 | 91.6 |
| 8 | S-PREMIUM | ss | 122ms | 17ms | 0% | - | 199.9 Mbps | 36.7 | 45d | US AS63023 | 91.6 |
| 9 | S-PREMIUM | ss | 89ms | 30ms | 0% | 138 | 54.3 Mbps | 51.5 | 45d | US AS16276 | 91.2 |
| 10 | S-PREMIUM | ss | 139ms | 13ms | 0% | - | 183.1 Mbps | 44.7 | 30d | US AS63023 | 91.2 |
| 11 | S-PREMIUM | ss | 95ms | 37ms | 0% | - | 328.5 Mbps | 106.3 | 45d | US AS21859 | 91.0 |
| 12 | S-PREMIUM | ss | 115ms | 27ms | 0% | - | 155.7 Mbps | 73.9 | 30d | US AS212238 | 91.0 |
| 13 | S-PREMIUM | ss | 146ms | 15ms | 0% | - | 180.4 Mbps | 40.0 | 30d | US AS63023 | 90.8 |
| 14 | S-PREMIUM | ss | 109ms | 35ms | 0% | - | 120.1 Mbps | 130.1 | 45d | US AS53667 | 90.7 |
| 15 | S-PREMIUM | ss | 129ms | 25ms | 0% | - | 216.1 Mbps | 50.8 | 45d | US AS63023 | 90.7 |
| 16 | S-PREMIUM | ss | 127ms | 27ms | 0% | - | 186.0 Mbps | 45.2 | 30d | US AS63023 | 90.6 |
| 17 | S-PREMIUM | ss | 155ms | 14ms | 0% | - | 196.6 Mbps | 47.1 | 30d | US AS63023 | 90.5 |
| 18 | S-PREMIUM | ss | 129ms | 28ms | 0% | - | 219.9 Mbps | 28.3 | 30d | US AS63023 | 90.4 |
| 19 | S-PREMIUM | ss | 189ms | 38ms | 0% | 104 | 84.3 Mbps | 55.1 | 45d | US AS212238 | 90.4 |
| 20 | S-PREMIUM | ss | 138ms | 25ms | 0% | - | 174.6 Mbps | 25.6 | 30d | US AS63023 | 90.3 |
| 21 | S-PREMIUM | ss | 150ms | 22ms | 0% | - | 161.8 Mbps | 33.7 | 30d | US AS63023 | 90.1 |
| 22 | S-PREMIUM | ss | 151ms | 23ms | 0% | - | 160.2 Mbps | 34.4 | 30d | US AS63023 | 90.0 |
| 23 | S-PREMIUM | ss | 83ms | 26ms | 0% | - | 246.6 Mbps | - | 30d | US AS63023 | 89.8 |
| 24 | S-PREMIUM | ss | 105ms | 21ms | 0% | - | 232.4 Mbps | 10.8 | 30d | US AS63023 | 89.6 |
| 25 | S-PREMIUM | ss | 142ms | 32ms | 0% | - | 226.7 Mbps | 41.0 | 30d | US AS212238 | 89.6 |
| 26 | S-PREMIUM | ss | 184ms | 13ms | 0% | - | 158.7 Mbps | 23.3 | 30d | US AS63023 | 89.6 |
| 27 | S-PREMIUM | ss | 64ms | 33ms | 0% | - | 415.4 Mbps | 104.1 | 21d | US AS210699 | 89.5 |
| 28 | S-PREMIUM | ss | 126ms | 40ms | 0% | - | 163.5 Mbps | 19.7 | 45d | US AS63023 | 89.5 |
| 29 | S-PREMIUM | ss | 143ms | 33ms | 0% | - | 196.3 Mbps | 76.9 | 30d | US AS212238 | 89.5 |
| 30 | S-PREMIUM | ss | 142ms | 34ms | 0% | - | 186.1 Mbps | 43.1 | 30d | US AS212238 | 89.5 |

'-' means not measured (e.g. upload endpoint refused, or the download finished before a loaded-latency probe could run) — never invented.

## Custom IP target

**Target: 100 proven-working custom-IP configs. Got: 123 — target met: YES ✅** (21 of them are S-PREMIUM/A premium; the premium subset can be smaller than the target — working-but-slower configs still count toward the target, and the list is never padded with untested or original-address configs.)

| Custom IP | Reachable? | Variants tested | Working | Premium |
|---|---|---|---|---|
| 104.16.252.55 | yes | 5637 | 123 | 21 |


## Source yield (fetched → unique → tested → premium)

| Source | Fetched | Extracted | New unique | Tested | Premium |
|--------|---------|-----------|------------|--------|---------|
| https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt | 2 | 133134 | 0 | 10886 | 336 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all.txt | 1 | 62424 | 1142 | 8661 | 325 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all_base64.txt | 1 | 106956 | 0 | 7609 | 311 |
| https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/data/output/all.txt | 1 | 55804 | 857 | 5342 | 307 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/mix.txt | 1 | 74822 | 0 | 4045 | 305 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/mix.txt | 1 | 122110 | 125 | 2935 | 304 |
| https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/protocols/ss.txt | 1 | 59046 | 424 | 1188 | 300 |
| https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha-All-Type.txt | 1 | 31829 | 0 | 5862 | 299 |
| https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-14.txt | 1 | 9923 | 395 | 2156 | 297 |
| https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-10.txt | 1 | 9918 | 44 | 1637 | 297 |
| https://raw.githubusercontent.com/thealiiakbarii-ai/VCC/main/configs/all.txt | 1 | 17160 | 1446 | 5306 | 294 |
| https://raw.githubusercontent.com/MaxFreudDrethe/VCC/main/configs/all.txt | 1 | 17160 | 0 | 5306 | 294 |
| https://raw.githubusercontent.com/arg9244/V2R-Subs/HEAD/subs/mix.txt | 1 | 42917 | 39 | 5920 | 287 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/main/output/configs.txt | 1 | 27960 | 0 | 3941 | 282 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/HEAD/output/configs.txt | 1 | 27960 | 0 | 3941 | 282 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/main/output/configs_base64.txt | 1 | 55920 | 0 | 3941 | 282 |
| https://raw.githubusercontent.com/3000S-HTTP/sNSub/HEAD/output/configs_base64.txt | 1 | 55920 | 0 | 3941 | 282 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/split/ipv4.txt | 1 | 12128 | 0 | 1862 | 276 |
| https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/split/ipv4.txt | 1 | 6064 | 0 | 1862 | 276 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/iran-optimized_base64.txt | 1 | 37954 | 0 | 3200 | 275 |

**459 source(s) produced 0 premium configs from 20+ tested this run.** They are automatically moved to the back of the queue next run (deprioritised, not deleted). If a source you added yourself stays at zero for several runs, you can delete its line from hunter/sources.txt:
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt
- https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vmess.txt
- https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/splitted/vmess.txt
- https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/trojan.txt
- https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/vmess.txt
- https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt
- https://raw.githubusercontent.com/arg9244/V2R-Subs/HEAD/subs/1000/009.txt
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/10ium-telegram-configs-collector-trojan
- https://raw.githubusercontent.com/coldwater-10/V2ray-Config/main/Splitted-By-Protocol/trojan.txt
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/10ium-telegram-configs-collector-trojan
- https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/detailed/trojan/443.txt
- https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/split/protocols/trojan.txt

> Latency/speed were measured from the GitHub runner (usually US/EU), so your latency from home will differ — use the ranking, then re-test the top few in your own client. Free public configs can see your traffic metadata: never use them for banking or logins you care about.