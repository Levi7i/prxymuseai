# 🏆 Premium Config Hunter v2.1 — report

Run finished 2026-12-12 11:12 UTC in 80.9 minutes (you chose 180 minutes; testing stops early enough to always leave time to write these files).

> **Minutes budget (private repo, GitHub Free):** both of your workflows share ONE pool of 2,000 free minutes/month. A weekly 180-minute hunt uses ~720/month; 60 minutes every 2 days uses ~900/month. Do NOT run 180 minutes daily on a private repo (~5,400/month).

## How the score works

Score /100 = latency 30 + download speed 25 + upload 5 + jitter 8 + reliability (successful probes / all probes, halved if the stability re-test failed) 12 + loaded-latency ratio 5 + proven age 10 + seen-in-many-sources trust 5. Upload and loaded latency score a neutral half when they could not be measured (marked '-' in the report) -- unmeasured is never faked as fast or slow.

- **sources_fetched:** 2959
- **dropped_non_ws:** 3625624
- **sources_failed:** 22
- **unique_configs_harvested:** 162747
- **previously_known_configs:** 159
- **brand_new_configs:** 162588
- **custom_ip_target:** 50
- **custom_ip_working:** 54
- **tcp_reachable:** 107339
- **alive_after_3_rounds:** 95
- **finalists_still_alive_at_end:** 135
- **elapsed_minutes:** 80.9
- **chosen_duration_minutes:** 180
- **premium_S_or_A:** 37
- **long_lived_30d_alive:** 79
- **custom_ip_premium:** 31
- **custom_ip_target_met:** YES

## Top 30 (real traffic tested through sing-box)

| # | Tier | Proto | Latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |
|---|------|-------|---------|--------|------|--------|------|----|-----|------|-------|
| 1 | S-PREMIUM | vless | 196ms | 10ms | 0% | - | 164.6 Mbps | 35.7 | 30d | US AS63949 | 89.4 |
| 2 | S-PREMIUM | vless | 165ms | 17ms | 20% | - | 210.4 Mbps | 48.2 | 45d | US AS49791 | 87.5 |
| 3 | S-PREMIUM | vless | 199ms | 42ms | 0% | - | 166.2 Mbps | 37.9 | 30d | US AS63949 | 86.6 |
| 4 | S-PREMIUM | vmess | 380ms | 15ms | 0% | 387 | 71.9 Mbps | 15.0 | 30d | US AS36352 | 83.2 |
| 5 | B | vmess | 434ms | 7ms | 0% | 432 | 56.2 Mbps | 10.3 | 14d | JP AS31898 | 73.9 |
| 6 | A | vless | 375ms | 9ms | 60% | - | 80.1 Mbps | - | 30d | CA AS16276 | 73.0 |
| 7 | B | vmess | 434ms | 3ms | 0% | 438 | 56.8 Mbps | 9.6 | 7d | JP AS31898 | 71.8 |
| 8 | S-PREMIUM | vless | 302ms | 816ms | 0% | 284 | 27.0 Mbps | 21.4 | 45d | US AS8560 | 67.0 |
| 9 | S-PREMIUM | vless | 244ms | 818ms | 0% | 92 | 34.3 Mbps | 14.6 | 0d | CA AS207957 | 61.6 |
| 10 | A | vless | 349ms | 125ms | 40% | 84 | 45.0 Mbps | 20.1 | 0d | US AS16509 | 58.8 |
| 11 | A | vless | 107ms | 69ms | 40% | - | - Mbps | - | 21d | US AS13335 | 58.7 |
| 12 | A | vless | 172ms | 13ms | 40% | - | - Mbps | - | 0d | US AS13335 | 53.7 |
| 13 | A | vless | 219ms | 59ms | 0% | 87 | - Mbps | - | 0d | US AS13335 | 53.3 |
| 14 | A | vless | 177ms | 29ms | 0% | - | - Mbps | - | 0d | US AS13335 | 53.1 |
| 15 | A | vless | 160ms | 42ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.7 |
| 16 | A | vless | 158ms | 43ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.7 |
| 17 | A | vless | 189ms | 27ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.7 |
| 18 | A | vless | 193ms | 28ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.5 |
| 19 | A | vless | 198ms | 28ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.4 |
| 20 | A | vless | 180ms | 37ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.3 |
| 21 | A | vless | 199ms | 27ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.3 |
| 22 | A | vless | 188ms | 34ms | 0% | - | - Mbps | - | 0d | US AS13335 | 52.2 |
| 23 | A | vless | 165ms | 51ms | 0% | - | - Mbps | - | 0d | US AS13335 | 51.8 |
| 24 | A | vless | 174ms | 46ms | 0% | - | - Mbps | - | 0d | US AS13335 | 51.8 |
| 25 | A | vless | 210ms | 29ms | 0% | - | - Mbps | - | 0d | US AS13335 | 51.8 |
| 26 | A | vless | 191ms | 40ms | 0% | - | - Mbps | - | 0d | US AS13335 | 51.6 |
| 27 | A | vless | 181ms | 46ms | 0% | - | - Mbps | - | 0d | US AS13335 | 51.5 |
| 28 | A | vless | 205ms | 38ms | 0% | - | - Mbps | - | 0d | US AS13335 | 51.3 |
| 29 | A | vless | 159ms | 56ms | 40% | - | - Mbps | - | 0d | US AS13335 | 50.8 |
| 30 | A | vless | 209ms | 42ms | 0% | - | - Mbps | - | 0d | US AS13335 | 50.8 |

'-' means not measured (e.g. upload endpoint refused, or the download finished before a loaded-latency probe could run) — never invented.

## Custom IP target

**Target: 50 proven-working custom-IP configs. Got: 54 — target met: YES ✅** (31 of them are S-PREMIUM/A premium; the premium subset can be smaller than the target — working-but-slower configs still count toward the target, and the list is never padded with untested or original-address configs.)

| Custom IP | Reachable? | Variants tested | Working | Premium |
|---|---|---|---|---|
| 172.66.0.157 | yes | 31181 | 54 | 31 |


## Source yield (fetched → unique → tested → premium)

| Source | Fetched | Extracted | New unique | Tested | Premium |
|--------|---------|-----------|------------|--------|---------|
| https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/mini/m1n1-5ub-35.txt | 1 | 9996 | 1811 | 923 | 22 |
| https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/all.txt | 2 | 133666 | 0 | 14597 | 8 |
| https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/vless.txt | 2 | 71730 | 15815 | 8660 | 7 |
| https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/data/output/all.txt | 1 | 55512 | 654 | 6090 | 7 |
| https://raw.githubusercontent.com/mheidari98/.proxy/main/all | 1 | 29114 | 1 | 4487 | 7 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_16_direct.txt | 1 | 74145 | 2456 | 11477 | 6 |
| https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_configs.txt | 1 | 74145 | 0 | 11477 | 6 |
| https://raw.githubusercontent.com/q31r/Qode-free-v2ray-proxy/main/nodes_full.txt | 1 | 30199 | 842 | 10372 | 6 |
| https://raw.githubusercontent.com/q31r/Qode/main/nodes_full.txt | 1 | 30199 | 0 | 10372 | 6 |
| https://raw.githubusercontent.com/q31r/Qode-free-v2ray-proxy/main/nodes_full_Base64.txt | 1 | 60398 | 0 | 10372 | 6 |
| https://raw.githubusercontent.com/q31r/Qode/main/nodes_full_Base64.txt | 1 | 60398 | 0 | 10372 | 6 |
| https://raw.githubusercontent.com/mirrorrepomagic/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha-All-Type.txt | 1 | 31201 | 0 | 8211 | 6 |
| https://raw.githubusercontent.com/thealiiakbarii-ai/VCC/main/configs/all.txt | 1 | 16419 | 2666 | 7380 | 6 |
| https://raw.githubusercontent.com/MaxFreudDrethe/VCC/main/configs/all.txt | 1 | 16419 | 0 | 7380 | 6 |
| https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-11.txt | 1 | 10000 | 547 | 2913 | 6 |
| https://raw.githubusercontent.com/pog7x/vpn-configs/refs/heads/master/githubmirror/10.txt | 1 | 16838 | 2 | 1745 | 6 |
| https://raw.githubusercontent.com/pie-with-jam/5ubscrpt10n-Reborn/main/mini/m1n1-5ub-16.txt | 1 | 9700 | 21 | 1610 | 6 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/cdn-ws-grpc_base64.txt | 1 | 83816 | 3 | 14070 | 5 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/all.txt | 1 | 63432 | 43 | 14070 | 5 |
| https://raw.githubusercontent.com/mani-moh/pattn/master/subs/categories/cdn-ws-grpc.txt | 1 | 41908 | 0 | 14070 | 5 |

**846 source(s) produced 0 premium configs from 20+ tested this run.** They are automatically moved to the back of the queue next run (deprioritised, not deleted). If a source you added yourself stays at zero for several runs, you can delete its line from hunter/sources.txt:
- https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt
- https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt
- https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/trojan.txt
- https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/splitted/trojan.txt
- https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt
- https://raw.githubusercontent.com/Arshiacomplus/v2rayExtractor/main/mix/sub.html
- https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/trojan.txt
- https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix
- https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/sub_merge.txt
- https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/main/sub.txt
- https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt
- https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt
- https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/splitted/vmess.txt

> Latency/speed were measured from the GitHub runner (usually US/EU), so your latency from home will differ — use the ranking, then re-test the top few in your own client. Free public configs can see your traffic metadata: never use them for banking or logins you care about.