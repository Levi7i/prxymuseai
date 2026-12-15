#!/usr/bin/env python3
"""
Premium Config Hunter v2.3 (Pakistan 4G profile, less wasted testing)
=================================================
Deep-harvests public VLESS / VMess / Trojan / Shadowsocks / Hysteria2 configs
from GitHub, then proves which ones are actually fast by sending real traffic
through every candidate with sing-box.

Rules baked in:
  * VLESS / VMess / Trojan  -> WebSocket transport ONLY.
  * Shadowsocks / Hysteria2 -> no transport restriction, strictest quality bar.
  * Custom address IP       -> only applied to the WS trio; the original
                               SNI / Host header is kept, and a config is only
                               kept if it really works through that address.
  * Longevity               -> git-history archaeology (was this exact config
                               already published 30 days ago and still works?)
                               + a ledger file that remembers every run.

Only the Python standard library is required. PyYAML is used if present
(for Clash-format sources).
"""
import argparse, asyncio, base64, collections, csv, hashlib, ipaddress, json, os, re, socket, threading
import statistics, subprocess, sys, tempfile, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

try:
    import yaml  # optional, for Clash YAML sources
except Exception:
    yaml = None

UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) PremiumConfigHunter/2.3"}
SOURCE_STATS = {}  # url -> dict(fetched,failed,extracted,unique_new,dropped_non_ws,tested,premium)
URI_RE = re.compile(r"(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s\"'<>`\\]+", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>`\\]+")
B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{80,}$")
WS_PROTOS = {"vless", "vmess", "trojan"}
ALL_PROTOS = ["vless", "vmess", "trojan", "ss", "hysteria2"]
START = time.time()

def log(*a):
    print(f"[{int(time.time()-START):5d}s]", *a, flush=True)

def ensure_window(planned, minimum_seconds, hard_deadline, now=None):
    """A phase whose planned slot was eaten by an earlier phase still gets a
    real minimum window, but never past its hard deadline. (v2.2 bug: the
    custom-IP hunt ran before the TCP prefilter and could finish after the
    prefilter's fixed deadline, silently dropping every TCP config.)"""
    now = time.time() if now is None else now
    return min(hard_deadline, max(planned, now + minimum_seconds))

def record_dead_endpoints(candidates, dead_map, today):
    """Remember only endpoints that were actually probed and never worked.
    v2.2 also marked configs the clock never reached, and configs sing-box
    refused to parse, as dead -- poisoning next run's priority."""
    marked = 0
    for c in candidates:
        if c.get("probes", 0) > 0 and c.get("probe_ok", 0) == 0:
            e = dead_map.setdefault(c["endpoint"], {"count": 0, "last": today})
            e["count"] = e.get("count", 0) + 1
            e["last"] = today
            marked += 1
    return marked

def b64decode_loose(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)

def sha(s, n=16):
    return hashlib.sha256(s.encode()).hexdigest()[:n]

# --------------------------------------------------------------------------
# Config model + parsers.  A config is a dict; `outbound` is a sing-box
# outbound template (no tag yet), `uri` is the share link we output.
# --------------------------------------------------------------------------
def make_cfg(proto, uri, host, port, outbound, transport="", tls=False,
             sni="", host_header="", path="", cred="", name=""):
    fp_src = "|".join([proto, host.lower(), str(port), cred, path, sni.lower()])
    ep_src = "|".join([proto, host.lower(), str(port)])
    return dict(proto=proto, uri=uri, host=host, port=int(port), outbound=outbound,
                transport=transport, tls=tls, sni=sni, host_header=host_header,
                path=path, cred=cred, name=name, sources=set(), source_count=0,
                fingerprint=sha(fp_src), endpoint=sha(ep_src),
                tcp_ms=None, lat=None, jitter=None, ok_rounds=0, rounds=0,
                speed_mbps=None, upload_mbps=None, loaded_lat_ms=None,
                lat_samples=[], probes=0, probe_ok=0, loss_rate=None,
                stability_ok=None, exit_ip="", exit_loc="", exit_country="",
                exit_asn="", exit_org="", age_days=0, prior_times_seen=0,
                prior_best_lat=None, dead_count=0, is_new=True, priority=0,
                server_age_days=0, score=0, tier="", custom_ip="", origin_host=host,
                cdn_score=0, custom_variant_kind="", route_score=None,
                transport_score=None, score_profile="")

def tls_block(security, sni, insecure, fp="", alpn=""):
    if security not in ("tls", "reality"):
        return None
    t = {"enabled": True, "server_name": sni or "", "insecure": bool(insecure)}
    if alpn:
        t["alpn"] = [a for a in alpn.split(",") if a]
    if fp:
        t["utls"] = {"enabled": True, "fingerprint": fp}
    return t

def ws_transport(path, host_header):
    tr = {"type": "ws", "path": path or "/"}
    # Strip early-data hints (?ed=...) that make strict CDNs reject the upgrade.
    if "?" in tr["path"]:
        p, q = tr["path"].split("?", 1)
        keep = [kv for kv in q.split("&") if not kv.startswith(("ed=", "eh="))]
        tr["path"] = p + (("?" + "&".join(keep)) if keep else "")
    if host_header:
        tr["headers"] = {"Host": host_header}
    return tr

def parse_generic(proto, uri):
    """vless:// / trojan:// / vmess:// (URL style)"""
    u = urllib.parse.urlparse(uri)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    host, port = u.hostname, u.port
    if not host or not port:
        return None
    cred = urllib.parse.unquote(u.username or "")
    if u.password:
        cred = cred + ":" + urllib.parse.unquote(u.password)
    transport = (q.get("type") or q.get("network") or "tcp").lower()
    security = (q.get("security") or ("tls" if proto == "trojan" else "none")).lower()
    sni = q.get("sni") or q.get("peer") or q.get("host") or host
    host_header = q.get("host") or ""
    path = urllib.parse.unquote(q.get("path") or "/")
    insecure = q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true")
    name = urllib.parse.unquote(u.fragment or "")
    ob = {"type": proto, "server": host, "server_port": port}
    if proto in ("vless", "vmess"):
        ob["uuid"] = cred
    else:
        ob["password"] = cred
    if proto == "vmess":
        ob["security"] = q.get("scy") or q.get("cipher") or "auto"
        ob["alter_id"] = int(q.get("aid") or 0)
    if proto == "vless" and q.get("flow") and transport == "tcp":
        ob["flow"] = q["flow"]
    t = tls_block(security, sni, insecure, q.get("fp", ""), q.get("alpn", ""))
    if security == "reality" and t is not None:
        t["reality"] = {"enabled": True, "public_key": q.get("pbk", ""),
                        "short_id": q.get("sid", "")}
    if t:
        ob["tls"] = t
    if transport == "ws":
        ob["transport"] = ws_transport(path, host_header)
    elif transport in ("grpc",):
        ob["transport"] = {"type": "grpc", "service_name": q.get("serviceName", "")}
    elif transport in ("httpupgrade",):
        ob["transport"] = {"type": "httpupgrade", "path": path,
                           **({"host": host_header} if host_header else {})}
    elif transport in ("h2", "http"):
        ob["transport"] = {"type": "http", "path": path,
                           **({"host": [host_header]} if host_header else {})}
    return make_cfg(proto, uri, host, port, ob, transport, bool(t), sni,
                    host_header, path, cred, name)

def parse_vmess(uri):
    body = uri[8:].split("#")[0].strip()
    if "@" in body:                      # URL-style vmess
        return parse_generic("vmess", uri)
    try:
        j = json.loads(b64decode_loose(body))
    except Exception:
        return None
    host, port = j.get("add"), int(j.get("port") or 443)
    if not host:
        return None
    transport = (j.get("net") or "tcp").lower()
    tls_on = (j.get("tls") or "").lower() == "tls"
    sni = j.get("sni") or j.get("host") or host
    host_header = j.get("host") or ""
    path = j.get("path") or "/"
    ob = {"type": "vmess", "server": host, "server_port": port,
          "uuid": j.get("id", ""), "security": j.get("scy") or "auto",
          "alter_id": int(j.get("aid") or 0)}
    if tls_on:
        ob["tls"] = {"enabled": True, "server_name": sni, "insecure": False,
                     "utls": {"enabled": True, "fingerprint": j.get("fp") or "chrome"}}
    if transport == "ws":
        ob["transport"] = ws_transport(path, host_header)
    elif transport == "grpc":
        ob["transport"] = {"type": "grpc", "service_name": path}
    elif transport in ("h2", "http"):
        ob["transport"] = {"type": "http", "path": path,
                           **({"host": [host_header]} if host_header else {})}
    return make_cfg("vmess", uri, host, port, ob, transport, tls_on, sni,
                    host_header, path, j.get("id", ""), j.get("ps", ""))

def parse_ss(uri):
    rest = uri[5:]
    name = ""
    if "#" in rest:
        rest, name = rest.split("#", 1)
        name = urllib.parse.unquote(name)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
    method = password = host = None
    port = None
    if "@" in rest:                                   # SIP002
        userinfo, hostport = rest.rsplit("@", 1)
        userinfo = urllib.parse.unquote(userinfo)
        if ":" not in userinfo:
            try:
                userinfo = b64decode_loose(userinfo).decode()
            except Exception:
                return None
        method, password = userinfo.split(":", 1)
        hp = urllib.parse.urlparse("//" + hostport)
        host, port = hp.hostname, hp.port
    else:                                             # legacy whole-base64
        try:
            dec = b64decode_loose(rest).decode()
        except Exception:
            return None
        m = re.match(r"(.+?):(.+)@(.+):(\d+)$", dec)
        if not m:
            return None
        method, password, host, port = m.group(1), m.group(2), m.group(3), int(m.group(4))
    if not host or not port or not method:
        return None
    ob = {"type": "shadowsocks", "server": host, "server_port": port,
          "method": method.lower(), "password": password}
    if q.get("plugin"):
        plug = urllib.parse.unquote(q["plugin"])
        pname, _, popts = plug.partition(";")
        ob["plugin"] = pname
        if popts:
            ob["plugin_opts"] = popts
    return make_cfg("ss", uri, host, port, ob, q.get("plugin", "tcp"), False,
                    "", "", "", method + ":" + password, name)

def parse_hy2(uri):
    u = urllib.parse.urlparse(uri)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    host = u.hostname
    if not host:
        return None
    # port may be a hopping range like host:2000-3000 (urlparse chokes on it)
    port, server_ports = None, None
    m = re.search(r"@[^/]*?:(\d+)(?:-(\d+))?(?:[/?#]|$)", uri)
    if m:
        port = int(m.group(1))
        if m.group(2):
            server_ports = [f"{m.group(1)}:{m.group(2)}"]
    if q.get("mport"):
        server_ports = [p.replace("-", ":") for p in q["mport"].split(",")]
        if not port:
            port = int(server_ports[0].split(":")[0])
    if not port:
        port = 443
    password = urllib.parse.unquote(u.username or "")
    if u.password:
        password += ":" + urllib.parse.unquote(u.password)
    sni = q.get("sni") or q.get("peer") or host
    ob = {"type": "hysteria2", "server": host, "server_port": port,
          "password": password,
          "tls": {"enabled": True, "server_name": sni,
                  "insecure": q.get("insecure") in ("1", "true") or
                              q.get("allowInsecure") in ("1", "true"),
                  "alpn": ["h3"]}}
    if server_ports:
        ob["server_ports"] = server_ports
        ob["hop_interval"] = q.get("hop-interval") or "30s"
    if q.get("obfs"):
        ob["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
    if q.get("upmbps"):
        ob["up_mbps"] = int(float(q["upmbps"]))
    if q.get("downmbps"):
        ob["down_mbps"] = int(float(q["downmbps"]))
    return make_cfg("hysteria2", uri, host, port, ob, "quic", True, sni,
                    "", "", password, urllib.parse.unquote(u.fragment or ""))

def parse_uri(uri):
    uri = uri.strip().rstrip(".,;)\"'")
    low = uri.lower()
    try:
        if low.startswith("vmess://"):
            return parse_vmess(uri)
        if low.startswith("vless://"):
            return parse_generic("vless", uri)
        if low.startswith("trojan://"):
            return parse_generic("trojan", uri)
        if low.startswith("ss://"):
            return parse_ss(uri)
        if low.startswith(("hysteria2://", "hy2://")):
            return parse_hy2(uri)
    except Exception:
        return None
    return None

def clash_to_cfg(p):
    """Convert one Clash/Mihomo proxy dict into our config model."""
    t = (p.get("type") or "").lower()
    host, port = p.get("server"), p.get("port")
    if not host or not port:
        return None
    name = p.get("name", "")
    network = (p.get("network") or "tcp").lower()
    ws_opts = p.get("ws-opts") or {}
    path = ws_opts.get("path") or "/"
    headers = ws_opts.get("headers") or {}
    host_header = headers.get("Host") or headers.get("host") or ""
    sni = p.get("servername") or p.get("sni") or host_header or host
    tls_on = bool(p.get("tls"))
    insecure = bool(p.get("skip-cert-verify"))
    if t in ("vless", "vmess", "trojan"):
        cred = p.get("uuid") or p.get("password") or ""
        ob = {"type": t, "server": host, "server_port": int(port)}
        if t == "trojan":
            ob["password"] = cred
            tls_on = True
        else:
            ob["uuid"] = cred
        if t == "vmess":
            ob["security"] = p.get("cipher") or "auto"
            ob["alter_id"] = int(p.get("alterId") or 0)
        if tls_on:
            ob["tls"] = {"enabled": True, "server_name": sni, "insecure": insecure,
                         "utls": {"enabled": True,
                                  "fingerprint": p.get("client-fingerprint") or "chrome"}}
        if network == "ws":
            ob["transport"] = ws_transport(path, host_header)
        q = {"type": network, "security": "tls" if tls_on else "none",
             "sni": sni, "host": host_header, "path": path}
        uri = (f"{t}://{urllib.parse.quote(str(cred), safe='')}@{host}:{port}?"
               + urllib.parse.urlencode({k: v for k, v in q.items() if v})
               + "#" + urllib.parse.quote(str(name)))
        return make_cfg(t, uri, host, port, ob, network, tls_on, sni,
                        host_header, path, str(cred), str(name))
    if t in ("ss", "shadowsocks"):
        method, password = p.get("cipher", ""), p.get("password", "")
        ob = {"type": "shadowsocks", "server": host, "server_port": int(port),
              "method": method, "password": password}
        if p.get("plugin"):
            ob["plugin"] = p["plugin"]
            po = p.get("plugin-opts") or {}
            if po:
                ob["plugin_opts"] = ";".join(f"{k}={v}" for k, v in po.items())
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        uri = f"ss://{userinfo}@{host}:{port}#{urllib.parse.quote(str(name))}"
        return make_cfg("ss", uri, host, port, ob, p.get("plugin", "tcp"), False,
                        "", "", "", f"{method}:{password}", str(name))
    if t in ("hysteria2", "hy2"):
        password = p.get("password", "")
        ob = {"type": "hysteria2", "server": host, "server_port": int(port),
              "password": password,
              "tls": {"enabled": True, "server_name": sni, "insecure": insecure,
                      "alpn": ["h3"]}}
        if p.get("obfs"):
            ob["obfs"] = {"type": p["obfs"], "password": p.get("obfs-password", "")}
        uri = (f"hysteria2://{urllib.parse.quote(str(password), safe='')}@{host}:{port}"
               f"?sni={sni}&insecure={1 if insecure else 0}"
               + (f"&obfs={p['obfs']}&obfs-password={urllib.parse.quote(str(p.get('obfs-password','')), safe='')}" if p.get("obfs") else "")
               + "#" + urllib.parse.quote(str(name)))
        return make_cfg("hysteria2", uri, host, port, ob, "quic", True, sni,
                        "", "", str(password), str(name))
    return None

def extract_configs(text, source):
    """Pull every config out of a blob: plain URIs, base64 subscriptions,
    Clash YAML and sing-box JSON."""
    out = []
    if not text:
        return out
    for uri in URI_RE.findall(text):
        c = parse_uri(uri)
        if c:
            c["sources"].add(source)
            out.append(c)
    # base64 subscription blobs (whole file or long lines)
    candidates = [text.strip()] + [ln.strip() for ln in text.splitlines()[:4000]]
    for cand in candidates:
        if len(cand) > 80 and B64_RE.match(cand.replace("\n", "")):
            try:
                dec = b64decode_loose(cand).decode("utf-8", "ignore")
            except Exception:
                continue
            if "://" in dec:
                for uri in URI_RE.findall(dec):
                    c = parse_uri(uri)
                    if c:
                        c["sources"].add(source)
                        out.append(c)
    # Clash YAML
    if yaml and "proxies:" in text[:200000]:
        try:
            doc = yaml.safe_load(text)
            for p in (doc or {}).get("proxies") or []:
                if isinstance(p, dict):
                    c = clash_to_cfg(p)
                    if c:
                        c["sources"].add(source)
                        out.append(c)
        except Exception:
            pass
    return out

def extract_catalog_urls(text):
    """Subscription URLs listed inside a catalog file."""
    urls = []
    for u in URL_RE.findall(text or ""):
        u = u.rstrip(".,;)\"'`")
        if any(k in u for k in ("raw.githubusercontent.com", "github.com/",
                                "jsdelivr", "gitmirror", "ghproxy")) and \
           not u.lower().endswith((".png", ".jpg", ".svg", ".gif", ".md")):
            urls.append(u)
    return urls

# --------------------------------------------------------------------------
# Fetching + GitHub discovery
# --------------------------------------------------------------------------
GH_TOKEN = os.environ.get("GITHUB_TOKEN", "")

def fetch(url, timeout=25, max_bytes=20_000_000, json_out=False):
    headers = dict(UA)
    if GH_TOKEN and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
        headers["Accept"] = "application/vnd.github+json"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(max_bytes)
        if json_out:
            return json.loads(data.decode("utf-8", "ignore"))
        return data.decode("utf-8", "ignore")
    except Exception:
        return None

def fetch_many(urls, workers=32, timeout=25):
    results = {}
    urls = list(dict.fromkeys(urls))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fetch, u, timeout): u for u in urls}
        for f in as_completed(futs):
            results[futs[f]] = f.result()
    return results

SEARCH_QUERIES = [
    "v2ray configs", "vless vmess trojan subscription", "free v2ray config",
    "hysteria2 configs", "shadowsocks subscription free", "v2ray aggregator",
    "trojan configs free", "sing-box subscription configs", "clash meta free nodes",
    "vless websocket configs", "free proxy configs updated", "v2ray collector",
]
FILE_HINTS = ("config", "sub", "vless", "vmess", "trojan", "ss", "hysteria",
              "hy2", "all", "mix", "node", "proxy", "clash", "singbox", "free")

def discover_github(deadline, max_repos=120):
    """Search GitHub for config repos, walk their file trees, return raw URLs
    of files that look like config lists. This is how it finds sources that
    are not in the seed list."""
    raw_urls, seen_repos = [], set()
    for q in SEARCH_QUERIES:
        if time.time() > deadline or len(seen_repos) >= max_repos:
            break
        for page in (1, 2):
            if time.time() > deadline:
                break
            api = ("https://api.github.com/search/repositories?q="
                   + urllib.parse.quote(q + " pushed:>"
                       + (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d"))
                   + f"&sort=updated&order=desc&per_page=50&page={page}")
            data = fetch(api, timeout=30, json_out=True)
            if not data or "items" not in data:
                break
            for repo in data["items"]:
                if time.time() > deadline:
                    break
                full = repo["full_name"]
                if full in seen_repos or repo.get("fork"):
                    continue
                seen_repos.add(full)
                branch = repo.get("default_branch") or "main"
                tree = fetch(f"https://api.github.com/repos/{full}/git/trees/"
                             f"{branch}?recursive=1", timeout=30, json_out=True)
                if not tree or "tree" not in tree:
                    continue
                scored = []
                for node in tree["tree"]:
                    path = node.get("path", "")
                    if node.get("type") != "blob":
                        continue
                    low = path.lower()
                    if not low.endswith((".txt", ".yaml", ".yml", ".json", ".md", "")) \
                       or low.endswith((".py", ".js", ".go", ".sh", ".png", ".jpg")):
                        continue
                    if node.get("size", 0) > 8_000_000:
                        continue
                    score = sum(2 for h in FILE_HINTS if h in low)
                    if any(k in low for k in ("vless", "vmess", "trojan", "hysteria", "hy2")):
                        score += 4
                    if score >= 3:
                        scored.append((score, path))
                scored.sort(reverse=True)
                for _, path in scored[:10]:
                    raw_urls.append("https://raw.githubusercontent.com/"
                                    f"{full}/{branch}/{urllib.parse.quote(path)}")
            time.sleep(1.2)   # stay friendly with the search rate limit
    log(f"GitHub discovery: {len(seen_repos)} repos -> {len(raw_urls)} candidate files")
    return raw_urls

# --------------------------------------------------------------------------
# Longevity: git-history archaeology + persistent ledger
# --------------------------------------------------------------------------
HISTORY_TARGETS = [   # (repo, path) with long, frequent commit history
    ("barry-far/V2ray-Config", "All_Configs_Sub.txt"),
    ("Epodonios/v2ray-configs", "All_Configs_Sub.txt"),
    ("mahdibland/V2RayAggregator", "sub/sub_merge.txt"),
    ("mahdibland/ShadowsocksAggregator", "sub/sub_merge.txt"),
    ("MatinGhanbari/v2ray-configs", "subscriptions/v2ray/all_sub.txt"),
    ("0xRadikal/Free-v2ray-Configs", "verified/configs.txt"),
    ("morpheusadam/v2ray-config", "subs/bundles/all.txt"),
    ("roosterkid/openproxylist", "V2RAY_RAW.txt"),
    ("Pawdroid/Free-servers", "sub"),
    ("mfuu/v2ray", "v2ray"),
    ("aiboboxx/v2rayfree", "v2"),
    ("free18/v2ray", "v.txt"),
]

def history_snapshots(deadline, ages=(45, 30, 21, 14, 7)):
    """For each target file, fetch the version that existed N days ago.
    Returns {fingerprint: max_age_days, endpoint: max_age_days}."""
    fp_age, ep_age = {}, {}
    jobs = []
    for repo, path in HISTORY_TARGETS:
        for age in ages:
            until = (datetime.now(timezone.utc) - timedelta(days=age)).strftime("%Y-%m-%dT%H:%M:%SZ")
            jobs.append((repo, path, age, until))
    def one(job):
        repo, path, age, until = job
        api = (f"https://api.github.com/repos/{repo}/commits?path="
               f"{urllib.parse.quote(path)}&until={until}&per_page=1")
        data = fetch(api, timeout=30, json_out=True)
        if not data or not isinstance(data, list) or not data:
            return age, None
        sha_c = data[0]["sha"]
        text = fetch(f"https://raw.githubusercontent.com/{repo}/{sha_c}/"
                     f"{urllib.parse.quote(path)}", timeout=40)
        return age, text
    with ThreadPoolExecutor(max_workers=12) as ex:
        futs = [ex.submit(one, j) for j in jobs if time.time() < deadline]
        for f in as_completed(futs):
            try:
                age, text = f.result()
            except Exception:
                continue
            if not text:
                continue
            for c in extract_configs(text, "history"):
                if age > fp_age.get(c["fingerprint"], 0):
                    fp_age[c["fingerprint"]] = age
                if age > ep_age.get(c["endpoint"], 0):
                    ep_age[c["endpoint"]] = age
    log(f"History archaeology: {len(fp_age)} configs seen in old snapshots, "
        f"{sum(1 for v in fp_age.values() if v >= 30)} of them 30+ days old")
    return fp_age, ep_age

def load_ledger(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

def ledger_meta(ledger):
    m = ledger.get("_meta")
    if not isinstance(m, dict):
        m = {}
        ledger["_meta"] = m
    m.setdefault("sources", {})
    m.setdefault("dead_endpoints", {})
    m.setdefault("runs", 0)
    return m

def order_sources_by_yield(urls, ledger):
    """v2 incremental: sources that produced premium configs last runs go
    first; repeatedly zero-yield sources go last (never silently deleted).
    No state (first run) = original order."""
    src = ledger_meta(ledger)["sources"] if ledger else {}
    def key(u):
        e = src.get(u) or {}
        premium = e.get("premium", 0); runs = e.get("runs", 0)
        zero = e.get("zero_yield_runs", 0)
        return (1 if (runs >= 2 and premium == 0 and zero >= 2) else 0,
                -premium, -e.get("tested", 0))
    return sorted(urls, key=key)

def update_ledger(path, ledger, alive_cfgs):
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for c in alive_cfgs:
        e = ledger.get(c["fingerprint"])
        if e:
            e["last_seen"] = today
            e["times_seen"] = e.get("times_seen", 1) + 1
            if c["lat"] and (not e.get("best_lat") or c["lat"] < e["best_lat"]):
                e["best_lat"] = round(c["lat"])
        else:
            ledger[c["fingerprint"]] = {
                "first_seen": today, "last_seen": today, "times_seen": 1,
                "proto": c["proto"], "host": c["host"], "port": c["port"],
                "best_lat": round(c["lat"]) if c["lat"] else None}
    # keep the ledger from growing forever: drop entries unseen for 120 days
    cutoff = (datetime.now(timezone.utc) - timedelta(days=120)).strftime("%Y-%m-%d")
    ledger = {k: v for k, v in ledger.items()
              if k == "_meta" or (isinstance(v, dict) and v.get("last_seen", "") >= cutoff)}
    meta = ledger_meta(ledger)
    meta["runs"] = meta.get("runs", 0) + 1
    meta["last_run"] = today
    # cumulative per-source yield (v2): drives next run's source ordering
    for url, st in SOURCE_STATS.items():
        e = meta["sources"].setdefault(url, {"runs": 0, "fetched": 0, "extracted": 0,
                                             "unique_new": 0, "tested": 0,
                                             "premium": 0, "zero_yield_runs": 0})
        e["runs"] += 1
        for k in ("fetched", "extracted", "unique_new", "tested", "premium"):
            e[k] = e.get(k, 0) + st.get(k, 0)
        if st.get("fetched") and not st.get("premium"):
            e["zero_yield_runs"] = e.get("zero_yield_runs", 0) + 1
        elif st.get("premium"):
            e["zero_yield_runs"] = 0
    # cap dead-endpoint memory
    dead = meta["dead_endpoints"]
    if len(dead) > 20000:
        meta["dead_endpoints"] = dict(sorted(dead.items(),
            key=lambda kv: kv[1].get("last", ""), reverse=True)[:20000])
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        json.dump(ledger, f, indent=0, sort_keys=True)
    return ledger

def ledger_age_days(entry):
    try:
        first = datetime.strptime(entry["first_seen"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - first).days)
    except Exception:
        return 0

# --------------------------------------------------------------------------
# Real-traffic testing through sing-box
# --------------------------------------------------------------------------
SINGBOX = os.environ.get("SINGBOX_BIN", "sing-box")
TEST_URL = "https://www.gstatic.com/generate_204"
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=10000000"
UPLOAD_URL = "https://speed.cloudflare.com/__up"

def singbox_config(cfgs, base_port=21000):
    inbounds, outbounds, rules = [], [], []
    for i, c in enumerate(cfgs):
        inbounds.append({"type": "socks", "tag": f"in-{i}",
                         "listen": "127.0.0.1", "listen_port": base_port + i})
        ob = dict(c["outbound"])
        ob["tag"] = f"out-{i}"
        outbounds.append(ob)
        rules.append({"inbound": [f"in-{i}"], "outbound": f"out-{i}"})
    outbounds.append({"type": "direct", "tag": "direct"})
    return {"log": {"level": "error"}, "inbounds": inbounds,
            "outbounds": outbounds,
            "route": {"rules": rules, "final": "direct",
                      "auto_detect_interface": True}}

def valid_batch(cfgs):
    """Drop configs sing-box refuses, by bisecting on `sing-box check`."""
    if not cfgs:
        return []
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(singbox_config(cfgs), f)
        path = f.name
    try:
        r = subprocess.run([SINGBOX, "check", "-c", path],
                           capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            return cfgs
    except Exception:
        return cfgs
    finally:
        os.unlink(path)
    if len(cfgs) == 1:
        return []
    mid = len(cfgs) // 2
    return valid_batch(cfgs[:mid]) + valid_batch(cfgs[mid:])

class SingBoxBatch:
    def __init__(self, cfgs, base_port=21000):
        self.cfgs = valid_batch(cfgs)
        self.base_port = base_port
        self.proc = None
        self.path = None
    def __enter__(self):
        if not self.cfgs:
            return self
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(singbox_config(self.cfgs, self.base_port), f)
            self.path = f.name
        self.proc = subprocess.Popen([SINGBOX, "run", "-c", self.path],
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        for _ in range(50):                     # wait for first port
            try:
                with socket.create_connection(("127.0.0.1", self.base_port), 0.2):
                    break
            except OSError:
                time.sleep(0.1)
        time.sleep(0.4)
        return self
    def __exit__(self, *exc):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
        if self.path:
            try:
                os.unlink(self.path)
            except OSError:
                pass
    def port_of(self, cfg):
        return self.base_port + self.cfgs.index(cfg)

def curl_through(port, url, timeout=9, want_body=False):
    cmd = ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
           "--max-time", str(timeout), "-w", "\n%{time_total} %{speed_download} %{http_code}",
           url]
    if not want_body:
        cmd.insert(2, "-o"); cmd.insert(3, "/dev/null")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        tail = r.stdout.strip().splitlines()[-1].split()
        t, speed, code = float(tail[0]), float(tail[1]), tail[2]
        body = r.stdout.rsplit("\n", 1)[0] if want_body else ""
        if code.startswith(("2", "3")):
            return t * 1000, speed * 8 / 1e6, body
    except Exception:
        pass
    return None, None, ""

def latency_round(batch, cfgs, workers=48, timeout=9, trace=False):
    """One latency pass over cfgs inside a running batch. Returns {fp: ms}."""
    ports = {id(c): batch.base_port + i for i, c in enumerate(batch.cfgs)}
    def one(c):
        port = ports[id(c)]
        ms, _, body = curl_through(port, TRACE_URL if trace else TEST_URL,
                                   timeout, want_body=trace)
        if trace and body:
            for line in body.splitlines():
                if line.startswith("ip="):
                    c["exit_ip"] = line[3:]
                if line.startswith("loc="):
                    c["exit_loc"] = line[4:]
                if line.startswith("colo="):
                    c["exit_loc"] = (c["exit_loc"] + "/" + line[5:]).strip("/")
        return c["fingerprint"], ms
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for fp, ms in ex.map(one, cfgs):
            results[fp] = ms
    return results

def test_latency(cfgs, deadline, rounds=3, batch_size=80, label="latency", timeout=9):
    """Multi-round real latency test (v2: cumulative samples + probe/loss
    accounting). A config that fails round 1 is dropped as dead; one that
    passed once but fails a later round is kept for the next round so its
    loss rate is measured instead of hidden."""
    alive = list(cfgs)
    for rnd in range(rounds):
        if not alive or time.time() > deadline:
            break
        nxt = []
        for i in range(0, len(alive), batch_size):
            if time.time() > deadline:
                nxt.extend(alive[i:])
                break
            chunk = alive[i:i + batch_size]
            with SingBoxBatch(chunk) as batch:
                valid_ids = {id(c) for c in batch.cfgs}
                chunk = [c for c in chunk if id(c) in valid_ids]
                res = latency_round(batch, chunk, trace=(rnd == 0), timeout=timeout)
            for c in chunk:
                ms = res.get(c["fingerprint"])
                c["probes"] += 1
                c["rounds"] = rnd + 1
                if ms:
                    c["probe_ok"] += 1
                    c["lat_samples"].append(ms)
                    nxt.append(c)
                elif c["probe_ok"] >= 1 and rnd < rounds - 1:
                    nxt.append(c)   # measure its loss rate, don't hide it
                elif c["probe_ok"] >= 1:
                    nxt.append(c)   # survived earlier; tier/score will judge
            log(f"{label} round {rnd+1}: {len(nxt)}/{len(alive)} still alive "
                f"(batch {i//batch_size+1})")
        alive = nxt
    for c in alive:
        samples = c["lat_samples"]
        c["ok_rounds"] = c["probe_ok"]
        c["lat"] = statistics.median(samples) if samples else None
        c["jitter"] = statistics.pstdev(samples) if len(samples) > 1 else 0
        c["loss_rate"] = (round(1 - c["probe_ok"] / c["probes"], 3)
                          if c["probes"] else None)
    return [c for c in alive if c["lat"]]

def curl_upload_through(port, timeout=20):
    """Upload speed via Cloudflare __up (2 MB POST). None if it refuses."""
    cmd = ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
           "--max-time", str(timeout), "-o", "/dev/null",
           "-w", "%{speed_upload} %{http_code}",
           "--data-binary", "@-", UPLOAD_URL]
    try:
        r = subprocess.run(cmd, input=b"x" * 2_000_000,
                           capture_output=True, timeout=timeout + 5)
        parts = r.stdout.decode("utf-8", "ignore").strip().split()
        if len(parts) == 2 and parts[1].startswith(("2", "3")):
            mbps = float(parts[0]) * 8 / 1e6
            return round(mbps, 1) if mbps else None
    except Exception:
        pass
    return None

def test_speed(cfgs, deadline, batch_size=40, workers=8):
    """Download speed through each finalist. Low parallelism on purpose so
    configs don't steal bandwidth from each other."""
    for i in range(0, len(cfgs), batch_size):
        if time.time() > deadline:
            break
        chunk = cfgs[i:i + batch_size]
        with SingBoxBatch(chunk, base_port=22000) as batch:
            valid_ids = {id(c) for c in batch.cfgs}
            chunk = [c for c in chunk if id(c) in valid_ids]
            ports = {id(c): batch.base_port + i for i, c in enumerate(batch.cfgs)}
            def one(c):
                port = ports[id(c)]
                result = {}
                def download():
                    _, mbps, _ = curl_through(port, SPEED_URL, timeout=25)
                    result["mbps"] = mbps
                th = threading.Thread(target=download, daemon=True)
                th.start()
                # loaded latency: probe while the download is still running.
                # If the download already finished, leave it unmeasured
                # (None) rather than faking a loaded figure.
                time.sleep(0.8)
                if th.is_alive():
                    ms, _, _ = curl_through(port, TEST_URL, timeout=6)
                    if ms:
                        c["loaded_lat_ms"] = round(ms)
                th.join(timeout=30)
                mbps = result.get("mbps")
                c["speed_mbps"] = round(mbps, 1) if mbps else None
                if mbps and time.time() < deadline - 20:
                    c["upload_mbps"] = curl_upload_through(port)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(one, chunk))
        done = [c for c in chunk if c["speed_mbps"]]
        log(f"speed: {len(done)}/{len(chunk)} measured"
            + (f", best {max(c['speed_mbps'] for c in done)} Mbps" if done else ""))
    return cfgs

async def tcp_probe(host, port, timeout=2.5):
    t0 = time.time()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout)
        writer.close()
        return (time.time() - t0) * 1000
    except Exception:
        return None

def tcp_prefilter(cfgs, deadline, stats=None, probe=None):
    """Fast TCP connect check for TCP-based configs. Hysteria2 is UDP/QUIC,
    so it skips this and goes straight to the real sing-box test.

    v2.3: one probe per host:port, not per config (public lists carry huge
    numbers of credentials on the same server, and v2.2 re-probed every
    one); highest-priority servers first; and servers the clock never
    reached are kept as unprobed instead of being silently called dead."""
    tcp_cfgs = [c for c in cfgs if c["proto"] != "hysteria2"]
    by_server = collections.defaultdict(list)
    for c in tcp_cfgs:
        by_server[(c["host"].lower(), int(c["port"]))].append(c)
    servers = sorted(by_server,
                     key=lambda k: -max(c.get("priority", 0) for c in by_server[k]))
    results, unprobed = {}, set()
    probe = probe or tcp_probe
    async def run():
        sem = asyncio.Semaphore(400)
        async def one(key):
            async with sem:
                if time.time() > deadline:
                    unprobed.add(key)
                    return
                results[key] = await probe(key[0], key[1])
        await asyncio.gather(*(one(k) for k in servers))
    asyncio.run(run())
    alive = []
    for c in cfgs:
        if c["proto"] == "hysteria2":
            alive.append(c)
            continue
        key = (c["host"].lower(), int(c["port"]))
        c["tcp_ms"] = results.get(key)
        c["tcp_unprobed"] = key in unprobed
        if c["tcp_ms"] or c["tcp_unprobed"]:
            alive.append(c)
    if stats is not None:
        stats["tcp_servers_unique"] = len(servers)
        stats["tcp_servers_unprobed"] = len(unprobed)
        stats["tcp_reachable_configs"] = sum(
            1 for c in alive if c["proto"] != "hysteria2" and c["tcp_ms"])
    log(f"TCP prefilter: {len(alive)}/{len(cfgs)} kept "
        f"({len(servers)} unique servers probed once each, "
        f"{len(unprobed)} unprobed for lack of time and kept, "
        f"{sum(1 for c in alive if c['proto']=='hysteria2')} hysteria2 unchecked)")
    return alive

# --------------------------------------------------------------------------
# Custom address IP (WS trio only), scoring, renaming, outputs
# --------------------------------------------------------------------------
CF_HTTPS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}
CF_HTTP_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

def is_ip_address(value):
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except Exception:
        return False

def is_domain_like(value):
    v = str(value or "").strip().lower().rstrip(".")
    if not v or len(v) > 253 or "." not in v or is_ip_address(v):
        return False
    labels = v.split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels):
        return False
    return bool(re.fullmatch(r"[a-z]{2,}|xn--[a-z0-9-]+", labels[-1]))

def normalize_custom_ips(raw):
    """Foolproof custom-IP input: accepts '104.16.1.1', several separated by
    commas/spaces/semicolons, and forgives https://, trailing /path,
    host:port and [ipv6] forms. Returns (valid, invalid=[{entry,reason}])."""
    if isinstance(raw, (list, tuple)):
        raw = ",".join(str(x) for x in raw)
    valid, invalid, seen = [], [], set()
    for token in re.split(r"[\s,;]+", str(raw or "").strip()):
        original = token
        t = token.strip(" \t\r\n\"'<>")
        if not t:
            continue
        if "://" in t:
            t = t.split("://", 1)[1]
        t = t.split("/")[0].split("?")[0].split("#")[0]
        if "@" in t:
            t = t.rsplit("@", 1)[1]
        t = t.strip().rstrip(".")
        reason = None
        if t.startswith("["):
            m = re.fullmatch(r"\[([^\]]+)\](?::\d+)?", t)
            if not m:
                reason = "broken [IPv6] brackets"
            else:
                t = m.group(1)
        elif t.count(":") == 1:
            host, _, port = t.rpartition(":")
            if port.isdigit() and 1 <= int(port) <= 65535:
                t = host
            else:
                reason = "bad :port part"
        t = t.lower()
        value = None
        if not reason:
            try:
                ip = ipaddress.ip_address(t)
                if ip.is_unspecified or ip.is_multicast:
                    reason = "that IP cannot be a server address"
                else:
                    value = str(ip)
            except Exception:
                if re.fullmatch(r"[0-9.]+", t):
                    reason = "looks like an IP but is not a valid one"
                elif is_domain_like(t):
                    value = t
                else:
                    reason = "not a valid IP address or domain"
        if reason or not value:
            invalid.append({"entry": original, "reason": reason or "invalid"})
        elif value not in seen:
            seen.add(value)
            valid.append(value)
    return valid, invalid

def sanitize_filename(value):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip("._") or "ip"

def cdn_likelihood(c):
    """How likely is this WS config to work through a swapped CDN address?
    CDN routing needs TLS (or a CF HTTP port) + a real SNI/Host domain."""
    score = 0
    ob = c.get("outbound") or {}
    tls = ob.get("tls") or {}
    if tls.get("reality"):
        score -= 60                      # REALITY is bound to the origin
    if c.get("tls"):
        score += 30
        if c["port"] in CF_HTTP_PORTS:
            score -= 15                  # TLS on a plain-HTTP CF port
    elif c["port"] in CF_HTTP_PORTS:
        score += 5
    else:
        score -= 15
    if is_domain_like(c.get("sni")):
        score += 20
    elif c.get("sni"):
        score -= 10
    if is_domain_like(c.get("host_header")):
        score += 20
    origin = c.get("origin_host") or c.get("host") or ""
    if is_domain_like(origin):
        score += 15
    elif is_ip_address(origin):
        score -= 25                      # bare-IP origin: usually no CDN
    if c["port"] in CF_HTTPS_PORTS:
        score += 25
    elif c["port"] in CF_HTTP_PORTS:
        score += 20
    else:
        score -= 10
    if c.get("path") not in ("", "/"):
        score += 10
    score += min(15, c.get("source_count", 0) * 3)
    score += min(15, c.get("age_days", 0) / 2)
    score += min(10, c.get("prior_times_seen", 0) * 3)
    if c.get("prior_best_lat"):
        score += 10
    score -= min(20, c.get("dead_count", 0) * 5)
    c["cdn_score"] = round(score, 1)
    return c["cdn_score"]

def custom_variant_identity(c, custom):
    return (c["proto"], c.get("cred", ""), (c.get("sni") or "").lower(),
            (c.get("host_header") or "").lower(), c.get("path", ""),
            int(c["port"]), str(custom).lower())

def custom_ip_variant(cfg, custom, sni_override=None, host_override=None,
                      port_override=None, kind="base"):
    """Same config, address replaced by the user's custom IP/domain.
    SNI and WS Host header stay original -- that is what lets a CDN
    (e.g. Cloudflare) route it to the right origin. Fallback kinds may
    swap which name is used as SNI vs Host, or move to port 443."""
    if cfg["proto"] not in WS_PROTOS:
        return None
    origin_host = cfg.get("origin_host") or cfg["host"]
    eff_sni = sni_override or cfg.get("sni") or origin_host
    eff_host = host_override or cfg.get("host_header") or eff_sni
    port = int(port_override or cfg["port"])
    v = dict(cfg)
    v["sources"] = set(cfg["sources"])
    v["outbound"] = json.loads(json.dumps(cfg["outbound"]))
    v["outbound"]["server"] = custom
    v["outbound"]["server_port"] = port
    if v["outbound"].get("tls"):
        v["outbound"]["tls"]["server_name"] = eff_sni
    tr = v["outbound"].get("transport") or {}
    if tr.get("type") == "ws":
        tr.setdefault("headers", {})
        tr["headers"]["Host"] = eff_host
    v["host"] = custom
    v["port"] = port
    v["sni"] = eff_sni
    v["host_header"] = eff_host
    v["origin_host"] = origin_host
    v["custom_ip"] = custom
    v["custom_variant_kind"] = kind
    v["cdn_score"] = cfg.get("cdn_score", 0)
    v["tcp_ms"] = v["lat"] = v["speed_mbps"] = None
    v["upload_mbps"] = v["loaded_lat_ms"] = v["loss_rate"] = None
    v["jitter"] = None
    v["lat_samples"] = []; v["probes"] = v["probe_ok"] = 0; v["stability_ok"] = None
    v["ok_rounds"] = v["rounds"] = 0
    v["exit_ip"] = v["exit_loc"] = v["exit_country"] = ""
    v["exit_asn"] = v["exit_org"] = ""
    v["fingerprint"] = sha(cfg["fingerprint"] + "@" + str(custom) + "|" + kind
                           + "|" + eff_sni.lower() + "|" + eff_host.lower()
                           + "|" + str(port))
    uri_host = f"[{custom}]" if ":" in str(custom) and not str(custom).startswith("[") else str(custom)
    if cfg["proto"] == "vmess" and "@" not in cfg["uri"][8:].split("#")[0]:
        try:
            j = json.loads(b64decode_loose(cfg["uri"][8:].split("#")[0]))
            j["add"] = custom
            j["port"] = str(port)
            j["host"] = eff_host
            j["sni"] = eff_sni
            v["uri"] = "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
        except Exception:
            v["uri"] = cfg["uri"]
    else:
        base, _, frag = cfg["uri"].partition("#")
        base = re.sub(r"(@)(?:\[[^\]]+\]|[^/@:?#]+)(?::\d+)?",
                      lambda m: m.group(1) + uri_host + f":{port}", base, count=1)
        head, _, query = base.partition("?")
        q = {k: vals[0] for k, vals in urllib.parse.parse_qs(query).items()}
        q["host"] = eff_host
        if cfg.get("tls"):
            q["sni"] = eff_sni
        v["uri"] = head + "?" + urllib.parse.urlencode(q) + (("#" + frag) if frag else "")
    return v

def prepare_custom_origins(origins):
    """Rank WS origins by CDN-likelihood, drop identity clones, then order
    for diversity: first few per origin SNI/Host first, clones later, so
    one server's 500 copies cannot fill the target."""
    best = {}
    for c in origins:
        if c["proto"] not in WS_PROTOS:
            continue
        cdn_likelihood(c)
        key = (c["proto"], c.get("cred", ""), (c.get("sni") or "").lower(),
               (c.get("host_header") or "").lower(), c.get("path", ""),
               int(c["port"]), (c.get("origin_host") or c["host"]).lower())
        old = best.get(key)
        if old is None or (c["cdn_score"], c.get("source_count", 0)) > \
                (old["cdn_score"], old.get("source_count", 0)):
            best[key] = c
    ranked = sorted(best.values(),
                    key=lambda c: (-c["cdn_score"], -c.get("source_count", 0),
                                   -c.get("age_days", 0)))
    occ = collections.Counter()
    decorated = []
    for c in ranked:
        okey = (c.get("sni") or c.get("host_header")
                or c.get("origin_host") or c["host"]).lower()
        decorated.append((occ[okey] // 3, -c["cdn_score"], c))
        occ[okey] += 1
    decorated.sort(key=lambda x: (x[0], x[1]))
    return [c for _, _, c in decorated]

def preflight_custom_ips(ips, candidate_ports=None, timeout=2.5):
    """TCP-reachability check per custom IP, reported early and clearly.
    Tries common CDN ports plus the ports candidates actually use."""
    ports = []
    for p in [443, 80, 8443, 8080] + list(candidate_ports or []) + \
            [2053, 2083, 2087, 2096, 8880]:
        p = int(p)
        if p not in ports:
            ports.append(p)
    ports = ports[:16]
    def check(job):
        ip, port = job
        try:
            with socket.create_connection((ip, port), timeout):
                return ip, port, True
        except Exception:
            return ip, port, False
    result = {ip: {"tested_ports": ports, "reachable_ports": [],
                   "reachable": False} for ip in ips}
    jobs = [(ip, p) for ip in ips for p in ports]
    if jobs:
        with ThreadPoolExecutor(max_workers=32) as ex:
            for ip, port, ok in ex.map(check, jobs):
                if ok:
                    result[ip]["reachable_ports"].append(port)
    for ip in ips:
        result[ip]["reachable_ports"].sort()
        result[ip]["reachable"] = bool(result[ip]["reachable_ports"])
        if result[ip]["reachable"]:
            log(f"Custom IP {ip}: reachable on ports "
                f"{result[ip]['reachable_ports']}")
        else:
            log(f"⚠️ Custom IP {ip}: NOT reachable on any tested port "
                f"{ports} -- check the IP is correct and online. "
                f"No configs can work through an unreachable IP.")
    return result

def _fallback_variants(origins, ips, seen_identities, limit_origins=None):
    """SNI/Host-swap and port-443 variants for promising origins whose
    base variant failed. Identity-deduped against everything tested."""
    out = []
    # v2.3: no hidden 400-origin cap. v2.2 reported "the whole pool,
    # including fallbacks, ran out" while fallbacks only ever looked at
    # the first 400 failed origins.
    for c in (origins if limit_origins is None else origins[:limit_origins]):
        sni, host = c.get("sni") or "", c.get("host_header") or ""
        origin = c.get("origin_host") or c["host"]
        tries = []
        if host and host.lower() != sni.lower():
            tries.append(dict(sni_override=host, kind="sni-from-host"))
            tries.append(dict(host_override=sni, kind="host-from-sni"))
        if is_domain_like(origin) and origin.lower() not in (sni.lower(), host.lower()):
            tries.append(dict(sni_override=origin, host_override=origin,
                              kind="sni-host-origin"))
        if c["port"] not in CF_HTTPS_PORTS | CF_HTTP_PORTS and c.get("tls"):
            tries.append(dict(port_override=443, kind="port-443"))
        for ip in ips:
            for kw in tries:
                v = custom_ip_variant(c, ip, **kw)
                if not v:
                    continue
                ident = custom_variant_identity(v, ip)
                if ident in seen_identities:
                    continue
                seen_identities.add(ident)
                out.append(v)
    return out

def hunt_custom_ip(origins, ips, target, deadline, tester=None,
                   preflight=None):
    """Dedicated custom-IP pipeline (v2.1): waves of CDN-likely variants
    across ALL supplied IPs from the start, fast 1-round probe then full
    confirm rounds for survivors, expanding deeper (and into SNI/Host
    fallbacks) until `target` PROVEN-WORKING configs are found or the
    pool/time runs out. Never pads with untested/original configs."""
    tester = tester or test_latency
    funnel = {ip: {"created": 0, "tested": 0, "alive": 0, "premium": 0,
                   "waves": 0,
                   "reachable": (preflight or {}).get(ip, {}).get("reachable")}
              for ip in ips}
    meta = {"target": target, "waves": 0, "pool_exhausted": False,
            "time_exhausted": False, "fallback_used": False,
            "origins_considered": 0, "cdn_likely_origins": 0}
    if not ips or target <= 0:
        return [], funnel, meta
    ordered = prepare_custom_origins(origins)
    meta["origins_considered"] = len(ordered)
    meta["cdn_likely_origins"] = sum(1 for c in ordered if c["cdn_score"] >= 60)
    log(f"Custom-IP hunt: target {target} proven-working via {ips}; "
        f"{len(ordered)} unique WS origins ranked by CDN-likelihood "
        f"({meta['cdn_likely_origins']} strongly CDN-likely)")
    working, working_ids = [], set()
    seen_identities, failed_origins = set(), []
    idx, wave = 0, 0
    chunk = max(120, min(900, (max(480, target * 10)) // max(1, len(ips))))
    fallback_queue = []
    while len(working) < target:
        if time.time() >= deadline:
            meta["time_exhausted"] = True
            break
        variants, batch_origins = [], []
        # Every 4th wave (and once the base pool is exhausted) try
        # SNI/Host fallbacks for high-CDN origins that failed base form.
        want_fallback = bool(failed_origins) and \
            (idx >= len(ordered) or (wave >= 3 and wave % 4 == 3))
        if want_fallback and not fallback_queue:
            fallback_queue = _fallback_variants(
                sorted(failed_origins, key=lambda c: -c["cdn_score"]),
                ips, seen_identities)
            if fallback_queue:
                meta["fallback_used"] = True
                log(f"Custom-IP fallbacks prepared: {len(fallback_queue)} "
                    f"SNI/Host/port variants")
        if fallback_queue and want_fallback:
            take = max(240, chunk * len(ips))
            variants, fallback_queue = fallback_queue[:take], fallback_queue[take:]
        elif idx < len(ordered):
            batch_origins = ordered[idx:idx + chunk]
            idx += len(batch_origins)
            for c in batch_origins:          # interleave IPs equally
                for ip in ips:
                    v = custom_ip_variant(c, ip)
                    if not v:
                        continue
                    ident = custom_variant_identity(v, ip)
                    if ident in seen_identities:
                        continue
                    seen_identities.add(ident)
                    variants.append(v)
        elif fallback_queue:
            take = max(240, chunk * len(ips))
            variants, fallback_queue = fallback_queue[:take], fallback_queue[take:]
        else:
            meta["pool_exhausted"] = True
            break
        if not variants:
            continue
        wave += 1
        meta["waves"] = wave
        for v in variants:
            funnel[v["custom_ip"]]["created"] += 1
            funnel[v["custom_ip"]]["tested"] += 1
            for src in v["sources"]:
                if src in SOURCE_STATS:
                    SOURCE_STATS[src]["tested"] += 1
        for ip in {v["custom_ip"] for v in variants}:
            funnel[ip]["waves"] += 1
        fast = tester(variants, deadline, rounds=1,
                      label=f"custom-ip wave {wave} probe", timeout=6)
        survivors = [c for c in fast if c.get("lat")]
        if survivors and time.time() < deadline:
            confirmed = tester(survivors, deadline, rounds=2,
                               label=f"custom-ip wave {wave} confirm",
                               timeout=8)
            by_fp = {c["fingerprint"]: c for c in confirmed if c.get("lat")}
            survivors = [by_fp.get(c["fingerprint"], c) for c in survivors]
        alive_origin_fps = set()
        for c in survivors:
            alive_origin_fps.add(c["fingerprint"].split("@")[0])
            if c["fingerprint"] not in working_ids:
                working_ids.add(c["fingerprint"])
                working.append(c)
        # remember failed origins for fallback waves (match by identity)
        if batch_origins:
            alive_keys = {(c["proto"], c.get("cred", ""),
                           (c.get("origin_host") or "").lower())
                          for c in survivors}
            for c in batch_origins:
                key = (c["proto"], c.get("cred", ""),
                       (c.get("origin_host") or c["host"]).lower())
                if key not in alive_keys and c["cdn_score"] >= 45:
                    failed_origins.append(c)
        log(f"custom-IP wave {wave}: {len(working)}/{target} working "
            f"(tested {len(variants)} variants this wave, "
            f"{len(survivors)} alive)")
        yield_rate = len(survivors) / max(1, len(variants))
        if yield_rate < 0.02 and chunk < 2400:
            chunk = min(2400, int(chunk * 1.8) + 1)   # dig deeper, faster
    for ip in ips:
        funnel[ip]["alive"] = sum(1 for c in working if c["custom_ip"] == ip)
    log(f"Custom-IP hunt finished: {len(working)}/{target} proven-working "
        f"in {wave} wave(s)"
        + (" [pool exhausted]" if meta["pool_exhausted"] else "")
        + (" [time budget reached]" if meta["time_exhausted"] else ""))
    return working, funnel, meta

def write_import_exports(outdir, cfgs, singbox_name, clash_names,
                         group_name="🏆 PREMIUM"):
    sb = {"log": {"level": "warn"},
          "inbounds": [{"type": "mixed", "tag": "mixed-in",
                        "listen": "127.0.0.1", "listen_port": 2080}],
          "outbounds": [{"type": "selector", "tag": "PROXY",
                         "outbounds": [f"{i+1}-{c['proto']}" for i, c in enumerate(cfgs)]}]
                       + [dict(c["outbound"], tag=f"{i+1}-{c['proto']}")
                          for i, c in enumerate(cfgs)]
                       + [{"type": "direct", "tag": "direct"}],
          "route": {"final": "PROXY", "auto_detect_interface": True}}
    with open(os.path.join(outdir, singbox_name), "w") as f:
        json.dump(sb, f, indent=1)
    clash = {"proxies": [clash_proxy(c, i + 1) for i, c in enumerate(cfgs)],
             "proxy-groups": [{"name": group_name, "type": "select",
                               "proxies": [display_name(c, i + 1)
                                           for i, c in enumerate(cfgs)]}]}
    clash_text = "\n".join(dump_yaml(clash)) + "\n"
    for fname in clash_names:
        with open(os.path.join(outdir, fname), "w") as f:
            f.write(clash_text)

# --------------------------------------------------------------------------
# Pakistan 4G profile (Telenor / Ufone)
#
# A GitHub runner is NOT in Pakistan and is NOT on Telenor or Ufone, so its
# raw ping mostly measures "how close is this server to GitHub?" -- which is
# why the old ranking put US servers on top. This profile does not fake a
# Pakistan ping. Instead it (1) makes sure servers on routes that are
# normally good from Pakistan actually reach the speed/stability tests,
# (2) stops giving extra credit for server speeds a slow 4G line can never
# use, (3) weights staying alive and steady much more than headline speed,
# and (4) writes a small, diverse shortlist for the only test that can
# measure Telenor/Ufone routing for real: the user's own phone.
# --------------------------------------------------------------------------
PAKISTAN_4G_PROFILE = "pakistan-4g-telenor-ufone"
STANDARD_PROFILE = "standard-github"

# Route points /30 by exit country. This is a routing prior, not a promised
# ping: Gulf and Singapore are normally Pakistan's shortest international
# routes, western Europe is longer but usually well peered, and North
# America is a backup. India is deliberately NOT scored like a neighbour,
# because Pakistan<->India traffic is often routed indirectly.
PAKISTAN_ROUTE_SCORE = {}
for _points, _codes in (
        (30, "PK"), (29, "AE OM"), (28, "QA BH KW"), (27, "SA"),
        (26, "SG"), (25, "MY"), (23, "IN"), (22, "LK BD NP TH IR"),
        (21, "ID VN HK TR"), (20, "TW EG IL JO LB CY"),
        (18, "DE NL FR BE CH AT IT"), (17, "GB IE PL CZ HU SK JP KR KZ"),
        (16, "ES PT BG RO RS HR SI LT LV EE UA RU"), (15, "FI SE NO DK AL GR"),
        (11, "AU ZA NZ"), (8, "US"), (7, "CA"), (4, "BR MX AR CL CO PE")):
    for _cc in _codes.split():
        PAKISTAN_ROUTE_SCORE[_cc] = _points

def exit_country_code(c):
    cc = (c.get("exit_country")
          or (c.get("exit_loc") or "").split("/")[0]).strip().upper()
    return cc if len(cc) == 2 and cc.isalpha() else ""

def pakistan_route_score(c):
    cc = exit_country_code(c)
    # Unknown country gets a neutral score: it is neither rewarded as
    # nearby nor thrown away, because the trace lookup can simply fail.
    score = PAKISTAN_ROUTE_SCORE.get(cc, 12 if not cc else 10)
    if c.get("custom_ip"):
        # The first hop is the supplied (usually anycast/CDN) address, which
        # from Pakistan normally lands on a nearby edge -- but the origin
        # behind it can still be far away, so this is a floor, not full marks.
        score = max(score, 19)
    c["route_score"] = score
    return score

def carrier_transport_score(c):
    """How friendly the transport/port is likely to be on mobile data /5.

    No claim is made that Telenor or Ufone blocks a particular protocol.
    TLS WebSocket on 443 looks most like ordinary HTTPS; Shadowsocks has low
    overhead; Hysteria2 is excellent on a lossy line when UDP is left alone,
    but mobile networks are the place UDP is most often shaped, so it is kept
    in the mix without being assumed to win.
    """
    port = int(c.get("port") or 0)
    if c["proto"] == "hysteria2":
        score = 3.5 if port == 443 else 3.0
    elif c.get("transport") == "ws" and c.get("tls"):
        score = 5.0 if port == 443 else 4.5 if port in CF_HTTPS_PORTS else 3.5
    elif c.get("transport") == "ws":
        score = 3.5 if port == 80 else 3.0
    elif c["proto"] == "ss":
        score = 4.5 if port == 443 else 3.5 if port in (80, 8443) else 2.5
    else:
        score = 3.0
    c["transport_score"] = score
    return score

def _reliability(c):
    probes = c.get("probes") or 0
    ok = c.get("probe_ok", c.get("ok_rounds", 0))
    reliability = (ok / probes) if probes else (1.0 if ok else 0.0)
    if c.get("stability_ok") is False:
        reliability *= 0.5
    return reliability

def pakistan_prelim_key(c):
    """Order before speed testing. Runner latency is only the last
    tie-breaker, so it compares similar routes with each other instead of
    letting a US server knock every Singapore server out of the final."""
    return (-pakistan_route_score(c), -_reliability(c),
            c["jitter"] if c.get("jitter") is not None else 999,
            c.get("lat") or 99999)

def select_pakistan_finalists(alive, wanted, custom_finalists):
    """Speed-test finalists for Pakistan, not for the GitHub runner.

    The old code took the lowest runner-latency configs per protocol, so in
    the 2026-12-12 run every Singapore/Hong Kong/Taiwan/Japan config was
    eliminated before the speed test. Here each protocol and each country
    keeps its best, one host cannot fill the list, and the best Pakistan
    routes are tested first if the time budget runs short.
    """
    chosen, seen = [], set()
    host_counts = collections.Counter()
    def add(cfgs, limit=None, cap_host=3):
        added = 0
        for c in cfgs:
            if limit is not None and added >= limit:
                break
            if c["fingerprint"] in seen:
                continue
            host = (c.get("host") or "").lower()
            if not c.get("custom_ip") and host_counts[host] >= cap_host:
                continue
            seen.add(c["fingerprint"])
            host_counts[host] += 1
            chosen.append(c)
            added += 1
    add(custom_finalists, cap_host=999)
    ordered = sorted([c for c in alive if not c.get("custom_ip")],
                     key=pakistan_prelim_key)
    for proto in wanted:
        add([c for c in ordered if c["proto"] == proto], limit=50)
    by_country = collections.defaultdict(list)
    for c in ordered:
        by_country[exit_country_code(c)].append(c)
    for cc in sorted(by_country,
                     key=lambda cc: -PAKISTAN_ROUTE_SCORE.get(cc, 12)):
        add(by_country[cc], limit=5)
    add([c for c in ordered if c["age_days"] >= 30], limit=50)
    custom = [c for c in chosen if c.get("custom_ip")]
    general = sorted([c for c in chosen if not c.get("custom_ip")],
                     key=pakistan_prelim_key)
    # v2.3: interleave 2 general : 1 custom instead of speed-testing up to
    # 200 custom-IP configs first. If the clock runs short, both lists have
    # real speed data and the best Pakistan routes are not starved.
    out = []
    while general or custom:
        out.extend(general[:2]); general = general[2:]
        out.extend(custom[:1]); custom = custom[1:]
    return out

def pakistan_4g_shortlist(ranked, limit=20):
    """A phone-sized shortlist with real fallbacks: not 20 copies of one
    server, one country or one protocol, so one bad Telenor/Ufone route
    does not kill the whole list. Caps are relaxed rather than returning a
    short list when the harvest was thin."""
    chosen, seen = [], set()
    hosts, countries, protos, asns = (collections.Counter() for _ in range(4))
    # A config that died during the run never goes on the phone list while
    # any still-alive alternative exists (v2.2 could include it).
    pool = [c for c in ranked if c.get("stability_ok") is not False] or ranked
    for cap_host, cap_country, cap_proto, cap_asn in ((2, 6, 8, 5),
                                                      (3, 10, 20, 10),
                                                      (999, 999, 999, 999)):
        for c in pool:
            if len(chosen) >= limit:
                return chosen
            host = (c.get("host") or "").lower()
            cc = exit_country_code(c) or "?"
            asn = c.get("exit_asn") or ""
            if (c["fingerprint"] in seen or hosts[host] >= cap_host
                    or countries[cc] >= cap_country
                    or protos[c["proto"]] >= cap_proto
                    or (asn and asns[asn] >= cap_asn)):
                continue
            seen.add(c["fingerprint"])
            hosts[host] += 1
            countries[cc] += 1
            protos[c["proto"]] += 1
            if asn:
                asns[asn] += 1
            chosen.append(c)
    return chosen

PAKISTAN_SCORE_FORMULA = (
    "Pakistan 4G score /100 = route from Pakistan 30 (Gulf/Singapore best, "
    "western Europe next, North America only a backup) + reliability across "
    "all probes 20 + jitter 10 + download 15 (FULL marks at 25 Mbps -- a "
    "900 Mbps server earns nothing extra on slow 4G) + upload 4 (full at "
    "8 Mbps) + latency under load 4 + mobile-friendly transport/port 5 + "
    "proven age 7 + seen-in-many-sources trust 3 + not-extremely-slow-to-"
    "answer 2. The GitHub runner's raw ping is deliberately almost ignored: "
    "it measures distance to GitHub, not distance to Pakistan, and no "
    "Pakistan ping is invented. Unmeasured speed/upload/loaded latency "
    "score a low neutral value, never a faked fast one.")

SCORE_FORMULA = (
    "Score /100 = latency 30 + download speed 25 + upload 5 + jitter 8 + "
    "reliability (successful probes / all probes, halved if the stability "
    "re-test failed) 12 + loaded-latency ratio 5 + proven age 10 + "
    "seen-in-many-sources trust 5. Upload and loaded latency score a "
    "neutral half when they could not be measured (marked '-' in the "
    "report) -- unmeasured is never faked as fast or slow.")

def score_cfg_pakistan_4g(c):
    c["score_profile"] = PAKISTAN_4G_PROFILE
    route = pakistan_route_score(c)
    reliability = _reliability(c)
    jitter_score = max(0, 10 * (1 - (c.get("jitter") or 0) / 120))
    spd = c.get("speed_mbps") or 0
    # Full marks at 25 Mbps down / 8 Mbps up. Above that the 4G line, not
    # the server, is the bottleneck -- and the runner-to-server path also
    # flatters servers that merely sit near GitHub.
    spd_score = 15 * min(spd, 25) / 25 if spd else 3.0
    up = c.get("upload_mbps") or 0
    up_score = 4 * min(up, 8) / 8 if up else 1.5
    loaded = c.get("loaded_lat_ms")
    if loaded and c.get("lat"):
        ratio = loaded / max(c["lat"], 1)
        loaded_score = max(0, 4 * (1 - (ratio - 1) / 4))
    else:
        loaded_score = 2.0                      # neutral: not measured
    lat = c.get("lat") or 99999
    # Only an extreme answer time loses anything. A Singapore server taking
    # ~900 ms for a full HTTPS request FROM A US RUNNER is not a slow server.
    responsive = 2.0 if lat <= 1500 else 1.0 if lat <= 3000 else 0.0
    # Failures are punished extra (reliability ** 1.5): on unstable 4G a
    # server that already drops probes on a fast wired runner will feel
    # much worse on the phone, so it must not ride its country into the top.
    c["score"] = round(route + 20 * reliability ** 1.5 + jitter_score + spd_score
                       + up_score + loaded_score + carrier_transport_score(c)
                       + 7 * min(c["age_days"], 30) / 30
                       + min(3, c.get("source_count", 0) / 30)
                       + responsive, 1)
    loss = c.get("loss_rate")
    if (c["score"] >= 75 and spd >= 12 and c["ok_rounds"] >= 3
            and (loss is None or loss <= 0.2)
            and c.get("stability_ok") is not False):
        c["tier"] = "S-PREMIUM"
    elif (c["score"] >= 60 and c["ok_rounds"] >= 2
            and (loss is None or loss <= 0.34)
            and c.get("stability_ok") is not False):
        c["tier"] = "A"
    elif c["ok_rounds"] >= 1:
        c["tier"] = "B"
    return c

def score_cfg(c, max_lat, min_speed, profile=STANDARD_PROFILE):
    if profile == PAKISTAN_4G_PROFILE:
        return score_cfg_pakistan_4g(c)
    c["score_profile"] = STANDARD_PROFILE
    lat = c["lat"] or 9999
    lat_score = max(0, 30 * (1 - lat / (max_lat * 2)))
    jit_score = max(0, 8 - (c["jitter"] or 0) / 12.5)
    spd = c["speed_mbps"] or 0
    spd_score = min(25, 25 * spd / max(min_speed * 3, 1)) if spd else 6
    up = c.get("upload_mbps")
    up_score = min(5, 5 * up / max(min_speed, 1)) if up else 2.5
    probes = c.get("probes") or 0
    ok = c.get("probe_ok", c.get("ok_rounds", 0))
    reliability = (ok / probes) if probes else (1.0 if ok else 0.0)
    if c.get("stability_ok") is False:
        reliability *= 0.5
    rel_score = 12 * reliability
    loaded = c.get("loaded_lat_ms")
    if loaded and c["lat"]:
        ratio = loaded / max(c["lat"], 1)      # 1.0 = no slowdown under load
        loaded_score = max(0, 5 * (1 - (ratio - 1) / 4))
    else:
        loaded_score = 2.5                      # neutral: not measured
    age_score = min(10, c["age_days"] / 3)      # 30 days = full marks
    trust = min(5, c["source_count"])
    c["score"] = round(lat_score + spd_score + up_score + jit_score
                       + rel_score + loaded_score + age_score + trust, 1)
    strict = c["proto"] in ("ss", "hysteria2")  # no compromise for these two
    lat_bar = max_lat * (0.85 if strict else 1.0)
    spd_bar = min_speed * (1.5 if strict else 1.0)
    loss = c.get("loss_rate")
    if (c["ok_rounds"] >= 3 and lat <= lat_bar and spd >= spd_bar
            and (loss is None or loss <= 0.34)
            and c.get("stability_ok") is not False):
        c["tier"] = "S-PREMIUM"
    elif c["ok_rounds"] >= 2 and lat <= max_lat and (not spd or spd >= min_speed):
        c["tier"] = "A"
    elif c["ok_rounds"] >= 1:
        c["tier"] = "B"
    return c

def display_name(c, rank):
    bits = [f"#{rank}", c["tier"] or "OK", c["proto"].upper()]
    if c.get("score_profile") == PAKISTAN_4G_PROFILE:
        # No runner ms/Mbps in the name: "936ms" for Singapore was the
        # distance to GitHub, and would only mislead on the phone.
        bits.append(f"PK4G-{round(c['score'])}")
    else:
        if c["lat"]:
            bits.append(f"{round(c['lat'])}ms")
        if c["speed_mbps"]:
            bits.append(f"{round(c['speed_mbps'])}Mbps")
    loc = c.get("exit_country") or (c["exit_loc"].split("/")[0] if c["exit_loc"] else "")
    if loc:
        bits.append(loc)
    return "🏆-" + "-".join(bits)

def clash_proxy(c, rank):
    """Convert our sing-box outbound back to a Clash/Mihomo proxy dict."""
    ob, proto = c["outbound"], c["proto"]
    p = {"name": display_name(c, rank), "server": ob.get("server", c["host"]),
         "port": int(ob.get("server_port", c["port"])), "udp": True}
    tls = ob.get("tls") or {}
    if proto in ("vless", "vmess"):
        p.update(type=proto, uuid=ob.get("uuid", ""))
        if proto == "vmess":
            p.update(cipher=ob.get("security", "auto"), alterId=ob.get("alter_id", 0))
    elif proto == "trojan":
        p.update(type="trojan", password=ob.get("password", ""))
    elif proto == "ss":
        p.update(type="ss", cipher=ob.get("method", ""), password=ob.get("password", ""))
        if ob.get("plugin"):
            p["plugin"] = ob["plugin"]
    elif proto == "hysteria2":
        p.update(type="hysteria2", password=ob.get("password", ""))
        if ob.get("obfs"):
            p["obfs"] = ob["obfs"].get("type", "")
            p["obfs-password"] = ob["obfs"].get("password", "")
    if tls.get("enabled"):
        p["tls"] = True
        if tls.get("server_name"):
            p["servername"] = tls["server_name"]
            p["sni"] = tls["server_name"]
        p["skip-cert-verify"] = bool(tls.get("insecure"))
    tr = ob.get("transport") or {}
    if tr.get("type") == "ws":
        p["network"] = "ws"
        headers = tr.get("headers") or {}
        p["ws-opts"] = {"path": tr.get("path", "/"),
                        **({"headers": headers} if headers else {})}
    return p

def dump_yaml(obj, indent=0):
    """Tiny YAML writer for the Clash export (no PyYAML dependency).
    Strings are JSON-quoted, which is valid YAML."""
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines += dump_yaml(v, indent + 1)
            elif isinstance(v, list):
                lines.append(f"{pad}{k}: []")
            else:
                lines.append(f"{pad}{k}: {json.dumps(v, ensure_ascii=False)}"
                             if isinstance(v, str) else
                             f"{pad}{k}: {str(v).lower() if isinstance(v, bool) else v}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                sub = dump_yaml(item, indent + 1)
                lines.append(f"{pad}- " + sub[0].strip())
                lines += sub[1:]
            else:
                lines.append(f"{pad}- {json.dumps(item, ensure_ascii=False)}"
                             if isinstance(item, str) else f"{pad}- {item}")
    return lines

def enrich_exit_info(cfgs, deadline, limit=200):
    """Exit country/ASN/org for finalists, looked up by exit IP.
    Best-effort only: any failure leaves blanks and never kills the run."""
    todo = [c for c in cfgs[:limit] if c.get("exit_ip") and not c.get("exit_asn")]
    def one(c):
        if time.time() > deadline:   # best-effort must never eat test time
            return
        ip = c["exit_ip"]
        try:
            data = fetch(f"https://ipwho.is/{ip}", timeout=8, json_out=True)
            if data and data.get("success") is not False:
                c["exit_country"] = data.get("country_code") or c["exit_country"]
                conn = data.get("connection") or {}
                if conn.get("asn"):
                    c["exit_asn"] = f"AS{conn['asn']}"
                c["exit_org"] = conn.get("org") or conn.get("isp") or ""
                return
        except Exception:
            pass
        try:
            data = fetch(f"http://ip-api.com/json/{ip}?fields=status,countryCode,as,org,isp",
                         timeout=8, json_out=True)
            if data and data.get("status") == "success":
                c["exit_country"] = data.get("countryCode") or c["exit_country"]
                c["exit_asn"] = (data.get("as") or "").split(" ")[0]
                c["exit_org"] = data.get("org") or data.get("isp") or ""
        except Exception:
            pass
    if todo and time.time() < deadline:
        with ThreadPoolExecutor(max_workers=16) as ex:
            list(ex.map(one, todo))
    for c in cfgs:
        if not c.get("exit_country") and c.get("exit_loc"):
            c["exit_country"] = c["exit_loc"].split("/")[0]
    return cfgs

def renamed_uri(c, rank):
    bits = [f"#{rank}", c["tier"] or "OK", c["proto"].upper()]
    if c["transport"] == "ws":
        bits.append("WS")
    if c.get("score_profile") == PAKISTAN_4G_PROFILE:
        bits.append(f"PK4G-{round(c['score'])}")
    else:
        if c["lat"]:
            bits.append(f"{round(c['lat'])}ms")
        if c["speed_mbps"]:
            bits.append(f"{round(c['speed_mbps'])}Mbps")
    if c["age_days"] >= 7:
        bits.append(f"{c['age_days']}d-old")
    if c["exit_loc"]:
        bits.append(c["exit_loc"].replace("/", "-"))
    if c["custom_ip"]:
        bits.append("via-" + c["custom_ip"])
    label = "🏆" + "-".join(bits)
    uri = c["uri"]
    if c["proto"] == "vmess" and "@" not in uri[8:].split("#")[0]:
        try:
            j = json.loads(b64decode_loose(uri[8:].split("#")[0]))
            j["ps"] = label
            return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
        except Exception:
            return uri
    return uri.split("#")[0] + "#" + urllib.parse.quote(label)

def write_outputs(outdir, ranked, args, stats, source_yield):
    os.makedirs(outdir, exist_ok=True)
    profile = getattr(args, "internet_profile", STANDARD_PROFILE)
    pk_shortlist = (pakistan_4g_shortlist(ranked)
                    if profile == PAKISTAN_4G_PROFILE else [])
    def dump(name, cfgs):
        lines = [renamed_uri(c, i + 1) for i, c in enumerate(cfgs)]
        with open(os.path.join(outdir, name), "w") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        return lines
    premium = [c for c in ranked if c["tier"] in ("S-PREMIUM", "A")]
    dump("premium_all.txt", premium)
    dump("top20.txt", ranked[:20])
    for proto in ALL_PROTOS:
        dump(f"premium_{proto}.txt",
             [c for c in premium if c["proto"] == proto][:args.top_per_protocol])
        dump(f"best_{proto}.txt",
             [c for c in ranked if c["proto"] == proto][:args.top_per_protocol])
    long_lived = [c for c in ranked if c["age_days"] >= args.min_age_days]
    dump("long_lived.txt", long_lived)
    dump("long_lived_30d.txt", [c for c in ranked if c["age_days"] >= 30])
    custom_ranked = [c for c in ranked if c["custom_ip"]]
    if args.custom_ips or custom_ranked:
        target = getattr(args, "custom_ip_target", 50)
        custom_top = custom_ranked[:target]
        dump("custom_ip_top.txt", custom_top)
        dump("custom_ip_premium.txt",
             [c for c in custom_ranked if c["tier"] in ("S-PREMIUM", "A")])
        dump("custom_ip_all_working.txt", custom_ranked)
        for ip in args.custom_ips:
            dump(f"custom_ip_{sanitize_filename(ip)}.txt",
                 [c for c in custom_ranked if c["custom_ip"] == ip][:target])
        # ready-to-import custom-IP subscription + sing-box / Clash exports
        text = "\n".join(renamed_uri(c, i + 1) for i, c in enumerate(custom_top))
        with open(os.path.join(outdir, "subscription_custom_ip.txt"), "w") as f:
            f.write(text + ("\n" if text else ""))
        with open(os.path.join(outdir, "subscription_custom_ip_base64.txt"), "w") as f:
            f.write(base64.b64encode(text.encode()).decode())
        write_import_exports(outdir, custom_top, "singbox_custom_ip.json",
                             ("clash_custom_ip.yaml", "mihomo_custom_ip.yaml"),
                             group_name="🏆 CUSTOM IP")
    # v2 ready-to-import subscriptions: plain + base64, all + per-protocol
    def write_sub(name, cfgs, b64=False):
        text = "\n".join(renamed_uri(c, i + 1) for i, c in enumerate(cfgs))
        with open(os.path.join(outdir, name), "w") as f:
            f.write(base64.b64encode(text.encode()).decode() if b64
                    else text + ("\n" if text else ""))
    write_sub("subscription.txt", premium)
    write_sub("subscription_base64.txt", premium, b64=True)
    write_sub("subscription_top20.txt", ranked[:20])
    if profile == PAKISTAN_4G_PROFILE:
        # The file to actually put on the phone: 20 at most, with different
        # hosts/countries/protocols so one bad carrier route is not fatal.
        dump("pakistan_4g_top20.txt", pk_shortlist)
        write_sub("subscription_pakistan_4g.txt", pk_shortlist)
        write_sub("subscription_pakistan_4g_base64.txt", pk_shortlist, b64=True)
    for proto in ALL_PROTOS:
        pc = [c for c in premium if c["proto"] == proto][:args.top_per_protocol]
        write_sub(f"subscription_{proto}.txt", pc)
        write_sub(f"subscription_{proto}_base64.txt", pc, b64=True)
    # top-by-country (only where exit country is actually known)
    by_country = collections.defaultdict(list)
    for c in ranked:
        cc = (c.get("exit_country") or "").strip().upper()
        if cc and len(cc) == 2:
            by_country[cc].append(c)
    if by_country:
        cdir = os.path.join(outdir, "by_country")
        os.makedirs(cdir, exist_ok=True)
        grouped = []
        for cc in sorted(by_country):
            lst = by_country[cc][:args.top_per_protocol]
            with open(os.path.join(cdir, f"top_{cc}.txt"), "w") as f:
                f.write("\n".join(renamed_uri(c, i + 1) for i, c in enumerate(lst)) + "\n")
            grouped.append(f"# {cc} ({len(by_country[cc])} working)")
            grouped += [renamed_uri(c, i + 1) for i, c in enumerate(lst)]
        with open(os.path.join(outdir, "top_by_country.txt"), "w") as f:
            f.write("\n".join(grouped) + "\n")
    grouped = []
    for proto in ALL_PROTOS:
        lst = [c for c in ranked if c["proto"] == proto][:args.top_per_protocol]
        if lst:
            grouped.append(f"# {proto} ({len(lst)})")
            grouped += [renamed_uri(c, i + 1) for i, c in enumerate(lst)]
    with open(os.path.join(outdir, "top_by_protocol.txt"), "w") as f:
        f.write("\n".join(grouped) + "\n")
    # sing-box + clash exports of the premium set
    sb = {"log": {"level": "warn"},
          "inbounds": [{"type": "mixed", "tag": "mixed-in",
                        "listen": "127.0.0.1", "listen_port": 2080}],
          "outbounds": [{"type": "selector", "tag": "PROXY",
                         "outbounds": [f"{i+1}-{c['proto']}" for i, c in enumerate(premium)]}]
                       + [dict(c["outbound"], tag=f"{i+1}-{c['proto']}")
                          for i, c in enumerate(premium)]
                       + [{"type": "direct", "tag": "direct"}],
          "route": {"final": "PROXY", "auto_detect_interface": True}}
    with open(os.path.join(outdir, "singbox.json"), "w") as f:
        json.dump(sb, f, indent=1)
    with open(os.path.join(outdir, "singbox_outbounds.json"), "w") as f:
        json.dump([dict(c["outbound"], tag=display_name(c, i + 1))
                   for i, c in enumerate(premium)], f, indent=1)
    # Clash / Mihomo ready-to-import YAML (premium set + selector group)
    clash = {"proxies": [clash_proxy(c, i + 1) for i, c in enumerate(premium)],
             "proxy-groups": [{"name": "🏆 PREMIUM", "type": "select",
                               "proxies": [display_name(c, i + 1)
                                           for i, c in enumerate(premium)]}]}
    clash_text = "\n".join(dump_yaml(clash)) + "\n"
    for fname in ("clash.yaml", "mihomo.yaml"):
        with open(os.path.join(outdir, fname), "w") as f:
            f.write(clash_text)
    with open(os.path.join(outdir, "START_HERE.txt"), "w") as f:
        if profile == PAKISTAN_4G_PROFILE:
            f.write("START HERE\n\n1. Put pakistan_4g_top20.txt on your phone.\n"
                    "2. Wi-Fi off. Test the list 2-3 times on Telenor, then "
                    "2-3 times on Ufone.\n3. Keep the ones that work every "
                    "time, not the one lucky lowest ping.\n\nEverything "
                    "else in this folder is optional extras and details. "
                    "report.md explains the run.\n")
        else:
            f.write("START HERE\n\nTry top20.txt first. report.md explains "
                    "the run; everything else is optional extras.\n")
    # detailed report
    with open(os.path.join(outdir, "report.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["rank", "tier", "proto", "transport", "host", "port", "latency_ms",
                    "jitter_ms", "probes", "probe_ok", "loss_rate", "loaded_lat_ms",
                    "speed_mbps", "upload_mbps", "stability_ok", "age_days",
                    "server_age_days", "exit_ip", "exit_country", "exit_asn",
                    "exit_org", "exit_loc", "custom_ip",
                    "sources_seen", "score", "internet_profile",
                    "pakistan_route_score", "transport_score", "uri"])
        for i, c in enumerate(ranked):
            w.writerow([i + 1, c["tier"], c["proto"], c["transport"], c["host"],
                        c["port"], round(c["lat"]) if c["lat"] else "",
                        round(c["jitter"] or 0), c.get("probes", 0),
                        c.get("probe_ok", 0),
                        c["loss_rate"] if c.get("loss_rate") is not None else "",
                        c.get("loaded_lat_ms") or "", c["speed_mbps"] or "",
                        c.get("upload_mbps") or "",
                        "" if c.get("stability_ok") is None else c["stability_ok"],
                        c["age_days"], c["server_age_days"], c["exit_ip"],
                        c.get("exit_country", ""), c.get("exit_asn", ""),
                        c.get("exit_org", ""), c["exit_loc"], c["custom_ip"],
                        c["source_count"], c["score"], profile,
                        c.get("route_score") if c.get("route_score") is not None else "",
                        c.get("transport_score") if c.get("transport_score") is not None else "",
                        renamed_uri(c, i + 1)])
    elapsed_min = round((time.time() - START) / 60, 1)
    lines = ["# 🏆 Premium Config Hunter v2.3 — report", "",
             f"**Internet profile: {profile}**", "",
             f"Run finished {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} "
             f"in {elapsed_min} minutes (you chose {args.duration_minutes} minutes; "
             f"testing stops early enough to always leave time to write these files).",
             "",
             "> **Minutes budget (private repo, GitHub Free):** both of your "
             "workflows share ONE pool of 2,000 free minutes/month. A weekly "
             "180-minute hunt uses ~720/month; 60 minutes every 2 days uses "
             "~900/month. Do NOT run 180 minutes daily on a private repo "
             "(~5,400/month).", "",
             "## How the score works", "",
             PAKISTAN_SCORE_FORMULA if profile == PAKISTAN_4G_PROFILE
             else SCORE_FORMULA, ""]
    for k, v in stats.items():
        lines.append(f"- **{k}:** {v}")
    lines += ["", "## Top 30 (real traffic tested through sing-box)", "",
              "| # | Tier | Proto | Runner latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |",
              "|---|------|-------|---------|--------|------|--------|------|----|-----|------|-------|"]
    for i, c in enumerate(ranked[:30]):
        loss = f"{round(c['loss_rate']*100)}%" if c.get("loss_rate") is not None else "-"
        lines.append(f"| {i+1} | {c['tier']} | {c['proto']} | "
                     f"{round(c['lat'])}ms | {round(c['jitter'] or 0)}ms | {loss} | "
                     f"{c.get('loaded_lat_ms') or '-'} | {c['speed_mbps'] or '-'} Mbps | "
                     f"{c.get('upload_mbps') or '-'} | {c['age_days']}d | "
                     f"{c.get('exit_country') or c['exit_loc'] or '-'}"
                     f"{(' ' + c['exit_asn']) if c.get('exit_asn') else ''} | {c['score']} |")
    lines += ["", "'-' means not measured (e.g. upload endpoint refused, or the "
              "download finished before a loaded-latency probe could run) — "
              "never invented."]
    if profile == PAKISTAN_4G_PROFILE:
        lines += ["", "## 🇵🇰 The last test can only happen on your phone", "",
                  f"Import **`pakistan_4g_top20.txt`** ({len(pk_shortlist)} "
                  "configs, mixed hosts/countries/protocols) -- not the "
                  "whole harvest. GitHub is not in Pakistan and is not on "
                  "Telenor or Ufone, so it can prove a server is alive, "
                  "steady and on a good route from Pakistan, but it cannot "
                  "measure your SIM's routing, signal or congestion.", "",
                  "1. On **Telenor** data (Wi-Fi off), URL-test the list "
                  "2-3 times. Keep the ones that succeed every time, not "
                  "the one lucky lowest ping.",
                  "2. Switch to **Ufone** and do the same. The winner can "
                  "genuinely be different on each SIM.",
                  "3. Use your top 3-5 stable ones. If Hysteria2 is dead "
                  "or crawling on one SIM but Shadowsocks/WS works, that "
                  "SIM is shaping UDP -- just use the TCP ones there.",
                  "4. Ignore the Runner latency column when comparing "
                  "countries: a big number for Singapore means far from "
                  "GitHub, not far from you.", ""]
    # ---- custom-IP funnel: target, per-IP counts, honest shortfall ----
    funnel = getattr(args, "custom_funnel", None) or {}
    invalid_ips = getattr(args, "custom_ips_invalid", None) or []
    if args.custom_ips or invalid_ips or funnel:
        target = getattr(args, "custom_ip_target", 50)
        custom_ranked = [c for c in ranked if c["custom_ip"]]
        custom_premium = [c for c in custom_ranked
                          if c["tier"] in ("S-PREMIUM", "A")]
        met = len(custom_ranked) >= target
        lines += ["", "## Custom IP target", "",
                  f"**Target: {target} proven-working custom-IP configs. "
                  f"Got: {len(custom_ranked)} — target met: "
                  f"{'YES ✅' if met else 'NO ❌'}** "
                  f"({len(custom_premium)} of them are S-PREMIUM/A premium; "
                  f"the premium subset can be smaller than the target — "
                  f"working-but-slower configs still count toward the "
                  f"target, and the list is never padded with untested or "
                  f"original-address configs.)", ""]
        if invalid_ips:
            lines.append("**Ignored custom-IP entries (fix these and re-run):**")
            lines += [f"- `{e['entry']}` — {e['reason']}" for e in invalid_ips]
            lines.append("")
        if funnel:
            lines += ["| Custom IP | Reachable? | Variants tested | Working | Premium |",
                      "|---|---|---|---|---|"]
            for ip, fn in funnel.items():
                prem = sum(1 for c in custom_premium if c["custom_ip"] == ip)
                reach = ("yes" if fn.get("reachable") else
                         "NO ⚠️" if fn.get("reachable") is False else "?")
                lines.append(f"| {ip} | {reach} | {fn.get('tested', 0)} | "
                             f"{sum(1 for c in custom_ranked if c['custom_ip'] == ip)} "
                             f"| {prem} |")
            lines.append("")
        if not met:
            meta = getattr(args, "custom_meta", None) or {}
            reasons = []
            if funnel and all(fn.get("reachable") is False
                              for fn in funnel.values()):
                reasons.append("the custom IP itself was unreachable on "
                               "every tested port — no config can work "
                               "through an offline/wrong IP")
            if meta.get("pool_exhausted"):
                reasons.append("the whole harvested WS pool (including "
                               "SNI/Host fallbacks) was tested and ran out")
            if meta.get("time_exhausted"):
                reasons.append("the custom-IP time budget ran out before "
                               "the target was reached")
            if meta.get("cdn_likely_origins") is not None and \
                    meta.get("cdn_likely_origins", 0) < target:
                reasons.append(f"only {meta.get('cdn_likely_origins', 0)} "
                               f"strongly CDN-likely origins were in the "
                               f"pool — most public WS configs sit on "
                               f"direct origins that can never work "
                               f"through a swapped IP")
            if not reasons:
                reasons.append("not enough CDN-fronted configs in this "
                               "harvest worked through that IP")
            lines += ["**Why short:** " + "; ".join(reasons) + ".", "",
                      "**Exact next settings to try:** mode "
                      "`custom-ip-focus`, duration `180` (or `300` if your "
                      "minutes allow), custom-IP target as-is, and add a "
                      "second known-good CDN IP in the same box "
                      "(comma-separated) — or lower the target to `20` "
                      "for a quick win. Type just the IP, e.g. "
                      "`104.16.1.1` — no `https://`, no port, no path.", ""]
    lines += ["", "## Source yield (fetched → unique → tested → premium)", "",
              "| Source | Fetched | Extracted | New unique | Tested | Premium |",
              "|--------|---------|-----------|------------|--------|---------|"]
    for src, st in sorted(SOURCE_STATS.items(),
                          key=lambda kv: (-kv[1].get("premium", 0),
                                          -kv[1].get("tested", 0)))[:20]:
        lines.append(f"| {src} | {st.get('fetched',0)} | {st.get('extracted',0)} | "
                     f"{st.get('unique_new',0)} | {st.get('tested',0)} | {st.get('premium',0)} |")
    zero = [src for src, st in SOURCE_STATS.items()
            if st.get("fetched") and st.get("tested", 0) >= 20 and not st.get("premium")]
    if zero:
        lines += ["", f"**{len(zero)} source(s) produced 0 premium configs from "
                  "20+ tested this run.** They are automatically moved to the "
                  "back of the queue next run (deprioritised, not deleted). "
                  "If a source you added yourself stays at zero for several "
                  "runs, you can delete its line from hunter/sources.txt:"]
        lines += [f"- {src}" for src in zero[:15]]
    lines += ["", "> Latency/speed were measured from the GitHub runner "
              "(usually US/EU), so your latency from home will differ — "
              "use the ranking, then re-test the top few in your own client. "
              "Free public configs can see your traffic metadata: never use "
              "them for banking or logins you care about."]
    report = "\n".join(lines)
    with open(os.path.join(outdir, "report.md"), "w") as f:
        f.write(report)
    return report

# --------------------------------------------------------------------------
# Main pipeline
# --------------------------------------------------------------------------
def harvest(urls, pool, stats, label):
    """Fetch URLs, extract configs, merge into pool by fingerprint."""
    results = fetch_many(urls)
    new = 0
    for url, text in results.items():
        st = SOURCE_STATS.setdefault(url, {"fetched": 0, "failed": 0, "extracted": 0,
                                           "unique_new": 0, "dropped_non_ws": 0,
                                           "tested": 0, "premium": 0})
        if not text:
            stats["sources_failed"] += 1
            st["failed"] += 1
            continue
        stats["sources_fetched"] += 1
        st["fetched"] += 1
        for c in extract_configs(text, url):
            st["extracted"] += 1
            if c["proto"] in WS_PROTOS and c["transport"] != "ws":
                stats["dropped_non_ws"] += 1
                st["dropped_non_ws"] += 1
                continue
            old = pool.get(c["fingerprint"])
            if old:
                old["sources"] |= c["sources"]
            else:
                pool[c["fingerprint"]] = c
                new += 1
                st["unique_new"] += 1
    log(f"{label}: +{new} new unique configs (pool={len(pool)})")
    return results

def select_candidates(pool, cap, per_host_cap=25):
    """Round-robin by protocol, fastest TCP first, diversity-capped per host,
    so one giant provider can't crowd out hysteria2/shadowsocks."""
    by_proto = collections.defaultdict(list)
    for c in pool:
        by_proto[c["proto"]].append(c)
    for proto in by_proto:
        # v2: previously-good / long-lived / new configs first, repeatedly
        # dead endpoints last, then fastest TCP. See priority in main().
        by_proto[proto].sort(key=lambda c: (-c.get("priority", 0),
                                            c["tcp_ms"] is None, c["tcp_ms"] or 0,
                                            -c["source_count"]))
    chosen, host_count = [], collections.Counter()
    idx = collections.Counter()
    while len(chosen) < cap:
        progressed = False
        for proto in ALL_PROTOS:
            lst = by_proto.get(proto, [])
            while idx[proto] < len(lst):
                c = lst[idx[proto]]; idx[proto] += 1
                if host_count[c.get("origin_host") or c["host"]] >= per_host_cap:
                    continue
                host_count[c.get("origin_host") or c["host"]] += 1
                chosen.append(c)
                progressed = True
                break
            if len(chosen) >= cap:
                break
        if not progressed:
            break
    return chosen

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration-minutes", type=int, default=180)
    ap.add_argument("--mode", default="everything")
    ap.add_argument("--internet-profile", default=PAKISTAN_4G_PROFILE,
                    choices=[PAKISTAN_4G_PROFILE, STANDARD_PROFILE],
                    help="rank for Pakistan 4G (default) or the old "
                         "GitHub-runner ranking")
    ap.add_argument("--custom-ips", default="")
    ap.add_argument("--custom-ip-target", type=int, default=50,
                    help="proven-working custom-IP configs to hunt for")
    ap.add_argument("--protocols", default="all")
    ap.add_argument("--top-per-protocol", type=int, default=50)
    ap.add_argument("--max-latency-ms", type=int, default=400)
    ap.add_argument("--min-speed-mbps", type=int, default=20)
    ap.add_argument("--min-age-days", type=int, default=30)
    ap.add_argument("--sources", default="hunter/sources.txt")
    ap.add_argument("--extra-sources", default="")
    ap.add_argument("--ledger", default="hunter/history-ledger.json")
    ap.add_argument("--outdir", default="output")
    ap.add_argument("--quick-test", action="store_true",
                    help="harvest seeds only, print counts, exit (for debugging)")
    args = ap.parse_args()
    raw_custom_ips = args.custom_ips
    args.custom_ips, args.custom_ips_invalid = normalize_custom_ips(raw_custom_ips)
    args.custom_ip_target = max(1, args.custom_ip_target)
    args.custom_funnel, args.custom_meta = {}, {}
    for e in args.custom_ips_invalid:
        log(f"⚠️ Ignoring custom-IP entry {e['entry']!r}: {e['reason']}. "
            f"Type just the IP, e.g. 104.16.1.1 (no https://, no port).")
    wanted = {"all": ALL_PROTOS, "ws-trio": ["vless", "vmess", "trojan"],
              "hy2-ss": ["hysteria2", "ss"]}.get(args.protocols, ALL_PROTOS)
    if args.custom_ips and args.mode == "custom-ip-focus":
        wanted = [p for p in wanted if p in WS_PROTOS] or ["vless", "vmess", "trojan"]

    total = args.duration_minutes * 60
    reserve = max(180, min(600, int(total * 0.04)))  # always leave output time
    deadline_all = START + total - reserve        # minutes guard (v2)
    t_harvest = START + total * 0.22
    t_prefilter = START + total * 0.32
    t_latency = START + total * 0.72
    t_speed = START + total * 0.88
    if args.custom_ips and args.mode == "custom-ip-focus":
        t_latency = START + total * 0.84   # custom pipeline is the main job
        t_speed = START + total * 0.93
    elif args.custom_ips:
        t_latency = START + total * 0.76
        t_speed = START + total * 0.90
    stats = collections.Counter()
    pool = {}

    if args.mode == "custom-ip-focus" and not args.custom_ips:
        log("⚠️ custom-ip-focus mode but no valid custom IP was entered. "
            "Stopping now to save your minutes. Re-run and type just the "
            "IP, e.g. 104.16.1.1 (comma-separate several).")
        stats["custom_ip_error"] = ("no valid custom IP entered: "
                                    + (raw_custom_ips or "(empty)"))
        write_outputs(args.outdir, [], args, dict(stats), {})
        return
    seeds = []
    try:
        with open(args.sources) as f:
            seeds = [ln.strip() for ln in f
                     if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        pass
    seeds += [s.strip() for s in args.extra_sources.split(",") if s.strip()]
    ledger = load_ledger(args.ledger)             # v2: state from past runs
    seeds = order_sources_by_yield(seeds, ledger)  # best sources first

    # ---- Round 1: seed sources + catalog expansion (sources of sources) ----
    log(f"Mode={args.mode} internet={args.internet_profile} "
        f"duration={args.duration_minutes}min "
        f"custom_ips={args.custom_ips or '-'} "
        f"custom_ip_target={args.custom_ip_target if args.custom_ips else '-'} "
        f"protocols={wanted}")
    results = harvest(seeds, pool, stats, "round 1 seeds")
    catalog_urls = []
    for text in results.values():
        if text:
            catalog_urls += extract_catalog_urls(text)
    catalog_urls = [u for u in dict.fromkeys(catalog_urls) if u not in seeds]
    if catalog_urls and not args.quick_test:
        # A catalog can list 1000+ subscription URLs; fetch them all in waves.
        catalog_urls = order_sources_by_yield(catalog_urls, ledger)
        stats["catalog_urls_found"] = len(catalog_urls)
        log(f"Catalog expansion: {len(catalog_urls)} subscription URLs found")
        wave = 400
        # v2.3: no fixed 2,400-URL cap -- the harvest deadline is the limit,
        # so a long run that harvests fast keeps digging instead of stopping
        # at an arbitrary number and finishing an hour early.
        for i in range(0, len(catalog_urls), wave):
            if time.time() > t_harvest:
                stats["catalog_urls_skipped_for_time"] = len(catalog_urls) - i
                log("Harvest time budget reached during catalog expansion")
                break
            harvest(catalog_urls[i:i + wave], pool, stats,
                    f"round 2 catalog wave {i//wave+1}")

    if args.quick_test:
        counts = collections.Counter(c["proto"] for c in pool.values())
        print("QUICK TEST pool:", dict(counts), "total", len(pool), dict(stats))
        return

    # ---- Longevity archaeology (runs while pool is already big) ----
    fp_age, ep_age = ({}, {})
    if args.mode in ("everything", "long-lived-30d", "premium-hunt"):
        fp_age, ep_age = history_snapshots(min(t_harvest + total * 0.08, deadline_all))

    # ---- Round 3: GitHub-wide discovery of brand-new repos ----
    if time.time() < t_harvest:
        discovered = discover_github(t_harvest)
        fresh = [u for u in discovered if u not in seeds]
        for i in range(0, len(fresh), 400):
            if time.time() > t_harvest + total * 0.05:
                break
            harvest(fresh[i:i + 400], pool, stats, f"round 3 discovery wave {i//400+1}")

    # ---- Round 4: re-fetch the freshest seeds (they update every ~15 min) ----
    if total >= 3600 and time.time() < t_harvest + total * 0.08:
        harvest(seeds[:25], pool, stats, "round 4 fresh re-fetch")

    cfgs = [c for c in pool.values() if c["proto"] in wanted]
    for c in cfgs:
        c["source_count"] = len(c["sources"])
        c["age_days"] = max(fp_age.get(c["fingerprint"], 0),
                            ledger_age_days(ledger.get(c["fingerprint"], {})))
        c["server_age_days"] = ep_age.get(c["endpoint"], 0)
        if c["age_days"] == 0 and c["server_age_days"] >= 30:
            c["age_days"] = 0   # same server, new credential: noted separately
        entry = ledger.get(c["fingerprint"]) or {}
        c["prior_times_seen"] = entry.get("times_seen", 0)
        c["prior_best_lat"] = entry.get("best_lat")
        c["is_new"] = not entry
        dead = ledger_meta(ledger)["dead_endpoints"].get(c["endpoint"]) or {}
        c["dead_count"] = dead.get("count", 0)
        # v2 incremental priority: proven-good and long-lived first, brand
        # new next (discovery), repeatedly-dead endpoints last.
        c["priority"] = (
            min(30, c["prior_times_seen"] * 6)
            + (20 if c["age_days"] >= 30 else min(10, c["age_days"]))
            + (8 if c["is_new"] else 0)
            + min(10, c["source_count"] * 2)
            + (10 if c["prior_best_lat"] and c["prior_best_lat"] <= args.max_latency_ms else 0)
            - min(40, c["dead_count"] * 10))
    stats["unique_configs_harvested"] = len(cfgs)
    stats["previously_known_configs"] = sum(1 for c in cfgs if not c["is_new"])
    stats["brand_new_configs"] = sum(1 for c in cfgs if c["is_new"])
    log("Pool by protocol: " + str(dict(collections.Counter(c['proto'] for c in cfgs))))
    log(f"Known 30+ day configs in pool: {sum(1 for c in cfgs if c['age_days']>=30)}")

    # ---- Dedicated custom-IP pipeline (v2.1): reserved time, waves until
    #      the target number of PROVEN-WORKING configs is reached. Custom
    #      variants are NOT thrown into the general queue to starve. ----
    custom_alive = []
    if args.custom_ips:
        ws_origins = [c for c in cfgs if c["proto"] in WS_PROTOS]
        common_ports = [p for p, _ in collections.Counter(
            c["port"] for c in ws_origins).most_common(8)]
        preflight = preflight_custom_ips(args.custom_ips, common_ports)
        reachable_ips = [ip for ip in args.custom_ips
                         if preflight[ip]["reachable"]]
        args.custom_meta = {"preflight": preflight}
        if reachable_ips:
            if args.mode == "custom-ip-focus":
                t_custom = START + total * 0.72
            elif args.custom_ip_target >= 100:
                t_custom = START + total * 0.58
            else:
                t_custom = START + total * 0.52
            # never less than the general latency window if harvest ran long
            t_custom = max(t_custom, min(t_latency, time.time() + total * 0.15))
            # Protect the general hunt: outside custom-ip-focus, the
            # custom pipeline can never eat the last quarter of the run.
            t_custom = min(t_custom, deadline_all - (120 if args.mode == "custom-ip-focus"
                                                     else max(900, total * 0.25)))
            custom_alive, funnel, meta = hunt_custom_ip(
                ws_origins, reachable_ips, args.custom_ip_target,
                t_custom, preflight=preflight)
            for ip in args.custom_ips:      # keep unreachable IPs in funnel
                funnel.setdefault(ip, {"created": 0, "tested": 0, "alive": 0,
                                       "premium": 0, "waves": 0,
                                       "reachable": False})
            args.custom_funnel = funnel
            meta["preflight"] = preflight
            args.custom_meta = meta
        else:
            args.custom_funnel = {
                ip: {"created": 0, "tested": 0, "alive": 0, "premium": 0,
                     "waves": 0, "reachable": False}
                for ip in args.custom_ips}
            args.custom_meta = {"target": args.custom_ip_target, "waves": 0,
                                "pool_exhausted": False,
                                "time_exhausted": False,
                                "cdn_likely_origins": 0,
                                "preflight": preflight}
            log("⚠️ All custom IPs unreachable — skipping custom-IP "
                "testing and continuing with the general hunt.")
        stats["custom_ip_target"] = args.custom_ip_target
        stats["custom_ip_working"] = len(custom_alive)

    # ---- TCP prefilter (general configs only; custom variants of one IP
    #      all share its reachability, so prefiltering them proves nothing)
    t_prefilter = ensure_window(t_prefilter, max(240, total * 0.08),
                                deadline_all - max(600, total * 0.25))
    cfgs = tcp_prefilter(cfgs, t_prefilter, stats=stats)
    stats["tcp_reachable"] = len(cfgs)
    t_latency = ensure_window(t_latency, max(300, total * 0.15),
                              deadline_all - max(420, total * 0.12))
    t_speed = ensure_window(t_speed, max(240, total * 0.08),
                            deadline_all - 180)

    # ---- Real latency test (3 rounds of actual traffic) ----
    cap = max(600, int(total / 60 * 55))        # ~55 configs/min of budget
    candidates = select_candidates(cfgs, cap)
    # Long-lived candidates must not be squeezed out. (Custom-IP candidates
    # already had their own dedicated pipeline above.)
    must = [c for c in cfgs if c["age_days"] >= 30]
    seen = {c["fingerprint"] for c in candidates}
    candidates += [c for c in must if c["fingerprint"] not in seen][:3000]
    log(f"Real-traffic testing {len(candidates)} general candidates x3 rounds")
    for c in candidates:
        for src in c["sources"]:
            if src in SOURCE_STATS:
                SOURCE_STATS[src]["tested"] += 1
    alive_general = test_latency(candidates, t_latency, rounds=3, label="latency")
    # v2.3 spare-time deepening: if the first candidate cap finished early,
    # test the next candidates instead of handing the minutes back unused.
    tested_fps = {c["fingerprint"] for c in candidates}
    extra = [c for c in cfgs if c["fingerprint"] not in tested_fps]
    if extra and time.time() < t_latency - 60:
        extra = select_candidates(extra, cap)
        log(f"Spare time: real-traffic testing {len(extra)} more candidates")
        alive_general += test_latency(extra, t_latency, rounds=3,
                                      label="latency-spare")
        candidates += extra
        stats["spare_time_candidates_probed"] = sum(
            1 for c in extra if c.get("probes", 0) > 0)
    stats["alive_after_3_rounds"] = len(alive_general)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    dead_map = ledger_meta(ledger)["dead_endpoints"]
    stats["dead_endpoints_marked"] = record_dead_endpoints(
        candidates, dead_map, today)
    alive = list({c["fingerprint"]: c
                  for c in custom_alive + alive_general}.values())
    alive.sort(key=lambda c: c["lat"])

    # ---- Speed test the best of each protocol ----
    custom_finalists = sorted([c for c in alive if c["custom_ip"]],
                              key=lambda c: c["lat"] or 9999)
    custom_finalists = custom_finalists[:max(50, args.custom_ip_target)]
    if args.internet_profile == PAKISTAN_4G_PROFILE:
        finalists = select_pakistan_finalists(alive, wanted, custom_finalists)
    else:
        finalists = list(custom_finalists)   # speed-test custom winners first
        for proto in wanted:
            finalists += [c for c in alive if c["proto"] == proto][:70]
        finalists += [c for c in alive if c["age_days"] >= 30][:50]
        finalists = list({c["fingerprint"]: c for c in finalists}.values())
    log(f"Speed-testing {len(finalists)} finalists")
    test_speed(finalists, t_speed)
    finalist_fps = {c["fingerprint"] for c in finalists}
    spare = [c for c in alive if c["fingerprint"] not in finalist_fps]
    if spare and time.time() < t_speed - 120:
        spare = sorted(spare, key=pakistan_prelim_key
                       if args.internet_profile == PAKISTAN_4G_PROFILE
                       else lambda c: c.get("lat") or 99999)[:200]
        log(f"Spare time: speed-testing {len(spare)} more alive configs")
        test_speed(spare, t_speed)
        finalists += spare
        stats["spare_time_speed_measured"] = sum(
            1 for c in spare if c.get("speed_mbps"))
    # Country/ASN before scoring, not after: the Pakistan route score and
    # phone-list diversity should use the best information available.
    enrich_exit_info(finalists, min(deadline_all - 120, time.time() + 240),
                     limit=600)

    # ---- Stability re-test: finalists must still work near the end ----
    if time.time() < deadline_all - 300 and finalists:
        # On unstable 4G, "still alive and steady" matters more than one
        # fast moment, so the Pakistan profile probes finalists 4 more
        # times instead of 2 (7 real probes in total for a finalist).
        stability_rounds = (4 if args.internet_profile == PAKISTAN_4G_PROFILE
                            else 2)
        log(f"Stability re-test of finalists x{stability_rounds}")
        before = {c["fingerprint"]: (c.get("probes", 0), c.get("probe_ok", 0))
                  for c in finalists}
        # samples/probes accumulate, so loss+jitter include the re-test
        # deadline_all already leaves the output reserve; v2.2 subtracted
        # it a second time here.
        test_latency(finalists, deadline_all,
                     rounds=stability_rounds, label="stability")
        for c in finalists:
            probes_before, ok_before = before[c["fingerprint"]]
            if c.get("probes", 0) == probes_before:
                c["stability_ok"] = None    # time ran out: not measured
            else:
                # Must succeed AGAIN now. (The old check only asked whether
                # it had ever succeeded, so a config that died during the
                # run could still be marked stable.)
                c["stability_ok"] = c.get("probe_ok", 0) > ok_before
            if c["stability_ok"] is False:
                c["ok_rounds"] = min(c["ok_rounds"], 1)   # died during the run
        stats["finalists_still_alive_at_end"] = sum(
            1 for c in finalists if c.get("stability_ok"))

    # ---- Score, rank, output ----
    for c in alive:
        score_cfg(c, args.max_latency_ms, args.min_speed_mbps,
                  profile=args.internet_profile)
    ranked = sorted(alive, key=lambda c: -c["score"])
    if args.mode == "long-lived-30d":
        ranked.sort(key=lambda c: (-(c["age_days"] >= 30), -c["score"]))
    source_yield = {}
    for c in ranked:
        for src in c["sources"]:
            y = source_yield.setdefault(src, [0, 0])
            y[0] += 1
            if c["tier"] in ("S-PREMIUM", "A"):
                y[1] += 1
                if src in SOURCE_STATS:
                    SOURCE_STATS[src]["premium"] += 1
    enrich_exit_info(ranked, deadline_all)   # exit country/ASN/org, best-effort
    stats["elapsed_minutes"] = round((time.time() - START) / 60, 1)
    stats["chosen_duration_minutes"] = args.duration_minutes
    stats["internet_profile"] = args.internet_profile
    if args.internet_profile == PAKISTAN_4G_PROFILE:
        stats["pakistan_4g_phone_shortlist"] = len(pakistan_4g_shortlist(ranked))
    stats["premium_S_or_A"] = sum(1 for c in ranked if c["tier"] in ("S-PREMIUM", "A"))
    stats["long_lived_30d_alive"] = sum(1 for c in ranked if c["age_days"] >= 30)
    if args.custom_ips:
        stats["custom_ip_working"] = sum(1 for c in ranked if c["custom_ip"])
        stats["custom_ip_premium"] = sum(
            1 for c in ranked
            if c["custom_ip"] and c["tier"] in ("S-PREMIUM", "A"))
        stats["custom_ip_target_met"] = (
            "YES" if stats["custom_ip_working"] >= args.custom_ip_target
            else "NO")
    report = write_outputs(args.outdir, ranked, args, dict(stats), source_yield)
    update_ledger(args.ledger, ledger, ranked)
    print("\n" + report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report)

if __name__ == "__main__":
    main()
