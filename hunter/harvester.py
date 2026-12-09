#!/usr/bin/env python3
"""
Premium Config Hunter
=====================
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
import argparse, asyncio, base64, collections, csv, hashlib, json, os, re, socket
import statistics, subprocess, sys, tempfile, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

try:
    import yaml  # optional, for Clash YAML sources
except Exception:
    yaml = None

UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) PremiumConfigHunter/1.0"}
URI_RE = re.compile(r"(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s\"'<>`\\]+", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>`\\]+")
B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{80,}$")
WS_PROTOS = {"vless", "vmess", "trojan"}
ALL_PROTOS = ["vless", "vmess", "trojan", "ss", "hysteria2"]
START = time.time()

def log(*a):
    print(f"[{int(time.time()-START):5d}s]", *a, flush=True)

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
                speed_mbps=None, exit_ip="", exit_loc="", age_days=0,
                server_age_days=0, score=0, tier="", custom_ip="")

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
            return json.load(f)
    except Exception:
        return {}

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
    ledger = {k: v for k, v in ledger.items() if v.get("last_seen", "") >= cutoff}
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

def test_latency(cfgs, deadline, rounds=3, batch_size=80, label="latency"):
    """Multi-round real latency test. Survivors keep median/jitter/ok count."""
    samples = collections.defaultdict(list)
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
                res = latency_round(batch, chunk, trace=(rnd == 0))
            for c in chunk:
                ms = res.get(c["fingerprint"])
                c["rounds"] = rnd + 1
                if ms:
                    samples[c["fingerprint"]].append(ms)
                    nxt.append(c)
            log(f"{label} round {rnd+1}: {len(nxt)}/{len(alive)} still alive "
                f"(batch {i//batch_size+1})")
        alive = nxt
    for c in alive:
        s = samples[c["fingerprint"]]
        c["ok_rounds"] = len(s)
        c["lat"] = statistics.median(s) if s else None
        c["jitter"] = statistics.pstdev(s) if len(s) > 1 else 0
    return [c for c in alive if c["lat"]]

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
                _, mbps, _ = curl_through(port, SPEED_URL, timeout=25)
                c["speed_mbps"] = round(mbps, 1) if mbps else None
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

def tcp_prefilter(cfgs, deadline):
    """Fast TCP connect check for TCP-based configs. Hysteria2 is UDP/QUIC,
    so it skips this and goes straight to the real sing-box test."""
    tcp_cfgs = [c for c in cfgs if c["proto"] != "hysteria2"]
    async def run():
        sem = asyncio.Semaphore(400)
        async def one(c):
            async with sem:
                if time.time() > deadline:
                    return
                c["tcp_ms"] = await tcp_probe(c["host"], c["port"])
        await asyncio.gather(*(one(c) for c in tcp_cfgs))
    asyncio.run(run())
    alive = [c for c in cfgs if c["proto"] == "hysteria2" or c["tcp_ms"]]
    log(f"TCP prefilter: {len(alive)}/{len(cfgs)} reachable "
        f"({sum(1 for c in alive if c['proto']=='hysteria2')} hysteria2 unchecked)")
    return alive

# --------------------------------------------------------------------------
# Custom address IP (WS trio only), scoring, renaming, outputs
# --------------------------------------------------------------------------
def custom_ip_variant(cfg, custom):
    """Same config, address replaced by the user's custom IP/domain.
    SNI and WS Host header stay original -- that is what lets a CDN
    (e.g. Cloudflare) route it to the right origin."""
    if cfg["proto"] not in WS_PROTOS:
        return None
    v = dict(cfg)
    v["sources"] = set(cfg["sources"])
    v["outbound"] = json.loads(json.dumps(cfg["outbound"]))
    v["outbound"]["server"] = custom
    # make sure SNI / Host survive the address swap
    if v["outbound"].get("tls") and not v["outbound"]["tls"].get("server_name"):
        v["outbound"]["tls"]["server_name"] = cfg["sni"] or cfg["host"]
    tr = v["outbound"].get("transport") or {}
    if tr.get("type") == "ws":
        tr.setdefault("headers", {})
        if not tr["headers"].get("Host"):
            tr["headers"]["Host"] = cfg["host_header"] or cfg["sni"] or cfg["host"]
    v["host"] = custom
    v["custom_ip"] = custom
    v["tcp_ms"] = v["lat"] = v["speed_mbps"] = None
    v["ok_rounds"] = v["rounds"] = 0
    v["fingerprint"] = sha(cfg["fingerprint"] + "@" + custom)
    # rebuild share link with the new address
    if cfg["proto"] == "vmess" and "@" not in cfg["uri"][8:].split("#")[0]:
        try:
            j = json.loads(b64decode_loose(cfg["uri"][8:].split("#")[0]))
            j["add"] = custom
            if not j.get("host"):
                j["host"] = cfg["host_header"] or cfg["sni"] or cfg["host"]
            if not j.get("sni"):
                j["sni"] = cfg["sni"] or cfg["host"]
            v["uri"] = "vmess://" + base64.b64encode(
                json.dumps(j).encode()).decode()
        except Exception:
            v["uri"] = cfg["uri"]
    else:
        v["uri"] = re.sub(r"(@)[^/@:?#]+", r"\g<1>" + custom, cfg["uri"], count=1)
        # ensure host=/sni= params exist so clients keep routing correctly
        base, _, frag = v["uri"].partition("#")
        sep = "&" if "?" in base else "?"
        extra = ""
        if "host=" not in base and (cfg["host_header"] or cfg["sni"]):
            extra += f"{sep}host={cfg['host_header'] or cfg['sni']}"; sep = "&"
        if "sni=" not in base and cfg["tls"] and cfg["sni"]:
            extra += f"{sep}sni={cfg['sni']}"
        v["uri"] = base + extra + (("#" + frag) if frag else "")
    return v

def score_cfg(c, max_lat, min_speed):
    lat = c["lat"] or 9999
    lat_score = max(0, 40 * (1 - lat / (max_lat * 2)))
    jit_score = max(0, 10 - (c["jitter"] or 0) / 10)
    spd = c["speed_mbps"] or 0
    spd_score = min(35, 35 * spd / max(min_speed * 3, 1)) if spd else 8
    age_score = min(15, c["age_days"] / 2)          # 30 days = full marks
    trust = min(5, c["source_count"])               # seen in many sources
    c["score"] = round(lat_score + jit_score + spd_score + age_score + trust, 1)
    strict = c["proto"] in ("ss", "hysteria2")      # no compromise for these two
    lat_bar = max_lat * (0.85 if strict else 1.0)
    spd_bar = min_speed * (1.5 if strict else 1.0)
    if c["ok_rounds"] >= 3 and lat <= lat_bar and spd >= spd_bar:
        c["tier"] = "S-PREMIUM"
    elif c["ok_rounds"] >= 2 and lat <= max_lat and (not spd or spd >= min_speed):
        c["tier"] = "A"
    elif c["ok_rounds"] >= 1:
        c["tier"] = "B"
    return c

def renamed_uri(c, rank):
    bits = [f"#{rank}", c["tier"] or "OK", c["proto"].upper()]
    if c["transport"] == "ws":
        bits.append("WS")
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
    if args.custom_ips:
        dump("custom_ip_premium.txt",
             [c for c in ranked if c["custom_ip"] and c["tier"] in ("S-PREMIUM", "A")])
        dump("custom_ip_all_working.txt", [c for c in ranked if c["custom_ip"]])
    # base64 subscription of the premium set
    sub = "\n".join(renamed_uri(c, i + 1) for i, c in enumerate(premium))
    with open(os.path.join(outdir, "subscription_base64.txt"), "w") as f:
        f.write(base64.b64encode(sub.encode()).decode())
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
    # detailed report
    with open(os.path.join(outdir, "report.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["rank", "tier", "proto", "transport", "host", "port", "latency_ms",
                    "jitter_ms", "ok_rounds", "speed_mbps", "age_days",
                    "server_age_days", "exit_ip", "exit_loc", "custom_ip",
                    "sources_seen", "score", "uri"])
        for i, c in enumerate(ranked):
            w.writerow([i + 1, c["tier"], c["proto"], c["transport"], c["host"],
                        c["port"], round(c["lat"]) if c["lat"] else "",
                        round(c["jitter"] or 0), c["ok_rounds"], c["speed_mbps"] or "",
                        c["age_days"], c["server_age_days"], c["exit_ip"],
                        c["exit_loc"], c["custom_ip"], c["source_count"],
                        c["score"], renamed_uri(c, i + 1)])
    lines = ["# 🏆 Premium Config Hunter — report", "",
             f"Run finished {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} "
             f"in {round((time.time()-START)/60)} minutes.", ""]
    for k, v in stats.items():
        lines.append(f"- **{k}:** {v}")
    lines += ["", "## Top 30 (real traffic tested through sing-box)", "",
              "| # | Tier | Proto | Latency | Speed | Age | Exit | Host |",
              "|---|------|-------|---------|-------|-----|------|------|"]
    for i, c in enumerate(ranked[:30]):
        lines.append(f"| {i+1} | {c['tier']} | {c['proto']} | "
                     f"{round(c['lat'])}ms | {c['speed_mbps'] or '-'} Mbps | "
                     f"{c['age_days']}d | {c['exit_loc'] or '-'} | {c['host']}:{c['port']} |")
    lines += ["", "## Source leaderboard (which sources actually deliver)", ""]
    for src, y in sorted(source_yield.items(), key=lambda kv: -kv[1][1])[:15]:
        lines.append(f"- {y[1]} premium / {y[0]} harvested — {src}")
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
        if not text:
            stats["sources_failed"] += 1
            continue
        stats["sources_fetched"] += 1
        for c in extract_configs(text, url):
            if c["proto"] in WS_PROTOS and c["transport"] != "ws":
                stats["dropped_non_ws"] += 1
                continue
            old = pool.get(c["fingerprint"])
            if old:
                old["sources"] |= c["sources"]
            else:
                pool[c["fingerprint"]] = c
                new += 1
    log(f"{label}: +{new} new unique configs (pool={len(pool)})")
    return results

def select_candidates(pool, cap, per_host_cap=25):
    """Round-robin by protocol, fastest TCP first, diversity-capped per host,
    so one giant provider can't crowd out hysteria2/shadowsocks."""
    by_proto = collections.defaultdict(list)
    for c in pool:
        by_proto[c["proto"]].append(c)
    for proto in by_proto:
        by_proto[proto].sort(key=lambda c: (c["tcp_ms"] is None, c["tcp_ms"] or 0,
                                            -c["source_count"]))
    chosen, host_count = [], collections.Counter()
    idx = collections.Counter()
    while len(chosen) < cap:
        progressed = False
        for proto in ALL_PROTOS:
            lst = by_proto.get(proto, [])
            while idx[proto] < len(lst):
                c = lst[idx[proto]]; idx[proto] += 1
                if host_count[c["host"]] >= per_host_cap:
                    continue
                host_count[c["host"]] += 1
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
    ap.add_argument("--custom-ips", default="")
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
    args.custom_ips = [s.strip() for s in args.custom_ips.split(",") if s.strip()]
    wanted = {"all": ALL_PROTOS, "ws-trio": ["vless", "vmess", "trojan"],
              "hy2-ss": ["hysteria2", "ss"]}.get(args.protocols, ALL_PROTOS)
    if args.custom_ips and args.mode == "custom-ip-focus":
        wanted = [p for p in wanted if p in WS_PROTOS] or ["vless", "vmess", "trojan"]

    total = args.duration_minutes * 60
    deadline_all = START + total - 240            # reserve time to write outputs
    t_harvest = START + total * 0.22
    t_prefilter = START + total * 0.32
    t_latency = START + total * 0.72
    t_speed = START + total * 0.88
    stats = collections.Counter()
    pool = {}

    seeds = []
    try:
        with open(args.sources) as f:
            seeds = [ln.strip() for ln in f
                     if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        pass
    seeds += [s.strip() for s in args.extra_sources.split(",") if s.strip()]

    # ---- Round 1: seed sources + catalog expansion (sources of sources) ----
    log(f"Mode={args.mode} duration={args.duration_minutes}min "
        f"custom_ips={args.custom_ips or '-'} protocols={wanted}")
    results = harvest(seeds, pool, stats, "round 1 seeds")
    catalog_urls = []
    for text in results.values():
        if text:
            catalog_urls += extract_catalog_urls(text)
    catalog_urls = [u for u in dict.fromkeys(catalog_urls) if u not in seeds]
    if catalog_urls and not args.quick_test:
        # A catalog can list 1000+ subscription URLs; fetch them all in waves.
        log(f"Catalog expansion: {len(catalog_urls)} subscription URLs found")
        wave = 400
        for i in range(0, min(len(catalog_urls), 2400), wave):
            if time.time() > t_harvest:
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
    ledger = load_ledger(args.ledger)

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
    stats["unique_configs_harvested"] = len(cfgs)
    log("Pool by protocol: " + str(dict(collections.Counter(c['proto'] for c in cfgs))))
    log(f"Known 30+ day configs in pool: {sum(1 for c in cfgs if c['age_days']>=30)}")

    # ---- Custom-IP variants join the pool BEFORE testing, so they compete
    #      fairly and only proven-working ones survive. ----
    variants = []
    if args.custom_ips:
        ws_cfgs = [c for c in cfgs if c["proto"] in WS_PROTOS]
        # Prefer configs likely to be CDN-fronted (TLS + real SNI/Host).
        ws_cfgs.sort(key=lambda c: (not c["tls"], -c["source_count"]))
        for c in ws_cfgs[:6000]:
            v = custom_ip_variant(c, args.custom_ips[0])
            if v:
                v["age_days"] = c["age_days"]
                v["source_count"] = c["source_count"]
                variants.append(v)
        log(f"Custom-IP variants created: {len(variants)} via {args.custom_ips[0]}")
        cfgs = cfgs + variants

    # ---- TCP prefilter ----
    cfgs = tcp_prefilter(cfgs, t_prefilter)
    stats["tcp_reachable"] = len(cfgs)

    # ---- Real latency test (3 rounds of actual traffic) ----
    cap = max(600, int(total / 60 * 55))        # ~55 configs/min of budget
    candidates = select_candidates(cfgs, cap)
    # Long-lived and custom-IP candidates must not be squeezed out.
    must = [c for c in cfgs if c["age_days"] >= 30 or c["custom_ip"]]
    seen = {c["fingerprint"] for c in candidates}
    candidates += [c for c in must if c["fingerprint"] not in seen][:3000]
    log(f"Real-traffic testing {len(candidates)} candidates x3 rounds")
    alive = test_latency(candidates, t_latency, rounds=3, label="latency")
    stats["alive_after_3_rounds"] = len(alive)
    alive.sort(key=lambda c: c["lat"])

    # ---- Speed test the best of each protocol ----
    finalists = []
    for proto in wanted:
        finalists += [c for c in alive if c["proto"] == proto][:70]
    finalists += [c for c in alive if c["age_days"] >= 30][:50]
    finalists += [c for c in alive if c["custom_ip"]][:50]
    finalists = list({c["fingerprint"]: c for c in finalists}.values())
    log(f"Speed-testing {len(finalists)} finalists")
    test_speed(finalists, t_speed)

    # ---- Stability re-test: finalists must still work near the end ----
    if time.time() < deadline_all - 300 and finalists:
        log("Stability re-test of finalists")
        before = {c["fingerprint"]: c["lat"] for c in finalists}
        retest = test_latency(finalists, deadline_all - 240, rounds=2,
                              label="stability")
        ok = {c["fingerprint"] for c in retest}
        for c in finalists:
            if c["fingerprint"] in ok:
                c["lat"] = statistics.median([before[c["fingerprint"]], c["lat"]])
                c["ok_rounds"] = max(c["ok_rounds"], 3)
            else:
                c["ok_rounds"] = min(c["ok_rounds"], 1)   # died during the run
        stats["finalists_still_alive_at_end"] = len(ok)

    # ---- Extra custom IPs: try the other addresses on proven winners ----
    if len(args.custom_ips) > 1:
        winners = [c for c in alive if c["proto"] in WS_PROTOS and not c["custom_ip"]][:150]
        extra = []
        for ip in args.custom_ips[1:]:
            for c in winners:
                v = custom_ip_variant(c, ip)
                if v:
                    v["age_days"] = c["age_days"]
                    extra.append(v)
        if extra and time.time() < deadline_all - 180:
            extra = tcp_prefilter(extra, deadline_all - 150)
            extra_alive = test_latency(extra, deadline_all - 120, rounds=2,
                                       label="custom-ip-extra")
            alive += extra_alive
            log(f"Extra custom-IP winners: {len(extra_alive)}")

    # ---- Score, rank, output ----
    for c in alive:
        score_cfg(c, args.max_latency_ms, args.min_speed_mbps)
    ranked = sorted(alive, key=lambda c: -c["score"])
    if args.mode == "long-lived-30d":
        ranked.sort(key=lambda c: (-(c["age_days"] >= 30), -c["score"]))
    source_yield = {}
    for c in ranked:
        for s in c["sources"]:
            y = source_yield.setdefault(s, [0, 0])
            y[0] += 1
            if c["tier"] in ("S-PREMIUM", "A"):
                y[1] += 1
    stats["premium_S_or_A"] = sum(1 for c in ranked if c["tier"] in ("S-PREMIUM", "A"))
    stats["long_lived_30d_alive"] = sum(1 for c in ranked if c["age_days"] >= 30)
    if args.custom_ips:
        stats["custom_ip_working"] = sum(1 for c in ranked if c["custom_ip"])
    report = write_outputs(args.outdir, ranked, args, dict(stats), source_yield)
    update_ledger(args.ledger, ledger, ranked)
    print("\n" + report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report)

if __name__ == "__main__":
    main()
