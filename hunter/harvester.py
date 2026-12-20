#!/usr/bin/env python3
"""
Premium Config Hunter v4.1 (proof loop)
=================================================
Deep-harvests public VLESS / VMess / Trojan / Shadowsocks / Hysteria2 configs
from GitHub, then proves which ones are actually fast by sending real traffic
through every candidate with sing-box.

Rules baked in:
  * VLESS / VMess / Trojan  -> native WebSocket, HTTPUpgrade, gRPC and
                               HTTP/H2. A transport is never assumed to work
                               just because the client was changed: the server
                               must support it, and real traffic must prove it.
                               XHTTP/SplitHTTP is counted and deferred because
                               official sing-box cannot test it.
  * Shadowsocks             -> plain and simple-obfs are tested normally but
                               NEVER swapped onto a CDN custom address (no real
                               SNI/Host routing); SIP003 v2ray-plugin WebSocket
                               is the one proven SS form that may be. Xray-native
                               SS transports / xray-plugin are counted and
                               deferred: sing-box cannot prove them. See PROOF.md.
  * Hysteria2               -> strictest quality bar.
  * Custom address IP       -> VLESS/VMess/Trojan CDN transports plus SS
                               v2ray-plugin WebSocket;
                               SNI / Host / path / gRPC service name are kept,
                               CDN and port rules are transport-specific, and a
                               config is kept only if real traffic proves it.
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

UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) PremiumConfigHunter/3.0"}
SOURCE_STATS = {}  # url -> dict(fetched,failed,extracted,unique_new,dropped_non_ws,tested,premium)
URI_RE = re.compile(r"(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s\"'<>`\\]+", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>`\\]+")
B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{80,}$")
WS_PROTOS = {"vless", "vmess", "trojan"}  # old name kept for compatibility
CDN_PROTOS = WS_PROTOS
SUPPORTED_CDN_TRANSPORTS = {"ws", "httpupgrade", "grpc", "http"}
TRANSPORT_LABELS = {"ws": "WS", "httpupgrade": "HTTPUPGRADE",
                    "grpc": "GRPC", "http": "H2", "xhttp": "XHTTP"}
_TRANSPORT_SEEN = set()
_SS_SEEN = set()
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
             sni="", host_header="", path="", cred="", name="",
             service_name="", native_early_data=0, ss_form="", fp_extra=""):
    fp_src = "|".join([proto, host.lower(), str(port), cred, path, sni.lower()])
    if proto in CDN_PROTOS and transport != "ws":
        # Ledger compatibility: WebSocket fingerprints are byte-for-byte the
        # old ones. Only newly admitted transports get a discriminator, so
        # a gRPC service can never collide with a WS path in the ledger.
        fp_src += "|" + str(transport) + "|" + str(service_name or "")
    if fp_extra:
        # Only newly understood SS plugin/deferred forms. Plain SS keeps its
        # exact old ledger fingerprint.
        fp_src += "|" + fp_extra
    ep_src = "|".join([proto, host.lower(), str(port)])
    return dict(proto=proto, uri=uri, host=host, port=int(port), outbound=outbound,
                transport=transport, tls=tls, sni=sni, host_header=host_header,
                path=path, cred=cred, name=name, service_name=service_name or "",
                native_early_data=int(native_early_data or 0), ss_form=ss_form,
                transport_variant="", variant_proven=False,
                variant_base_fingerprint="",
                sources=set(), source_count=0,
                fingerprint=sha(fp_src), endpoint=sha(ep_src),
                tcp_ms=None, lat=None, jitter=None, ok_rounds=0, rounds=0,
                speed_mbps=None, upload_mbps=None, loaded_lat_ms=None,
                lat_samples=[], probes=0, probe_ok=0, loss_rate=None,
                stability_ok=None, exit_ip="", exit_loc="", exit_country="",
                exit_asn="", exit_org="", age_days=0, prior_times_seen=0,
                prior_best_lat=None, dead_count=0, is_new=True, priority=0,
                server_age_days=0, score=0, tier="", custom_ip="", origin_host=host,
                cdn_score=0, custom_variant_kind="", route_score=None,
                transport_score=None, score_profile="",
                site_tested=0, site_ok=0, site_blocked=0, site_failed=0,
                site_results={}, browsing_ms=None, browsing_total_ms=None,
                concurrent_tested=0, concurrent_ok=0, concurrent_ms=None,
                quality_tested=0, quality_ok=0, quality_samples=[],
                quality_median_ms=None, quality_p95_ms=None,
                quality_jitter_ms=None, sustained_tested=0,
                sustained_bytes=0, sustained_mbps=None, quality_score=0,
                cdn_class="unknown", cdn_evidence="",
                custom_cdn_detected="", custom_cdn_effective="",
                custom_safety_net=False,
                origin_asn="", origin_org="")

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

def normalize_transport(value):
    t = str(value or "tcp").strip().lower().replace("_", "").replace("-", "")
    return {"websocket": "ws", "ws": "ws", "httpupgrade": "httpupgrade",
            "grpc": "grpc", "h2": "http", "http": "http",
            "xhttp": "xhttp", "splithttp": "xhttp", "raw": "tcp",
            "none": "tcp", "tcp": "tcp"}.get(t, t)

def _early_data_value(path):
    m = re.search(r"[?&]ed=(\d+)", str(path or ""))
    return min(8192, int(m.group(1))) if m else 0

def _clean_upgrade_path(path):
    path = path or "/"
    if "?" in path:
        p, q = path.split("?", 1)
        keep = [kv for kv in q.split("&") if not kv.startswith(("ed=", "eh="))]
        return p + (("?" + "&".join(keep)) if keep else "")
    return path

def _set_transport_alpn(tls, transport):
    """Upgrade transports are HTTP/1.1; gRPC and H2 need h2. Never copy a
    WebSocket ALPN rule onto gRPC (that was a v2.7 custom-variant bug)."""
    if not tls:
        return tls
    if transport in ("ws", "httpupgrade"):
        # v3.0: always explicit. Missing ALPN means every phone app/core
        # guesses differently (some offer h2 first); the runner must test
        # exactly what the phone will be told to do.
        tls["alpn"] = ["http/1.1"]
    elif transport in ("grpc", "http"):
        tls["alpn"] = ["h2"]
    return tls

def _transport_alpn(transport):
    return "h2" if transport in ("grpc", "http") else "http/1.1"

def build_transport(transport, path, host_header, service_name=""):
    if transport == "ws":
        return ws_transport(path, host_header)
    if transport == "httpupgrade":
        tr = {"type": "httpupgrade", "path": _clean_upgrade_path(path)}
        if host_header:
            tr["host"] = host_header
        return tr
    if transport == "grpc":
        return {"type": "grpc", "service_name": service_name or ""}
    if transport == "http":
        tr = {"type": "http", "path": path or "/"}
        hosts = [x.strip() for x in str(host_header or "").split(",") if x.strip()]
        if hosts:
            tr["host"] = hosts
        return tr
    return None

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
    transport = normalize_transport(q.get("type") or q.get("network") or "tcp")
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
    _set_transport_alpn(t, transport)
    service_name = (q.get("serviceName") or q.get("service_name")
                    or q.get("servicename") or "")
    if transport == "grpc" and not service_name and path not in ("", "/"):
        service_name = path.strip("/")
    if security == "reality" and t is not None:
        t["reality"] = {"enabled": True, "public_key": q.get("pbk", ""),
                        "short_id": q.get("sid", "")}
    if t:
        ob["tls"] = t
    tr = build_transport(transport, path, host_header, service_name)
    if tr:
        ob["transport"] = tr
    return make_cfg(proto, uri, host, port, ob, transport, bool(t), sni,
                    host_header, path, cred, name, service_name=service_name,
                    native_early_data=_early_data_value(path))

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
    transport = normalize_transport(j.get("net") or "tcp")
    tls_on = (j.get("tls") or "").lower() == "tls"
    sni = j.get("sni") or j.get("host") or host
    host_header = j.get("host") or ""
    path = j.get("path") or "/"
    ob = {"type": "vmess", "server": host, "server_port": port,
          "uuid": j.get("id", ""), "security": j.get("scy") or "auto",
          "alter_id": int(j.get("aid") or 0)}
    service_name = (j.get("serviceName") or j.get("service_name")
                    or (path if transport == "grpc" else ""))
    if tls_on:
        ob["tls"] = {"enabled": True, "server_name": sni, "insecure": False,
                     "utls": {"enabled": True, "fingerprint": j.get("fp") or "chrome"}}
        if j.get("alpn"):
            ob["tls"]["alpn"] = [a for a in str(j["alpn"]).split(",") if a]
        _set_transport_alpn(ob["tls"], transport)
    tr = build_transport(transport, path, host_header, service_name)
    if tr:
        ob["transport"] = tr
    return make_cfg("vmess", uri, host, port, ob, transport, tls_on, sni,
                    host_header, path, j.get("id", ""), j.get("ps", ""),
                    service_name=service_name,
                    native_early_data=_early_data_value(path))

# ---- v2.9 Shadowsocks SIP003 plugins (see PROOF.md) ----
def _sip003_split(text, sep):
    out, cur, i = [], "", 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            cur += text[i:i+2]; i += 2; continue
        if ch == sep:
            out.append(cur); cur = ""
        else:
            cur += ch
        i += 1
    out.append(cur)
    return out

def _sip003_unescape(text):
    return re.sub(r"\\([\\;=])", r"\1", str(text))

def _sip003_escape(text):
    return str(text).replace("\\", "\\\\").replace(";", "\\;").replace("=", "\\=")

def parse_plugin_opts(text):
    """SIP003 options: semicolon separated key[=value], backslash escapes
    semicolon/equals/backslash. Flags become True; first value wins."""
    opts = {}
    for part in _sip003_split(str(text or ""), ";"):
        if not part:
            continue
        bits = _sip003_split(part, "=")
        key = _sip003_unescape(bits[0]).strip()
        if key and key not in opts:
            opts[key] = _sip003_unescape("=".join(bits[1:])) if len(bits) > 1 else True
    return opts

def serialize_plugin_opts(opts):
    return ";".join(_sip003_escape(k) if v is True else
                    _sip003_escape(k) + "=" + _sip003_escape(v)
                    for k, v in (opts or {}).items() if v is not False and v is not None)

def _flag(opts, key):
    v = (opts or {}).get(key)
    return v is True or str(v).lower() in ("1", "true", "yes")

def classify_ss(plugin, opts, query=None):
    """Return (form, transport, tls, host, path, singbox_plugin, opts).
    Only sing-box's internal obfs-local/v2ray-plugin are testable here."""
    name = str(plugin or "").strip().lower()
    opts = dict(opts or {})
    q = query or {}
    if not name:
        native = str(q.get("type") or q.get("network") or "").lower()
        if native in ("ws", "websocket", "httpupgrade", "grpc"):
            tr = {"websocket": "ws"}.get(native, native)
            tls = str(q.get("security") or "").lower() == "tls"
            host = str(q.get("host") or q.get("authority") or "")
            path = str(q.get("serviceName") or q.get("path") or "/")
            return (f"xray-{tr}", tr, tls, host, path, "", opts)
        if native not in ("", "tcp", "raw") or q.get("security") in ("tls", "reality") \
                or q.get("streamSettings") or q.get("wsSettings"):
            return ("xray-native-deferred", "xray-native", False, "", "", "", opts)
        return ("plain", "tcp", False, "", "", "", opts)
    if name in ("obfs-local", "simple-obfs", "obfs"):
        return ("simple-obfs", "obfs", False, str(opts.get("obfs-host") or ""),
                "", "obfs-local", opts)
    if name == "xray-plugin":
        return ("xray-plugin-deferred", "xray-plugin", False, "", "", "", opts)
    if name != "v2ray-plugin":
        return ("other-plugin-deferred", "other-plugin", False, "", "", "", opts)
    mode = str(opts.get("mode") or "websocket").lower()
    if mode != "websocket" or _flag(opts, "server") \
            or _flag(opts, "v2ray-http-upgrade") or _flag(opts, "http-upgrade"):
        return ("v2ray-other-deferred", "v2ray-other", False, "", "", "", opts)
    opts["mode"] = "websocket"
    tls = _flag(opts, "tls")
    if tls: opts["tls"] = True
    else: opts.pop("tls", None)
    return ("v2ray-ws", "ws", tls, str(opts.get("host") or ""),
            str(opts.get("path") or "/"), "v2ray-plugin", opts)

def ss_native_uri(c, host, port, name=""):
    """Xray-native SS share link (NekoBox/Xray style query transport)."""
    userinfo = base64.urlsafe_b64encode(
        f"{c['outbound']['method']}:{c['outbound']['password']}".encode()).decode().rstrip("=")
    q = {"type": c["transport"], "security": "tls" if c.get("tls") else "none",
         "host": c.get("host_header") or ""}
    if c["transport"] == "grpc": q["serviceName"] = c.get("service_name") or c.get("path") or ""
    else: q["path"] = c.get("path") or "/"
    if c.get("tls"):
        q["sni"] = c.get("sni") or q["host"]; q["alpn"] = "h2" if c["transport"]=="grpc" else "http/1.1"
        tls=(c.get("outbound") or {}).get("tls") or {}
        q["fp"] = ((tls.get("utls") or {}).get("fingerprint") or "chrome")
    h = f"[{host}]" if ":" in str(host) and not str(host).startswith("[") else host
    return (f"ss://{userinfo}@{h}:{int(port)}/?" + urllib.parse.urlencode(q)
            + (("#" + urllib.parse.quote(str(name))) if name else ""))

def ss_uri(method, password, host, port, plugin="", opts=None, name=""):
    userinfo = base64.urlsafe_b64encode(
        f"{method}:{password}".encode()).decode().rstrip("=")
    h = f"[{host}]" if ":" in str(host) and not str(host).startswith("[") else host
    uri = f"ss://{userinfo}@{h}:{int(port)}"
    if plugin:
        value = plugin + ((";" + serialize_plugin_opts(opts)) if opts else "")
        uri += "/?" + urllib.parse.urlencode({"plugin": value})
    return uri + (("#" + urllib.parse.quote(str(name))) if name else "")

def is_ss_v2ray_ws(c):
    return c.get("proto") == "ss" and c.get("ss_form") == "v2ray-ws" \
        and c.get("transport") == "ws"

def is_ss_xray_native(c):
    return c.get("proto") == "ss" and str(c.get("ss_form") or "").startswith("xray-") \
        and c.get("transport") in ("ws", "httpupgrade", "grpc")

def is_ss_routable(c):
    return is_ss_v2ray_ws(c) or is_ss_xray_native(c)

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
    pname, _, popts = str(q.get("plugin") or "").partition(";")
    form, tr, tls, phost, path, sb_plugin, opts = classify_ss(
        pname, parse_plugin_opts(popts), q)
    if sb_plugin:
        ob["plugin"] = sb_plugin
        if opts: ob["plugin_opts"] = serialize_plugin_opts(opts)
    # Plugin host is BOTH TLS SNI and WebSocket Host. Obfs cover host is
    # deliberately not promoted to a routing name.
    native = form.startswith("xray-") and tr in ("ws", "httpupgrade", "grpc")
    sni = str(q.get("sni") or phost) if native else (phost if form == "v2ray-ws" else "")
    if native:
        ob["tls"] = tls_block("tls" if tls else "", sni,
                              q.get("allowInsecure") in ("1", "true"),
                              q.get("fp", ""), q.get("alpn", ""))
        if not ob["tls"]: ob.pop("tls")
        ob["transport"] = ({"type": "ws", "path": path, "headers": {"Host": phost}}
                           if tr == "ws" else
                           {"type": "httpupgrade", "path": path, "host": phost}
                           if tr == "httpupgrade" else
                           {"type": "grpc", "service_name": path})
    cfg = make_cfg("ss", uri, host, port, ob, tr, tls, sni,
                    phost if (form == "v2ray-ws" or native) else "",
                    path if (form == "v2ray-ws" or native) else "",
                    method + ":" + password, name, ss_form=form,
                    service_name=path if native and tr == "grpc" else "",
                    fp_extra="" if form == "plain" else
                    form + "|" + serialize_plugin_opts(opts) + "|" +
                    str(q.get("type") or q.get("network") or ""))
    cfg["ss_method"] = method.lower(); cfg["ss_password"] = password
    cfg["ss2022"] = method.lower().startswith("2022-")
    return cfg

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
    network = normalize_transport(p.get("network") or "tcp")
    ws_opts = p.get("ws-opts") or {}
    grpc_opts = p.get("grpc-opts") or {}
    h2_opts = p.get("h2-opts") or p.get("http-opts") or {}
    if ws_opts.get("v2ray-http-upgrade"):
        network = "httpupgrade"
    service_name = (grpc_opts.get("grpc-service-name")
                    or grpc_opts.get("service-name") or "")
    if network in ("ws", "httpupgrade"):
        path = ws_opts.get("path") or "/"
        headers = ws_opts.get("headers") or {}
        host_header = headers.get("Host") or headers.get("host") or ""
    elif network == "http":
        path = h2_opts.get("path") or "/"
        _hosts = h2_opts.get("host") or []
        host_header = ",".join(_hosts) if isinstance(_hosts, list) else str(_hosts)
    elif network == "grpc":
        path = "/"
        host_header = ""
    else:
        path = ws_opts.get("path") or h2_opts.get("path") or "/"
        host_header = ""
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
        if tls_on:
            if p.get("alpn"):
                ob["tls"]["alpn"] = list(p["alpn"])
            _set_transport_alpn(ob["tls"], network)
        tr = build_transport(network, path, host_header, service_name)
        if tr:
            ob["transport"] = tr
        q = {"type": "h2" if network == "http" else network,
             "security": "tls" if tls_on else "none",
             "sni": sni, "host": host_header,
             "path": "" if network == "grpc" else path,
             "serviceName": service_name if network == "grpc" else "",
             "fp": p.get("client-fingerprint") or "",
             "alpn": _transport_alpn(network) if tls_on and
                     network in SUPPORTED_CDN_TRANSPORTS else
                     ",".join(p.get("alpn") or [])}
        if t == "vmess":      # v2.3 dropped these from the exported link
            q.update(aid=str(ob.get("alter_id", 0)), scy=ob.get("security", "auto"))
        if t == "vless":
            q["encryption"] = "none"
        uri = (f"{t}://{urllib.parse.quote(str(cred), safe='')}@{host}:{port}?"
               + urllib.parse.urlencode({k: v for k, v in q.items() if v})
               + "#" + urllib.parse.quote(str(name)))
        return make_cfg(t, uri, host, port, ob, network, tls_on, sni,
                        host_header, path, str(cred), str(name),
                        service_name=service_name,
                        native_early_data=_early_data_value(path))
    if t in ("ss", "shadowsocks"):
        method, password = p.get("cipher", ""), p.get("password", "")
        ob = {"type": "shadowsocks", "server": host, "server_port": int(port),
              "method": str(method).lower(), "password": password}
        pname = str(p.get("plugin") or "")
        po = p.get("plugin-opts") or {}
        opts, deferred_extra = {}, ""
        if pname == "v2ray-plugin" and isinstance(po, dict):
            if po.get("v2ray-http-upgrade") or po.get("skip-cert-verify") \
                    or po.get("fingerprint") or po.get("name-cert-verify") \
                    or (po.get("headers") and set(po["headers"]) - {"Host", "host"}):
                deferred_extra = "unsupported-mihomo-v2ray-options"
            opts["mode"] = str(po.get("mode") or "websocket")
            if po.get("tls"): opts["tls"] = True
            _h = po.get("host") or (po.get("headers") or {}).get("Host") or ""
            if _h: opts["host"] = str(_h)
            if po.get("path"): opts["path"] = str(po["path"])
            if "mux" in po:
                opts["mux"] = "1" if po["mux"] is True else "0" if po["mux"] is False else str(po["mux"])
        elif pname in ("obfs", "obfs-local", "simple-obfs") and isinstance(po, dict):
            opts = {"obfs": str(po.get("mode") or po.get("obfs") or "tls")}
            if po.get("host") or po.get("obfs-host"):
                opts["obfs-host"] = str(po.get("host") or po.get("obfs-host"))
        elif isinstance(po, dict):
            opts = {str(k): (True if v is True else str(v)) for k, v in po.items()
                    if not isinstance(v, (dict, list))}
        query = {}
        if not pname and network not in ("tcp", ""):
            query["type"] = network
        form, tr, tls, phost, path, sb_plugin, opts = classify_ss(pname, opts, query)
        if deferred_extra:
            form, tr, sb_plugin = "v2ray-other-deferred", "v2ray-other", ""
        if sb_plugin:
            ob["plugin"] = sb_plugin
            if opts: ob["plugin_opts"] = serialize_plugin_opts(opts)
        uri = ss_uri(method, password, host, port, sb_plugin or pname,
                     opts if (sb_plugin or pname) else None, name)
        if form == "xray-native-deferred":
            uri = uri.split("#")[0] + "?type=" + urllib.parse.quote(network) + "#" + urllib.parse.quote(str(name))
        sni = phost if form == "v2ray-ws" else ""
        return make_cfg("ss", uri, host, port, ob, tr, tls, sni, sni,
                        path if form == "v2ray-ws" else "",
                        f"{method}:{password}", str(name), ss_form=form,
                        fp_extra="" if form == "plain" else
                        form + "|" + serialize_plugin_opts(opts) + deferred_extra)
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
XRAY = os.environ.get("XRAY_BIN", "xray")
TEST_URL = "https://www.gstatic.com/generate_204"
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
# v2.5: Cloudflare is used ONLY for the exit-IP trace above. Quality is
# measured the proven way (sing-box urltest / xray-knife practice): real
# HTTP requests THROUGH the proxy, repeated, plus a bounded "carry"
# download. TCP connect time is a dead-endpoint prefilter, never a score.
# Hetzner publishes this file for speed tests; we Range-request 2 MB of
# it, once per shortlisted config, low parallelism, hard timeout.
SUSTAINED_URL = "https://fsn1-speed.hetzner.com/100MB.bin"
SUSTAINED_BYTES = 2_000_000
REAL_DELAY_URLS = [
    TEST_URL,
    "https://en.wikipedia.org/static/favicon/wikipedia.ico",
    "https://www.mozilla.org/favicon.ico",
]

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
    else:
        cmd.insert(2, "-i")  # headers too: cf-ray carries the colo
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

def parse_cf_ray(value):
    """Colo code from a cf-ray header value (rayid-COLO), else ''."""
    m = re.search(r"cf-ray:\s*[0-9a-fA-F]+-([A-Z]{3})", str(value or ""))
    if m: return m.group(1)
    m = re.fullmatch(r"[0-9a-fA-F]+-([A-Z]{3})", str(value or "").strip())
    return m.group(1) if m else ""

def parse_cloudflare_trace(body):
    """colo/loc from a Cloudflare trace body or headers. Never returns
    the ip= line: colo evidence must not carry addresses into reports."""
    out = {}
    colo = parse_cf_ray(body)
    if colo: out["colo"] = colo
    for line in str(body or "").splitlines():
        if line.startswith("colo=") and line[5:].strip():
            out["colo"] = line[5:].strip()[:8]
        elif line.startswith("loc=") and line[4:].strip():
            out["loc"] = line[4:].strip()[:8]
    return out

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
            tr = parse_cloudflare_trace(body)
            if tr.get("loc"):
                c["trace_loc"] = tr["loc"]; c["exit_loc"] = tr["loc"]
            if tr.get("colo"):
                c["colo"] = tr["colo"]  # runner-side Cloudflare PoP
        return c["fingerprint"], ms
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for fp, ms in ex.map(one, cfgs):
            results[fp] = ms
    return results


def xray_config(c, socks_port):
    """Xray config for one Xray-native SS config (sing-box cannot carry
    SS streamSettings transports; Xray/NekoBox can)."""
    ob = c.get("outbound") or {}
    stream = {"network": c["transport"],
              "security": "tls" if c.get("tls") else "none"}
    if c.get("tls"):
        tls = ob.get("tls") or {}
        stream["tlsSettings"] = {
            "serverName": c.get("sni") or c.get("host_header") or "",
            "allowInsecure": bool(tls.get("insecure")),
            "alpn": tls.get("alpn") or (["h2"] if c["transport"]=="grpc" else ["http/1.1"]),
            "fingerprint": ((tls.get("utls") or {}).get("fingerprint") or "chrome")}
    if c["transport"] == "ws":
        stream["wsSettings"] = {"path": c.get("path") or "/",
                                "headers": {"Host": c.get("host_header") or ""}}
    elif c["transport"] == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": c.get("path") or "/",
                                         "host": c.get("host_header") or ""}
    elif c["transport"] == "grpc":
        stream["grpcSettings"] = {"serviceName": c.get("service_name") or c.get("path") or "",
                                  "authority": c.get("host_header") or ""}
    return {"log": {"loglevel": "error"},
            "inbounds": [{"listen": "127.0.0.1", "port": socks_port,
                          "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [{"protocol": "shadowsocks",
                           "settings": {"servers": [{
                               "address": c["host"], "port": int(c["port"]),
                               "method": ob.get("method"), "password": ob.get("password")}]},
                           "streamSettings": stream}]}

def test_xray_latency(cfgs, deadline, rounds=2, label="xray-ss", timeout=8):
    """Real-traffic probe of Xray-native SS through the Xray core.
    Sequential by design: SS-native yield is tiny, correctness > speed."""
    alive = []
    for i, c in enumerate(cfgs):
        if time.time() > deadline: break
        port = 23100 + (i % 400)
        ok = 0; samples = []
        for _ in range(rounds):
            if time.time() > deadline: break
            proc = None; path = None
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                    json.dump(xray_config(c, port), f); path = f.name
                proc = subprocess.Popen([XRAY, "run", "-c", path],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(0.5)
                ms, _, _ = curl_through(port, TEST_URL, timeout)
            except Exception:
                ms = None
            finally:
                if proc:
                    proc.terminate()
                    try: proc.wait(timeout=3)
                    except Exception: proc.kill()
                if path:
                    try: os.unlink(path)
                    except OSError: pass
            c["probes"] += 1
            if ms: ok += 1; c["probe_ok"] += 1; samples.append(ms); c["lat_samples"].append(ms)
        if samples:
            c["lat"] = statistics.median(samples); c["ok_rounds"] = c["probe_ok"]
            alive.append(c)
        log(f"{label}: {len(alive)}/{i+1} alive")
    return alive

def test_latency(cfgs, deadline, rounds=3, batch_size=80, label="latency", timeout=9):
    """Multi-round real latency test (v2: cumulative samples + probe/loss
    accounting). A config that fails round 1 is dropped as dead; one that
    passed once but fails a later round is kept for the next round so its
    loss rate is measured instead of hidden."""
    xray_cfgs = [c for c in cfgs if is_ss_xray_native(c)]
    xray_alive = test_xray_latency(xray_cfgs, deadline, rounds=min(rounds,2),
                                   label=label+"-xray", timeout=timeout) if xray_cfgs else []
    alive = [c for c in cfgs if not is_ss_xray_native(c)]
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
    return [c for c in alive if c["lat"]] + xray_alive

# v2.4 real-site test. Until now every measurement was Google
# (gstatic generate_204) or Cloudflare (trace + speed), so a config that
# only really reaches Google/Cloudflare -- a restricted/whitelisted
# backend, broken DNS, a Cloudflare Worker with limits -- looked perfect
# while most sites would not open on the phone, and a Cloudflare-fronted
# custom-IP config got a flattering Cloudflare-to-Cloudflare speed while
# ordinary browsing through the backend behind the CDN crawled.
# Small favicons, different companies/networks, no login, no Google and
# no Cloudflare on purpose. Remote DNS (socks5-hostname), so the config's
# own DNS is exercised too. One small request per site per finalist.
REAL_SITES = [
    ("wikipedia", "https://en.wikipedia.org/static/favicon/wikipedia.ico"),
    ("mozilla", "https://www.mozilla.org/favicon.ico"),
    ("apple", "https://www.apple.com/favicon.ico"),
    ("microsoft", "https://www.microsoft.com/favicon.ico"),
    ("duckduckgo", "https://duckduckgo.com/favicon.ico"),
    ("archive", "https://archive.org/favicon.ico"),
    ("python", "https://www.python.org/static/favicon.ico"),
    ("bbc", "https://www.bbc.com/favicon.ico"),
]

def classify_site_status(code):
    """2xx/3xx = the site opened. 403/429/451 = reached it but it refused
    this exit (bot/geo challenge) -- recorded separately, not a pass,
    because on the phone that site still does not open. Anything else
    (timeout, reset, DNS failure, 5xx) = failed."""
    code = int(code or 0)
    if 200 <= code < 400:
        return "ok"
    if code in (403, 429, 451):
        return "blocked"
    return "failed"

def site_status(c):
    tested = c.get("site_tested", 0) or 0
    if tested < 4:
        return "unmeasured"
    ratio = (c.get("site_ok", 0) or 0) / tested
    return "good" if ratio >= 0.75 else "weak" if ratio >= 0.5 else "restricted"

def apply_site_results(c, results):
    c["site_tested"] = len(results)
    c["site_results"] = {r["name"]: classify_site_status(r.get("code"))
                         for r in results}
    c["site_ok"] = sum(v == "ok" for v in c["site_results"].values())
    c["site_blocked"] = sum(v == "blocked" for v in c["site_results"].values())
    c["site_failed"] = c["site_tested"] - c["site_ok"] - c["site_blocked"]
    ok = [r for r in results if classify_site_status(r.get("code")) == "ok"]
    ttfb = [r["ttfb_ms"] for r in ok if r.get("ttfb_ms")]
    total = [r["total_ms"] for r in ok if r.get("total_ms")]
    c["browsing_ms"] = round(statistics.median(ttfb)) if ttfb else None
    c["browsing_total_ms"] = round(statistics.median(total)) if total else None
    return c

def curl_site_through(port, url, timeout=6):
    cmd = ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
           "--max-time", str(timeout), "--connect-timeout", str(min(4, timeout)),
           "--max-filesize", "262144", "-o", "/dev/null",
           "-A", UA["User-Agent"],
           "-w", "%{http_code} %{time_starttransfer} %{time_total}", url]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        code, ttfb, total = r.stdout.strip().split()[-3:]
        return {"code": int(code), "ttfb_ms": float(ttfb) * 1000 or None,
                "total_ms": float(total) * 1000 or None}
    except Exception:
        return {"code": 0, "ttfb_ms": None, "total_ms": None}

def test_real_sites(cfgs, deadline, batch_size=40, workers=16, fetcher=None,
                    sites=REAL_SITES, concurrent=True):
    """Fresh small HTTPS request to each real site, sequentially per
    config, then (for configs that opened at least half) one burst of
    parallel requests, because real browsing opens many connections at
    once and weak public servers collapse under that. Deadline-bounded;
    configs the clock never reaches stay unmeasured, never 'restricted'.
    `fetcher(cfg, name, url)` is injectable for synthetic tests."""
    def run_one(c, fetch_site):
        results = []
        for name, url in sites:
            if time.time() >= deadline - 1:
                break
            r = dict(fetch_site(c, name, url) or {"code": 0})
            r["name"] = name
            results.append(r)
        if results:
            apply_site_results(c, results)
        if (concurrent and site_status(c) in ("good", "weak")
                and time.time() < deadline - 2):
            burst = sites[:6]
            t0 = time.time()
            with ThreadPoolExecutor(max_workers=len(burst)) as ex:
                got = list(ex.map(lambda su: fetch_site(c, su[0], su[1]), burst))
            c["concurrent_tested"] = len(burst)
            c["concurrent_ok"] = sum(
                classify_site_status((r or {}).get("code")) == "ok" for r in got)
            c["concurrent_ms"] = round((time.time() - t0) * 1000)
        return c
    if fetcher is not None:
        todo = [c for c in cfgs if time.time() < deadline]
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            list(ex.map(lambda c: run_one(c, fetcher), todo))
        return cfgs
    for i in range(0, len(cfgs), batch_size):
        if time.time() >= deadline:
            break
        chunk = cfgs[i:i + batch_size]
        with SingBoxBatch(chunk, base_port=23000) as batch:
            valid = {id(c) for c in batch.cfgs}
            chunk = [c for c in chunk if id(c) in valid]
            ports = {id(c): batch.base_port + j for j, c in enumerate(batch.cfgs)}
            def fetch_site(c, name, url):
                timeout = max(1.5, min(6, deadline - time.time()))
                return curl_site_through(ports[id(c)], url, timeout=timeout)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(lambda c: run_one(c, fetch_site), chunk))
        log("real sites: " + str(dict(collections.Counter(
            site_status(c) for c in chunk))) + f" (batch {i//batch_size+1})")
    return cfgs

# ---- v2.5 proven quality test: repeated real delay + carry download ----
# sing-box urltest and xray-knife both judge a proxy by real HTTP through
# it, not by TCP ping to its front door; xray-knife added a "carry" check
# because some exits answer tiny requests then stall on real payloads.
# We adopt that with the sing-box already installed: 6 fresh requests
# (generate_204 + two independent sites, twice each), success rate,
# median, p95 and jitter, then a 2 MB Range download from Hetzner's
# published speed-test file through the backend.
def _percentile(samples, q=0.95):
    xs = sorted(samples)
    if not xs:
        return None
    return xs[min(len(xs) - 1, max(0, int(q * len(xs) + 0.999) - 1))]

def apply_quality_results(c, samples):
    """samples: one entry per attempt, ms or None for a failure."""
    c["quality_tested"] = len(samples)
    ok = [float(x) for x in samples if x]
    c["quality_ok"] = len(ok)
    c["quality_samples"] = ok
    c["quality_median_ms"] = round(statistics.median(ok)) if ok else None
    c["quality_p95_ms"] = round(_percentile(ok)) if ok else None
    c["quality_jitter_ms"] = (round(statistics.pstdev(ok))
                              if len(ok) > 1 else 0 if ok else None)
    return c

def test_real_delay(cfgs, deadline, repeats=6, batch_size=40, workers=16,
                    fetcher=None):
    """Repeated fresh real requests through each proxy, sequential per
    config (fresh handshake each time, like a phone opening pages).
    `fetcher(cfg, i, url)` -> ms/None is injectable for synthetic tests."""
    def run_one(c, fetch):
        samples = []
        for i in range(repeats):
            if time.time() >= deadline - 1:
                break
            samples.append(fetch(c, i, REAL_DELAY_URLS[i % len(REAL_DELAY_URLS)]))
        if samples:
            apply_quality_results(c, samples)
        return c
    if fetcher is not None:
        todo = [c for c in cfgs if time.time() < deadline]
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            list(ex.map(lambda c: run_one(c, fetcher), todo))
        return cfgs
    for i in range(0, len(cfgs), batch_size):
        if time.time() >= deadline:
            break
        chunk = cfgs[i:i + batch_size]
        with SingBoxBatch(chunk, base_port=24000) as batch:
            valid = {id(c) for c in batch.cfgs}
            chunk = [c for c in chunk if id(c) in valid]
            ports = {id(c): batch.base_port + j for j, c in enumerate(batch.cfgs)}
            def fetch(c, _i, url):
                timeout = max(1.5, min(7, deadline - time.time()))
                r = curl_site_through(ports[id(c)], url, timeout=timeout)
                return (r.get("total_ms")
                        if classify_site_status(r.get("code")) == "ok" else None)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(lambda c: run_one(c, fetch), chunk))
        log(f"real delay: {sum(1 for c in chunk if c.get('quality_tested'))}"
            f"/{len(chunk)} measured (batch {i//batch_size+1})")
    return cfgs

def curl_sustained_through(port, timeout=14):
    cmd = ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
           "--max-time", str(timeout), "--connect-timeout", "5",
           "-r", f"0-{SUSTAINED_BYTES - 1}", "--max-filesize", "3000000",
           "-o", "/dev/null", "-A", UA["User-Agent"],
           "-w", "%{http_code} %{size_download} %{speed_download}",
           SUSTAINED_URL]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout + 5)
        code, size, speed = r.stdout.strip().split()[-3:]
        if int(code) in (200, 206):
            return {"bytes": int(float(size)),
                    "mbps": round(float(speed) * 8 / 1e6, 2) or None}
    except Exception:
        pass
    return {"bytes": 0, "mbps": None}

def apply_sustained_result(c, r):
    c["sustained_tested"] = 1
    c["sustained_bytes"] = int((r or {}).get("bytes") or 0)
    c["sustained_mbps"] = (r or {}).get("mbps")
    c["speed_mbps"] = c["sustained_mbps"]  # report/standard profile
    return c

def test_sustained(cfgs, deadline, batch_size=40, workers=6, fetcher=None):
    """One bounded 2 MB carry download per shortlisted config, low
    parallelism so configs do not steal the runner's bandwidth."""
    if fetcher is not None:
        todo = [c for c in cfgs if time.time() < deadline]
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            list(ex.map(lambda c: apply_sustained_result(c, fetcher(c)), todo))
        return cfgs
    for i in range(0, len(cfgs), batch_size):
        if time.time() >= deadline:
            break
        chunk = cfgs[i:i + batch_size]
        with SingBoxBatch(chunk, base_port=22000) as batch:
            valid = {id(c) for c in batch.cfgs}
            chunk = [c for c in chunk if id(c) in valid]
            ports = {id(c): batch.base_port + j for j, c in enumerate(batch.cfgs)}
            def one(c):
                timeout = max(3, min(14, deadline - time.time()))
                result = {}
                th = threading.Thread(
                    target=lambda: result.update(
                        curl_sustained_through(ports[id(c)], timeout=timeout)),
                    daemon=True)
                th.start(); time.sleep(0.6)
                if th.is_alive():  # loaded latency, only if still carrying
                    ms, _, _ = curl_through(ports[id(c)], TEST_URL, timeout=6)
                    if ms:
                        c["loaded_lat_ms"] = round(ms)
                th.join(timeout=timeout + 8)
                apply_sustained_result(c, result)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(one, chunk))
        log(f"carry test: {sum(1 for c in chunk if c.get('sustained_bytes',0) >= 1500000)}"
            f"/{len(chunk)} carried 1.5MB+ (batch {i//batch_size+1})")
    return cfgs

def _delay_points(ms, full, zero, points):
    if not ms:
        return 0.0
    return points if ms <= full else points * max(0.0, 1 - (ms - full) / (zero - full))

def real_delay_score(c, points=27):
    """Success first, then median, then p95 -- the worst moments are what
    a phone user actually feels. Unmeasured gets a low neutral value."""
    tested = c.get("quality_tested", 0) or 0
    if not tested:
        return points * 0.22
    success = (c.get("quality_ok", 0) or 0) / tested
    return (12 * success ** 2
            + _delay_points(c.get("quality_median_ms"), 500, 3000, 8)
            + _delay_points(c.get("quality_p95_ms"), 900, 4500, 7)) * points / 27

def sustained_score(c, points=13):
    if not c.get("sustained_tested"):
        return points * 0.15
    carried = min(1.0, (c.get("sustained_bytes") or 0) / SUSTAINED_BYTES)
    mbps = c.get("sustained_mbps") or 0
    return points * (0.35 * carried + 0.65 * min(mbps, 20) / 20 * carried)

def sustained_endpoint_suspect(cfgs):
    """If almost nobody could carry anything, the test file/runner path is
    more likely broken than every backend; do not empty the list for it."""
    tested = [c for c in cfgs if c.get("sustained_tested")]
    ok = sum(1 for c in tested if (c.get("sustained_bytes") or 0) >= 1_500_000)
    return len(tested) >= 20 and ok <= 2

def quality_gate(c, require_sustained=True):
    """Hard gate for the main custom-IP list: fewer good configs beats
    padding to a target with backends that merely connect."""
    if site_status(c) != "good" or c.get("stability_ok") is False:
        return False
    if (c.get("quality_tested", 0) or 0) < 6:
        return False
    if (c.get("quality_ok", 0) or 0) < 5:
        return False
    if (c.get("quality_median_ms") or 99999) > 1800:
        return False
    if (c.get("quality_p95_ms") or 99999) > 3000:
        return False
    if c.get("concurrent_tested") and (c.get("concurrent_ok", 0) or 0) < 4:
        return False
    if _reliability(c) < 0.7:
        return False
    if require_sustained:
        if not c.get("sustained_tested"):
            return False
        if (c.get("sustained_bytes") or 0) < 1_500_000:
            return False
        if (c.get("sustained_mbps") or 0) < 2:
            return False
    return True

# ---- v2.6 easy CloudFront treatment ----
# Public CloudFront WS origins are rare, so the v2.5 hard gate could empty
# the output even when working CloudFront configs existed. For CloudFront
# custom configs the delay/carry/burst tests only RANK and label; proven
# real sing-box traffic is the minimum. Nothing is invented: untested,
# original-address and (in cloudfront mode) non-CloudFront configs never
# fill the list, and zero proven working stays honestly empty.
def is_cloudfront_custom(c):
    return bool(c.get("custom_ip")) and c.get("cdn_class") == "cloudfront"

def proven_working(c):
    """Real traffic through sing-box succeeded at least once."""
    return bool((c.get("probe_ok", 0) or 0) > 0 or c.get("lat"))

CLOUDFRONT_TIERS = ("good", "ok", "weak", "unmeasured")

def cloudfront_tier(c):
    measured = (c.get("site_tested", 0) or 0) >= 4 or (c.get("quality_tested", 0) or 0) > 0
    if not measured:
        return "unmeasured"
    if c.get("stability_ok") is False:
        return "weak"          # worked, then died during the run: labelled, kept
    sites = site_status(c)
    qok = c.get("quality_ok", 0) or 0
    qtested = c.get("quality_tested", 0) or 0
    median = c.get("quality_median_ms")
    # Relaxed on purpose: no carry, no p95 and no burst requirement --
    # a slow CDN backend on 4G is still useful, it just ranks lower.
    if (sites == "good" and _reliability(c) >= 0.5
            and (not qtested or (qok >= 4 and (median is None or median <= 2500)))):
        return "good"
    if (_reliability(c) >= 0.35 and sites in ("good", "weak")
            and (not qtested or qok >= 2)
            and (median is None or median <= 4500)):
        return "ok"
    if sites != "restricted" and qok >= 3 and (median is None or median <= 4500):
        return "ok"
    return "weak"              # restricted/terrible delay: demoted, not erased

def cloudfront_rank_key(c):
    order = {t: i for i, t in enumerate(CLOUDFRONT_TIERS)}
    sites = {"good": 0, "weak": 1, "unmeasured": 2, "restricted": 3}
    return (order[cloudfront_tier(c)], sites[site_status(c)],
            -(c.get("quality_score") or 0),
            c.get("quality_median_ms") or 99999,
            c.get("quality_p95_ms") or 99999,
            c.get("browsing_ms") or 99999, c.get("lat") or 99999)

def cloudfront_working(cfgs):
    return sorted([c for c in cfgs
                   if is_cloudfront_custom(c) and proven_working(c)],
                  key=cloudfront_rank_key)

def cloudfront_counts(cfgs, found=None):
    work = cloudfront_working(cfgs)
    counts = {"found": found if found is not None else len(work),
              "working": len(work)}
    for t in CLOUDFRONT_TIERS:
        counts[t] = sum(cloudfront_tier(c) == t for c in work)
    counts["weak_total"] = counts["weak"] + counts["unmeasured"]
    return counts

def _cfg_effective_cdn(c, address_plan=None):
    if c.get("custom_cdn_effective"):
        return c["custom_cdn_effective"]
    info = (address_plan or {}).get(c.get("custom_ip")) or {}
    return info.get("effective") or ""

def _cfg_detected_cdn(c, address_plan=None):
    if c.get("custom_cdn_detected"):
        return c["custom_cdn_detected"]
    info = (address_plan or {}).get(c.get("custom_ip")) or {}
    return info.get("detected") or ""

def select_custom_top(custom, target, mode="auto", suspect=False,
                      address_plan=None):
    """Main custom list, per-address aware (v2.7).

    CloudFront: easy tiers, never empty while proven working.
    Non-CloudFront: v2.5 strict gate. Safety net: if that gate would
    leave a DETECTED-Cloudflare address with nothing while proven-
    working configs exist for it, its best working configs are included
    after the gated ones, labelled WEAK -- delivery over an empty file,
    without lowering any general list. A mismatch-corrected address
    (effective CDN on its configs) is honoured even when the dropdown
    said the other CDN; without address evidence, v2.6 mode rules stay.
    """
    def allowed(c):
        if _cfg_effective_cdn(c, address_plan):
            return True      # already paired to its own address in the hunt
        if mode == "cloudfront":
            return is_cloudfront_custom(c)
        return True
    pool = [c for c in custom if allowed(c)]
    cf = cloudfront_working(pool)
    if mode == "cloudfront" and not any(
            _cfg_effective_cdn(c, address_plan) == "cloudflare" for c in pool):
        _out, _hosts = [], set()
        for c in cf:
            k = (c.get("custom_ip"), str(c.get("host_header") or c.get("sni") or "").lower())
            if k[1] and k in _hosts:
                continue
            _hosts.add(k); _out.append(c)
            if len(_out) >= target:
                break
        return _out
    gated = sorted([c for c in pool
                    if quality_gate(c, require_sustained=not suspect)],
                   key=custom_rank_key)
    # v3.0: one config per backend host in the main list. On 2026-12-16
    # 15 "premium" custom configs were only 10 hosts; clones of a dead
    # or rate-limited backend die together and fake a longer list.
    # Clones stay in custom_ip_all_working.txt.
    out, seen, seen_hosts = [], set(), set()
    def _take(c):
        key = (c.get("custom_ip"), str(c.get("host_header") or c.get("sni") or "").lower())
        if c["fingerprint"] in seen or (key[1] and key in seen_hosts):
            return False
        out.append(c); seen.add(c["fingerprint"]); seen_hosts.add(key)
        return True
    for c in gated + cf:
        if len(out) >= target:
            break
        _take(c)
    # Safety net, per detected-Cloudflare address left with nothing.
    by_addr = collections.defaultdict(list)
    for c in pool:
        if (c.get("custom_ip") and proven_working(c)
                and not is_cloudfront_custom(c)
                and _cfg_detected_cdn(c, address_plan) == "cloudflare"):
            by_addr[c["custom_ip"]].append(c)
    for addr, cfgs in by_addr.items():
        if len(out) >= target:
            break
        if any(c.get("custom_ip") == addr for c in out):
            continue
        for c in sorted(cfgs, key=custom_rank_key):
            if len(out) >= target:
                break
            if c["fingerprint"] in seen:
                continue
            if _take(c):
                c["custom_safety_net"] = True
    return out[:target]

def custom_cdn_mode(args):
    return (getattr(args, "custom_cdn", None)
            or (getattr(args, "custom_meta", None) or {}).get("custom_cdn")
            or "auto")

def quality_prelim_key(c):
    order = {"good": 0, "weak": 1, "unmeasured": 2, "restricted": 3}
    return (order[site_status(c)], -real_delay_score(c),
            -browsing_score(c), c.get("quality_p95_ms") or 99999)

def select_sustained_candidates(cfgs, cap=260):
    """Best measured backends get the carry test; custom and general
    interleave so neither list starves the other."""
    # v2.6: working CloudFront custom configs are never skipped here for
    # being restricted/unmeasured, and they go first so deadlines cannot
    # starve them. The carry result only ranks them.
    front = cloudfront_working(cfgs)
    front_fps = {c["fingerprint"] for c in front}
    pool = [c for c in cfgs if site_status(c) in ("good", "weak")
            and c["fingerprint"] not in front_fps]
    # v3.3: carry-test slots decide the quality gate. In the 2026-12-19
    # run only 6/75 tier-0 custom configs got a sustained test while
    # 124 nonstandard-port ones did, so phone-first filled with weak
    # clones. Tier-0 custom shapes get carry slots first.
    custom = sorted([c for c in pool if c.get("custom_ip")],
                    key=lambda c: (phone_tier(c), quality_prelim_key(c)))
    general = sorted([c for c in pool if not c.get("custom_ip")],
                     key=quality_prelim_key)
    out = front[:cap]
    while (custom or general) and len(out) < cap:
        if custom: out.append(custom.pop(0))
        if general and len(out) < cap: out.append(general.pop(0))
    return out


def browsing_score(c, points=10):
    """Median time-to-first-byte across the real sites that opened.
    Deliberately generous (full marks up to 500 ms, zero at 3 s): the
    runner is far from Singapore/Gulf servers, so this must catch a
    crawling backend, not punish a server for being far from GitHub.
    A parallel-connection burst, when measured, is part of the marks."""
    ms = c.get("browsing_ms")
    if not ms:
        return points * 0.33 if site_status(c) == "unmeasured" else 0.0
    seq = 1.0 if ms <= 500 else max(0.0, 1 - (ms - 500) / 2500)
    if c.get("site_tested"):   # fast on the only 2 sites it opens is not fast
        seq *= c["site_ok"] / c["site_tested"]
    if c.get("concurrent_tested"):
        burst = c["concurrent_ok"] / c["concurrent_tested"]
        return points * (0.67 * seq + 0.33 * burst ** 2)
    return points * seq

def site_score(c, points=18):
    if site_status(c) == "unmeasured":
        return points * 0.33
    return points * (c["site_ok"] / max(1, c["site_tested"])) ** 2

def usable_pool(ranked, minimum=5):
    """Restricted configs never fill a top list while real alternatives
    exist. Only a genuinely thin harvest (<5 usable) falls back to them,
    after the usable ones and labelled RESTRICTED in their names."""
    preferred = [c for c in ranked if site_status(c) != "restricted"]
    if len(preferred) >= minimum or not ranked:
        return preferred
    return preferred + [c for c in ranked if site_status(c) == "restricted"]

def host_class(c):
    h = str(c.get("host_header") or c.get("sni") or "").lower()
    for suffix in ("workers.dev", "pages.dev", "cloudfront.net"):
        if h == suffix or h.endswith("." + suffix):
            return suffix
    return "custom-domain" if h else "missing"

def phone_shape_label(c):
    """General shape label for phone feedback. No host/address in it."""
    tr = "SSWS" if is_ss_routable(c) and c.get("transport")=="ws" else ("SS"+str(c.get("transport") or "?").upper() if c.get("proto")=="ss" else str(c.get("transport") or "?").upper())
    tr = tr.replace("HTTPUPGRADE", "HU")
    return f"{tr}{int(c.get('port') or 0)}" + ("" if c.get("tls") else "-PLAIN")

def phone_tier(c):
    """v3.1 phone-proven shape, from 2026-12-16/19 phone evidence.

    Survivors differed in protocol, host class, TLS and path. Common
    traits were only: explicit Host, an HTTP-upgrade transport
    (WebSocket or HTTPUpgrade), and a standard port (443 TLS with
    SNI = Host, or 80 plain). Host class gets no bonus. This orders
    gated configs; the short phone list also interleaves shapes so
    one numerous shape cannot bury the others."""
    tls = (c.get("outbound") or {}).get("tls") or {}
    explicit_host = bool(str(c.get("host_header") or "").strip())
    safe_tls = (bool(c.get("tls")) and not tls.get("insecure")
                and explicit_host
                and str(c.get("sni") or "").lower()
                == str(c.get("host_header") or "").lower())
    upgrade = c.get("transport") in ("ws", "httpupgrade") or is_ss_routable(c)
    port = int(c.get("port") or 0)
    if explicit_host and upgrade and ((port == 443 and safe_tls)
                                      or (port == 80 and not c.get("tls"))):
        return 0
    if explicit_host and upgrade and port in (80, 443):
        return 1
    if safe_tls and port == 443:
        return 2
    if upgrade:
        return 3
    return 4

def select_phone_proven(custom, cap=20, suspect=False):
    """Short phone-first custom list: strict gate + phone shape +
    stability, one per backend, shapes interleaved. Runner-proven is
    still not phone-proven; this is a test order, not a promise."""
    pool = [c for c in custom
            if quality_gate(c, require_sustained=not suspect)
            and phone_tier(c) == 0
            and c.get("stability_ok") is not False]
    # v3.2: 2026-12-18 run gated 0/11 (best failed only carry 1.84<2 Mbps)
    # so custom_phone_first.txt was empty while tier-0 working configs
    # existed. Fill after gated ones with proven tier-0, sites good/weak,
    # labelled PHONE-WEAK. Restricted/dead never fill it.
    if len(pool) < cap:
        _seen = {c["fingerprint"] for c in pool}
        for c in sorted(custom, key=custom_rank_key):
            if len(pool) >= cap:
                break
            if (c["fingerprint"] in _seen or phone_tier(c) != 0
                    or c.get("stability_ok") is False
                    or not proven_working(c)
                    or site_status(c) not in ("good", "weak")):
                continue
            c["phone_weak"] = True
            pool.append(c); _seen.add(c["fingerprint"])
    stable = [c for c in pool if c.get("stability_ok") is True]
    if len(stable) >= 5:
        pool = stable
    pool = sorted(pool, key=custom_rank_key)
    buckets = collections.defaultdict(list)
    for c in pool:
        buckets[phone_shape_label(c)].append(c)
    order = ["WS443", "HU80-PLAIN", "HU443", "WS80-PLAIN", "SSWS443"]
    labels = [x for x in order if buckets.get(x)] + \
        [x for x in buckets if x not in order]
    out, seen_hosts = [], set()
    cred_counts = collections.Counter()
    while len(out) < cap and any(buckets[x] for x in labels):
        for label in labels:
            while buckets[label]:
                c = buckets[label].pop(0)
                key = (c.get("custom_ip"),
                       str(c.get("host_header") or "").lower())
                if key[1] and key in seen_hosts:
                    continue
                # v3.3: exact-host dedupe let 13 same-credential
                # same-family subdomains fill phone-first; they die
                # together. Cap 2 per credential in the phone list.
                if c.get("cred") and cred_counts[c["cred"]] >= 2:
                    continue
                seen_hosts.add(key); out.append(c)
                if c.get("cred"):
                    cred_counts[c["cred"]] += 1
                break
            if len(out) >= cap:
                break
    return out

def custom_rank_key(c):
    """Measured backend quality ONLY. No country-route prior, no custom
    floor, no TCP ping: a bad backend cannot ride its country into the top."""
    order = {"good": 0, "weak": 1, "unmeasured": 2, "restricted": 3}
    return (0 if quality_gate(c) else 1, phone_tier(c),
            order[site_status(c)],
            -(c.get("quality_score") or 0),
            c.get("quality_p95_ms") or 99999,
            c.get("browsing_ms") or 99999)

def run_phase(name, fn, stats=None):
    """Crash safety: one broken phase must not lose the whole run's
    outputs. The failure is logged and recorded, testing continues."""
    try:
        return fn()
    except Exception as exc:
        log(f"WARNING phase {name} failed ({exc!r}); continuing with "
            f"what was already measured")
        if stats is not None:
            stats[f"phase_failed_{name}"] = 1
        return None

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
# Custom address IP (CDN transports), scoring, renaming, outputs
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

# ---- v2.5 CDN classification (evidence, not port guessing) ----
# A CloudFront address only routes CloudFront distributions and a
# Cloudflare address only Cloudflare zones, so mixing them wastes the
# whole hunt. Evidence, strongest first: distribution/zone suffix in
# host/SNI/Host, DNS canonical name (CNAME target), response headers
# (x-amz-cf-* vs cf-ray), then a reliably-known Amazon/Cloudflare ASN.
# The user's own address is fingerprinted separately in v2.7, below.
CLOUDFRONT_SUFFIXES = (".cloudfront.net",)
CLOUDFLARE_SUFFIXES = (".workers.dev", ".pages.dev", ".trycloudflare.com",
                       ".cfargotunnel.com")
CLOUDFRONT_PORTS = {80, 443}   # viewer ports; no 8443/2053/... here

def _cdn_names(c):
    out = []
    for n in (c.get("origin_host"), c.get("host"), c.get("sni"),
              c.get("host_header")):
        n = str(n or "").strip().lower().rstrip(".")
        if n and is_domain_like(n) and n not in out:
            out.append(n)
    return out

def _suffix_class(name):
    name = str(name or "").lower().rstrip(".")
    if name.endswith(CLOUDFRONT_SUFFIXES):
        return "cloudfront"
    if name.endswith(CLOUDFLARE_SUFFIXES):
        return "cloudflare"
    return None

def _default_resolver(name):
    try:
        canonical, aliases, _ips = socket.gethostbyname_ex(name)
        return [canonical] + list(aliases or [])
    except Exception:
        return []

def _default_headers(name, timeout=4):
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{name}/", method="HEAD",
                                         headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            return {k.lower(): v for k, v in (e.headers or {}).items()}
        except Exception:
            continue
    return {}

def _header_class(headers):
    h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    if ("x-amz-cf-id" in h or "x-amz-cf-pop" in h
            or "cloudfront" in h.get("via", "")
            or "cloudfront" in h.get("x-cache", "")):
        return "cloudfront"
    if "cf-ray" in h or h.get("server") == "cloudflare":
        return "cloudflare"
    return None

def classify_cdn(c, resolver=None, header_fetcher=None, network=True,
                 headers=True):
    names = _cdn_names(c)
    for n in names:
        cls = _suffix_class(n)
        if cls:
            c["cdn_class"], c["cdn_evidence"] = cls, "suffix"
            return cls
    asn = str(c.get("origin_asn") or "").upper()
    org = str(c.get("origin_org") or "").lower()
    if asn in ("AS16509", "AS14618") and ("amazon" in org or "cloudfront" in org):
        c["cdn_class"], c["cdn_evidence"] = "cloudfront", "asn"
        return "cloudfront"
    if asn == "AS13335" and "cloudflare" in org:
        c["cdn_class"], c["cdn_evidence"] = "cloudflare", "asn"
        return "cloudflare"
    if network:
        resolve = resolver or _default_resolver
        for n in names:
            for target in (resolve(n) or []):
                cls = _suffix_class(target)
                if cls:
                    c["cdn_class"], c["cdn_evidence"] = cls, "dns"
                    return cls
        if headers:
            get_h = header_fetcher or _default_headers
            for n in names[:2]:
                cls = _header_class(get_h(n))
                if cls:
                    c["cdn_class"], c["cdn_evidence"] = cls, "headers"
                    return cls
    c["cdn_class"] = c.get("cdn_class") or "unknown"
    if c["cdn_class"] == "unknown":
        c["cdn_evidence"] = ""
    return c["cdn_class"]

def _is_reality(c):
    return bool(((c.get("outbound") or {}).get("tls") or {}).get("reality"))

def transport_cdn_allows(c, effective="auto"):
    """Transport-specific CDN rules (v2.8).

    CloudFront: WebSocket is HTTP/1.1 on viewer ports 80/443; gRPC is
    secure HTTP/2 on 443 and only when the distribution enables it, so a
    native gRPC config is tried and must prove itself. HTTPUpgrade/H2 are
    not invented for CloudFront. Cloudflare: WS/HTTPUpgrade may use its
    HTTP/HTTPS ports (a non-CDN native port is moved to 443/80 when the
    custom variant is made); gRPC/H2 need TLS and are put on 443. REALITY
    is bound to the origin and never goes through a swapped CDN address.
    """
    if _is_reality(c) or not (
            (c.get("proto") in CDN_PROTOS
             and c.get("transport") in SUPPORTED_CDN_TRANSPORTS)
            or is_ss_v2ray_ws(c)):
        return False
    cls, tr = c.get("cdn_class") or "unknown", c.get("transport")
    port = int(c.get("port") or 0)
    if is_ss_v2ray_ws(c):
        # Explicit plugin host required: it is the SNI + WS Host the CDN
        # routes on. No port invention for SS.
        if not is_domain_like(c.get("host_header")):
            return False
        def front_ss(): return port == (443 if c.get("tls") else 80)
        def flare_ss(): return port in (CF_HTTPS_PORTS if c.get("tls") else CF_HTTP_PORTS)
        if effective == "cloudfront": return cls == "cloudfront" and front_ss()
        if effective == "cloudflare": return cls != "cloudfront" and flare_ss()
        return front_ss() if cls == "cloudfront" else flare_ss()
    def front():
        return ((tr == "ws" and port in CLOUDFRONT_PORTS)
                or (tr == "grpc" and c.get("tls") and port == 443))
    def flare():
        return tr in ("ws", "httpupgrade") or bool(c.get("tls"))
    if effective == "cloudfront":
        return cls == "cloudfront" and front()
    if effective == "cloudflare":
        return cls != "cloudfront" and flare()
    if cls == "cloudfront":
        return front()
    return flare()

def cdn_mode_allows(c, mode):
    return transport_cdn_allows(c, mode or "auto")

def custom_port_for(c, effective="auto"):
    """Port the swapped-address variant should actually use."""
    port, tr = int(c.get("port") or 443), c.get("transport")
    cls = c.get("cdn_class") or "unknown"
    if effective == "cloudfront" or cls == "cloudfront":
        return 443 if tr == "grpc" else port
    if effective == "cloudflare" or cls == "cloudflare":
        if tr in ("grpc", "http"):
            return 443
        if port not in CF_HTTPS_PORTS | CF_HTTP_PORTS:
            return 443 if c.get("tls") else 80
        if c.get("tls") and port in CF_HTTP_PORTS:
            return 443
        if not c.get("tls") and port in CF_HTTPS_PORTS:
            return 80
    return port

# ---- v2.7 fingerprint the custom address itself ----
# v2.6 classified origins but never the address they were swapped onto,
# so cloudfront mode with a Cloudflare address (or mixed addresses from
# different CDNs) could waste a whole run and deliver nothing. The
# address is matched LOCALLY against the official Cloudflare IP ranges
# and AWS ip-ranges.json (CLOUDFRONT service) -- it is not sent to any
# lookup service. Direct response headers are the fallback. Downloads
# are time-bounded and cached per run; failure means unknown, never a
# guess. A strong mismatch is auto-corrected per address, loudly.
CLOUDFLARE_RANGE_URLS = ("https://www.cloudflare.com/ips-v4",
                         "https://www.cloudflare.com/ips-v6")
AWS_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
_CDN_RANGES_CACHE = None

def _parse_networks(text):
    nets = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except Exception:
            pass
    return nets

def load_cdn_ranges(fetcher=None, timeout=8):
    """Official ranges, cached per run. Graceful: a failed download
    leaves that side empty (unknown), it never crashes the run."""
    global _CDN_RANGES_CACHE
    if fetcher is None and _CDN_RANGES_CACHE is not None:
        return _CDN_RANGES_CACHE
    def get(url):
        try:
            return fetcher(url) if fetcher else fetch(url, timeout=timeout)
        except Exception:
            return None
    ranges = {"cloudflare": [], "cloudfront": [], "errors": []}
    for url in CLOUDFLARE_RANGE_URLS:
        nets = _parse_networks(get(url))
        if nets:
            ranges["cloudflare"] += nets
        else:
            ranges["errors"].append("cloudflare ranges unavailable")
    raw = get(AWS_RANGES_URL)
    try:
        doc = json.loads(raw) if isinstance(raw, str) else (raw or {})
        for pre in doc.get("prefixes") or []:
            if pre.get("service") == "CLOUDFRONT" and pre.get("ip_prefix"):
                ranges["cloudfront"] += _parse_networks(pre["ip_prefix"])
        for pre in doc.get("ipv6_prefixes") or []:
            if pre.get("service") == "CLOUDFRONT" and pre.get("ipv6_prefix"):
                ranges["cloudfront"] += _parse_networks(pre["ipv6_prefix"])
    except Exception:
        pass
    if not ranges["cloudfront"]:
        ranges["errors"].append("aws cloudfront ranges unavailable")
    if fetcher is None:
        _CDN_RANGES_CACHE = ranges
    return ranges

def _range_class(ip_text, ranges):
    try:
        ip = ipaddress.ip_address(str(ip_text).strip("[]"))
    except Exception:
        return None
    hits = [cls for cls in ("cloudfront", "cloudflare")
            if any(ip.version == n.version and ip in n
                   for n in (ranges or {}).get(cls) or [])]
    return hits[0] if len(hits) == 1 else None   # overlap: do not guess

def _address_headers(address, timeout=4):
    """Direct HEAD to the address itself (no lookup service). CDN edges
    usually answer even an unknown Host with their own headers."""
    host = f"[{address}]" if ":" in str(address) and not str(address).startswith("[") else str(address)
    for scheme in ("http", "https"):
        try:
            req = urllib.request.Request(f"{scheme}://{host}/", method="HEAD",
                                         headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            return {k.lower(): v for k, v in (e.headers or {}).items()}
        except Exception:
            continue
    return {}

def fingerprint_custom_address(address, ranges=None, header_fetcher=None,
                               resolver=None):
    """Strong evidence only: domain suffix, official ranges matched
    locally, or direct response headers. Otherwise unknown."""
    addr = str(address or "").strip().lower().rstrip(".")
    ranges = ranges if ranges is not None else load_cdn_ranges()
    cls = _suffix_class(addr)
    if cls:
        return {"detected": cls, "evidence": "domain suffix"}
    ips = []
    try:
        ips = [str(ipaddress.ip_address(addr.strip("[]")))]
    except Exception:
        if resolver is not None:
            ips = list(resolver(addr) or [])
        else:
            try:
                ips = sorted({x[4][0] for x in socket.getaddrinfo(
                    addr, 443, proto=socket.IPPROTO_TCP)})
            except Exception:
                ips = []
    classes = {c for c in (_range_class(ip, ranges) for ip in ips) if c}
    if len(classes) == 1:
        return {"detected": classes.pop(), "evidence": "official ranges"}
    headers = (header_fetcher(addr) if header_fetcher
               else _address_headers(addr))
    cls = _header_class(headers)
    if cls:
        return {"detected": cls, "evidence": "response headers"}
    return {"detected": "unknown", "evidence": ""}

def plan_custom_addresses(ips, selected="auto", ranges=None,
                          header_fetcher=None, resolver=None,
                          fingerprint=None):
    """Per-address plan. Detected CDN wins over the dropdown (mismatch
    rescue); unknown respects the selection exactly as v2.6."""
    selected = selected or "auto"
    plan = {}
    for addr in ips or []:
        info = (fingerprint(addr) if fingerprint else
                fingerprint_custom_address(addr, ranges=ranges,
                                           header_fetcher=header_fetcher,
                                           resolver=resolver))
        detected = info.get("detected") or "unknown"
        corrected = (detected in ("cloudfront", "cloudflare")
                     and selected not in ("auto", detected))
        effective = detected if detected in ("cloudfront", "cloudflare") else selected
        plan[addr] = {"selected": selected, "detected": detected,
                      "evidence": info.get("evidence") or "",
                      "effective": effective, "corrected": bool(corrected)}
        if corrected:
            log(f"⚠️⚠️ CDN MISMATCH CORRECTED: you selected {selected}, "
                f"but one custom address is {detected} "
                f"({info.get('evidence') or 'strong evidence'}). "
                f"That address will hunt {detected} servers instead, "
                f"so the run is not wasted.")
        elif detected != "unknown":
            log(f"Custom address detected as {detected} "
                f"({info.get('evidence')}); pairing it with {effective} servers.")
        else:
            log(f"Custom address CDN unknown; keeping your selection "
                f"({selected}) for it.")
    return plan

def origin_allowed_for_address(c, info):
    """CloudFront address: evidence-backed CloudFront origins on viewer
    ports only. Cloudflare address: Cloudflare-class plus unknown custom
    domains (many real Cloudflare zones have no suffix), never
    CloudFront. Auto/unknown: v2.6 auto behaviour."""
    return cdn_mode_allows(c, (info or {}).get("effective") or "auto")


def cdn_likelihood(c):
    """How likely is this CDN-transport config to work through a swapped address?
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
    if c.get("path") not in ("", "/") or c.get("service_name"):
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
    return (c["proto"], c.get("transport", ""), c.get("cred", ""),
            (c.get("sni") or "").lower(),
            (c.get("host_header") or "").lower(), c.get("path", ""),
            c.get("service_name", ""), int(c["port"]), str(custom).lower())

def custom_ip_variant(cfg, custom, sni_override=None, host_override=None,
                      port_override=None, kind="base"):
    """Same config, address replaced by the user's custom IP/domain.
    SNI, Host/authority, path and gRPC service name stay original -- that
    is what lets a CDN route it to the right origin. Fallback kinds may
    swap which name is used as SNI vs Host, or move to port 443."""
    if _is_reality(cfg) or not (
            (cfg["proto"] in CDN_PROTOS
             and cfg.get("transport") in SUPPORTED_CDN_TRANSPORTS)
            or is_ss_routable(cfg)):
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
    elif tr.get("type") == "httpupgrade":
        tr["host"] = eff_host
    elif tr.get("type") == "http":
        tr["host"] = [eff_host]
    elif tr.get("type") == "grpc":
        tr["service_name"] = cfg.get("service_name", "")
    _set_transport_alpn(v["outbound"].get("tls"), cfg.get("transport"))
    if v["outbound"].get("tls") and not is_ss_v2ray_ws(cfg):
        # v3.0 tested == exported: no silent core defaults.
        _t = v["outbound"]["tls"]
        _t.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
    tested_path = (tr.get("path") if tr.get("type") in
                   ("ws", "httpupgrade", "http") else None)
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
    v.update(site_tested=0, site_ok=0, site_blocked=0, site_failed=0,
             site_results={}, browsing_ms=None, browsing_total_ms=None,
             concurrent_tested=0, concurrent_ok=0, concurrent_ms=None,
             quality_tested=0, quality_ok=0, quality_samples=[],
             quality_median_ms=None, quality_p95_ms=None,
             quality_jitter_ms=None, sustained_tested=0,
             sustained_bytes=0, sustained_mbps=None, quality_score=0)
    v["fingerprint"] = sha(cfg["fingerprint"] + "@" + str(custom) + "|" + kind
                           + "|" + eff_sni.lower() + "|" + eff_host.lower()
                           + "|" + str(port))
    uri_host = f"[{custom}]" if ":" in str(custom) and not str(custom).startswith("[") else str(custom)
    if is_ss_xray_native(cfg):
        v["uri"] = ss_native_uri(v, custom, port, cfg.get("name") or "x")
        return v
    if is_ss_v2ray_ws(cfg):
        # Address only changes. Tested plugin_opts (host=SNI+WS Host, path,
        # tls, mux) are exported byte-for-byte in meaning.
        v["uri"] = ss_uri(v["outbound"]["method"], v["outbound"]["password"],
                          custom, port, "v2ray-plugin",
                          parse_plugin_opts(v["outbound"].get("plugin_opts")),
                          cfg.get("name") or "x")
        return v
    if cfg["proto"] == "vmess" and "@" not in cfg["uri"][8:].split("#")[0]:
        try:
            j = json.loads(b64decode_loose(cfg["uri"][8:].split("#")[0]))
            j["add"] = custom
            j["port"] = str(port)
            j["host"] = eff_host
            j["sni"] = eff_sni
            if tested_path:
                j["path"] = tested_path  # link = what was tested (no ?ed=)
            if cfg.get("transport") == "grpc":
                j["path"] = cfg.get("service_name", "")
            if cfg.get("tls"):
                j["alpn"] = _transport_alpn(cfg.get("transport"))
                j["fp"] = (((v["outbound"].get("tls") or {}).get("utls") or {})
                           .get("fingerprint") or "chrome")
            else:
                # Plain export must not carry TLS fields the tester
                # never used; some apps reject them.
                j["sni"] = ""; j["alpn"] = ""; j["fp"] = ""
            if str(j.get("type") or "") not in ("", "none", "http"):
                j["type"] = ""
            for _k in ("fragment", "ech", "fm", "packetEncoding", "insecure"):
                j.pop(_k, None)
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
        if tested_path:
            q["path"] = tested_path      # link = what was tested (no ?ed=)
        if cfg.get("transport") == "grpc" and cfg.get("service_name"):
            q["serviceName"] = cfg["service_name"]
        # v3.0: drop parameters the tester never applied. Exporting
        # fragment/ECH/packetEncoding the runner did not test means the
        # phone runs a different config from the one that was proven.
        for _k in ("fragment", "ech", "fm", "packetEncoding", "spx",
                   "pbk", "sid", "mux", "congestion"):
            q.pop(_k, None)
        for _k in ("allowInsecure", "insecure"):
            if str(q.get(_k, "")).lower() in ("0", "false", ""):
                q.pop(_k, None)
        if str(q.get("headerType", "")).lower() in ("none", ""):
            q.pop("headerType", None)
        if cfg.get("transport") != "tcp":
            q.pop("flow", None)
        if cfg.get("tls"):
            q["alpn"] = _transport_alpn(cfg.get("transport"))
            q["fp"] = (((v["outbound"].get("tls") or {}).get("utls") or {})
                       .get("fingerprint") or "chrome")
            q["sni"] = eff_sni
        v["uri"] = head + "?" + urllib.parse.urlencode(q) + (("#" + frag) if frag else "")
    return v

def _interleave_transports(ranked):
    """Native non-WS configs are rarer; do not let thousands of WS clones
    starve them, but do not assume they are better either. Measured real
    delay decides the final order."""
    buckets = {k: [c for c in ranked if c.get("transport") == k]
               for k in ("ws", "httpupgrade", "grpc", "http")}
    rest = [c for c in ranked if c.get("transport") not in buckets]
    out = []
    while any(buckets.values()):
        for k, n in (("ws", 20), ("httpupgrade", 5), ("grpc", 5), ("http", 3)):
            out.extend(buckets[k][:n]); buckets[k] = buckets[k][n:]
    return out + rest

def origin_phone_tier(c):
    """Phone tier of the variant this origin will become: the variant
    sets Host from host_header or SNI, so judge that effective shape.
    v3.2: hunt order must use this, not only CDN-likelihood -- in the
    2026-12-18 run nonstandard ports competed equally with 443 and
    plain-80 was buried, so only 4/11 working were tier 0."""
    eff_host = str(c.get("host_header") or c.get("sni")
                   or c.get("origin_host") or "").strip()
    eff_sni = str(c.get("sni") or c.get("origin_host") or "").strip()
    tls = (c.get("outbound") or {}).get("tls") or {}
    upgrade = c.get("transport") in ("ws", "httpupgrade") or is_ss_routable(c)
    port = int(c.get("port") or 0)
    safe_tls = bool(c.get("tls")) and not tls.get("insecure") \
        and eff_host and eff_sni.lower() == eff_host.lower()
    if eff_host and upgrade and ((port == 443 and safe_tls)
                                 or (port == 80 and not c.get("tls"))):
        return 0
    if eff_host and upgrade and port in (80, 443):
        return 1
    if safe_tls and port == 443:
        return 2
    if upgrade:
        return 3
    return 4

def _order_custom_origins(ranked):
    """Tier-0 shapes first, interleaved; then lower tiers by CDN score.
    Within a shape, unknown-class custom domains interleave 2:1 ahead
    of suffix-class origins (2026-12-18 yield: unknown 10/6521 tried,
    cloudflare-suffix 1/6409 -- suffix alone is not quality)."""
    occ = collections.Counter()
    decorated = []
    for c in ranked:
        okey = (c.get("sni") or c.get("host_header")
                or c.get("origin_host") or c["host"]).lower()
        decorated.append((occ[okey] // 3, c))
        occ[okey] += 1
    buckets = collections.defaultdict(list)
    for occ_rank, c in decorated:
        key = (origin_phone_tier(c), phone_shape_label(c))
        buckets[key].append((occ_rank, c))
    for key in buckets:
        by_class = collections.defaultdict(list)
        for occ_rank, c in sorted(buckets[key],
                                  key=lambda x: (x[0], -x[1]["cdn_score"],
                                                 -x[1].get("source_count", 0))):
            by_class[c.get("cdn_class") or "unknown"].append(c)
        merged = []
        while any(by_class.values()):
            for cls, n in (("unknown", 2), ("cloudflare", 1),
                           ("cloudfront", 1)):
                merged.extend(by_class[cls][:n]); by_class[cls] = by_class[cls][n:]
            for cls in list(by_class):
                if cls not in ("unknown", "cloudflare", "cloudfront") and by_class[cls]:
                    merged.append(by_class[cls].pop(0))
        buckets[key] = merged
    shape_order = ["WS443", "HU80-PLAIN", "HU443", "WS80-PLAIN", "SSWS443"]
    out = []
    for tier in range(5):
        keys = [(tier, sh) for sh in shape_order if buckets.get((tier, sh))]
        keys += [k for k in buckets if k[0] == tier and k not in keys]
        weights = {"WS443": 4, "HU80-PLAIN": 2, "HU443": 2, "WS80-PLAIN": 1}
        while any(buckets[k] for k in keys):
            for k in keys:
                n = weights.get(k[1], 2) if tier == 0 else 10
                out.extend(buckets[k][:n]); buckets[k] = buckets[k][n:]
    return out

def prepare_custom_origins(origins, custom_cdn="auto", meta=None,
                           classifier=None, deadline=None,
                           address_plan=None):
    """Rank CDN-transport origins, drop identity clones, classify the CDN by real
    evidence, then filter/order for the chosen mode. CloudFront mode
    tries ONLY evidence-backed CloudFront origins on viewer ports
    80/443; Cloudflare mode never wastes waves on CloudFront-only
    origins; auto interleaves the classes so neither starves, without
    guessing what the user's address is. DNS/header checks are capped
    and deadline-bounded (cheap suffix evidence is free for all)."""
    best = {}
    for c in origins:
        if c["proto"] not in WS_PROTOS and not is_ss_routable(c):
            continue
        cdn_likelihood(c)
        classify_cdn(c, network=False)
        key = (c["proto"], c.get("transport", ""), c.get("cred", ""),
               (c.get("sni") or "").lower(),
               (c.get("host_header") or "").lower(), c.get("path", ""),
               c.get("service_name", ""), int(c["port"]),
               (c.get("origin_host") or c["host"]).lower())
        old = best.get(key)
        if old is None or (c["cdn_score"], c.get("source_count", 0)) > \
                (old["cdn_score"], old.get("source_count", 0)):
            best[key] = c
    ranked = sorted(best.values(),
                    key=lambda c: (-c["cdn_score"], -c.get("source_count", 0),
                                   -c.get("age_days", 0)))
    # Network evidence for plausible unknowns only, best first.
    if classifier is not None:
        for c in ranked:
            if c.get("cdn_class") == "unknown":
                classifier(c)
    else:
        modes = ({i.get("effective") for i in address_plan.values()}
                 if address_plan else {custom_cdn})
        only_front = modes == {"cloudfront"}
        cap = 2500 if "cloudfront" in modes else 1200
        todo = [c for c in ranked if c.get("cdn_class") == "unknown"
                and _cdn_names(c)
                and (int(c["port"]) in CLOUDFRONT_PORTS
                     if only_front
                     else int(c["port"]) in CF_HTTPS_PORTS | CF_HTTP_PORTS)][:cap]
        def probe(c):
            if deadline and time.time() > deadline:
                return
            classify_cdn(c, headers=False)          # DNS first, cheap
        if todo:
            with ThreadPoolExecutor(max_workers=32) as ex:
                list(ex.map(probe, todo))
        still = [c for c in todo if c.get("cdn_class") == "unknown"][:400]
        def probe_h(c):
            if deadline and time.time() > deadline:
                return
            classify_cdn(c)
        if still:
            with ThreadPoolExecutor(max_workers=24) as ex:
                list(ex.map(probe_h, still))
    if meta is not None:
        meta["cdn_classes"] = dict(collections.Counter(
            c.get("cdn_class", "unknown") for c in ranked))
        meta["cdn_evidence"] = dict(collections.Counter(
            f"{c.get('cdn_class')}:{c.get('cdn_evidence') or 'none'}"
            for c in ranked if c.get("cdn_class") != "unknown"))
        meta["custom_cdn"] = custom_cdn
    if address_plan:
        ranked = [c for c in ranked if any(
            origin_allowed_for_address(c, i) for i in address_plan.values())]
    else:
        ranked = [c for c in ranked if cdn_mode_allows(c, custom_cdn)]
    # v3.2: phone shape first (see _order_custom_origins). The old
    # CDN-score + class interleave tried 12,930 variants in the
    # 2026-12-18 run and produced 11 working, only 4 tier 0, none on
    # port 80, 6 on nonstandard ports.
    return _order_custom_origins(ranked)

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

def _fallback_variants(origins, ips, seen_identities, limit_origins=None,
                       custom_cdn="auto", address_plan=None):
    """SNI/Host-swap and port-443 variants for promising origins whose
    base variant failed. Identity-deduped against everything tested."""
    out = []
    # v2.3: no hidden 400-origin cap. v2.2 reported "the whole pool,
    # including fallbacks, ran out" while fallbacks only ever looked at
    # the first 400 failed origins.
    for c in (origins if limit_origins is None else origins[:limit_origins]):
        if custom_cdn == "cloudfront" or c.get("cdn_class") == "cloudfront":
            continue  # correct distribution SNI/Host, viewer ports only:
                      # no SNI swaps, no Cloudflare port games
        if c.get("proto") == "ss" or c.get("transport") not in ("ws", "httpupgrade"):
            continue  # SS plugin host is SNI and Host together; no swaps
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
            if address_plan and not origin_allowed_for_address(
                    c, address_plan.get(ip)):
                continue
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
                   preflight=None, custom_cdn="auto", classifier=None,
                   address_plan=None):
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
            "origins_considered": 0, "cdn_likely_origins": 0,
            "origin_fps_tried": []}
    if not ips or target <= 0:
        return [], funnel, meta
    if address_plan is None:
        address_plan = plan_custom_addresses(ips, custom_cdn)
    meta["custom_address_plan"] = address_plan
    meta["cdn_mismatch_corrections"] = [
        {"selected": i["selected"], "detected": i["detected"],
         "evidence": i["evidence"], "effective": i["effective"]}
        for i in address_plan.values() if i.get("corrected")]
    meta["origins_tried_by_cdn"] = {}
    meta["working_by_cdn"] = {}
    for ip, info in address_plan.items():
        if ip in funnel:
            funnel[ip].update(detected_cdn=info.get("detected"),
                              cdn_evidence=info.get("evidence"),
                              effective_cdn=info.get("effective"),
                              mismatch_corrected=bool(info.get("corrected")))
    ordered = prepare_custom_origins(
        origins, custom_cdn=custom_cdn, meta=meta, classifier=classifier,
        deadline=min(deadline, time.time() + 300),
        address_plan=address_plan)
    meta["origins_considered"] = len(ordered)
    meta["cdn_likely_origins"] = sum(1 for c in ordered if c["cdn_score"] >= 60)
    log(f"Custom-IP hunt: target {target} proven-working via {ips}; "
        f"{len(ordered)} unique CDN-transport origins ranked by CDN-likelihood "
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
                ips, seen_identities, custom_cdn=custom_cdn,
                address_plan=address_plan)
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
            for c in batch_origins:          # each address, its own CDN only
                for ip in ips:
                    if not origin_allowed_for_address(c, address_plan.get(ip)):
                        continue
                    _eff = (address_plan.get(ip) or {}).get("effective") or "auto"
                    _port = custom_port_for(c, _eff)
                    v = custom_ip_variant(
                        c, ip, port_override=_port if _port != c["port"] else None)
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
        for c in batch_origins:
            if c.get("fingerprint"):
                meta["origin_fps_tried"].append(c["fingerprint"])
        wave += 1
        meta["waves"] = wave
        for v in variants:
            _info = address_plan.get(v["custom_ip"]) or {}
            v["custom_cdn_detected"] = _info.get("detected") or ""
            v["custom_cdn_effective"] = _info.get("effective") or ""
            _cls = v.get("cdn_class") or "unknown"
            meta["origins_tried_by_cdn"][_cls] = \
                meta["origins_tried_by_cdn"].get(_cls, 0) + 1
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
            alive_keys = {(c["proto"], c.get("transport", ""), c.get("cred", ""),
                           (c.get("origin_host") or "").lower(),
                           c.get("path", ""), c.get("service_name", ""))
                          for c in survivors}
            for c in batch_origins:
                key = (c["proto"], c.get("transport", ""), c.get("cred", ""),
                       (c.get("origin_host") or c["host"]).lower(),
                       c.get("path", ""), c.get("service_name", ""))
                if key not in alive_keys and c["cdn_score"] >= 45:
                    failed_origins.append(c)
        log(f"custom-IP wave {wave}: {len(working)}/{target} working "
            f"(tested {len(variants)} variants this wave, "
            f"{len(survivors)} alive)")
        yield_rate = len(survivors) / max(1, len(variants))
        if yield_rate < 0.02 and chunk < 2400:
            chunk = min(2400, int(chunk * 1.8) + 1)   # dig deeper, faster
    meta["working_by_cdn"] = dict(collections.Counter(
        c.get("cdn_class") or "unknown" for c in working))
    for ip in ips:
        funnel[ip]["alive"] = sum(1 for c in working if c["custom_ip"] == ip)
        funnel[ip]["working_by_cdn"] = dict(collections.Counter(
            c.get("cdn_class") or "unknown" for c in working
            if c["custom_ip"] == ip))
    log(f"Custom-IP hunt finished: {len(working)}/{target} proven-working "
        f"in {wave} wave(s)"
        + (" [pool exhausted]" if meta["pool_exhausted"] else "")
        + (" [time budget reached]" if meta["time_exhausted"] else ""))
    return working, funnel, meta


# ---- v2.8 bounded, proven-only transport A/B variants ----
# Research verdict: changing a WebSocket client to HTTPUpgrade does NOT
# generally work, because a WebSocket server expects RFC 6455 framing and
# HTTPUpgrade carries raw bytes after the upgrade. Native transports are
# the leap. The only experiments here are tiny, on already-working custom
# backends, re-measured against a fresh base control, and exported only
# when real traffic proves a clear win. No mux is invented: Xray Mux.Cool
# and sing-box multiplex are incompatible protocols.
def _clone_cfg(c):
    v = dict(c)
    v["sources"] = set(c.get("sources") or set())
    v["outbound"] = json.loads(json.dumps(c.get("outbound") or {}))
    v["site_results"] = dict(c.get("site_results") or {})
    v["quality_samples"] = list(c.get("quality_samples") or [])
    v["lat_samples"] = list(c.get("lat_samples") or [])
    return v

def _rewrite_variant_uri(v, transport=None, early_data=0):
    uri = v["uri"]
    if v["proto"] == "vmess" and "@" not in uri[8:].split("#")[0]:
        j = json.loads(b64decode_loose(uri[8:].split("#")[0]))
        if transport:
            j["net"] = "h2" if transport == "http" else transport
        if early_data:
            j["path"] = _clean_upgrade_path(j.get("path") or "/") + f"?ed={early_data}"
        v["uri"] = "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
        return v
    base, _, frag = uri.partition("#")
    head, _, query = base.partition("?")
    q = {k: vals[0] for k, vals in urllib.parse.parse_qs(query).items()}
    if transport:
        q["type"] = "h2" if transport == "http" else transport
    if early_data:
        q["path"] = _clean_upgrade_path(q.get("path") or v.get("path") or "/") \
            + f"?ed={early_data}"
    v["uri"] = head + "?" + urllib.parse.urlencode(q) + (("#" + frag) if frag else "")
    return v

def make_transport_variant(base, kind):
    if base.get("proto") == "ss" or not base.get("custom_ip") or is_cloudfront_custom(base):
        return None  # no early-data/HTTPUpgrade invention for SIP003 SS
    if kind == "alt-port":
        if base.get("transport") not in ("ws", "httpupgrade") or not base.get("tls"):
            return None
        port = 8443 if int(base["port"]) == 443 else 443
        v = custom_ip_variant(base, base["custom_ip"], port_override=port,
                              kind=kind)
    elif kind in ("early-data", "httpupgrade-exp"):
        if base.get("transport") != "ws" or not base.get("tls"):
            return None
        v = custom_ip_variant(base, base["custom_ip"], kind=kind)
        if not v:
            return None
        if kind == "early-data":
            tr = v["outbound"].setdefault("transport", {"type": "ws", "path": "/"})
            tr["max_early_data"] = 2560
            tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
            _rewrite_variant_uri(v, early_data=2560)
        else:
            v["transport"] = "httpupgrade"
            v["outbound"]["transport"] = build_transport(
                "httpupgrade", base.get("path") or "/", v.get("host_header"))
            _rewrite_variant_uri(v, transport="httpupgrade")
    else:
        return None
    if not v:
        return None
    v["transport_variant"] = kind
    v["variant_proven"] = False
    v["variant_base_fingerprint"] = base["fingerprint"]
    v["custom_cdn_detected"] = base.get("custom_cdn_detected", "")
    v["custom_cdn_effective"] = base.get("custom_cdn_effective", "")
    v["cdn_class"] = base.get("cdn_class", "unknown")
    v["cdn_evidence"] = base.get("cdn_evidence", "")
    return v

def choose_variant_winner(control, variants):
    """A variant must really work and clearly beat a fresh base control.
    A tie keeps the base: no novelty bonus, no unproven export."""
    base_ms = control.get("quality_median_ms")
    if not base_ms or control.get("quality_ok", 0) < 3:
        return None
    proven = []
    for v in variants:
        tested, ok = v.get("quality_tested", 0), v.get("quality_ok", 0)
        ms = v.get("quality_median_ms")
        if tested < 4 or ok < tested - 1 or not ms:
            continue
        if ms > base_ms - max(40, base_ms * 0.12):
            continue
        if (control.get("quality_p95_ms") and v.get("quality_p95_ms")
                and v["quality_p95_ms"] > control["quality_p95_ms"] * 1.25 + 100):
            continue
        proven.append(v)
    return min(proven, key=lambda v: v["quality_median_ms"]) if proven else None

def apply_transport_variants(finalists, alive, deadline, delay_tester=None,
                             sustained_tester=None, stats=None, limit=12):
    """Tiny A/B test on the best already-working custom backends.

    At most `limit` bases; early-data and one alternate Cloudflare HTTPS
    port where legal, plus an HTTPUpgrade experiment on at most 6 WS
    backends (expected to fail unless that server really supports both).
    Winners must also carry the bounded download if the base did. Lists
    are updated in place so the later stability test re-proves winners.
    """
    meta = {"bases": 0, "tried": {}, "proven": {}, "wins": {}}
    bases = [c for c in sorted(finalists, key=custom_rank_key)
             if c.get("custom_ip") and proven_working(c)
             and site_status(c) in ("good", "weak")
             and c.get("quality_median_ms") and not is_cloudfront_custom(c)][:limit]
    if not bases or time.time() >= deadline:
        return meta
    meta["bases"] = len(bases)
    controls, by_base = [], {}
    for i, base in enumerate(bases):
        control = _clone_cfg(base)
        control.update(quality_tested=0, quality_ok=0, quality_samples=[],
                       quality_median_ms=None, quality_p95_ms=None,
                       quality_jitter_ms=None)
        controls.append(control)
        kinds = []
        if base.get("transport") == "ws" and base.get("tls"):
            kinds.append("early-data")
            if i < 6:
                kinds.append("httpupgrade-exp")
        if ((base.get("custom_cdn_effective") == "cloudflare"
             or base.get("cdn_class") == "cloudflare")
                and base.get("transport") in ("ws", "httpupgrade")):
            kinds.append("alt-port")
        vs = [v for v in (make_transport_variant(base, k) for k in kinds) if v]
        by_base[base["fingerprint"]] = (base, control, vs)
        for v in vs:
            k = v["transport_variant"]
            meta["tried"][k] = meta["tried"].get(k, 0) + 1
    jobs = controls + [v for _, _, vs in by_base.values() for v in vs]
    (delay_tester or test_real_delay)(jobs, deadline)
    provisional = []
    for base, control, vs in by_base.values():
        for v in vs:
            if v.get("quality_tested", 0) >= 4 and \
                    v.get("quality_ok", 0) >= v["quality_tested"] - 1:
                k = v["transport_variant"]
                meta["proven"][k] = meta["proven"].get(k, 0) + 1
        winner = choose_variant_winner(control, vs)
        if winner:
            provisional.append((base, winner))
    if provisional and time.time() < deadline:
        (sustained_tester or test_sustained)(
            [v for _, v in provisional], deadline)
    replacements = {}
    for base, v in provisional:
        if (base.get("sustained_bytes", 0) >= 1_500_000
                and v.get("sustained_bytes", 0) < 1_500_000):
            continue      # fast handshake, failed carry: base stays
        for field in ("site_tested", "site_ok", "site_blocked", "site_failed",
                      "site_results", "browsing_ms", "browsing_total_ms",
                      "concurrent_tested", "concurrent_ok", "concurrent_ms",
                      "exit_ip", "exit_loc", "exit_country", "exit_asn",
                      "exit_org", "age_days", "server_age_days", "source_count",
                      "prior_times_seen", "prior_best_lat", "dead_count",
                      "custom_safety_net"):
            v[field] = base.get(field)
        v["lat"] = v.get("quality_median_ms")
        v["jitter"] = v.get("quality_jitter_ms") or 0
        v["probes"] = v.get("quality_tested", 0)
        v["probe_ok"] = v.get("quality_ok", 0)
        v["ok_rounds"] = v.get("quality_ok", 0)
        v["rounds"] = v.get("quality_tested", 0)
        v["loss_rate"] = 1 - v["probe_ok"] / max(1, v["probes"])
        v["variant_proven"] = True
        replacements[base["fingerprint"]] = v
        k = v["transport_variant"]
        meta["wins"][k] = meta["wins"].get(k, 0) + 1
    for lst in (finalists, alive):
        for i, c in enumerate(lst):
            if c["fingerprint"] in replacements:
                lst[i] = replacements[c["fingerprint"]]
    if stats is not None:
        stats["transport_variant_bases"] = meta["bases"]
        for group in ("tried", "proven", "wins"):
            for k, n in meta[group].items():
                stats[f"transport_variant_{group}_{k.replace('-', '_')}"] = n
    log(f"Transport A/B: {meta['bases']} bases, tried {meta['tried']}, "
        f"proven {meta['proven']}, clear wins {meta['wins']} "
        f"(unproven variants are never exported)")
    return meta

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
    # v2.5: NO custom floor. v2.4 gave every custom-IP config at least
    # 19/30 route points, so a crawling backend could ride its front door
    # into the list. Custom ranking does not use this score at all.
    c["route_score"] = score
    return score

def carrier_transport_score(c):
    """How friendly the transport/port is likely to be on mobile data /5.

    No claim is made that Telenor or Ufone blocks a particular protocol.
    v2.8 deliberately gives no transport a speed bonus: WS, HTTPUpgrade,
    gRPC and H2 are ranked by measured real delay, sites and carry. Only
    the small carrier-friendliness of TLS/443 remains here.
    """
    port = int(c.get("port") or 0)
    if c["proto"] == "hysteria2":
        score = 3.5 if port == 443 else 3.0
    elif c["proto"] in CDN_PROTOS and c.get("tls"):
        score = 4.5 if port == 443 else 4.0 if port in CF_HTTPS_PORTS else 3.5
    elif c["proto"] in CDN_PROTOS:
        score = 3.5 if port == 80 else 3.0
    elif c["proto"] == "ss":
        score = 4.5 if port == 443 else 3.5 if port in (80, 8443) else 2.5
    else:
        score = 3.0
    if ((c.get("outbound") or {}).get("tls") or {}).get("insecure"):
        score = max(0.5, score - 1.5)   # cert not verified: sanity penalty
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
    return (-_reliability(c),
            c["jitter"] if c.get("jitter") is not None else 999,
            -pakistan_route_score(c), c.get("lat") or 99999)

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
        for tr in ("ws", "httpupgrade", "grpc", "http"):
            add([c for c in ordered if c["proto"] == proto
                 and c.get("transport") == tr], limit=15)
        add([c for c in ordered if c["proto"] == proto], limit=50)
    by_country = collections.defaultdict(list)
    for c in ordered:
        by_country[exit_country_code(c)].append(c)
    for cc in sorted(by_country,
                     key=lambda cc: -PAKISTAN_ROUTE_SCORE.get(cc, 12)):
        add(by_country[cc], limit=5)
    add([c for c in ordered if c["age_days"] >= 30], limit=50)
    front = [c for c in chosen if is_cloudfront_custom(c)]
    custom = [c for c in chosen if c.get("custom_ip")
              and not is_cloudfront_custom(c)]
    general = sorted([c for c in chosen if not c.get("custom_ip")],
                     key=pakistan_prelim_key)
    # v2.3: interleave 2 general : 1 custom instead of speed-testing up to
    # 200 custom-IP configs first. If the clock runs short, both lists have
    # real speed data and the best Pakistan routes are not starved.
    # v2.6: all working CloudFront custom configs are measured first;
    # they are rare and a site/delay deadline must not starve them.
    out = list(front)
    # v3.2: custom present -> 1:1, not 2:1. On 2026-12-18, 269 general
    # finalists got site tests vs 11 custom, and stability never ran.
    step = 1 if custom else 2
    while general or custom:
        out.extend(general[:step]); general = general[step:]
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
    alive_pool = [c for c in ranked if c.get("stability_ok") is not False] or ranked
    pool = usable_pool(alive_pool)
    exits = collections.Counter()
    for cap_host, cap_country, cap_proto, cap_asn, cap_exit in (
            (2, 6, 8, 5, 1), (3, 10, 20, 10, 2), (999, 999, 999, 999, 999)):
        for c in pool:
            if len(chosen) >= limit:
                return chosen
            host = (c.get("host") or "").lower()
            cc = exit_country_code(c) or "?"
            asn = c.get("exit_asn") or ""
            exit_ip = c.get("exit_ip") or ""
            if (c["fingerprint"] in seen or hosts[host] >= cap_host
                    or countries[cc] >= cap_country
                    or protos[c["proto"]] >= cap_proto
                    or (exit_ip and exits[exit_ip] >= cap_exit)
                    or (asn and asns[asn] >= cap_asn)):
                continue
            if exit_ip:
                exits[exit_ip] += 1   # not one backend under many names
            seen.add(c["fingerprint"])
            hosts[host] += 1
            countries[cc] += 1
            protos[c["proto"]] += 1
            if asn:
                asns[asn] += 1
            chosen.append(c)
    return chosen

PAKISTAN_SCORE_FORMULA = (
    "Score /100 = measured backend quality first: real sites opened 18 "
    "(8 small pages, no Google/Cloudflare, failures squared) + repeated "
    "real delay 27 (6 fresh requests THROUGH the proxy: success rate, "
    "median and p95 -- the sing-box urltest / xray-knife way, never TCP "
    "ping) + browsing feel 10 + 2 MB carry download 13 (Hetzner speed "
    "file through the backend, not Cloudflare talking to itself) + "
    "reliability 10 + jitter 3 + loaded latency 4 + transport 4 + age 4 "
    "+ trust 2, and only then route-from-Pakistan 5 for general configs. "
    "Custom-IP configs get NO route points and no floor: they are ranked "
    "by measured quality alone, and the main custom list is hard-gated "
    "(real sites good, 5/6 real requests, sane median/p95, parallel "
    "connections, 1.5MB+ carried at 2 Mbps+) -- except CloudFront custom "
    "configs, where the tests only rank and label good/ok/weak/unmeasured "
    "so a proven-working one is never gated into an empty file. TCP "
    "connect is only a dead-endpoint prefilter "
    "and is not in the score. The runner is not in Pakistan or on "
    "Telenor/Ufone, so no SIM ping is invented; unmeasured scores low.")

SCORE_FORMULA = (
    "Score /100 = latency 30 + download speed 25 + upload 5 + jitter 8 + "
    "reliability (successful probes / all probes, halved if the stability "
    "re-test failed) 12 + loaded-latency ratio 5 + proven age 10 + "
    "seen-in-many-sources trust 5. Upload and loaded latency score a "
    "neutral half when they could not be measured (marked '-' in the "
    "report) -- unmeasured is never faked as fast or slow.")

def score_cfg_pakistan_4g(c):
    c["score_profile"] = PAKISTAN_4G_PROFILE
    reliability = _reliability(c)
    jit = c.get("quality_jitter_ms")
    if jit is None:
        jit = c.get("jitter") or 0
    jitter_score = max(0, 3 * (1 - jit / 600))
    loaded = c.get("loaded_lat_ms")
    base = c.get("quality_median_ms") or c.get("lat")
    if loaded and base:
        ratio = loaded / max(base, 1)
        loaded_score = max(0, 4 * (1 - (ratio - 1) / 4))
    else:
        loaded_score = 1.0                      # low neutral: not measured
    # 95 points of measured quality; TCP ping (tcp_ms) is deliberately
    # nowhere in here.
    quality = (site_score(c) + real_delay_score(c) + browsing_score(c)
               + sustained_score(c) + 10 * reliability ** 1.5 + jitter_score
               + loaded_score + carrier_transport_score(c) * 4 / 5
               + 4 * min(c["age_days"], 30) / 30
               + min(2, c.get("source_count", 0) / 30))
    c["quality_score"] = round(quality, 1)
    if c.get("custom_ip"):
        pakistan_route_score(c)  # recorded for the CSV, never scored
        c["score"] = round(quality * 100 / 95, 1)
    else:
        c["score"] = round(quality + pakistan_route_score(c) * 5 / 30, 1)
    loss = c.get("loss_rate")
    if (quality_gate(c) and c["score"] >= 68
            and (loss is None or loss <= 0.2)):
        c["tier"] = "S-PREMIUM"
    elif (site_status(c) != "restricted" and c["score"] >= 52
            and c["ok_rounds"] >= 2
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
    if site_status(c) == "restricted":
        c["score"] = round(c["score"] * 0.45, 1)
    elif site_status(c) == "weak":
        c["score"] = round(c["score"] * 0.85, 1)
    strict = c["proto"] in ("ss", "hysteria2")  # no compromise for these two
    lat_bar = max_lat * (0.85 if strict else 1.0)
    spd_bar = min_speed * (1.5 if strict else 1.0)
    loss = c.get("loss_rate")
    if (site_status(c) == "good" and c["ok_rounds"] >= 3 and lat <= lat_bar
            and spd >= spd_bar and (loss is None or loss <= 0.34)
            and c.get("stability_ok") is not False):
        c["tier"] = "S-PREMIUM"
    elif (site_status(c) != "restricted" and c["ok_rounds"] >= 2
            and lat <= max_lat and (not spd or spd >= min_speed)):
        c["tier"] = "A"
    elif c["ok_rounds"] >= 1:
        c["tier"] = "B"
    return c

def display_name(c, rank):
    bits = [f"#{rank}", c["tier"] or "OK", c["proto"].upper()]
    if c.get("transport") in TRANSPORT_LABELS and (c["proto"] in CDN_PROTOS or is_ss_v2ray_ws(c)):
        bits.append(TRANSPORT_LABELS[c["transport"]])
    if c.get("variant_proven") and c.get("transport_variant"):
        bits.append("AB-" + c["transport_variant"].upper())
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
    if is_cloudfront_custom(c):
        bits.append("CLOUDFRONT-" + cloudfront_tier(c).upper())
    elif c.get("custom_safety_net"):
        bits.append("CLOUDFLARE-WEAK")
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
            p["udp"] = False  # SIP003 forwards TCP only
            opts = parse_plugin_opts(ob.get("plugin_opts"))
            if ob["plugin"] == "v2ray-plugin":
                p["plugin"] = "v2ray-plugin"
                p["plugin-opts"] = {"mode": "websocket",
                                    "tls": _flag(opts, "tls"),
                                    "host": str(opts.get("host") or ""),
                                    "path": str(opts.get("path") or "/"),
                                    "mux": str(opts.get("mux", "1")) != "0"}
            else:
                p["plugin"] = "obfs"
                p["plugin-opts"] = {"mode": str(opts.get("obfs") or "tls"),
                                    "host": str(opts.get("obfs-host") or "")}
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
    if tls.get("alpn"):
        p["alpn"] = list(tls["alpn"])
    tr = ob.get("transport") or {}
    if tr.get("type") in ("ws", "httpupgrade"):
        p["network"] = "ws"
        headers = dict(tr.get("headers") or {})
        if tr.get("type") == "httpupgrade" and tr.get("host"):
            headers["Host"] = tr["host"]
        p["ws-opts"] = {"path": tr.get("path", "/"),
                        **({"headers": headers} if headers else {})}
        if tr.get("type") == "httpupgrade":
            p["ws-opts"]["v2ray-http-upgrade"] = True
        if tr.get("max_early_data"):
            p["ws-opts"]["max-early-data"] = tr["max_early_data"]
            p["ws-opts"]["early-data-header-name"] = \
                tr.get("early_data_header_name", "Sec-WebSocket-Protocol")
    elif tr.get("type") == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": tr.get("service_name", "")}
    elif tr.get("type") == "http":
        p["network"] = "h2"
        p["h2-opts"] = {"path": tr.get("path", "/"),
                        **({"host": list(tr["host"])} if tr.get("host") else {})}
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
    if c.get("transport") in TRANSPORT_LABELS and (c["proto"] in CDN_PROTOS or is_ss_v2ray_ws(c)):
        bits.append(TRANSPORT_LABELS[c["transport"]])
    if c.get("variant_proven") and c.get("transport_variant"):
        bits.append("AB-" + c["transport_variant"].upper())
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
    if is_cloudfront_custom(c):
        bits.append("CLOUDFRONT-" + cloudfront_tier(c).upper())
    elif c.get("custom_safety_net"):
        bits.append("CLOUDFLARE-WEAK")
    if site_status(c) == "restricted":
        bits.append("RESTRICTED")
    if c["custom_ip"]:
        bits.append(("PHONE-" if phone_tier(c) == 0 else "SHAPE-")
                    + phone_shape_label(c)
                    + ("-PHONE-WEAK" if c.get("phone_weak") else ""))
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

def export_reparses(c):
    """The exported link must come back as the same protocol, transport,
    address, port and gRPC service -- not merely parse as something."""
    back = parse_uri(renamed_uri(c, 1))
    if not back or back["proto"] != c["proto"]:
        return False
    if c["proto"] in CDN_PROTOS:
        if back.get("transport") != c.get("transport"):
            return False
        if c.get("transport") == "grpc" and \
                back.get("service_name", "") != c.get("service_name", ""):
            return False
        if int(back["port"]) != int(c["port"]):
            return False
        if c.get("custom_ip"):
            # v3.0: the exported link must re-parse to what was tested.
            if (str(back.get("sni") or "").lower() != str(c.get("sni") or "").lower()
                    or str(back.get("host_header") or "").lower()
                    != str(c.get("host_header") or "").lower()):
                return False
            _bt = (back.get("outbound") or {}).get("tls") or {}
            _ct = (c.get("outbound") or {}).get("tls") or {}
            if bool(_bt) != bool(_ct):
                return False
            if _ct and ((_ct.get("alpn") and _bt.get("alpn") != _ct.get("alpn"))
                        or bool(_bt.get("insecure")) != bool(_ct.get("insecure"))):
                return False
    if c["proto"] == "ss":
        if back.get("ss_form") != (c.get("ss_form") or "plain") or int(back["port"]) != int(c["port"]) \
                or back["host"] != c["host"]:
            return False
        if c.get("ss_form") in ("v2ray-ws", "simple-obfs"):
            if back["outbound"].get("plugin") != c["outbound"].get("plugin") \
                    or parse_plugin_opts(back["outbound"].get("plugin_opts")) != \
                    parse_plugin_opts(c["outbound"].get("plugin_opts")):
                return False
    return True

def write_outputs(outdir, ranked, args, stats, source_yield):
    os.makedirs(outdir, exist_ok=True)
    profile = getattr(args, "internet_profile", STANDARD_PROFILE)
    pk_shortlist = (pakistan_4g_shortlist(ranked)
                    if profile == PAKISTAN_4G_PROFILE else [])
    def dump(name, cfgs):
        # Client compatibility sanity: never export a link our own parser
        # cannot read back.
        cfgs = [c for c in cfgs if export_reparses(c)]
        lines = [renamed_uri(c, i + 1) for i, c in enumerate(cfgs)]
        with open(os.path.join(outdir, name), "w") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        return lines
    premium = [c for c in ranked if c["tier"] in ("S-PREMIUM", "A")]
    dump("premium_all.txt", premium)
    dump("top20.txt", usable_pool(ranked)[:20])
    for proto in ALL_PROTOS:
        dump(f"premium_{proto}.txt",
             [c for c in premium if c["proto"] == proto][:args.top_per_protocol])
        dump(f"best_{proto}.txt",
             [c for c in ranked if c["proto"] == proto][:args.top_per_protocol])
    long_lived = [c for c in ranked if c["age_days"] >= args.min_age_days]
    dump("long_lived.txt", long_lived)
    dump("long_lived_30d.txt", [c for c in ranked if c["age_days"] >= 30])
    custom_ranked = sorted([c for c in ranked if c["custom_ip"]],
                           key=custom_rank_key)
    if args.custom_ips or custom_ranked:
        target = getattr(args, "custom_ip_target", 50)
        suspect = sustained_endpoint_suspect(ranked)
        mode = custom_cdn_mode(args)
        gated = [c for c in custom_ranked
                 if quality_gate(c, require_sustained=not suspect)]
        # v2.6: non-CloudFront stays hard-gated; CloudFront tiers fill in
        # order (good, ok, weak, unmeasured), so a proven-working
        # CloudFront config can never be gated into an empty main list.
        _plan = (getattr(args, "custom_meta", None) or {}).get("custom_address_plan")
        custom_top = select_custom_top(custom_ranked, target, mode, suspect,
                                       address_plan=_plan)
        dump("custom_ip_top.txt", custom_top)
        phone_first = select_phone_proven(custom_ranked, 20, suspect)
        dump("custom_phone_first.txt", phone_first)
        with open(os.path.join(outdir, "PHONE_FEEDBACK.txt"), "w") as f:
            f.write("Test custom_phone_first.txt soon after the run.\n"
                    "For each rank write SIM and works/fails/slow.\n\n")
            for i, c in enumerate(phone_first, 1):
                f.write(f"#{i} {phone_shape_label(c)} {c['proto']} "
                        f"{host_class(c)} SIM= result=\n")
        dump("custom_ip_premium.txt",
             [c for c in gated if c["tier"] in ("S-PREMIUM", "A")])
        dump("custom_ip_all_working.txt", custom_ranked)
        for ip in args.custom_ips:
            dump(f"custom_ip_{sanitize_filename(ip)}.txt",
                 select_custom_top([c for c in custom_ranked
                                    if c["custom_ip"] == ip],
                                   target, mode, suspect,
                                   address_plan=_plan))
        if mode != "cloudflare" or cloudfront_working(custom_ranked):
            front = cloudfront_working(custom_ranked)
            dump("cloudfront_configs.txt", front[:target])
            dump("cloudfront_all_working.txt", front)
            cf_text = "\n".join(renamed_uri(c, i + 1)
                                for i, c in enumerate(front[:target]))
            with open(os.path.join(outdir, "subscription_cloudfront.txt"), "w") as f:
                f.write(cf_text + ("\n" if cf_text else ""))
            with open(os.path.join(outdir, "subscription_cloudfront_base64.txt"), "w") as f:
                f.write(base64.b64encode(cf_text.encode()).decode())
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
    write_sub("subscription_top20.txt", usable_pool(ranked)[:20])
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
        _mode = custom_cdn_mode(args)
        for _fix in ((getattr(args, "custom_meta", None) or {})
                     .get("cdn_mismatch_corrections") or []):
            f.write(f"CDN MISMATCH CORRECTED: you selected "
                    f"{_fix.get('selected')}, but one custom address is "
                    f"{_fix.get('detected')} ({_fix.get('evidence')}). "
                    f"That address hunted {_fix.get('effective')} servers "
                    f"instead, so the run was not wasted.\n\n")
        if (args.custom_ips or custom_ranked) and (_mode != "cloudflare" or cloudfront_working(custom_ranked)):
            _meta = getattr(args, "custom_meta", None) or {}
            _found = (_meta.get("cdn_classes") or {}).get("cloudfront")
            _cf = cloudfront_counts(custom_ranked, found=_found)
            if _cf["working"]:
                f.write(f"CLOUDFRONT: use cloudfront_configs.txt first "
                        f"({_cf['working']} proven working: {_cf['good']} good, "
                        f"{_cf['ok']} ok, {_cf['weak']} weak, "
                        f"{_cf['unmeasured']} unmeasured; best first, weak "
                        f"ones are labelled CLOUDFRONT-WEAK in their names).\n\n")
            else:
                f.write("CLOUDFRONT: cloudfront_configs.txt is empty because "
                        "zero CloudFront configs were proven working through "
                        "your custom address this run. Nothing untested or "
                        "non-CloudFront was put in to fake it. report.md "
                        "shows how many CloudFront origins were found.\n\n")
        if args.custom_ips or custom_ranked:
            f.write("START HERE\n\n1. Put custom_phone_first.txt on your "
                    "phone first (short, shape-mixed, one per backend).\n"
                    "2. Test soon after the run, Wi-Fi off, each SIM.\n"
                    "3. Note rank + SIM + works/fails/slow in "
                    "PHONE_FEEDBACK.txt.\n\n")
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
                    "pakistan_route_score", "transport_score", "sites_ok", "sites_tested",
                    "site_status", "browsing_ms", "concurrent_ok",
                    "quality_ok", "quality_tested", "quality_median_ms",
                    "quality_p95_ms", "quality_jitter_ms", "sustained_bytes",
                    "sustained_mbps", "quality_score", "quality_gate",
                    "cdn_class", "cdn_evidence", "cloudfront_tier", "uri"])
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
                        c.get("site_ok", 0), c.get("site_tested", 0),
                        site_status(c), c.get("browsing_ms") or "",
                        c.get("concurrent_ok", 0), c.get("quality_ok", 0),
                        c.get("quality_tested", 0),
                        c.get("quality_median_ms") or "",
                        c.get("quality_p95_ms") or "",
                        c.get("quality_jitter_ms") if c.get("quality_jitter_ms") is not None else "",
                        c.get("sustained_bytes", 0),
                        c.get("sustained_mbps") or "",
                        c.get("quality_score", 0), quality_gate(c),
                        c.get("cdn_class", ""), c.get("cdn_evidence", ""),
                        cloudfront_tier(c) if is_cloudfront_custom(c) else "",
                        renamed_uri(c, i + 1)])
    elapsed_min = round((time.time() - START) / 60, 1)
    lines = ["# 🏆 Premium Config Hunter v3.2 — report", "",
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
    lines += ["", "## Transports (v3.2, measured not assumed)", "",
              "| Transport | Found unique | Working | Best real-delay median |",
              "|---|---:|---:|---:|"]
    for tr in ("ws", "httpupgrade", "grpc", "http", "xhttp"):
        working = [c for c in ranked if c.get("transport") == tr
                   and c["proto"] in CDN_PROTOS]
        medians = [c["quality_median_ms"] for c in working
                   if c.get("quality_median_ms")]
        lines.append(
            f"| {TRANSPORT_LABELS[tr]} | {stats.get(f'transport_found_{tr}', 0)} "
            f"| {len(working)} | {str(min(medians)) + ' ms' if medians else '-'} |")
    lines += ["",
              "XHTTP/SplitHTTP is counted but not exported: official sing-box "
              "cannot really test it, and an untested config is never called "
              "working. Transport A/B variants (early data, one alternate "
              "Cloudflare port, a tiny HTTPUpgrade experiment) appear only "
              "with an AB- label after beating a fresh base control in real "
              "traffic; the stats above show tried/proven/wins. A WebSocket "
              "server does not generally become HTTPUpgrade by changing the "
              "client -- the server must support it.",
              "", "## Shadowsocks (v3.2, realistic)",
              "",
              f"Plain SS found and excluded from custom address: {stats.get('ss_plain_found_excluded_custom', 0)}; "
              f"simple-obfs excluded: {stats.get('ss_simple_obfs_found_excluded_custom', 0)}; "
              f"v2ray-plugin WebSocket found: {stats.get('ss_v2ray_ws_found', 0)}, "
              f"working: {sum(1 for c in ranked if is_ss_v2ray_ws(c))}, "
              f"proven via custom address: {sum(1 for c in ranked if is_ss_v2ray_ws(c) and c.get('custom_ip'))}; "
              f"Xray-native deferred: {stats.get('ss_xray_native_deferred', 0)}; "
              f"xray-plugin deferred: {stats.get('ss_xray_plugin_deferred', 0)}; "
              f"other SS plugin forms deferred: {stats.get('ss_other_deferred', 0)}. "
              "Plain SS has no SNI/Host for a shared CDN to route on. Only "
              "v2ray-plugin WebSocket can be swapped, and only after real "
              "traffic proves it. SIP003 is TCP-only, so SS plugin UDP is not promised."]
    measured = [c for c in ranked if c.get("site_tested", 0) >= 4]
    if measured:
        counts = collections.Counter(site_status(c) for c in measured)
        lines += ["", "## Real-site + quality test (v3.2)", "",
                  f"{len(measured)} finalists were asked to open "
                  f"{len(REAL_SITES)} small real pages on different "
                  f"companies/networks (no Google, no Cloudflare): "
                  f"{counts.get('good',0)} good, {counts.get('weak',0)} weak, "
                  f"{counts.get('restricted',0)} RESTRICTED (under half "
                  f"opened -- kept out of premium and the phone top 20 "
                  f"while alternatives exist). GitHub is not in Pakistan "
                  f"and not on Telenor/Ufone, so a site can still behave "
                  f"differently on your SIM; this catches backends that "
                  f"only really reach Google/Cloudflare.", ""]
        cust = [c for c in measured if c.get("custom_ip")]
        if cust:
            ms = [c["browsing_ms"] for c in cust if c.get("browsing_ms")]
            lines.append(
                f"Custom-IP configs are ordered best-browsing first: "
                f"{sum(site_status(c)=='good' for c in cust)}/{len(cust)} "
                f"opened the real sites well"
                + (f", median browsing {round(statistics.median(ms))} ms "
                   f"from the runner (not Pakistan CDN latency)." if ms else "."))
            lines.append("")
    lines += ["", "## Top 30 (real traffic tested through sing-box)", "",
              "| # | Tier | Proto | Sites | Browsing | Runner latency | Jitter | Loss | Loaded | Down | Up | Age | Exit | Score |",
              "|---|------|-------|-------|----------|---------|--------|------|--------|------|----|-----|------|-------|"]
    for i, c in enumerate(ranked[:30]):
        loss = f"{round(c['loss_rate']*100)}%" if c.get("loss_rate") is not None else "-"
        sites = (f"{c.get('site_ok',0)}/{c['site_tested']}"
                 if c.get("site_tested") else "-")
        browse = f"{c['browsing_ms']}ms" if c.get("browsing_ms") else "-"
        lines.append(f"| {i+1} | {c['tier']} | {c['proto']} | {sites} | {browse} | "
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
        custom_ranked = sorted([c for c in ranked if c["custom_ip"]],
                           key=custom_rank_key)
        custom_premium = [c for c in custom_ranked
                          if c["tier"] in ("S-PREMIUM", "A")]
        suspect = sustained_endpoint_suspect(ranked)
        mode = custom_cdn_mode(args)
        gated = [c for c in custom_ranked
                 if quality_gate(c, require_sustained=not suspect)]
        chosen = select_custom_top(
            custom_ranked, target, mode, suspect,
            address_plan=(getattr(args, "custom_meta", None) or {})
            .get("custom_address_plan"))
        met = len(chosen) >= target
        lines += ["", "## Custom IP target", "",
                  f"**Target: {target} custom-IP configs. "
                  f"Got: {len(chosen)} in the main list "
                  f"({len(gated)} passed the strict quality gate; "
                  f"{len(custom_ranked)} proven working in total, in "
                  f"custom_ip_all_working.txt) — target met: "
                  f"{'YES ✅' if met else 'NO ❌'}** "
                  f"({len(custom_premium)} of them are S-PREMIUM/A premium. "
                  f"Non-CloudFront stays strict, except a detected-"
                  f"Cloudflare safety net labelled CLOUDFLARE-WEAK; "
                  f"CloudFront tiers below fill in order, labelled, and "
                  f"nothing untested or original-address is ever used.)",
                  ""]
        lines += [f"Custom main list by host class: "
                  f"{dict(collections.Counter(host_class(c) for c in chosen))}; "
                  f"by port: {dict(collections.Counter(int(c.get('port') or 0) for c in chosen))}; "
                  f"distinct backend hosts: "
                  f"{len({str(c.get('host_header') or '').lower() for c in chosen})}. "
                  f"Order is phone-shape first (explicit Host, WS/HTTPUpgrade, "
                  f"443 TLS SNI = Host or 80 plain; host class neutral), "
                  f"one config per backend. custom_phone_first.txt is "
                  f"the short shape-interleaved test list; "
                  f"runner-proven is not phone-proven, so test on each SIM "
                  f"soon after the run.", ""]
        if mode != "cloudflare" or cloudfront_working(custom_ranked):
            _meta = getattr(args, "custom_meta", None) or {}
            _found = (_meta.get("cdn_classes") or {}).get("cloudfront")
            _cf = cloudfront_counts(custom_ranked, found=_found)
            if _cf["working"]:
                lines += [f"**CloudFront: {_cf['found']} origins found, "
                          f"{_cf['working']} proven working — {_cf['good']} good, "
                          f"{_cf['ok']} ok, {_cf['weak']} weak, "
                          f"{_cf['unmeasured']} unmeasured.** "
                          f"`cloudfront_configs.txt` is best first; delay, "
                          f"carry and burst only rank and label CloudFront "
                          f"configs, they never empty the file.", ""]
            else:
                lines += [f"**CloudFront: {_cf['found']} origins found, 0 "
                          f"proven working, so `cloudfront_configs.txt` is "
                          f"honestly empty.** No untested, original-address "
                          f"or non-CloudFront config was put in to fake it. "
                          f"Public CloudFront WebSocket origins are rare, and "
                          f"none that were found worked through the custom "
                          f"address this run.", ""]
        meta0 = getattr(args, "custom_meta", None) or {}
        for _fix in meta0.get("cdn_mismatch_corrections") or []:
            lines += [f"## ⚠️ CDN mismatch corrected", "",
                      f"**You selected {_fix.get('selected')}, but one "
                      f"custom address is {_fix.get('detected')} "
                      f"({_fix.get('evidence')}). That address hunted "
                      f"{_fix.get('effective')} servers instead, so the "
                      f"run was not wasted and its list is not empty "
                      f"just because of the dropdown.** A Cloudflare "
                      f"address only routes Cloudflare servers (including "
                      f"Workers/Pages) and a CloudFront address only "
                      f"CloudFront distributions.", ""]
        if meta0.get("origins_tried_by_cdn") is not None and meta0.get("custom_address_plan"):
            lines += [f"Custom variants tried by origin CDN: "
                      f"{meta0.get('origins_tried_by_cdn')}. Proven "
                      f"working by origin CDN: {meta0.get('working_by_cdn')}. "
                      f"Each address only tried servers matching its "
                      f"detected CDN; unknown addresses kept your "
                      f"selection. Detected-Cloudflare lists that the "
                      f"strict gate would have emptied include their best "
                      f"proven-working configs after the gated ones, "
                      f"labelled CLOUDFLARE-WEAK.", ""]
        if meta0.get("cdn_classes"):
            lines += [f"CDN option: **{meta0.get('custom_cdn','auto')}**. "
                      f"Origins by evidence: {meta0['cdn_classes']} "
                      f"({meta0.get('cdn_evidence', {})}). CloudFront mode "
                      f"tries only evidence-backed CloudFront origins on "
                      f"ports 80/443.", ""]
        if suspect:
            lines += ["The carry-test file looked broken from this runner "
                      "(almost nobody could download it), so that one "
                      "gate was waived this run; every other gate stayed.",
                      ""]
        if invalid_ips:
            lines.append("**Ignored custom-IP entries (fix these and re-run):**")
            lines += [f"- `{e['entry']}` — {e['reason']}" for e in invalid_ips]
            lines.append("")
        if funnel:
            lines += ["| Custom IP | Detected CDN (evidence) | Hunted | Reachable? | Variants tested | Working | Premium |",
                      "|---|---|---|---|---|---|---|"]
            for ip, fn in funnel.items():
                prem = sum(1 for c in custom_premium if c["custom_ip"] == ip)
                reach = ("yes" if fn.get("reachable") else
                         "NO ⚠️" if fn.get("reachable") is False else "?")
                _det = fn.get("detected_cdn") or "unknown"
                _ev = fn.get("cdn_evidence") or ""
                lines.append(f"| {ip} | {_det}" + (f" ({_ev})" if _ev else "")
                             + f" | {fn.get('effective_cdn') or mode}"
                             + (" ⚠️ corrected" if fn.get("mismatch_corrected") else "")
                             + f" | {reach} | {fn.get('tested', 0)} | "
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
        for _wp in DEFERRED_WIDE_PROTOS:
            stats[f"deferred_{_wp}_found"] += len(re.findall(rf"(?i)\b{_wp}://", text))
        for c in extract_configs(text, url):
            st["extracted"] += 1
            if c["proto"] in CDN_PROTOS:
                if c["fingerprint"] not in _TRANSPORT_SEEN:
                    _TRANSPORT_SEEN.add(c["fingerprint"])
                    _tr = c["transport"] if c["transport"] in (
                        "ws", "httpupgrade", "grpc", "http", "xhttp",
                        "tcp", "quic", "kcp") else "other"
                    stats[f"transport_found_{_tr}"] += 1
                if c["transport"] == "xhttp":
                    stats["xhttp_found_deferred"] = stats.get(
                        "transport_found_xhttp", 0)
                    continue  # official sing-box cannot prove XHTTP
                if c["transport"] not in SUPPORTED_CDN_TRANSPORTS:
                    stats["dropped_unsupported_transport"] += 1
                    stats["dropped_non_ws"] += 1  # legacy stat name
                    st["dropped_non_ws"] += 1
                    continue
            if c["proto"] == "ss":
                if c["fingerprint"] not in _SS_SEEN:
                    _SS_SEEN.add(c["fingerprint"])
                    _form = c.get("ss_form") or "plain"
                    _key = {"plain": "ss_plain_found_excluded_custom",
                            "simple-obfs": "ss_simple_obfs_found_excluded_custom",
                            "v2ray-ws": "ss_v2ray_ws_found", "xray-ws": "ss_xray_ws_found", "xray-httpupgrade": "ss_xray_hu_found", "xray-grpc": "ss_xray_grpc_found",
                            "xray-native-deferred": "ss_xray_native_deferred",
                            "xray-plugin-deferred": "ss_xray_plugin_deferred"}.get(
                                _form, "ss_other_deferred")
                    stats[_key] += 1
                if str(c.get("ss_form") or "").endswith("-deferred"):
                    continue  # sing-box cannot prove it; never export unproven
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
    """Round-robin by protocol AND transport, diversity-capped per host,
    so thousands of WS configs cannot crowd out native HTTPUpgrade/gRPC/H2
    (or hysteria2/shadowsocks)."""
    by_proto = collections.defaultdict(list)
    for c in pool:
        by_proto[(c["proto"], c.get("transport", ""))].append(c)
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
        keys = [(p, t) for p in ALL_PROTOS
                for t in ("ws", "httpupgrade", "grpc", "http", "tcp", "quic")
                if (p, t) in by_proto]
        keys += [k for k in by_proto if k not in keys]
        for proto in keys:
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

# --------------------------------------------------------------------------
# v4.1 proof loop (v4.0 gate fix). The old Hunter scaled first and asked the phone last:
# long public everything-mode runs, target 200, clone-filled phone lists,
# weak fallback, and runner score treated as a promise. v4 inverts it:
# narrow eligibility, a tiny diverse batch, the exact exported link
# re-parsed and re-probed at the end, artifact-only results, and phone
# feedback (shape/SIM/result only) ordering the next batch.
# --------------------------------------------------------------------------
PROOF_BATCH_SIZE = 12
PROOF_RESERVE_SIZE = 6
# Aggregate seed from real phone evidence only (no hosts/credentials):
# survivors were WS443 x2 and HU80-PLAIN x1; the v3.2 phone-first batch
# then failed wholesale, mostly WS443 clones. Small numbers on purpose:
# the seed nudges order, it does not pretend to know.
DEFAULT_SIM = "Ufone"  # user's Cloudflare anycast address works on Ufone
# Address profile (aggregate only): Cloudflare anycast 104.16.0.0/12,
# AS13335. The exact address is never stored in code or reports.
PROOF_SEED_FEEDBACK = {"WS443": (2, 5), "HU80-PLAIN": (1, 1),
                       "HU443": (0, 0), "WS80-PLAIN": (0, 0),
                       "SSWS443": (0, 0)}
# Per-SIM seed: WS443 survivors were on Ufone (plus the two in
# hunter/phone-feedback.txt, also sim=Ufone). Other SIMs start neutral:
# evidence from one carrier must not order another carrier's batch.
PROOF_SEED_BY_SIM = {
    "Ufone": dict(PROOF_SEED_FEEDBACK),
    "Telenor": {},
}
PROOF_SHAPE_ORDER = ["SSWS443", "WS443", "HU80-PLAIN", "HU443", "WS80-PLAIN", "SSHU443", "SSGRPC443"]
# v5 wider protocols: counted/deferred, never faked into the batch.
# AnyTLS/ShadowTLS/Naive are TLS-camouflage to an origin, not Host-routed
# CDN transports; TUIC/Juicity are QUIC/UDP -- a shared CDN custom
# address cannot route them by Host/SNI the way WS/HU does.
DEFERRED_WIDE_PROTOS = ("anytls", "shadowtls", "naive", "tuic", "juicity")
_EXPORT_JUNK_KEYS = {"fragment", "ech", "fm", "packetencoding", "spx", "pbk",
                     "sid", "mux", "congestion", "allowinsecure", "insecure",
                     "headertype", "flow"}

def proof_eligible_origin(c):
    """Narrow v4 eligibility, judged on the origin before address swap.
    Explicit Host is required in the source config itself -- a Host
    invented from SNI/origin at swap time is not phone-proven shape."""
    host = str(c.get("host_header") or "").strip()
    if not host or not is_domain_like(host):
        return False
    if not ((c.get("proto") in CDN_PROTOS
             and c.get("transport") in ("ws", "httpupgrade"))
            or is_ss_routable(c)):
        return False
    if _is_reality(c):
        return False
    port = int(c.get("port") or 0)
    tls = (c.get("outbound") or {}).get("tls") or {}
    if port == 443:
        return bool(c.get("tls")) and not tls.get("insecure") and \
            str(c.get("sni") or "").lower() == host.lower()
    if port == 80:
        return not c.get("tls")
    return False

def proof_family_key(c):
    """Clone family: registrable domain, except shared platforms where
    each subdomain is a different backend (workers/pages). This caps
    same-family subdomain clones that exact-host dedupe let through."""
    h = str(c.get("host_header") or c.get("sni") or "").lower().strip(".")
    if not h:
        return ""
    for suffix in ("workers.dev", "pages.dev", "cloudfront.net"):
        if h.endswith("." + suffix):
            return h
    parts = h.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else h

def parse_phone_feedback(text):
    """Parse PHONE_FEEDBACK lines: shape=WS443 sim=Telenor result=works.
    Only shape/SIM/result are read; anything else on the line (ranks,
    notes) is ignored, and no host/credential is ever stored."""
    out = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or (line.startswith("#") and "shape=" not in line):
            continue
        fields = {}
        for token in line.replace(",", " ").split():
            if "=" in token:
                k, _, v = token.partition("=")
                fields[k.strip().lower()] = v.strip()
        shape = str(fields.get("shape") or "").upper()
        result = str(fields.get("result") or "").lower()
        if shape and result in ("works", "work", "ok", "fails", "fail",
                                "failed", "slow", "weak"):
            out.append({"shape": shape,
                        "sim": str(fields.get("sim") or ""),
                        "exit": str(fields.get("exit") or "").upper(),
                        "result": "works" if result in ("works", "work", "ok")
                        else "fails"})
    return out

def feedback_shape_weights(feedback=None, sim=DEFAULT_SIM):
    """Smoothed phone success rate per shape for ONE SIM, seeded with
    that SIM's prior evidence. Rows for other SIMs are ignored; blank-SIM
    rows count (legacy). Runner metrics never enter this."""
    seed = PROOF_SEED_BY_SIM.get(sim, PROOF_SEED_FEEDBACK if not sim else {})
    counts = {k: list(v) for k, v in seed.items()}
    for row in feedback or []:
        shape = str(row.get("shape") or "").upper()
        row_sim = str(row.get("sim") or "")
        if not shape or (row_sim and sim and row_sim.lower() != sim.lower()):
            continue
        counts.setdefault(shape, [0, 0])
        counts[shape][0 if row.get("result") == "works" else 1] += 1
    return {shape: (w + 1) / (w + f + 2)
            for shape, (w, f) in counts.items()}

def proof_shape_order(feedback=None, sim=DEFAULT_SIM):
    weights = feedback_shape_weights(feedback, sim=sim)
    return sorted(PROOF_SHAPE_ORDER,
                  key=lambda s: (-weights.get(s, 0.5),
                                 PROOF_SHAPE_ORDER.index(s)))

def proof_export_uri(c, rank):
    """The exact link that will be exported, with a clean shape label.
    No address, host or credential is added to the label."""
    exp = c.get("experiment") or "BASE"
    label = (f"EXP-{rank}-{exp}-{phone_shape_label(c)}-{c['proto'].upper()}"
             f"-{proof_strength(c).upper()}")
    uri = c["uri"]
    if c["proto"] == "vmess" and "@" not in uri[8:].split("#")[0]:
        j = json.loads(b64decode_loose(uri[8:].split("#")[0]))
        j["ps"] = label
        return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
    return uri.split("#")[0] + "#" + urllib.parse.quote(label)

def export_is_clean(uri):
    """Strict sanitizer: no junk fields a phone app might choke on."""
    if uri.lower().startswith("vmess://") and \
            "@" not in uri[8:].split("#")[0]:
        try:
            j = json.loads(b64decode_loose(uri[8:].split("#")[0]))
        except Exception:
            return False
        if any(k in j for k in ("fragment", "ech", "fm", "packetEncoding",
                                "insecure")):
            return False
        if str(j.get("type") or "") not in ("", "none", "http"):
            return False
        if str(j.get("tls") or "").lower() != "tls" and \
                (j.get("sni") or j.get("alpn") or j.get("fp")):
            return False
        return True
    query = uri.partition("?")[2].partition("#")[0]
    keys = {k.lower() for k in urllib.parse.parse_qs(query)}
    return not (keys & _EXPORT_JUNK_KEYS)

def exact_export_cfg(c, rank=1):
    """Re-parse the exact exported URI and return that config, carrying
    the measured metrics. This object -- not the internal outbound --
    is what gets end-of-run re-probed and exported. None if the link
    does not come back as the same tested shape."""
    try:
        uri = proof_export_uri(c, rank)
    except Exception:
        return None
    if not export_is_clean(uri):
        return None
    back = parse_uri(uri)
    if not back or back["proto"] != c["proto"]:
        return None
    if int(back["port"]) != int(c["port"]) or back["host"] != c["host"]:
        return None
    if str(back.get("host_header") or "").lower() != \
            str(c.get("host_header") or "").lower():
        return None
    if c["proto"] in CDN_PROTOS:
        if back.get("transport") != c.get("transport"):
            return None
        if str(back.get("sni") or "").lower() != \
                str(c.get("sni") or "").lower() \
                and c.get("experiment") != "MUT-SNI-OMITTED":
            return None
        bt = (back.get("outbound") or {}).get("tls") or {}
        ct = (c.get("outbound") or {}).get("tls") or {}
        if bool(bt) != bool(ct) or bool(bt.get("insecure")) != \
                bool(ct.get("insecure")):
            return None
        if ct and bt.get("alpn") != ct.get("alpn") \
                and c.get("experiment") != "MUT-ALPN-NONE":
            return None
    if c["proto"] == "ss":
        if back.get("ss_form") != c.get("ss_form"):
            return None
        if parse_plugin_opts(back["outbound"].get("plugin_opts")) != \
                parse_plugin_opts(c["outbound"].get("plugin_opts")):
            return None
        if back.get("transport") != c.get("transport"):
            return None
    if phone_tier(back) != 0 and c.get("experiment") != "MUT-SNI-OMITTED" \
            and not str(c.get("experiment") or "").startswith("MUT-PORT-"):
        return None
    keep = ("lat", "jitter", "ok_rounds", "rounds", "lat_samples", "probes",
            "probe_ok", "loss_rate", "stability_ok", "exit_ip", "exit_loc",
            "exit_country", "exit_asn", "exit_org", "colo", "trace_loc",
            "site_tested", "site_ok",
            "site_blocked", "site_failed", "site_results", "browsing_ms",
            "browsing_total_ms", "concurrent_tested", "concurrent_ok",
            "concurrent_ms", "quality_tested", "quality_ok",
            "quality_samples", "quality_median_ms", "quality_p95_ms",
            "quality_jitter_ms", "sustained_tested", "sustained_bytes",
            "sustained_mbps", "quality_score", "custom_ip", "origin_host",
            "cdn_class", "cdn_evidence", "custom_cdn_detected",
            "custom_cdn_effective", "score", "tier", "sources",
            "source_count", "experiment", "base_fingerprint")
    for k in keep:
        if k in c:
            back[k] = c[k]
    back["uri"] = uri
    back["fingerprint"] = c["fingerprint"]
    back["export_exact"] = True
    return back

def proof_strength(c):
    """strong = passes the old premium quality gate; weak = real traffic
    proven but below premium (slow carry/delay/sites). Weak is labelled,
    never hidden -- past phone survivors were weak/slow."""
    return "strong" if quality_gate(c) else "weak"

def _proof_traffic_evidence(c):
    return bool((c.get("site_ok") or 0) > 0
                or (c.get("quality_ok") or 0) >= 2
                or (c.get("sustained_bytes") or 0) >= 100_000
                or (c.get("probe_ok") or 0) >= 2
                or c.get("lat"))

def proof_gate_reasons(c):
    """Why a candidate is kept out of the batch (empty = in). Premium
    quality failures are NOT reasons: they only make it weak."""
    reasons = []
    if not c.get("export_exact"):
        reasons.append("exact_export")
    if phone_tier(c) != 0 and c.get("experiment") != "MUT-SNI-OMITTED" \
            and not str(c.get("experiment") or "").startswith("MUT-PORT-"):
        reasons.append("not_tier0")
    if c.get("stability_ok") is not True:
        reasons.append("stability")
    tested = c.get("site_tested", 0) or 0
    if tested >= 4 and (c.get("site_ok", 0) or 0) * 2 < tested:
        reasons.append("restricted")
    if not _proof_traffic_evidence(c):
        reasons.append("no_real_traffic")
    return reasons

def premium_gate_reasons(c):
    """Why a candidate is weak rather than strong (aggregate report)."""
    reasons = []
    if site_status(c) != "good":
        reasons.append("sites_not_good")
    if (c.get("quality_tested", 0) or 0) < 6:
        reasons.append("delay_unmeasured")
    elif (c.get("quality_ok", 0) or 0) < 5:
        reasons.append("delay_failures")
    if (c.get("quality_median_ms") or 99999) > 1800:
        reasons.append("delay_median_slow")
    if (c.get("quality_p95_ms") or 99999) > 3000:
        reasons.append("delay_p95_slow")
    if c.get("concurrent_tested") and (c.get("concurrent_ok", 0) or 0) < 4:
        reasons.append("burst")
    if _reliability(c) < 0.7:
        reasons.append("reliability")
    if not c.get("sustained_tested"):
        reasons.append("carry_unmeasured")
    elif (c.get("sustained_bytes") or 0) < 1_500_000:
        reasons.append("carry_bytes")
    elif (c.get("sustained_mbps") or 0) < 2:
        reasons.append("carry_speed")
    return reasons

def proof_gate_reason_counts(candidates):
    """Aggregate gate/premium failure counts so an empty or weak batch
    is explainable from the report alone."""
    counts = collections.Counter()
    for c in candidates:
        for r in proof_gate_reasons(c):
            counts[f"gate_fail_{r}"] += 1
        if proof_gate(c):
            counts[f"batch_eligible_{proof_strength(c)}"] += 1
            for r in premium_gate_reasons(c):
                counts[f"premium_fail_{r}"] += 1
    return dict(counts)

def proof_gate(c):
    """v4.1: best diverse phone-test candidates, not premium-only.
    Exact exported link + tier-0 shape + end-of-run re-probe stability
    + not restricted (sites >= half when tested) + real traffic.
    The v4.0 premium gate emptied run #17 (14 working, batch 0)."""
    return not proof_gate_reasons(c)

def proof_candidate_count(working):
    """Diverse tier-0 working count (1 per credential/family): the
    pool the batch can actually draw from before finalist cuts."""
    seen = set()
    for c in working:
        if phone_tier(c) != 0:
            continue
        seen.add((c.get("cred") or c.get("fingerprint") or "",
                  proof_family_key(c)))
    return len(seen)

# Exit countries seen on past Ufone survivors (DE/US) plus nearby exits:
# preferred, never required. Unknown exit ranks between.
UFONE_PREFERRED_EXITS = {"DE", "US", "PK", "AE", "SA", "QA", "IN", "SG", "NL", "GB", "FR"}

def ufone_preference_key(c, feedback=None):
    """Within-shape Ufone order: workers.dev first, explicit firefox/
    chrome, preferred exit, exits with only past failures last."""
    h = str(c.get("host_header") or c.get("sni") or "").lower()
    tls = (c.get("outbound") or {}).get("tls") or {}
    fp = str(((tls.get("utls") or {}).get("fingerprint")) or "")
    exit_cc = str(c.get("exit_country") or c.get("trace_loc") or "").upper()
    failed_exits, worked_exits = set(), set()
    for row in feedback or []:
        if row.get("exit"):
            (worked_exits if row.get("result") == "works"
             else failed_exits).add(row["exit"])
    exit_rank = (0 if exit_cc in UFONE_PREFERRED_EXITS
                 else 1 if not exit_cc else 2)
    if exit_cc and exit_cc in failed_exits and exit_cc not in worked_exits:
        exit_rank = 3
    return (0 if h.endswith(".workers.dev") else 1,
            0 if fp in ("firefox", "chrome") else 1,
            exit_rank, custom_rank_key(c))

def select_proof_batch(candidates, cap=PROOF_BATCH_SIZE + PROOF_RESERVE_SIZE,
                       feedback=None):
    """Diverse batch: shapes interleaved in phone-feedback order, hard
    caps of 1 per credential and 1 per host family, at most 2 per exit
    country where known. Strong before weak within a shape; weak
    entries are labelled, and the batch is never empty while exact
    tier-0 stable non-restricted configs exist."""
    pool = [c for c in candidates if proof_gate(c)]
    def proof_key(c):
        return (0 if proof_strength(c) == "strong" else 1,
                ufone_preference_key(c, feedback))
    pool.sort(key=proof_key)
    buckets = collections.defaultdict(list)
    for c in pool:
        buckets[phone_shape_label(c)].append(c)
    labels = proof_shape_order(feedback)
    labels += [x for x in buckets if x not in labels]
    out, seen_cred, seen_family = [], set(), set()
    exit_counts = collections.Counter()
    while len(out) < cap and any(buckets[x] for x in labels):
        progressed = False
        for label in labels:
            while buckets[label]:
                c = buckets[label].pop(0)
                cred = c.get("cred") or ""
                family = proof_family_key(c)
                country = str(c.get("exit_country") or "")
                if cred and cred in seen_cred:
                    continue
                if family and family in seen_family:
                    continue
                if country and exit_counts[country] >= 2:
                    continue
                if cred:
                    seen_cred.add(cred)
                if family:
                    seen_family.add(family)
                if country:
                    exit_counts[country] += 1
                out.append(c)
                progressed = True
                break
            if len(out) >= cap:
                break
        if not progressed:
            break
    return out


def _uri_query_edit(uri, edits):
    base, _, frag = uri.partition("#")
    head, _, query = base.partition("?")
    q = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
    for k, v in edits.items():
        if v is None: q.pop(k, None)
        else: q[k] = v
    return head + "?" + urllib.parse.urlencode(q) + (("#"+frag) if frag else "")

MUT_CF_HTTPS_PORTS = (8443, 2053, 2087)   # Cloudflare HTTPS proxy ports
MUT_CF_HTTP_PORTS = (8080, 8880)          # Cloudflare HTTP proxy ports
MAX_PORT_MUTATIONS_IN_BATCH = 3       # 443/80 stay the majority

def _uri_port_edit(uri, new_port):
    """Same URI, different port (generic @host:port and VMess JSON)."""
    if uri.lower().startswith("vmess://") and "@" not in uri[8:].split("#")[0]:
        j = json.loads(b64decode_loose(uri[8:].split("#")[0]))
        j["port"] = str(new_port)
        return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
    return re.sub(r"(@[^/@:?#]+):\d+", rf"\g<1>:{new_port}", uri, count=1)

def mutation_variants(base):
    """ONE-variable mutations of a proven base. Each is a fresh config
    object with experiment label; caller exact-re-probes before export.
    WS/HU 443 TLS bases get fingerprint/ALPN/early-data/SNI/path plus
    Cloudflare HTTPS port mutations; plain WS/HU 80 bases get Cloudflare
    HTTP port mutations. packetEncoding/mux are NOT mutated: sing-box
    cannot prove them, exporting unproven breaks tested==exported."""
    port0 = int(base.get("port") or 0)
    if base.get("proto") not in CDN_PROTOS or \
            base.get("transport") not in ("ws", "httpupgrade"):
        return []
    tls_base = port0 == 443 and bool(base.get("tls"))
    plain_base = port0 == 80 and not base.get("tls")
    if not (tls_base or plain_base):
        return []
    out = []
    tls = (base.get("outbound") or {}).get("tls") or {}
    cur_fp = ((tls.get("utls") or {}).get("fingerprint") or "chrome")
    def clone(label, uri_edits=None, mutate=None):
        v = dict(base); v["sources"] = set(base.get("sources") or [])
        v["outbound"] = json.loads(json.dumps(base["outbound"]))
        v["experiment"] = label; v["base_fingerprint"] = base["fingerprint"]
        v["fingerprint"] = sha(base["fingerprint"] + "|" + label)
        v["probes"] = v["probe_ok"] = 0; v["lat"] = None; v["lat_samples"] = []
        v["stability_ok"] = None; v["export_exact"] = False
        if uri_edits is not None and "@" in v["uri"]:
            v["uri"] = _uri_query_edit(v["uri"], uri_edits)
        if mutate: mutate(v)
        out.append(v); return v
    for fp in (("firefox", "chrome", "safari") if tls_base else ()):
        if fp != cur_fp:
            clone(f"MUT-FP-{fp.upper()}", {"fp": fp},
                  lambda v, fp=fp: v["outbound"]["tls"].__setitem__(
                      "utls", {"enabled": True, "fingerprint": fp}))
    if tls_base and tls.get("alpn"):
        clone("MUT-ALPN-NONE", {"alpn": None},
              lambda v: v["outbound"]["tls"].pop("alpn", None))
    # early data: path ?ed=2048 (legal WS early-data hint)
    path = base.get("path") or "/"
    if tls_base and base.get("transport") == "ws" and "ed=" not in path:
        ed_path = path + ("&" if "?" in path else "?") + "ed=2048"
        def _ed(v, ed_path=ed_path):
            v["path"] = ed_path
            tr = v["outbound"].get("transport") or {}
            if tr.get("type") == "ws": tr["path"] = ed_path
        clone("MUT-EARLY-DATA", {"path": ed_path}, _ed)
    def _sni_omit(v):
        v["sni"] = ""
        if v["outbound"].get("tls"): v["outbound"]["tls"]["server_name"] = ""
    if tls_base:
        clone("MUT-SNI-OMITTED", {"sni": None}, _sni_omit)
    if tls_base and path not in ("", "/"):
        def _root(v):
            v["path"] = "/"
            tr = v["outbound"].get("transport") or {}
            if tr.get("type") == "ws": tr["path"] = "/"
        clone("MUT-PATH-ROOT", {"path": "/"}, _root)
    # Cloudflare alternate-port mutations: same backend/Host/SNI, only
    # the anycast port changes. Ufone may treat 443 and 8443 differently
    # even though Cloudflare serves both; the phone decides.
    for new_port in (MUT_CF_HTTPS_PORTS if tls_base else MUT_CF_HTTP_PORTS):
        def _port(v, new_port=new_port):
            v["port"] = new_port
            v["outbound"]["server_port"] = new_port
            v["uri"] = _uri_port_edit(v["uri"], new_port)
        clone(f"MUT-PORT-{new_port}", None, _port)
    return [v for v in out if "@" in v["uri"]
            or v["uri"].lower().startswith("vmess://")]

def select_experiment_batch(candidates, cap=12, feedback=None):
    """12 experiment slots: SS first (up to 4), survivor-shape bases,
    one-variable mutations, HU80. Diversity caps credential/family,
    except mutations intentionally share their base (max 2 per base)
    so phone feedback identifies the variable."""
    pool = [c for c in candidates if proof_gate(c)]
    def key(c):
        return (0 if proof_strength(c)=="strong" else 1,
                ufone_preference_key(c, feedback))
    pool.sort(key=key)
    ss = [c for c in pool if c.get("proto")=="ss"]
    bases = [c for c in pool if c.get("proto")!="ss" and not str(c.get("experiment") or "").startswith("MUT-")
             and phone_shape_label(c) != "HU80-PLAIN"]
    muts = [c for c in pool if str(c.get("experiment") or "").startswith("MUT-")]
    # non-port mutations first; port mutations capped in take() so
    # standard 443/80 entries stay the batch majority
    muts.sort(key=lambda c: str(c.get("experiment") or "").startswith("MUT-PORT-"))
    hu80 = [c for c in pool if phone_shape_label(c)=="HU80-PLAIN" and c.get("proto")!="ss"]
    out, seen_cred, seen_family, mut_per_base = [], set(), set(), collections.Counter()
    port_muts = [0]
    def take(c, mutation=False):
        if len(out) >= cap or c in out: return False
        is_port = str(c.get("experiment") or "").startswith("MUT-PORT-")
        if is_port and port_muts[0] >= MAX_PORT_MUTATIONS_IN_BATCH:
            return False
        cred, fam = c.get("cred") or "", proof_family_key(c)
        if mutation:
            if mut_per_base[c.get("base_fingerprint")] >= 2: return False
        else:
            if cred and cred in seen_cred: return False
            if fam and fam in seen_family: return False
            if cred: seen_cred.add(cred)
            if fam: seen_family.add(fam)
        if mutation: mut_per_base[c.get("base_fingerprint")] += 1
        if is_port: port_muts[0] += 1
        out.append(c); return True
    for c in ss[:4]: take(c)
    # interleave bases and mutations so both variables get tested
    bi = mi = 0
    while len(out) < cap and (bi < len(bases) or mi < len(muts)):
        if bi < len(bases): take(bases[bi]); bi += 1
        if mi < len(muts) and len(out) < cap: take(muts[mi], mutation=True); mi += 1
    for c in hu80: take(c)
    for c in ss[4:] + bases + muts:
        take(c, mutation=str(c.get("experiment") or "").startswith("MUT-"))
    return out

def write_proof_outputs(outdir, batch, reserves, stats, feedback=None,
                        proven_at=""):
    os.makedirs(outdir, exist_ok=True)
    def dump(name, cfgs, start=1):
        lines = []
        for i, c in enumerate(cfgs, start):
            # Re-label with the final rank; the link body is unchanged
            # from the exact link that was re-probed.
            lines.append(proof_export_uri(c, i))
        with open(os.path.join(outdir, name), "w") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        return lines
    dump("TEST_THESE_12.txt", batch)
    dump("RESERVES.txt", reserves, start=len(batch) + 1)
    with open(os.path.join(outdir, "PHONE_FEEDBACK.txt"), "w") as f:
        f.write("CONTROL FIRST: test one old config that worked on your "
                "phone before,\nsame app, same SIM. If the control fails, "
                "the chain/app/SIM changed --\nsay so; batch results mean "
                "little until the control passes.\n\n"
                "control sim=Ufone app= result=works/fails\n\n"
                "Or just tell Muse in plain words: control works/fails, "
                "#1 works, #2 fails... Muse feeds it in.\n"
                "Then test TEST_THESE_12 within 30 minutes of the run "
                "finishing.\nWi-Fi off. For each rank fill SIM, app, "
                "result, speed and 10-minute stability.\n"
                "Failure types: no-connect / connects-no-sites / "
                "slow / drops / import-error\n\n")
        for i, c in enumerate(batch, 1):
            f.write(f"#{i} experiment={c.get('experiment') or 'BASE'} shape={phone_shape_label(c)} "
                    f"strength={proof_strength(c)} sim=Ufone app= "
                    f"result= speed= stable10min= failure=\n")
        for i, c in enumerate(reserves, len(batch) + 1):
            f.write(f"#{i} shape={phone_shape_label(c)} "
                    f"strength={proof_strength(c)} sim=Ufone app= "
                    f"result= speed= stable10min= failure= (reserve)\n")
    weights = feedback_shape_weights(feedback)
    colo_counts = collections.Counter(
        c["colo"] for c in batch + reserves if c.get("colo"))
    with open(os.path.join(outdir, "PHONE_CHECK.txt"), "w") as f:
        f.write(
            "PHONE CHECK (Ufone colo evidence)\n\n"
            "1. Ufone SIM, Wi-Fi off, VPN/config OFF.\n"
            "2. Open https://www.cloudflare.com/cdn-cgi/trace\n"
            "3. Report ONLY these two lines to Muse:\n"
            "     colo=XXX\n     loc=XX\n"
            "4. Do NOT send the ip= line or any other line.\n\n"
            "Why: colo is the Cloudflare PoP your Ufone route reaches. "
            "The report lists the runner-side colo counts; if they "
            "differ, GitHub and Ufone land on different Cloudflare "
            "edges, which can explain runner-works / phone-fails.\n")
    aggregate = {"proven_at_utc": proven_at,
                 "profile": "Ufone / Cloudflare anycast 104.16.0.0/12 AS13335",
                 "runner_colo_counts": dict(sorted(colo_counts.items())),
                 "batch": len(batch), "reserves": len(reserves),
                 "shape_weights": {k: round(v, 3) for k, v in
                                   sorted(weights.items())},
                 "stats": {k: v for k, v in sorted(stats.items())
                           if isinstance(v, (int, float, str))}}
    with open(os.path.join(outdir, "feedback_aggregate.json"), "w") as f:
        json.dump(aggregate, f, indent=2, sort_keys=True)
    rows = []
    for i, c in enumerate(batch + reserves, 1):
        rows.append(f"| {i} | {phone_shape_label(c)} | {c['proto']} | "
                    f"{proof_strength(c)} | {host_class(c)} | "
                    f"{c.get('quality_median_ms') or '-'} | "
                    f"{c.get('sustained_mbps') or '-'} | "
                    f"{c.get('exit_country') or '-'} | "
                    f"{c.get('colo') or '-'} |")
    report = (
        "# Premium Config Hunter v5.1 experiment lab (Ufone profile)\n\n"
        "Profile: Ufone, Cloudflare anycast address "
        "(104.16.0.0/12, AS13335). Exact address not recorded.\n\n"
        f"Batch proven at (UTC): {proven_at or 'not proven'}\n\n"
        "**Test within 30 minutes of the run finishing.** Free backends "
        "die and public results get copied and burned; this batch is "
        "artifact-only on purpose.\n\n"
        "## Control first\n\n"
        "Test one old survivor in the same app and SIM before the batch. "
        "Control fails = app/SIM/chain changed. Control works + batch "
        "fails = these backends do not survive your SIM.\n\n"
        "## Funnel\n\n"
        + "\n".join(f"- {k}: {v}" for k, v in sorted(stats.items())
                    if isinstance(v, (int, float, str)))
        + "\n\n## Why candidates were kept out / labelled weak\n\n"
        + ("\n".join(f"- {k}: {v}" for k, v in sorted(stats.items())
                     if k.startswith(("gate_fail_", "premium_fail_",
                                      "batch_eligible_")))
           or "- no gate data")
        + "\n\n## Batch (aggregate only)\n\n"
        "| rank | shape | protocol | strength | host class | median ms "
        "| carry Mbps | exit | runner colo |\n"
        "|---|---|---|---|---|---|---|---|---|\n"
        + ("\n".join(rows) if rows
           else "| - | none proven | - | - | - | - | - | - | - |")
        + "\n\nThese are the best diverse phone-test candidates, not a "
          "premium guarantee. STRONG passed the old premium gate; WEAK "
          "proved real traffic and stability but was slow on carry, "
          "delay or sites -- past phone survivors were weak too, so "
          "weak entries are labelled, not hidden or dropped. "
          "Restricted, unstable and unproven configs never fill the "
          "batch.\n\n"
          "## Runner colo evidence\n\n"
          + (", ".join(f"{k} x{v}" for k, v in sorted(colo_counts.items()))
             or "no colo recorded on runner probes")
          + "\n\nDo the PHONE_CHECK.txt trace on Ufone (VPN off) and "
            "report only colo= and loc= lines, never the ip= line. "
            "Phone colo vs runner colo shows whether Ufone and GitHub "
            "reach different Cloudflare edges.\n\n"
          "## Report back\n\n"
          "Fill PHONE_FEEDBACK.txt: control, then rank, SIM, app, "
          "works/fails, speed, 10-minute stability, failure type "
          "(no-connect / connects-no-sites / slow / drops / "
          "import-error). Shape results order the next batch.\n")
    with open(os.path.join(outdir, "REPORT.md"), "w") as f:
        f.write(report)
    with open(os.path.join(outdir, "START_HERE.txt"), "w") as f:
        f.write("1. Control: test one old working config, same app/SIM.\n"
                "2. Import TEST_THESE_12.txt (not reserves first).\n"
                "3. Wi-Fi off, test within 30 minutes, real sites, "
                "10 minutes each if it connects.\n"
                "4. PHONE_CHECK.txt: Ufone, VPN off, trace page, "
                "report colo=/loc= only.\n"
                "5. Tell Muse results in plain words.\n")
    return report

def main_proof(args):
    """v4 proof loop: custom only, narrow, short, artifact-only."""
    total = 3600 if int(args.duration_minutes) > 30 else 1800
    args.duration_minutes = total // 60
    deadline_all = START + total - 120
    stats = collections.Counter()
    stats["mode"] = "experiment-lab-v5.1"
    stats["profile"] = "Ufone / Cloudflare anycast 104.16.0.0/12 AS13335"
    stats["chosen_duration_minutes"] = args.duration_minutes
    feedback = parse_phone_feedback(getattr(args, "phone_feedback", "") or "")
    fb_path = getattr(args, "phone_feedback_file", "") or ""
    if fb_path and os.path.exists(fb_path):
        with open(fb_path) as f:
            feedback += parse_phone_feedback(f.read())
    stats["phone_feedback_rows"] = len(feedback)
    if not args.custom_ips:
        stats["error"] = "no custom address entered"
        report = write_proof_outputs(args.outdir, [], [], dict(stats),
                                     feedback)
        print(report)
        return
    seeds = []
    try:
        with open(args.sources) as f:
            seeds = [ln.strip() for ln in f
                     if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        pass
    seeds += [s.strip() for s in args.extra_sources.split(",") if s.strip()]
    pool = {}
    t_harvest = START + total * 0.25
    results = harvest(seeds, pool, stats, "proof seeds")
    catalog = []
    for text in results.values():
        if text:
            catalog += extract_catalog_urls(text)
    catalog = [u for u in dict.fromkeys(catalog) if u not in seeds]
    # Source diversity over volume: round-robin the catalog in small
    # waves until the harvest deadline, never one giant source family.
    idx = 0
    while catalog and time.time() < t_harvest and not args.quick_test:
        wave = catalog[idx:idx + 300]
        if not wave:
            break
        harvest(wave, pool, stats, f"proof catalog {idx // 300 + 1}")
        idx += len(wave)
    if args.quick_test:
        print("QUICK TEST proof pool:", len(pool), dict(stats))
        return
    origins = [c for c in pool.values() if proof_eligible_origin(c)]
    for c in origins:
        c["source_count"] = len(c["sources"])
    stats["harvested_unique"] = len(pool)
    stats["proof_eligible_origins"] = len(origins)
    log(f"Proof loop: {len(origins)} narrow-eligible origins "
        f"(explicit Host, WS/HU, 80 plain or 443 TLS SNI=Host)")
    preflight = preflight_custom_ips(args.custom_ips, [443, 80])
    reachable = [ip for ip in args.custom_ips
                 if preflight[ip]["reachable"]]
    # v4.1 time loop: run #17 finished in 18.3 of 30 chosen minutes
    # with an empty batch. Hunt in waves (fresh origins only, then
    # more catalog) until we hold ~24 diverse tier-0 candidates --
    # twice batch+reserves, so restricted/unstable cuts still leave
    # 12 -- or until the hunt deadline, reserving the tail for
    # finalist tests and the exact-link re-probe.
    reserve_final = max(420, int(total * 0.28))
    hunt_deadline = deadline_all - reserve_final
    working, tried_origin_fps = [], set()
    stats["ss_eligible_origins"] = sum(1 for c in origins if c.get("proto")=="ss")
    stats["ss2022_eligible"] = sum(1 for c in origins if c.get("ss2022"))
    seen_working = {(c.get("cred") or "", str(c.get("host_header") or "").lower(),
                     c.get("fingerprint") or "") for c in working}
    variants_tested = stats.get("ss_variants_tested", 0)
    hunt_waves = 0
    # v5 dedicated SS wave first: SS gets real time, not leftovers.
    ss_origins = [c for c in origins if c.get("proto") == "ss"]
    if reachable and ss_origins:
        ss_found, ss_funnel, ss_meta = hunt_custom_ip(
            ss_origins, reachable, 8,
            min(hunt_deadline, START + total * 0.45),
            preflight=preflight, custom_cdn="auto")
        tried_origin_fps.update(ss_meta.get("origin_fps_tried") or [])
        working.extend(ss_found)
        stats["ss_variants_tested"] = sum(v.get("tested",0) for v in ss_funnel.values())
        stats["ss_working"] = len(ss_found)
        log(f"SS lab wave: {len(ss_found)} working from {len(ss_origins)} SS origins")
        seen_working.update((c.get("cred") or "", str(c.get("host_header") or "").lower(),
                             c.get("fingerprint") or "") for c in ss_found)
    while (reachable and proof_candidate_count(working) < 24
           and time.time() < hunt_deadline):
        fresh = [c for c in origins
                 if c.get("fingerprint") not in tried_origin_fps]
        if not fresh:
            if idx < len(catalog):
                wave = catalog[idx:idx + 300]
                harvest(wave, pool, stats,
                        f"proof catalog extra {idx // 300 + 1}")
                idx += len(wave)
                origins = [c for c in pool.values()
                           if proof_eligible_origin(c)]
                for c in origins:
                    c["source_count"] = len(c["sources"])
                stats["harvested_unique"] = len(pool)
                stats["proof_eligible_origins"] = len(origins)
                continue
            break
        hunt_waves += 1
        wave_deadline = (min(hunt_deadline, START + total * 0.55)
                         if hunt_waves == 1 else hunt_deadline)
        if time.time() >= wave_deadline:
            wave_deadline = hunt_deadline
        found, funnel, meta = hunt_custom_ip(
            fresh, reachable, max(12, 36 - len(working)), wave_deadline,
            preflight=preflight, custom_cdn="auto")
        variants_tested += sum(v.get("tested", 0)
                               for v in funnel.values())
        tried_origin_fps.update(meta.get("origin_fps_tried") or [])
        if meta.get("pool_exhausted"):
            tried_origin_fps.update(c.get("fingerprint") for c in fresh)
        for c in found:
            key = (c.get("cred") or "",
                   str(c.get("host_header") or "").lower(),
                   c.get("fingerprint") or "")
            if key in seen_working:
                continue
            seen_working.add(key)
            working.append(c)
        stats["custom_variants_tested"] = variants_tested
        stats["custom_working"] = len(working)
        stats["proof_hunt_waves"] = hunt_waves
        stats["proof_candidates_diverse"] = proof_candidate_count(working)
        log(f"Proof hunt wave {hunt_waves}: {len(working)} working, "
            f"{proof_candidate_count(working)} diverse tier-0 "
            f"candidates (want 24)")
        if not found and not (meta.get("origin_fps_tried") or []):
            break
    finalists = [c for c in working if phone_tier(c) == 0]
    finalists.sort(key=lambda c: c.get("lat") or 99999)
    finalists = finalists[:60]
    stats["tier0_finalists"] = len(finalists)
    if finalists:
        # Split whatever time remains; test ALL working tier-0
        # finalists (pool is small) -- delay/carry must not starve
        # behind a sites-good prelim filter again.
        t0 = time.time()
        span = max(60, deadline_all - t0)
        run_phase("proof_sites", lambda: test_real_sites(
            finalists, t0 + span * 0.35), stats)
        eligible = [c for c in finalists
                    if site_status(c) != "restricted"]
        stats["finalists_non_restricted"] = len(eligible)
        run_phase("proof_delay", lambda: test_real_delay(
            eligible, t0 + span * 0.65), stats)
        carry = sorted(eligible, key=quality_prelim_key)
        run_phase("proof_carry", lambda: test_sustained(
            carry, t0 + span * 0.88), stats)
        run_phase("proof_enrich", lambda: enrich_exit_info(
            finalists, min(deadline_all - 60, time.time() + 90),
            limit=60), stats)
    # Exact exported link gate, then end-of-run re-probe of that link.
    exact = []
    for c in finalists:
        back = exact_export_cfg(c, 1)
        if back is not None:
            exact.append(back)
    stats["exact_export_passed"] = len(exact)
    stats["exact_export_failed"] = len(finalists) - len(exact)
    proven_at = ""
    if exact:
        before = {c["fingerprint"]: (c.get("probes", 0),
                                      c.get("probe_ok", 0)) for c in exact}
        run_phase("proof_reprobe", lambda: test_latency(
            exact, deadline_all, rounds=2, label="proof-reprobe"), stats)
        for c in exact:
            p0, ok0 = before[c["fingerprint"]]
            added = c.get("probes", 0) - p0
            ok = c.get("probe_ok", 0) - ok0
            c["stability_ok"] = bool(added and ok * 2 >= added and ok > 0)
        proven_at = datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC")
    # v5 mutation lab: one-variable variants of proven WS443 bases,
    # each exact-link re-probed before it can enter the batch.
    gated = [c for c in exact if proof_gate(c)]
    mut_bases = gated[:3]
    plain = [c for c in gated if int(c.get("port") or 0) == 80
             and c not in mut_bases]
    if plain: mut_bases.append(plain[0])
    elif len(gated) > 3: mut_bases.append(gated[3])
    mut_candidates = []
    for b in mut_bases:
        for v in mutation_variants(b):
            back = exact_export_cfg(v, 1)
            if back is not None:
                back["experiment"] = v["experiment"]
                back["base_fingerprint"] = b["fingerprint"]
                mut_candidates.append(back)
    stats["mutations_generated"] = len(mut_candidates)
    if mut_candidates and time.time() < deadline_all:
        before = {c["fingerprint"]: (c.get("probes",0), c.get("probe_ok",0))
                  for c in mut_candidates}
        run_phase("mutation_reprobe", lambda: test_latency(
            mut_candidates, deadline_all, rounds=2, label="mutation"), stats)
        for c in mut_candidates:
            p0, ok0 = before[c["fingerprint"]]
            added = c.get("probes",0)-p0; ok = c.get("probe_ok",0)-ok0
            c["stability_ok"] = bool(added and ok*2 >= added and ok > 0)
            # inherit base site evidence: same backend, one variable changed
            base = next((b for b in mut_bases if b["fingerprint"]==c.get("base_fingerprint")), None)
            if base:
                for k in ("site_tested","site_ok","quality_ok","sustained_bytes"):
                    if not c.get(k): c[k] = base.get(k)
        exact = exact + [c for c in mut_candidates if c.get("stability_ok")]
        stats["mutations_proven"] = sum(1 for c in mut_candidates if c.get("stability_ok"))
        stats["port_mutations_proven"] = sum(
            1 for c in mut_candidates if c.get("stability_ok")
            and str(c.get("experiment") or "").startswith("MUT-PORT-"))
    stats["ss_in_batch_pool"] = sum(1 for c in exact if c.get("proto")=="ss" and proof_gate(c))
    stats.update(proof_gate_reason_counts(exact))
    selected = select_experiment_batch(exact, cap=PROOF_BATCH_SIZE+PROOF_RESERVE_SIZE,
                                       feedback=feedback)
    batch = selected[:PROOF_BATCH_SIZE]
    reserves = selected[PROOF_BATCH_SIZE:
                        PROOF_BATCH_SIZE + PROOF_RESERVE_SIZE]
    stats["batch_size"] = len(batch)
    stats["reserves_size"] = len(reserves)
    stats["batch_strong"] = sum(proof_strength(c) == "strong"
                                for c in batch)
    stats["batch_weak"] = sum(proof_strength(c) == "weak" for c in batch)
    stats["elapsed_minutes"] = round((time.time() - START) / 60, 1)
    report = write_proof_outputs(args.outdir, batch, reserves,
                                 dict(stats), feedback, proven_at)
    print("\n" + report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration-minutes", type=int, default=30)
    ap.add_argument("--mode", default="proof-loop")
    ap.add_argument("--internet-profile", default=PAKISTAN_4G_PROFILE,
                    choices=[PAKISTAN_4G_PROFILE, STANDARD_PROFILE],
                    help="rank for Pakistan 4G (default) or the old "
                         "GitHub-runner ranking")
    ap.add_argument("--custom-ips", default="")
    ap.add_argument("--custom-ip-target", type=int, default=12,
                    help="proven-working custom-IP configs to hunt for")
    ap.add_argument("--custom-cdn", default="auto",
                    choices=["auto", "cloudfront", "cloudflare"],
                    help="which CDN the custom address is (auto detects it and a "
                         "strong mismatch is corrected; default auto; "
                         "old workflows without this flag still work)")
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
    ap.add_argument("--phone-feedback", default="",
                    help="prior PHONE_FEEDBACK lines (shape/SIM/result only)")
    ap.add_argument("--phone-feedback-file", default="hunter/phone-feedback.txt",
                    help="optional prior feedback file, shape/SIM/result only")
    args = ap.parse_args()
    raw_custom_ips = args.custom_ips
    args.custom_ips, args.custom_ips_invalid = normalize_custom_ips(raw_custom_ips)
    if args.mode == "proof-loop":
        for e in args.custom_ips_invalid:
            log(f"⚠️ Ignoring custom-address entry: {e['reason']}.")
        main_proof(args)
        return
    args.custom_ip_target = max(1, args.custom_ip_target)
    args.custom_funnel, args.custom_meta = {}, {}
    for e in args.custom_ips_invalid:
        log(f"⚠️ Ignoring custom-IP entry {e['entry']!r}: {e['reason']}. "
            f"Type just the IP, e.g. 104.16.1.1 (no https://, no port).")
    wanted = {"all": ALL_PROTOS, "ws-trio": ["vless", "vmess", "trojan"],
              "hy2-ss": ["hysteria2", "ss"]}.get(args.protocols, ALL_PROTOS)
    if args.custom_ips and args.mode == "custom-ip-focus":
        wanted = [p for p in wanted if p in WS_PROTOS or p == "ss"] or ["vless", "vmess", "trojan"]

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
        ws_origins = [c for c in cfgs if c["proto"] in CDN_PROTOS or is_ss_v2ray_ws(c)]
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
                # v3.2: 60-min everything run gave custom ~13 min and
                # general finalists ate the rest (stability/A-B never
                # ran). Custom is the user's main list: protect it.
                t_custom = START + total * 0.62
            # never less than the general latency window if harvest ran long
            t_custom = max(t_custom, min(t_latency, time.time() + total * 0.15))
            # Protect the general hunt: outside custom-ip-focus, the
            # custom pipeline can never eat the last quarter of the run.
            t_custom = min(t_custom, deadline_all - (120 if args.mode == "custom-ip-focus"
                                                     else max(720, total * 0.20)))
            # v2.4 overshoot: hunt extra proven candidates so the real-site
            # test can CHOOSE the best-browsing backends, instead of keeping
            # the first merely-valid ones and stopping.
            hunt_target = args.custom_ip_target + min(
                50, max(10, args.custom_ip_target // 2))
            address_plan = plan_custom_addresses(
                reachable_ips, getattr(args, 'custom_cdn', 'auto'))
            custom_alive, funnel, meta = hunt_custom_ip(
                ws_origins, reachable_ips, hunt_target,
                t_custom, preflight=preflight,
                custom_cdn=getattr(args, 'custom_cdn', 'auto'),
                address_plan=address_plan)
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
    # Previous winners still present in the harvest are always retested.
    # (Exact links are deliberately NOT stored in the ledger: it is
    # committed to the repo, and storing winners there would hand them
    # to leechers and kill them faster.)
    must += sorted([c for c in cfgs if c.get("prior_times_seen", 0) > 0],
                   key=lambda c: -c.get("priority", 0))[:1000]
    seen = {c["fingerprint"] for c in candidates}
    must = list({c["fingerprint"]: c for c in must}.values())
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
    custom_finalists = sorted(
        [c for c in alive if c["custom_ip"]],
        key=lambda c: (0 if is_cloudfront_custom(c) else 1, c["lat"] or 9999))
    # all custom candidates (incl. overshoot) get the real-site test
    if args.internet_profile == PAKISTAN_4G_PROFILE:
        finalists = select_pakistan_finalists(alive, wanted, custom_finalists)
    else:
        finalists = list(custom_finalists)   # speed-test custom winners first
        for proto in wanted:
            finalists += [c for c in alive if c["proto"] == proto][:70]
        finalists += [c for c in alive if c["age_days"] >= 30][:50]
        finalists = list({c["fingerprint"]: c for c in finalists}.values())
    # ---- real sites first, then proven quality tests ----
    site_budget = max(180, min(900, total * 0.09))
    t_sites = min(deadline_all - 300, time.time() + site_budget)
    if finalists and time.time() < t_sites:
        log(f"Real-site test of {len(finalists)} finalists "
            f"({len(REAL_SITES)} sites + parallel burst)")
        run_phase("real_sites", lambda: test_real_sites(finalists, t_sites),
                  stats)
    # v3.2: reserve end-of-run stability time; it silently never ran
    # on 2026-12-18 (stability blank for all 507 ranked).
    t_speed = ensure_window(t_speed, 480, deadline_all - 600)
    # v2.6: restricted CloudFront custom configs still get the delay
    # test (it ranks/labels them); restricted everything else is skipped.
    eligible = [c for c in finalists if site_status(c) != "restricted"
                or is_cloudfront_custom(c)] or finalists
    eligible.sort(key=lambda c: 0 if is_cloudfront_custom(c) else 1)
    # ---- v2.5 repeated real delay, then the carry download ----
    quality_budget = max(240, min(900, total * 0.10))
    t_quality = max(time.time() + 120,
                    min(t_speed - 240, time.time() + quality_budget))
    log(f"Real-delay test of {len(eligible)} finalists x6 fresh requests "
        f"({len(finalists) - len(eligible)} restricted skipped)")
    run_phase("real_delay", lambda: test_real_delay(eligible, t_quality),
              stats)
    carry = select_sustained_candidates(eligible)
    log(f"Carry test (2 MB Hetzner through the backend) of {len(carry)}")
    run_phase("sustained", lambda: test_sustained(carry, t_speed), stats)
    finalist_fps = {c["fingerprint"] for c in finalists}
    spare = [c for c in alive if c["fingerprint"] not in finalist_fps]
    if spare and time.time() < t_speed - 180:
        spare = sorted(spare, key=pakistan_prelim_key
                       if args.internet_profile == PAKISTAN_4G_PROFILE
                       else lambda c: c.get("lat") or 99999)[:150]
        log(f"Spare time: quality testing {len(spare)} more")
        run_phase("real_sites_spare", lambda: test_real_sites(
            spare, min(t_speed - 120, time.time() + 240)), stats)
        ok_spare = [c for c in spare if site_status(c) != "restricted"
                    or is_cloudfront_custom(c)]
        run_phase("real_delay_spare", lambda: test_real_delay(
            ok_spare, min(t_speed - 60, time.time() + 240)), stats)
        run_phase("sustained_spare", lambda: test_sustained(
            select_sustained_candidates(ok_spare, cap=80), t_speed), stats)
        finalists += spare
        stats["spare_time_speed_measured"] = sum(
            1 for c in spare if c.get("sustained_tested"))
    # v2.8 tiny proven-only transport A/B on best working custom backends.
    # Before stability, so any winner is re-proved near the end of the run.
    if args.custom_ips and time.time() < deadline_all - 720:
        run_phase("transport_variants", lambda: apply_transport_variants(
            finalists, alive,
            min(deadline_all - 600, time.time() + 360), stats=stats), stats)
    # Country/ASN before scoring, not after: the Pakistan route score and
    # phone-list diversity should use the best information available.
    run_phase("enrich", lambda: enrich_exit_info(
        finalists, min(deadline_all - 120, time.time() + 240), limit=600),
        stats)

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
        run_phase("stability", lambda: test_latency(
            finalists, deadline_all, rounds=stability_rounds,
            label="stability"), stats)
        for c in finalists:
            probes_before, ok_before = before[c["fingerprint"]]
            if c.get("probes", 0) == probes_before:
                c["stability_ok"] = None    # time ran out: not measured
            else:
                # Must succeed AGAIN now. (The old check only asked whether
                # it had ever succeeded, so a config that died during the
                # run could still be marked stable.)
                _added = c.get("probes", 0) - probes_before
                _ok = c.get("probe_ok", 0) - ok_before
                # v3.0: 1 lucky probe out of 4 is not stable.
                c["stability_ok"] = _ok * 2 >= _added and _ok > 0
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
    stats["mode"] = args.mode
    stats["elapsed_minutes"] = round((time.time() - START) / 60, 1)
    stats["chosen_duration_minutes"] = args.duration_minutes
    stats["internet_profile"] = args.internet_profile
    if args.internet_profile == PAKISTAN_4G_PROFILE:
        stats["pakistan_4g_phone_shortlist"] = len(pakistan_4g_shortlist(ranked))
    for _st in ("good", "weak", "restricted", "unmeasured"):
        stats[f"site_{_st}"] = sum(1 for c in ranked if site_status(c) == _st)
    stats["restricted_kept_out_of_top20"] = sum(
        1 for c in ranked[:20] if site_status(c) == "restricted")
    stats["premium_S_or_A"] = sum(1 for c in ranked if c["tier"] in ("S-PREMIUM", "A"))
    stats["long_lived_30d_alive"] = sum(1 for c in ranked if c["age_days"] >= 30)
    if args.custom_ips:
        stats["custom_ip_working"] = sum(1 for c in ranked if c["custom_ip"])
        stats["custom_ip_premium"] = sum(
            1 for c in ranked
            if c["custom_ip"] and c["tier"] in ("S-PREMIUM", "A"))
        _suspect = sustained_endpoint_suspect(ranked)
        stats["custom_ip_quality_gated"] = sum(
            1 for c in ranked if c["custom_ip"]
            and quality_gate(c, require_sustained=not _suspect))
        stats["custom_cdn"] = getattr(args, "custom_cdn", "auto")
        _custom = [c for c in ranked if c["custom_ip"]]
        _meta = getattr(args, "custom_meta", None) or {}
        _cf = cloudfront_counts(
            _custom, found=(_meta.get("cdn_classes") or {}).get("cloudfront"))
        stats["cloudfront_found"] = _cf["found"]
        stats["cloudfront_working"] = _cf["working"]
        stats["cloudfront_good"] = _cf["good"]
        stats["cloudfront_ok"] = _cf["ok"]
        stats["cloudfront_weak"] = _cf["weak"]
        stats["cloudfront_unmeasured"] = _cf["unmeasured"]
        stats["cdn_mismatch_corrections"] = len(
            _meta.get("cdn_mismatch_corrections") or [])
        stats["custom_addresses_detected"] = str(collections.Counter(
            i.get("detected") for i in
            (_meta.get("custom_address_plan") or {}).values()))
        stats["custom_ip_in_main_list"] = len(select_custom_top(
            _custom, args.custom_ip_target, stats["custom_cdn"], _suspect,
            address_plan=_meta.get("custom_address_plan")))
        stats["custom_ip_target_met"] = (
            "YES" if stats["custom_ip_in_main_list"] >= args.custom_ip_target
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
