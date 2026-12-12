#!/usr/bin/env python3
"""
NX BlockGuard agent — blocklist manager for AllStarLink 3 (ASL3) nodes.

Companion to Allmon3 NX. One agent runs on every ASL3 server. Each agent:
  * reads/writes the ASL3 AstDB access lists  (denylist/<node>, allowlist/<node>)
  * reports live links (rpt lstats) and can disconnect a link
  * keeps a log of blocked connect attempts (written by the dialplan hook),
    enriched with IP geolocation and the AllStarLink node directory (astdb.txt)
  * keeps a "fleet" of remote agents, proxies requests to them, and syncs
    denylists across any set of nodes (merge or mirror)

Standard library only (Python 3.9+). Runs as a systemd service.
"""

import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "1.1.2"

CONFIG_PATH = os.environ.get("BLOCKGUARD_CONFIG", "/etc/blockguard/config.json")
DEFAULTS = {
    "bind": "0.0.0.0",
    "port": 8732,
    "token": "",
    "server_name": "",
    "asterisk_cmd": ["asterisk", "-rx"],
    "nodes": [],                      # optional override; auto-detected if empty
    "data_dir": "/var/lib/blockguard",
    "web_dir": "/opt/blockguard/web",
    "astdb_path": "/var/lib/asterisk/astdb.txt",
    "rpt_conf": "/etc/asterisk/rpt.conf",
    "extensions_conf": "/etc/asterisk/extensions.conf",
    "geo_enabled": True,
    "geo_url": "http://ip-api.com/batch?fields=status,query,country,countryCode,regionName,city,lat,lon,isp,org,as",
    "remote_timeout": 6,
    "max_hits": 20000,
    "allow_from": [],                 # optional CIDRs allowed to reach this agent; empty = any
}

NODE_RE = re.compile(r"^\d{3,7}$")


# --------------------------------------------------------------------------- config

def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH) as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    if not cfg["token"]:
        cfg["token"] = secrets.token_urlsafe(24)
        try:
            os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
            with open(CONFIG_PATH, "w") as f:
                json.dump({k: cfg[k] for k in ("bind", "port", "token")}, f, indent=2)
            os.chmod(CONFIG_PATH, 0o600)
        except OSError:
            pass
    if not cfg["server_name"]:
        cfg["server_name"] = os.uname().nodename
    os.makedirs(cfg["data_dir"], exist_ok=True)
    return cfg


CFG = load_config()
DATA = CFG["data_dir"]
HITS_PATH = os.path.join(DATA, "hits.jsonl")
FLEET_PATH = os.path.join(DATA, "fleet.json")
GEO_PATH = os.path.join(DATA, "geocache.json")
AUDIT_PATH = os.path.join(DATA, "audit.jsonl")
LOCK = threading.RLock()


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return default


def write_json(path, obj, mode=0o600):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def audit(action, **kw):
    entry = {"ts": int(time.time()), "action": action}
    entry.update(kw)
    try:
        with open(AUDIT_PATH, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass


# --------------------------------------------------------------------------- asterisk

def ast(command):
    """Run one Asterisk CLI command and return stdout."""
    try:
        r = subprocess.run(list(CFG["asterisk_cmd"]) + [command],
                           capture_output=True, text=True, timeout=10)
        return r.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError("asterisk command failed: %s" % e)


def clean_comment(text):
    text = re.sub(r"[^\w .,:;@#/()+\-]", "", str(text or ""))
    return text.strip()[:64] or "blocked"


def detect_nodes():
    if CFG["nodes"]:
        return [str(n) for n in CFG["nodes"]]
    nodes = []
    try:
        out = ast("rpt localnodes")
        nodes = [l.strip() for l in out.splitlines() if NODE_RE.match(l.strip())]
    except RuntimeError:
        pass
    if not nodes:
        try:
            with open(CFG["rpt_conf"]) as f:
                for line in f:
                    m = re.match(r"^\[(\d{3,7})\]", line.strip())
                    if m:
                        nodes.append(m.group(1))
        except OSError:
            pass
    return sorted(set(nodes))


def show_family(family):
    """Return {key: value} for an AstDB family such as denylist/52515."""
    out = ast("database show %s" % family)
    items = {}
    prefix = "/%s/" % family
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith(prefix):
            continue
        left, _, value = line.partition(":")
        key = left.strip()[len(prefix):]
        if "/" in key or not key:
            continue
        items[key] = value.strip()
    return items


def get_lists(node):
    return {"deny": show_family("denylist/%s" % node),
            "allow": show_family("allowlist/%s" % node)}


def deny_add(node, target, comment="", who="api"):
    check_node(node, local=True)
    check_target(target)
    ast('database put denylist/%s %s "%s"' % (node, target, clean_comment(comment)))
    audit("deny_add", node=node, target=target, comment=clean_comment(comment), by=who)


def deny_remove(node, target, who="api"):
    check_node(node, local=True)
    check_target(target)
    ast("database del denylist/%s %s" % (node, target))
    audit("deny_remove", node=node, target=target, by=who)


def get_links(node):
    out = ast("rpt lstats %s" % node)
    links = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0].isdigit():
            links.append({"peer": parts[0], "ip": parts[1], "reconnects": parts[2],
                          "direction": parts[3], "time": parts[4], "state": parts[5]})
    return links


def disconnect(node, target, who="api"):
    check_node(node, local=True)
    check_target(target)
    ast("rpt cmd %s ilink 11 %s" % (node, target))
    audit("disconnect", node=node, target=target, by=who)


def hook_installed():
    try:
        with open(CFG["extensions_conf"]) as f:
            text = f.read()
        if "Gosub(blockguard-log" in text:
            return "legacy"        # v1.0/1.1 hook: breaks inbound connects on builds without Gosub
        return "blockguard-hit" in text
    except OSError:
        return None


class ApiError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def check_target(t):
    if not NODE_RE.match(str(t)):
        raise ApiError("invalid node number: %r" % t)


def check_node(n, local=False):
    check_target(n)
    if local and str(n) not in detect_nodes():
        raise ApiError("node %s is not hosted on this server" % n, 404)


# --------------------------------------------------------------------------- directory + geo

_ASTDB = {"mtime": 0, "map": {}}


def astdb_lookup(node):
    path = CFG["astdb_path"]
    try:
        mt = os.path.getmtime(path)
        if mt != _ASTDB["mtime"]:
            m = {}
            with open(path, errors="replace") as f:
                for line in f:
                    p = line.rstrip("\n").split("|")
                    if len(p) >= 4:
                        m[p[0]] = {"call": p[1], "desc": p[2], "loc": p[3]}
            _ASTDB.update(mtime=mt, map=m)
    except OSError:
        pass
    return _ASTDB["map"].get(str(node), {})


_GEO = read_json(GEO_PATH, {})
_GEO_PENDING = set()
_GEO_EVENT = threading.Event()


def ip_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return True


def geo_for(ip):
    if not ip:
        return {}
    if ip_private(ip):
        return {"country": "Private network", "countryCode": "LAN", "city": "", "isp": "local"}
    g = _GEO.get(ip)
    if g is None and CFG["geo_enabled"]:
        _GEO_PENDING.add(ip)
        _GEO_EVENT.set()
    return g or {}


def geo_worker():
    while True:
        _GEO_EVENT.wait(30)
        _GEO_EVENT.clear()
        batch = [ip for ip in list(_GEO_PENDING) if ip not in _GEO][:100]
        if not batch:
            continue
        try:
            req = urllib.request.Request(CFG["geo_url"], data=json.dumps(batch).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                for row in json.load(r):
                    ip = row.pop("query", None)
                    if ip and row.pop("status", "") == "success":
                        _GEO[ip] = row
                    if ip:
                        _GEO_PENDING.discard(ip)
            with LOCK:
                write_json(GEO_PATH, _GEO, 0o644)
        except Exception as e:  # network trouble — retry later
            sys.stderr.write("geo lookup failed: %s\n" % e)
        time.sleep(2)  # stay well under the free tier rate limit


# --------------------------------------------------------------------------- hit log

def read_hits(limit=1000, since=0):
    rows = []
    try:
        with open(HITS_PATH, errors="replace") as f:
            for line in f:
                try:
                    h = json.loads(line)
                except ValueError:
                    continue
                if h.get("ts", 0) >= since:
                    rows.append(h)
    except FileNotFoundError:
        pass
    rows = rows[-limit:]
    for h in rows:
        h["geo"] = geo_for(h.get("ip", ""))
        h["dir"] = astdb_lookup(h.get("from", ""))
    rows.reverse()
    return rows


def trim_hits():
    try:
        with open(HITS_PATH) as f:
            lines = f.readlines()
        if len(lines) > CFG["max_hits"]:
            with open(HITS_PATH, "w") as f:
                f.writelines(lines[-CFG["max_hits"]:])
    except OSError:
        pass


# --------------------------------------------------------------------------- fleet

def fleet_load():
    return read_json(FLEET_PATH, [])


def fleet_public():
    out = []
    for s in fleet_load():
        d = {k: v for k, v in s.items() if k != "token"}
        d["has_token"] = bool(s.get("token"))
        out.append(d)
    return out


def fleet_get(sid):
    for s in fleet_load():
        if s["id"] == sid:
            return s
    raise ApiError("unknown server id %s" % sid, 404)


# fleet traffic is LAN-to-LAN: never route it through a system HTTP proxy
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def remote_call(server, method, path, body=None):
    url = server["url"].rstrip("/") + "/api/v1/" + path.lstrip("/")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "X-BG-Token": server.get("token", ""), "Content-Type": "application/json",
        "X-BG-Via": CFG["server_name"]})
    try:
        with _OPENER.open(req, timeout=CFG["remote_timeout"]) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except ValueError:
            return e.code, {"error": "remote HTTP %s" % e.code}
    except Exception as e:
        return 502, {"error": "unreachable: %s" % getattr(e, "reason", e)}


def server_call(sid, method, path, body=None):
    """Call an API path on 'local' or a fleet server; returns parsed JSON or raises."""
    if sid == "local":
        status, res = dispatch(method, "/api/v1/" + path, body or {}, {})
    else:
        status, res = remote_call(fleet_get(sid), method, path, body)
    if status >= 400:
        raise ApiError("%s: %s" % (sid, res.get("error", status)), status)
    return res


def do_sync(body):
    src = body.get("source") or {}
    targets = body.get("targets") or []
    mode = body.get("mode", "merge")
    dry = bool(body.get("dry_run"))
    if mode not in ("merge", "mirror"):
        raise ApiError("mode must be merge or mirror")
    src_lists = server_call(src.get("server", "local"), "GET", "lists")
    master = src_lists["nodes"].get(str(src.get("node")), {}).get("deny")
    if master is None:
        raise ApiError("source node not found")
    report = []
    for t in targets:
        sid, node = t.get("server", "local"), str(t.get("node"))
        entry = {"server": sid, "node": node}
        try:
            cur = server_call(sid, "GET", "lists")["nodes"].get(node, {}).get("deny")
            if cur is None:
                raise ApiError("node not found on server")
            add = [{"target": k, "comment": master[k]} for k in master if k not in cur]
            rem = [k for k in cur if k not in master] if mode == "mirror" else []
            entry.update(add=[a["target"] for a in add], remove=rem)
            if not dry and (add or rem):
                server_call(sid, "POST", "deny/bulk", {"node": node, "add": add, "remove": rem})
            entry["ok"] = True
        except ApiError as e:
            entry.update(ok=False, error=str(e))
        report.append(entry)
    audit("sync", source=src, mode=mode, dry_run=dry, targets=len(targets))
    return {"mode": mode, "dry_run": dry, "results": report}


# --------------------------------------------------------------------------- routing

def dispatch(method, path, body, query):
    p = path.rstrip("/")

    if p == "/api/v1/info" and method == "GET":
        nodes = detect_nodes()
        return 200, {
            "version": VERSION, "server": CFG["server_name"],
            "nodes": [dict(node=n, **astdb_lookup(n)) for n in nodes],
            "hook_installed": hook_installed(), "time": int(time.time())}

    if p == "/api/v1/lists" and method == "GET":
        out = {}
        for n in detect_nodes():
            lists = get_lists(n)
            out[n] = {"deny": lists["deny"], "allow": lists["allow"],
                      "info": {t: astdb_lookup(t) for t in set(lists["deny"]) | set(lists["allow"])}}
        return 200, {"server": CFG["server_name"], "nodes": out}

    if p == "/api/v1/deny" and method == "POST":
        deny_add(str(body.get("node")), str(body.get("target")), body.get("comment", ""),
                 body.get("by", "dashboard"))
        return 200, {"ok": True}

    if p == "/api/v1/deny/remove" and method == "POST":
        deny_remove(str(body.get("node")), str(body.get("target")), body.get("by", "dashboard"))
        return 200, {"ok": True}

    if p == "/api/v1/deny/bulk" and method == "POST":
        node = str(body.get("node"))
        added, removed = [], []
        for a in body.get("add", []):
            deny_add(node, str(a.get("target")), a.get("comment", ""), "sync")
            added.append(a.get("target"))
        for t in body.get("remove", []):
            deny_remove(node, str(t), "sync")
            removed.append(t)
        return 200, {"ok": True, "added": added, "removed": removed}

    if p == "/api/v1/links" and method == "GET":
        out = {}
        for n in detect_nodes():
            links = get_links(n)
            for l in links:
                l.update(astdb_lookup(l["peer"]))
            out[n] = links
        return 200, {"links": out}

    if p == "/api/v1/disconnect" and method == "POST":
        disconnect(str(body.get("node")), str(body.get("target")))
        return 200, {"ok": True}

    if p == "/api/v1/hits" and method == "GET":
        limit = min(int(query.get("limit", ["1000"])[0]), 20000)
        since = int(query.get("since", ["0"])[0])
        return 200, {"hits": read_hits(limit, since), "pending_geo": len(_GEO_PENDING)}

    if p == "/api/v1/hits/clear" and method == "POST":
        open(HITS_PATH, "w").close()
        audit("hits_clear")
        return 200, {"ok": True}

    if p == "/api/v1/audit" and method == "GET":
        try:
            with open(AUDIT_PATH) as f:
                rows = [json.loads(l) for l in f.readlines()[-300:]]
        except (OSError, ValueError):
            rows = []
        return 200, {"audit": list(reversed(rows))}

    # ---- fleet management
    if p == "/api/v1/fleet" and method == "GET":
        return 200, {"servers": fleet_public()}

    if p == "/api/v1/fleet" and method == "POST":
        name = str(body.get("name", "")).strip()[:40]
        url = str(body.get("url", "")).strip()
        if not name or not re.match(r"^https?://[\w.\-:\[\]]+(/.*)?$", url):
            raise ApiError("name and a valid http(s) URL are required")
        with LOCK:
            fleet = fleet_load()
            sid = body.get("id")
            if not sid:  # same agent URL already listed (e.g. re-running --join): update it
                for s in fleet:
                    if s["url"].rstrip("/") == url.rstrip("/"):
                        sid = s["id"]
                        break
            if sid:
                for s in fleet:
                    if s["id"] == sid:
                        s.update(name=name, url=url, notes=str(body.get("notes", ""))[:120])
                        if body.get("token"):
                            s["token"] = body["token"]
                        break
                else:
                    raise ApiError("unknown server id", 404)
            else:
                sid = secrets.token_hex(4)
                fleet.append({"id": sid, "name": name, "url": url,
                              "token": body.get("token", ""),
                              "notes": str(body.get("notes", ""))[:120]})
            write_json(FLEET_PATH, fleet)
        audit("fleet_save", id=sid, name=name, url=url)
        return 200, {"ok": True, "id": sid}

    if p == "/api/v1/fleet/delete" and method == "POST":
        with LOCK:
            fleet = [s for s in fleet_load() if s["id"] != body.get("id")]
            write_json(FLEET_PATH, fleet)
        audit("fleet_delete", id=body.get("id"))
        return 200, {"ok": True}

    if p == "/api/v1/fleet/test" and method == "POST":
        srv = {"url": body.get("url", ""), "token": body.get("token", "")}
        if body.get("id") and not srv["token"]:
            srv["token"] = fleet_get(body["id"]).get("token", "")
        status, res = remote_call(srv, "GET", "info")
        return 200, {"ok": status == 200, "status": status, "info": res}

    m = re.match(r"^/api/v1/remote/([0-9a-f]{8})/(.+)$", p)
    if m:
        q = ("?" + "&".join("%s=%s" % (k, v[0]) for k, v in query.items())) if query else ""
        status, res = remote_call(fleet_get(m.group(1)), method, m.group(2) + q,
                                  body if method == "POST" else None)
        return status, res

    if p == "/api/v1/sync" and method == "POST":
        return 200, do_sync(body)

    raise ApiError("not found", 404)


class Handler(BaseHTTPRequestHandler):
    server_version = "NX-BlockGuard/" + VERSION

    def log_message(self, fmt, *args):
        if os.environ.get("BLOCKGUARD_DEBUG"):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def send(self, status, obj, ctype="application/json"):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def source_allowed(self):
        nets = CFG.get("allow_from") or []
        if not nets:
            return True
        try:
            ip = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return False
        if ip.is_loopback:          # the local Apache proxy and local tools
            return True
        for n in nets:
            try:
                if ip in ipaddress.ip_network(n, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def authed(self):
        tok = self.headers.get("X-BG-Token", "")
        return bool(tok) and hmac.compare_digest(tok, CFG["token"])

    def handle_any(self, method):
        if not self.source_allowed():
            return self.send(403, {"error": "source address not allowed (allow_from)"})
        u = urlparse(self.path)
        path = u.path
        # strip any reverse-proxy prefix such as /blockguard
        i = path.find("/api/v1/")
        if i > 0:
            path = path[i:]
        if not path.startswith("/api/"):
            return self.static(path)
        if not self.authed():
            return self.send(401, {"error": "bad or missing token"})
        body = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1_000_000:
                return self.send(413, {"error": "body too large"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self.send(400, {"error": "invalid JSON"})
        try:
            status, res = dispatch(method, path, body, parse_qs(u.query))
            self.send(status, res)
        except ApiError as e:
            self.send(e.code, {"error": str(e)})
        except RuntimeError as e:
            self.send(500, {"error": str(e)})

    def static(self, path):
        name = path.rsplit("/", 1)[-1] or "index.html"
        if name not in ("index.html", "favicon.svg"):
            name = "index.html"
        fp = os.path.join(CFG["web_dir"], name)
        try:
            with open(fp, "rb") as f:
                data = f.read()
        except OSError:
            return self.send(404, {"error": "web UI not installed"})
        ctype = "image/svg+xml" if name.endswith(".svg") else "text/html; charset=utf-8"
        self.send(200, data, ctype)

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")


def main():
    threading.Thread(target=geo_worker, daemon=True).start()

    def janitor():
        while True:
            trim_hits()
            time.sleep(3600)
    threading.Thread(target=janitor, daemon=True).start()

    srv = ThreadingHTTPServer((CFG["bind"], int(CFG["port"])), Handler)
    print("NX BlockGuard %s on %s:%s (server %s, nodes %s)" % (
        VERSION, CFG["bind"], CFG["port"], CFG["server_name"], ",".join(detect_nodes()) or "?"),
        flush=True)
    srv.serve_forever()


def save_config_keys(**kw):
    raw = read_json(CONFIG_PATH, {})
    raw.update(kw)
    write_json(CONFIG_PATH, raw)


def local_ip_toward(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 9))
        return s.getsockname()[0]
    finally:
        s.close()


def cli_join(primary_url, primary_token, name=None, my_url=None):
    """Register this agent in a primary dashboard's fleet, then have the primary test us."""
    host = urlparse(primary_url).hostname
    if not host:
        raise SystemExit("primary URL must look like http://192.168.35.199:8732")
    if not my_url:
        my_url = "http://%s:%s" % (local_ip_toward(host), CFG["port"])
    primary = {"url": primary_url, "token": primary_token}
    name = name or CFG["server_name"]
    status, res = remote_call(primary, "POST", "fleet",
                              {"name": name, "url": my_url, "token": CFG["token"],
                               "notes": "joined %s" % time.strftime("%Y-%m-%d")})
    if status != 200:
        raise SystemExit("primary refused the join (%s): %s" % (status, res.get("error")))
    print("registered with primary as '%s' -> %s" % (name, my_url))
    status, res = remote_call(primary, "POST", "fleet/test", {"url": my_url, "token": CFG["token"]})
    if status == 200 and res.get("ok"):
        nodes = ", ".join(n["node"] for n in res["info"].get("nodes", []))
        print("primary reached this agent OK (nodes: %s)" % (nodes or "none detected"))
    else:
        err = (res.get("info") or {}).get("error") or res.get("error") or res.get("status")
        print("WARNING: primary could not reach this agent at %s: %s" % (my_url, err))
        print("  check the firewall on this node (port %s) and allow_from" % CFG["port"])
        sys.exit(2)


USAGE = """usage: blockguard [--show-token | --rotate-token |
                   --join PRIMARY_URL PRIMARY_TOKEN [--name NAME] [--url THIS_AGENT_URL]]"""

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        main()
    elif args[0] == "--show-token":
        print(CFG["token"])
    elif args[0] == "--rotate-token":
        new = secrets.token_urlsafe(24)
        save_config_keys(token=new)
        print(new)
        print("token changed: run 'sudo systemctl restart blockguard', then update it on any "
              "dashboard that lists this server (Nodes & servers -> Edit)", file=sys.stderr)
    elif args[0] == "--join" and len(args) >= 3:
        opt = dict(zip(args[3::2], args[4::2]))
        cli_join(args[1], args[2], opt.get("--name"), opt.get("--url"))
    else:
        raise SystemExit(USAGE)
