"""DNS response time checks.

Every resolver in Settings -> DNS checks is asked directly over UDP (no OS cache in between):
  kind 0 "cached":   the test name (after one warm-up query), i.e. how fast the resolver itself answers;
  kind 1 "uncached": a random name under the test name, so the resolver has to ask the internet.
"""
import re
import secrets
import socket
import struct
import threading
import time

from gatekeeperz import tracing
from gatekeeperz.config import DNS_POLL, HOST, REST_PASS
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all
from gatekeeperz.router.rest import rest_get

DNS_KINDS = ((0, "cached"), (1, "uncached"))
_DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_DNS_NAMES = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google",
              "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
              "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard"}
DNS_ROUTER = {"ts": 0, "error": ""}         # the router's own DNS settings, read every 5 minutes over REST


def dns_list(c):
    return [h.strip() for h in str(c["dns_servers"] or "").split(",") if h.strip()]


def dns_names(c):
    """Test names from Settings (comma-separated); at least google.com."""
    return [h.strip() for h in str(c["dns_name"] or "").split(",") if h.strip()] or ["google.com"]


def dns_label(res):
    return "Router" if res == HOST else _DNS_NAMES.get(res, res)


def dns_query(server, name, timeout=2.0):
    """One A-record query over UDP straight to `server`. Returns (ms, rcode text); ms is None when no
    answer came back (rcode is then TIMEOUT / NETERR / BADSERVER)."""
    qid = secrets.randbits(16)
    labels = [x for x in name.strip(".").split(".") if x]
    pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)            # recursion desired, one question
    pkt += b"".join(bytes([len(l)]) + l.encode("ascii") for l in labels) + b"\0" + struct.pack(">HH", 1, 1)
    try:
        fam, typ, proto, _, addr = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0]
    except OSError:
        return None, "BADSERVER"
    with socket.socket(fam, typ, proto) as s:
        t0 = time.perf_counter()
        try:
            s.settimeout(timeout)
            s.connect(addr)
            s.send(pkt)
            while True:                                               # skip stray / late replies to older queries
                s.settimeout(max(0.01, t0 + timeout - time.perf_counter()))
                data = s.recv(4096)
                if len(data) >= 12 and data[0] << 8 | data[1] == qid and data[2] & 0x80:
                    break
        except socket.timeout:
            return None, "TIMEOUT"
        except OSError:
            return None, "NETERR"
        ms = (time.perf_counter() - t0) * 1000
    rc = data[3] & 0x0F
    return ms, _DNS_RCODES.get(rc, f"RCODE{rc}")


def dns_check(server, name, kind, n=3):
    """n timed queries. Returns ((min, avg, max) ms or None, % failed, last failure code or None, names asked).
    NOERROR and NXDOMAIN both count as answered (random names are expected to be NXDOMAIN)."""
    if kind == 0:
        dns_query(server, name)                                       # warm-up, so the timed ones are cache hits
    times, bad, asked = [], None, []
    for _ in range(n):
        qn = name if kind == 0 else f"mt{secrets.randbits(40):010x}.{name}"
        if qn not in asked:
            asked.append(qn)
        ms, rc = dns_query(server, qn)
        if ms is not None and rc in ("NOERROR", "NXDOMAIN"):
            times.append(ms)
        else:
            bad = rc
    fail = (n - len(times)) * 100.0 / n
    return ((min(times), sum(times) / len(times), max(times)) if times else None), fail, bad, asked


def _kib(v):
    m = re.match(r"\s*([\d.]+)\s*([KMG])?", str(v if v is not None else ""))
    return int(float(m.group(1)) * {"K": 1, "M": 1024, "G": 1048576}[m.group(2) or "K"]) if m else None


def dns_router_read():
    """Reads the router's DNS settings and cache use (needs the REST login) and saves one row."""
    now = int(time.time())
    if not REST_PASS:
        DNS_ROUTER.update(ts=now, error="Router DNS cache not read (set MT_PASS to enable)")
        return
    try:
        r = rest_get("ip/dns")
    except Exception as exc:
        DNS_ROUTER.update(ts=now, error=f"Could not read the router DNS settings ({exc})")
        return
    if isinstance(r, list):
        r = r[0] if r else {}
    servers = ", ".join(x for x in (str(r.get("servers", "")), str(r.get("dynamic-servers", ""))) if x)
    used, size = _kib(r.get("cache-used")), _kib(r.get("cache-size"))
    DNS_ROUTER.update(ts=now, error="", cache_used_kib=used, cache_size_kib=size, servers=r.get("servers", ""),
                      dynamic_servers=r.get("dynamic-servers", ""), remote_requests=r.get("allow-remote-requests"))
    with db() as con:
        con.execute("INSERT OR REPLACE INTO dns_router VALUES (?,?,?,?)", (now, used, size, servers))


def dns_poller():
    last_prune, last_keep, last_router, last_err = 0, None, 0, None
    while True:
        tracing.cycle()
        started = time.time()
        try:
            c = cfg_all()
            name, results = secrets.choice(dns_names(c)), {}          # one random name per round, same for every server

            def run(res, kind):
                results[(res, kind)] = dns_check(res, name, kind)
            threads = [threading.Thread(target=tracing.carry(run), args=(r, k)) for r in dns_list(c) for k, _ in DNS_KINDS]
            [t.start() for t in threads]
            [t.join() for t in threads]
            ts = int(started)
            with db() as con:
                for (res, kind), (rtt, fail, rc, asked) in results.items():
                    mn, avg, mx = rtt if rtt else (None,) * 3
                    con.execute("INSERT OR REPLACE INTO dns_latency (ts, res, kind, avg, mn, mx, fail, rcode, qname) "
                                "VALUES (?,?,?,?,?,?,?,?,?)", (ts, res, kind, avg, mn, mx, fail, rc, ", ".join(asked)))
                if started - last_prune > 3600 or c["dns_keep_days"] != last_keep:     # hourly, and at once when the setting changes
                    cut = ts - c["dns_keep_days"] * 86400
                    con.execute("DELETE FROM dns_latency WHERE ts < ?", (cut,))
                    con.execute("DELETE FROM dns_router WHERE ts < ?", (cut,))
                    last_prune, last_keep = started, c["dns_keep_days"]
            if started - last_router >= 300:
                last_router = started
                dns_router_read()
            last_err = None
        except Exception as exc:
            if str(exc) != last_err:
                print("DNS poll error:", exc)
                last_err = str(exc)
        try:
            interval = cfg_all()["dns_interval"]
        except Exception:
            interval = DNS_POLL
        time.sleep(max(1, interval - (time.time() - started)))
