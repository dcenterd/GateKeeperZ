"""Speed test: download, upload and connection time to the servers chosen in Settings.

"internal" servers are inside the national network, "external" ones on the wider internet (the same meaning as the two
NAT addresses). The router decides from the destination which way the traffic goes; this module only measures it.

Three kinds of address are recognised by asking the server:
    cloudflare   <address>/__down and /__up
    librespeed   a LibreSpeed server: garbage.php and empty.php, with or without backend/ and .php
    file         any large file: download only
Servers are tested one after the other, never at the same time. Uploads are counted from what the other side has
confirmed (TCP_INFO), not from what was handed to the system, which would look too fast on a slow line.
"""
import http.client
import os
import re
import socket
import ssl
import statistics
import struct
import threading
import time
import urllib.parse
from datetime import datetime, timedelta

from gatekeeperz import tracing
from gatekeeperz.core.cache import clear_cache
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all, get_setting, read_servers, set_setting

STREAMS = 4                # connections at the same time, as browsers and other speed tests do
TIMEOUT = 10
PIECE = 65536
DOWN_BYTES, UP_BYTES = 25_000_000, 8_000_000         # per request; repeated until the time is up
MIN_FILE = 5_000_000       # a smaller file ends before the speed settles
GRACE = 900                # a scheduled test that could not start within this many seconds is skipped
AGENT = {"User-Agent": "traffic-checker", "Accept-Encoding": "identity", "Cache-Control": "no-cache"}
_NOISE = os.urandom(1 << 20)                         # not compressible, so a compressing tunnel cannot flatter the result

JOB = {"running": False, "server": None, "phase": "", "mbps": None, "done": 0, "total": 0}
_lock = threading.Lock()                             # one test at a time, scheduled or manual


class SpeedError(Exception):
    """A reason that can be shown on the page: never holds the address."""


def reason(exc):
    if isinstance(exc, SpeedError):
        return str(exc)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "the server's certificate is not valid"
    if isinstance(exc, socket.gaierror):
        return "the server name was not found"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "the server did not answer in time"
    if isinstance(exc, ConnectionRefusedError):
        return "the server refused the connection"
    if isinstance(exc, (ConnectionError, http.client.HTTPException, ssl.SSLError)):
        return "the server closed the connection"
    return getattr(exc, "strerror", None) or type(exc).__name__


# ---------- finding out what kind of server it is ----------

def _connect(url, timeout=TIMEOUT):
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise SpeedError("the address is not a web address")
    if u.scheme == "https":
        return http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout, context=ssl.create_default_context())
    return http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)


def _target(url):
    u = urllib.parse.urlsplit(url)
    return (u.path or "/") + (f"?{u.query}" if u.query else "")


def _look(url, want):
    """GET `url`, following redirects, and read up to `want` bytes: (final url, status, headers, bytes read)."""
    for _ in range(5):
        conn = _connect(url)
        try:
            conn.request("GET", _target(url), headers=AGENT)
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
                url = urllib.parse.urljoin(url, r.getheader("Location"))
                continue
            got = 0
            while got < want and (data := r.read1(PIECE)):
                got += len(data)
            return url, r.status, r.headers, got
        finally:
            conn.close()
    raise SpeedError("the server keeps redirecting")


_PARTS = re.compile(r"/((backend/)?(garbage|empty)(\.php)?|index\.(html?|php))(\?.*)?$")


def probe(url):
    """What to ask this server for: {"kind", "down", "up"} (up is None when it takes no uploads)."""
    url = _PARTS.sub("", url)                        # the address of one of LibreSpeed's own files stands for its server
    final, status, head, got = _look(url, PIECE)     # also settles redirects of the address itself
    is_page = "html" in (head.get("Content-Type") or "").lower()
    if status == 200 and not is_page and got >= PIECE:
        size = int(head.get("Content-Length") or 0) or _look(final, MIN_FILE)[3]
        if size < MIN_FILE:
            raise SpeedError("the file is too small for a speed test (5 MB or more is needed)")
        return {"kind": "file", "down": final, "up": None}
    base = _PARTS.sub("", final.split("?")[0]).rstrip("/")
    found, status, _, got = _look(f"{base}/__down?bytes=1000", 4000)
    if status == 200 and got == 1000:
        root = found.split("/__down")[0]
        return {"kind": "cloudflare", "down": f"{root}/__down?bytes={DOWN_BYTES}", "up": f"{root}/__up"}
    for path in ("backend/garbage.php", "garbage.php", "backend/garbage", "garbage"):
        found, status, head, got = _look(f"{base}/{path}?ckSize=1", PIECE)
        if status == 200 and got >= PIECE and "html" not in (head.get("Content-Type") or "").lower():
            found = found.split("?")[0]
            return {"kind": "librespeed", "down": f"{found}?ckSize={DOWN_BYTES // 1_000_000}",
                    "up": found[:found.rindex("/") + 1] + "empty" + (".php" if found.endswith(".php") else "")}
    raise SpeedError("no speed test server or large file was found at this address")


def connect_time(url, times=5):
    """Median time in ms to open a connection: one round trip to the server."""
    u = urllib.parse.urlsplit(url)
    port, took, addr = u.port or (443 if u.scheme == "https" else 80), [], None
    for _ in range(times):
        t0 = time.perf_counter()
        with socket.create_connection(addr or (u.hostname, port), timeout=TIMEOUT) as s:
            if addr:
                took.append((time.perf_counter() - t0) * 1000)
            addr = s.getpeername()[:2]               # from now on without the name lookup
    return statistics.median(took)


# ---------- measuring ----------

class _Stream:
    """One connection of a measurement. Only its own thread writes to it; `moved` may be read from outside."""
    def __init__(self, url, stop):
        self.url, self.stop, self.finished, self.sock, self.mark, self.error = url, stop, 0, None, None, None
        self.conn = _connect(url)

    def moved(self):
        done, mark, sock = self.finished, self.mark, self.sock       # in this order: a block that is just done is never counted twice
        return done + (min(UP_BYTES, max(0, _confirmed(sock) - mark)) if mark is not None and sock else 0)

    def open(self, conn):
        if conn.sock is None:
            conn.connect()
        self.sock = conn.sock

    def download(self):
        conn = self.conn
        while not self.stop.is_set():
            self.open(conn)
            conn.request("GET", _target(self.url), headers=AGENT)
            r = conn.getresponse()
            _check(r.status)
            while not self.stop.is_set() and (data := r.read1(PIECE)):
                self.finished += len(data)
            if r.length:                             # it promised more than it sent
                raise ConnectionResetError
            r.read()                                 # some Python versions only free the connection for the next request here

    def upload(self):
        conn = self.conn
        while not self.stop.is_set():
            self.open(conn)
            conn.putrequest("POST", _target(self.url), skip_accept_encoding=True)
            for k, v in {**AGENT, "Content-Type": "application/octet-stream", "Content-Length": str(UP_BYTES)}.items():
                conn.putheader(k, v)
            conn.endheaders()
            self.mark, sent = _confirmed(self.sock), 0
            while sent < UP_BYTES:
                if self.stop.is_set():
                    return
                at = sent % len(_NOISE)
                piece = _NOISE[at:at + min(PIECE, UP_BYTES - sent)]
                conn.send(piece)
                sent += len(piece)
            r = conn.getresponse()
            self.mark, self.finished = None, self.finished + UP_BYTES
            r.read()
            _check(r.status)

    def run(self, work):
        try:
            work(self)
        except Exception as exc:
            if not self.stop.is_set():               # an error caused by our own closing is not one
                self.error = reason(exc)
        finally:
            self.conn.close()

    def close(self):
        try:
            socket.socket.shutdown(self.sock, socket.SHUT_RDWR)      # wakes the thread if it is waiting for the network
        except (OSError, TypeError):
            pass


def _check(status):
    if status == 429:
        raise SpeedError("the server is limiting requests, try again later")
    if status == 413:
        raise SpeedError("the server does not accept uploads of this size")
    if status >= 300:
        raise SpeedError(f"the server answered with error {status}")


def _confirmed(sock):
    """Bytes the other side has confirmed receiving on this connection (tcpi_bytes_acked)."""
    try:
        return struct.unpack_from("Q", sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 136), 120)[0]
    except (OSError, struct.error):
        return 0


def measure(url, upload, seconds):
    """(Mbps, bytes moved). The first part is left out of the speed: connections start slowly."""
    stop = threading.Event()
    streams = [_Stream(url, stop) for _ in range(STREAMS)]
    work = _Stream.upload if upload else _Stream.download
    threads = [threading.Thread(target=s.run, args=(work,), daemon=True) for s in streams]
    warm, mark, best = min(2.0, seconds * .25), None, 0
    start = time.perf_counter()
    [t.start() for t in threads]
    try:
        while (now := time.perf_counter() - start) < seconds and not any(s.error for s in streams):
            time.sleep(.1)
            now, best = time.perf_counter() - start, max(best, sum(s.moved() for s in streams))
            if mark is None:
                mark = (now, best) if now >= warm else None
            elif now > mark[0]:
                JOB["mbps"] = round((best - mark[1]) * 8 / (now - mark[0]) / 1e6, 1)
        best = max(best, sum(s.moved() for s in streams))
        now = time.perf_counter() - start
    finally:
        stop.set()
        [s.close() for s in streams]
        [t.join(TIMEOUT + 2) for t in threads]       # really over before the next measurement starts
    if error := next((s.error for s in streams if s.error), None):
        raise SpeedError(error)
    if mark is None or best <= mark[1]:
        raise SpeedError("no data came through")
    return (best - mark[1]) * 8 / (now - mark[0]) / 1e6, best


def speed_test(url, seconds):
    """One server: {"down", "up" (Mbps), "ping" (ms), "bytes", "error"}; what could not be measured is None."""
    r = {"down": None, "up": None, "ping": None, "bytes": 0, "error": None}
    step = ""
    try:
        JOB.update(phase="connecting", mbps=None)
        what = probe(url)
        r["ping"] = round(connect_time(what["down"]), 1)
        for key, name in (("down", "download"), ("up", "upload")):
            if what[key]:
                JOB.update(phase=name, mbps=None)
                step = name + ": "
                mbps, moved = measure(what[key], key == "up", seconds)
                r[key], r["bytes"] = round(mbps, 2), r["bytes"] + moved
    except Exception as exc:
        r["error"] = (step + reason(exc))[:200]
    return r


def _run(servers, scheduled):
    """Test these servers in turn. The caller holds the lock."""
    try:
        seconds = cfg_all()["st_secs"]
        for i, s in enumerate(servers):
            JOB.update(server=s["id"], done=i)
            r = speed_test(s["url"], seconds)
            with db() as con:
                con.execute("INSERT OR REPLACE INTO speedtest VALUES (?,?,?,?,?,?,?,?)",
                            (int(time.time()), s["id"], r["down"], r["up"], r["ping"], r["bytes"], r["error"], int(scheduled)))
            clear_cache()                            # the page asks for the result right away
    except Exception as exc:
        print("Speed test error:", exc)
    finally:
        JOB.update(running=False, server=None, phase="", mbps=None)
        _lock.release()


def _claim(servers):
    if not _lock.acquire(blocking=False):
        return False
    JOB.update(running=True, server=servers[0]["id"], phase="connecting", mbps=None, done=0, total=len(servers))
    return True


def start_speed_test(servers):
    """Manual run in the background. False when a test is running already."""
    if not _claim(servers):
        return False
    threading.Thread(target=tracing.carry(_run), args=(servers, False), daemon=True).start()
    return True


# ---------- schedule ----------

def slots(c, now):
    """(latest scheduled time up to now, next one) as datetimes: every st_every hours, counted from st_time each day."""
    hh, mm = map(int, c["st_time"].split(":"))
    first = now.replace(hour=hh, minute=mm, second=0, microsecond=0) - timedelta(days=1)
    times = sorted({first + timedelta(days=d, hours=h) for d in range(3) for h in range(0, 24, c["st_every"])})
    return max(t for t in times if t <= now), min(t for t in times if t > now)


def scheduled_round():
    """Run the scheduled test if its time has come. True when it ran."""
    c = cfg_all()
    servers = read_servers(c["st_servers"])
    if not c["st_on"] or not servers:
        return False
    slot = int(slots(c, datetime.now())[0].timestamp())
    if time.time() - slot > GRACE or int(get_setting("st_slot", 0) or 0) >= slot or not _claim(servers):
        return False
    try:
        set_setting("st_slot", slot)                 # noted first, so a restart does not repeat it
    except Exception:
        JOB["running"] = False
        _lock.release()
        raise
    _run(servers, True)
    return True


def speedtest_loop():
    time.sleep(30)
    while True:
        tracing.cycle()
        try:
            scheduled_round()
        except Exception as exc:
            print("Speed test schedule error:", exc)
        time.sleep(30)
