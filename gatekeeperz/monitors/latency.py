"""Ping checks and outage periods."""
import re
import subprocess
import threading
import time

from gatekeeperz import tracing
from gatekeeperz.config import PING_POLL
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all

_RE_LOSS = re.compile(r"([\d.]+)% packet loss")
_RE_RTT = re.compile(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")
TARGETS = ((0, "Internet", "ping_net"), (1, "Local network", "ping_lan"))


def ping_multi(hosts, count=3):
    """Pings every address in a comma-separated list in parallel. The target counts as reachable if ANY
    address answers (best result is kept); it is down (100% loss) only when ALL of them fail."""
    hl = [h.strip() for h in str(hosts).split(",") if h.strip()]
    if len(hl) <= 1:
        return ping_once(hl[0] if hl else hosts, count)
    res = [None] * len(hl)

    def run(i):
        try:
            res[i] = ping_once(hl[i], count)
        except RuntimeError:
            raise
        except Exception:
            res[i] = (None, 100.0)
    ths = [threading.Thread(target=tracing.carry(run), args=(i,)) for i in range(len(hl))]
    [t.start() for t in ths]
    [t.join() for t in ths]
    ok = [r for r in res if r and r[0]]
    if not ok:
        return None, 100.0
    return min(ok, key=lambda r: r[0][1])


def ping_once(host, count=3):
    """Returns (min, avg, max, jitter) in ms or None, and the packet loss in %."""
    try:
        out = subprocess.run(["ping", "-n", "-c", str(count), "-W", "1", "-i", "0.2", host],
                             capture_output=True, text=True, timeout=count + 5).stdout
    except FileNotFoundError:
        raise RuntimeError("ping command not found (sudo apt install iputils-ping)")
    except subprocess.TimeoutExpired:
        return None, 100.0
    m, r = _RE_LOSS.search(out), _RE_RTT.search(out)
    return (tuple(float(x) for x in r.groups()) if r else None), (float(m.group(1)) if m else 100.0)


def latency_poller():
    last_prune, last_err = 0, None
    while True:
        tracing.cycle()
        started = time.time()
        try:
            c = cfg_all()
            results = {}

            def run(tgt, host):
                results[tgt] = ping_multi(host)
            threads = [threading.Thread(target=tracing.carry(run), args=(t, c[k])) for t, _, k in TARGETS if c[k]]
            [t.start() for t in threads]
            [t.join() for t in threads]
            ts = int(started)
            with db() as con:
                for tgt, (rtt, loss) in results.items():
                    mn, avg, mx, jit = rtt if rtt else (None,) * 4
                    con.execute("INSERT OR REPLACE INTO latency VALUES (?,?,?,?,?,?,?)", (ts, tgt, avg, mn, mx, jit, loss))
                if started - last_prune > 3600:
                    # a little more than the longest month, for the monthly report
                    con.execute("DELETE FROM latency WHERE ts < ?", (ts - 35 * 86400,))
                    last_prune = started
            last_err = None
        except Exception as exc:
            if str(exc) != last_err:
                print("Latency poll error:", exc)
                last_err = str(exc)
        try:
            interval = cfg_all()["ping_interval"]
        except Exception:
            interval = PING_POLL
        time.sleep(max(1, interval - (time.time() - started)))


def latency_outages(rows, interval, now, hi):
    """Outage periods from raw (ts, loss) samples, oldest first. A period is a run of samples with 100% loss
    ("down": from the first failed ping to the first good one) or a stretch with no samples at all ("nodata",
    e.g. the monitor or the network to it was off). Touching periods are merged."""
    gap = max(2.5 * interval, 20)
    periods = []

    def add(s, e, kind, ongoing=False):
        if e <= s:
            return
        if periods and s <= periods[-1]["end"] + 1:
            p = periods[-1]
            p["end"] = max(p["end"], e)
            p["ongoing"] = ongoing
            if kind == "down":
                p["kind"] = "down"
        else:
            periods.append({"start": s, "end": e, "kind": kind, "ongoing": ongoing})

    down, prev = None, None
    for ts, loss in rows:
        if prev is not None and ts - prev > gap:
            if down is not None:
                add(down, prev + interval, "down")
                down = None
            add(prev + interval, ts, "nodata")
        if loss is not None and loss >= 100:
            if down is None:
                down = ts
        elif down is not None:
            add(down, ts, "down")
            down = None
        prev = ts
    if down is not None:
        ongoing = now - prev <= gap
        add(down, max(prev + interval, min(now, hi)) if ongoing else prev + interval, "down", ongoing)
    for p in periods:
        p["seconds"] = int(p["end"] - p["start"])
    return periods[-300:]
