"""Router health poller."""
import time

from gatekeeperz import tracing
from gatekeeperz.config import HEALTH_KEEP_DAYS, HEALTH_POLL
from gatekeeperz.core.database import db
from gatekeeperz.router.health import read_health

HEALTH = {"ts": 0}


def health_poller():
    global HEALTH
    last_prune, last_err = 0, None
    while True:
        tracing.cycle()
        started = time.time()
        try:
            h = read_health()
            ts = int(started)
            with db() as con:
                con.execute("INSERT OR REPLACE INTO router_health VALUES (?,?,?,?,?)",
                            (ts, h["cpu"], h["mem_pct"], h["temp"], h["uptime"]))
                if started - last_prune > 3600:
                    con.execute("DELETE FROM router_health WHERE ts < ?", (ts - HEALTH_KEEP_DAYS * 86400,))
                    last_prune = started
            HEALTH = {"ts": ts, **h}
            last_err = None
        except Exception as exc:
            if str(exc) != last_err:
                print("Health poll error:", exc)
                last_err = str(exc)
        time.sleep(max(1, HEALTH_POLL - (time.time() - started)))


def latest_health():
    """The last router health reading ({"ts": 0} until the first poll)."""
    return HEALTH
