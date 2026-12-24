"""WAN usage poller and outage detection."""
import sqlite3
import time

from gatekeeperz import tracing
from gatekeeperz.config import HISTORY_DAYS, HOST, IFACE, KEEP_DAYS, POLL_SECONDS
from gatekeeperz.core.database import db
from gatekeeperz.router.wan import read_counters

SNMP_STATE = {"last_ok": 0, "error": None, "error_ts": 0}    # how the WAN poller is doing (for the SNMP tile)


def wan_poller():
    """WAN interface totals."""
    last = None  # (time, rx, tx)
    last_prune = 0
    was_ok = False
    fails, first_fail = 0, 0
    with db() as con:
        outage_open = con.execute("SELECT 1 FROM outages WHERE end_ts IS NULL").fetchone() is not None
    while True:
        tracing.cycle()
        started = time.time()
        try:
            now = time.time()
            rx, tx = read_counters()
            fails = 0
            SNMP_STATE.update(last_ok=int(now), error=None)
            if outage_open:
                with db() as con:
                    con.execute("UPDATE outages SET end_ts = ? WHERE end_ts IS NULL", (int(now),))
                outage_open = False
            if not was_ok:
                print(f"Connected to {HOST} via SNMP, tracking {IFACE}")
                was_ok = True
            if last is not None:
                dt = max(1, round(now - last[0]))
                # counters reset when the router reboots / interface is reset
                d_rx = rx - last[1] if rx >= last[1] else rx
                d_tx = tx - last[2] if tx >= last[2] else tx
                with db() as con:
                    con.execute("INSERT OR REPLACE INTO samples VALUES (?,?,?,?)",
                                (int(now), dt, d_rx, d_tx))
                    con.execute(
                        """INSERT INTO samples_hourly VALUES (?,?,?)
                           ON CONFLICT(h) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx""",
                        (int(now) - int(now) % 3600, d_rx, d_tx),
                    )
                    con.execute(
                        """INSERT INTO samples_q VALUES (?,?,?)
                           ON CONFLICT(q) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx""",
                        (int(now) - int(now) % 900, d_rx, d_tx),
                    )
                    if now - last_prune > 3600:
                        con.execute("DELETE FROM samples WHERE ts < ?", (int(now - KEEP_DAYS * 86400),))
                        con.execute("DELETE FROM samples_hourly WHERE h < ?", (int(now - HISTORY_DAYS * 86400),))
                        con.execute("DELETE FROM samples_q WHERE q < ?", (int(now - HISTORY_DAYS * 86400),))
                        last_prune = now
            last = (now, rx, tx)
        except Exception as exc:  # router unreachable, wrong community, wrong interface...
            print("Poll error:", exc)
            SNMP_STATE.update(error=str(exc), error_ts=int(time.time()))
            was_ok = False
            last = None  # don't count the downtime gap as one giant sample
            fails += 1
            if fails == 1:
                first_fail = int(time.time())
            if fails >= 2 and not outage_open:           # 2 failed polls in a row = outage
                try:
                    with db() as con:
                        con.execute("INSERT INTO outages (start_ts) VALUES (?)", (first_fail,))
                    outage_open = True
                except sqlite3.Error:
                    pass
        time.sleep(max(0.5, POLL_SECONDS - (time.time() - started)))
