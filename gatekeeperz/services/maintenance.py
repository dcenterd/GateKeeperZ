"""Hourly clean-up of old rows, and the table list used by the database page."""
import sqlite3
import time
from datetime import date, timedelta

from gatekeeperz import tracing
from gatekeeperz.config import HISTORY_DAYS, IF_RAW_DAYS
from gatekeeperz.core.cache import clear_cache
from gatekeeperz.core.database import db, vacuum
from gatekeeperz.core.settings import cfg_all, get_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.netflow.collector import nf_purge


def purge_before(cutoff):
    """Delete WAN / Wi-Fi data older than unix time `cutoff`. Returns number of rows removed."""
    n = 0
    with db() as con:
        for t in MONTH_TABLES:
            col = DB_TABLES[t][1]
            n += con.execute(f"DELETE FROM {t} WHERE {col} < ?", (cutoff,)).rowcount
        con.execute("DELETE FROM client_signal WHERE h < ?", (cutoff,))
    return n


def if_prune(con, now=None):
    """Interface samples (one per MT_IF_POLL seconds) are kept for IF_RAW_DAYS days, which is also the longest chart window;
    the 15-minute port totals for HISTORY_DAYS."""
    con.execute("DELETE FROM if_samples WHERE ts < ?", (int(now or time.time()) - IF_RAW_DAYS * 86400,))
    for t in ("port_q", "vpn_q"):
        con.execute(f"DELETE FROM {t} WHERE q < ?", (int(now or time.time()) - HISTORY_DAYS * 86400,))


def maintenance():
    """Hourly: if 'keep months' is set, drop everything older than that and compact the file."""
    while True:
        tracing.cycle()
        time.sleep(3600)
        try:
            with db() as con:
                con.execute("DELETE FROM alert_state WHERE ts < ?", (int(time.time()) - 40 * 86400,))
                # old up/down logs go, but each interface keeps its latest one: that is its current state
                con.execute("DELETE FROM if_events WHERE ts < ? AND id NOT IN (SELECT MAX(id) FROM if_events GROUP BY name)",
                            (int(time.time()) - cfg_all()["if_keep_days"] * 86400,))
                if_prune(con)
                con.execute("DELETE FROM speedtest WHERE ts < ?", (int(time.time()) - HISTORY_DAYS * 86400,))
            nf_purge()
        except sqlite3.Error:
            pass
        try:
            keep = int(get_setting("keep_months", 0) or 0)
            if keep > 0:
                d = date.today().replace(day=1)
                for _ in range(keep):
                    d = (d - timedelta(days=1)).replace(day=1)
                n = purge_before(day_start(d))
                if n:
                    vacuum()
                    clear_cache()
                    print(f"Auto-cleanup: removed {n} rows older than {d}")
        except Exception as exc:
            print("Auto-cleanup error:", exc)

DB_TABLES = {   # table -> (ORDER BY for newest first, time column used for the date range)
    "samples":         ("ts DESC", "ts"),
    "samples_hourly":  ("h DESC", "h"),
    "client_samples":  ("ts DESC, mac", "ts"),
    "client_hourly":   ("h DESC, mac", "h"),
    "samples_q":       ("q DESC", "q"),
    "client_q":        ("q DESC, mac", "q"),
    "port_q":          ("q DESC, name", "q"),
    "vpn_q":           ("q DESC", "q"),
    "clients":         ("id", "last_seen"),
    "latency":         ("ts DESC, tgt", "ts"),
    "dns_latency":     ("ts DESC, res, kind", "ts"),
    "dns_router":      ("ts DESC", "ts"),
    "speedtest":       ("ts DESC, sid", "ts"),
}
MONTH_TABLES = ("samples", "samples_hourly", "samples_q", "client_samples", "client_hourly", "client_q", "port_q", "vpn_q", "latency",
                "dns_latency", "dns_router", "speedtest")
