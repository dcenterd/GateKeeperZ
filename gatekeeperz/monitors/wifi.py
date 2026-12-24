"""Per-client Wi-Fi usage poller."""
import threading
import time

from gatekeeperz import tracing
from gatekeeperz.config import HISTORY_DAYS, WIFI_KEEP_DAYS, WIFI_POLL
from gatekeeperz.core.database import db
from gatekeeperz.router.wifi import read_wifi_clients

CURRENT = {"ts": 0, "clients": {}}      # snapshot of the last Wi-Fi poll (for "connected now")
CURRENT_LOCK = threading.Lock()
UPSERT_CLIENT = """
    INSERT INTO clients (mac, name, ip, first_seen, last_seen) VALUES (?,?,?,?,?)
    ON CONFLICT(mac) DO UPDATE SET
        name = COALESCE(NULLIF(excluded.name, ''), clients.name),
        ip   = COALESCE(NULLIF(excluded.ip, ''),   clients.ip),
        last_seen = excluded.last_seen
"""
UPSERT_SIGNAL = """
    INSERT INTO client_signal VALUES (?,?,?,?)
    ON CONFLICT(h, mac) DO UPDATE SET s = s + excluded.s, n = n + excluded.n
"""
UPSERT_CLIENT_Q = """
    INSERT INTO client_q VALUES (?,?,?,?)
    ON CONFLICT(q, mac) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx
"""
UPSERT_CLIENT_HOURLY = """
    INSERT INTO client_hourly VALUES (?,?,?,?)
    ON CONFLICT(h, mac) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx
"""


def wifi_poller():
    """Per-client Wi-Fi usage."""
    global CURRENT
    last = {}                # mac -> (dl, ul) counters at the previous poll
    last_time = None
    first_round = True       # first poll only sets the baseline
    last_prune = 0
    last_err = None
    while True:
        tracing.cycle()
        started = time.time()
        try:
            now = time.time()
            ts = int(now)
            clients = read_wifi_clients()
            if last_err is not None:
                print("Wi-Fi table readable again")
                last_err = None

            dt = max(1, round(now - last_time)) if last_time is not None else None
            samples = []
            for mac, c in clients.items():
                prev = last.get(mac)
                if prev is not None:
                    d_dl = c["dl"] - prev[0] if c["dl"] >= prev[0] else c["dl"]
                    d_ul = c["ul"] - prev[1] if c["ul"] >= prev[1] else c["ul"]
                elif not first_round:
                    d_dl, d_ul = c["dl"], c["ul"]        # new client: counters started at 0
                else:
                    d_dl = d_ul = None                   # baseline only
                if d_dl is not None:
                    samples.append((ts, mac, dt, d_dl, d_ul))
                    c["rx_mbps"] = d_dl * 8 / dt / 1e6
                    c["tx_mbps"] = d_ul * 8 / dt / 1e6
                else:
                    c["rx_mbps"] = c["tx_mbps"] = 0.0

            hour = ts - ts % 3600
            with db() as con:
                con.executemany(UPSERT_CLIENT, [(m, c["name"], c["ip"], ts, ts) for m, c in clients.items()])
                if dt:
                    con.executemany("UPDATE clients SET online_secs = online_secs + ? WHERE mac = ?",
                                    [(dt, m) for m in clients])
                con.executemany(UPSERT_SIGNAL, [(hour, m, c["signal"], 1) for m, c in clients.items()
                                                if c.get("signal") is not None])
                if samples:
                    con.executemany("INSERT OR REPLACE INTO client_samples VALUES (?,?,?,?,?)", samples)
                    con.executemany(UPSERT_CLIENT_HOURLY, [(hour, m, rx, tx) for _, m, _, rx, tx in samples])
                    con.executemany(UPSERT_CLIENT_Q, [(ts - ts % 900, m, rx, tx) for _, m, _, rx, tx in samples])
                if now - last_prune > 3600:
                    cutoff = int(now - WIFI_KEEP_DAYS * 86400)
                    con.execute("DELETE FROM client_samples WHERE ts < ?", (cutoff,))
                    hist = int(now - HISTORY_DAYS * 86400)
                    con.execute("DELETE FROM client_hourly WHERE h < ?", (hist,))
                    con.execute("DELETE FROM client_q WHERE q < ?", (hist,))
                    con.execute("DELETE FROM client_signal WHERE h < ?", (hist,))
                    con.execute("DELETE FROM clients WHERE last_seen < ?", (hist,))
                    last_prune = now

            with CURRENT_LOCK:
                CURRENT = {"ts": ts, "clients": clients}
            last = {mac: (c["dl"], c["ul"]) for mac, c in clients.items()}
            last_time = now
            first_round = False
        except Exception as exc:
            msg = str(exc)
            if msg != last_err:                       # log each distinct problem once
                print("Wi-Fi poll error:", msg)
                last_err = msg
            last, last_time, first_round = {}, None, True
            with CURRENT_LOCK:
                CURRENT = {"ts": 0, "clients": {}}
        time.sleep(max(0.5, WIFI_POLL - (time.time() - started)))


def online_clients():
    """{MAC: details} of the clients connected at the last poll."""
    with CURRENT_LOCK:
        return dict(CURRENT["clients"])
