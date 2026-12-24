"""Creates and upgrades the two databases, and the first-start settings."""
import os
import secrets
import sqlite3
import time

from gatekeeperz.config import DB_PATH, IFACE, NF_DB_PATH
from gatekeeperz.core.database import db, nf_db
from gatekeeperz.core.security import hash_pw
from gatekeeperz.core.settings import get_setting, set_setting
from gatekeeperz.core.timezone import apply_display_tz


def init_nf_db():
    fresh = not os.path.exists(NF_DB_PATH) or os.path.getsize(NF_DB_PATH) == 0
    con = sqlite3.connect(NF_DB_PATH, timeout=10)
    if fresh:
        con.execute("PRAGMA auto_vacuum=INCREMENTAL")        # lets the file shrink after old rows are deleted
    con.execute("PRAGMA journal_mode=WAL")
    con.close()
    with nf_db() as con:
        con.execute(
            """CREATE TABLE IF NOT EXISTS nf_hourly (
                   h INTEGER NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL, proto INTEGER NOT NULL, port INTEGER NOT NULL,
                   rx INTEGER NOT NULL, tx INTEGER NOT NULL,
                   PRIMARY KEY (h, mac, ip, proto, port)
               ) WITHOUT ROWID"""
        )
        con.execute("CREATE INDEX IF NOT EXISTS nf_hourly_mac ON nf_hourly (mac, h)")
        con.execute("CREATE TABLE IF NOT EXISTS nf_names (ip TEXT PRIMARY KEY, name TEXT NOT NULL, src TEXT, ts INTEGER NOT NULL)")
        con.execute(
            """CREATE TABLE IF NOT EXISTS nf_owner (
                   ip TEXT PRIMARY KEY, holder TEXT, network TEXT, handle TEXT, country TEXT, range TEXT, ts INTEGER NOT NULL)"""
        )
    # one-time move of anything an earlier version stored in usage.db
    main = sqlite3.connect(DB_PATH, timeout=10)
    try:
        old = {r[0] for r in main.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('nf_hourly', 'nf_names', 'nf_owner')")}
        if old:
            main.execute("ATTACH DATABASE ? AS nfdb", (NF_DB_PATH,))
            for t in sorted(old):
                main.execute(f"INSERT OR IGNORE INTO nfdb.{t} SELECT * FROM main.{t}")
            main.commit()
            for t in sorted(old):
                main.execute(f"DROP TABLE main.{t}")
            main.commit()
    finally:
        main.close()


def init_db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("PRAGMA journal_mode=WAL")      # persistent, so set it once here
    con.close()
    with db() as con:
        # WAN totals (unchanged)
        con.execute(
            """CREATE TABLE IF NOT EXISTS samples (
                   ts INTEGER PRIMARY KEY,   -- unix time of sample
                   dt INTEGER NOT NULL,      -- seconds since previous sample
                   rx INTEGER NOT NULL,      -- bytes downloaded since previous sample
                   tx INTEGER NOT NULL       -- bytes uploaded since previous sample
               )"""
        )
        # Wi-Fi clients: one row per client per poll. rx = the CLIENT's download, tx = its upload.
        con.execute(
            """CREATE TABLE IF NOT EXISTS client_samples (
                   ts  INTEGER NOT NULL,
                   mac TEXT    NOT NULL,
                   dt  INTEGER NOT NULL,
                   rx  INTEGER NOT NULL,
                   tx  INTEGER NOT NULL,
                   PRIMARY KEY (ts, mac)
               ) WITHOUT ROWID"""
        )
        con.execute(
            """CREATE TABLE IF NOT EXISTS clients (
                   id         INTEGER PRIMARY KEY,
                   mac        TEXT NOT NULL UNIQUE,
                   name       TEXT,
                   ip         TEXT,
                   first_seen INTEGER,
                   last_seen  INTEGER
               )"""
        )
        # Hourly roll-ups (h = unix time of the start of the hour). These make the
        # week / hourly graphs instant no matter how many raw samples exist.
        con.execute(
            """CREATE TABLE IF NOT EXISTS samples_hourly (
                   h  INTEGER PRIMARY KEY,
                   rx INTEGER NOT NULL,
                   tx INTEGER NOT NULL
               )"""
        )
        con.execute(
            """CREATE TABLE IF NOT EXISTS client_hourly (
                   h   INTEGER NOT NULL,
                   mac TEXT    NOT NULL,
                   rx  INTEGER NOT NULL,
                   tx  INTEGER NOT NULL,
                   PRIMARY KEY (h, mac)
               ) WITHOUT ROWID"""
        )
        # 15-minute roll-ups: every time zone offset is a multiple of 15 min, so these can be regrouped into
        # exact LOCAL hours (the hourly tables above are UTC-hour aligned) without reading the raw samples.
        con.execute(
            """CREATE TABLE IF NOT EXISTS samples_q (
                   q  INTEGER PRIMARY KEY,
                   rx INTEGER NOT NULL,
                   tx INTEGER NOT NULL
               )"""
        )
        con.execute(
            """CREATE TABLE IF NOT EXISTS client_q (
                   q   INTEGER NOT NULL,
                   mac TEXT    NOT NULL,
                   rx  INTEGER NOT NULL,
                   tx  INTEGER NOT NULL,
                   PRIMARY KEY (q, mac)
               ) WITHOUT ROWID"""
        )
        con.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
        con.execute(
            """CREATE TABLE IF NOT EXISTS outages (
                   id INTEGER PRIMARY KEY, start_ts INTEGER NOT NULL, end_ts INTEGER)"""
        )
        con.execute(
            """CREATE TABLE IF NOT EXISTS client_signal (
                   h INTEGER NOT NULL, mac TEXT NOT NULL, s INTEGER NOT NULL, n INTEGER NOT NULL,
                   PRIMARY KEY (h, mac)
               ) WITHOUT ROWID"""
        )
        con.execute(
            """CREATE TABLE IF NOT EXISTS router_health (
                   ts INTEGER PRIMARY KEY, cpu INTEGER, mem_pct REAL, temp REAL, uptime INTEGER)"""
        )
        con.execute(
            """CREATE TABLE IF NOT EXISTS latency (
                   ts INTEGER NOT NULL, tgt INTEGER NOT NULL,   -- tgt 0 = internet, 1 = local network
                   avg REAL, mn REAL, mx REAL, jit REAL, loss REAL NOT NULL,
                   PRIMARY KEY (ts, tgt)
               ) WITHOUT ROWID"""
        )
        con.execute(
            """CREATE TABLE IF NOT EXISTS dns_latency (
                   ts INTEGER NOT NULL, res TEXT NOT NULL,      -- res = resolver address
                   kind INTEGER NOT NULL,                       -- 0 = cached name, 1 = uncached (random) name
                   avg REAL, mn REAL, mx REAL, fail REAL NOT NULL, rcode TEXT,
                   PRIMARY KEY (ts, res, kind)
               ) WITHOUT ROWID"""
        )
        if "qname" not in {r[1] for r in con.execute("PRAGMA table_info(dns_latency)")}:
            con.execute("ALTER TABLE dns_latency ADD COLUMN qname TEXT")      # the name asked (uncached: its parent)
        con.execute(
            """CREATE TABLE IF NOT EXISTS dns_router (
                   ts INTEGER PRIMARY KEY, cache_used INTEGER, cache_size INTEGER, servers TEXT)"""
        )
        # Speed test results; sid = the server's id in Settings. down / up in Mbps, ping in ms, bytes = data used
        con.execute(
            """CREATE TABLE IF NOT EXISTS speedtest (
                   ts INTEGER NOT NULL, sid TEXT NOT NULL, down REAL, up REAL, ping REAL, bytes INTEGER NOT NULL,
                   error TEXT, scheduled INTEGER NOT NULL,
                   PRIMARY KEY (ts, sid)
               ) WITHOUT ROWID"""
        )
        con.execute("CREATE TABLE IF NOT EXISTS alert_state (key TEXT PRIMARY KEY, ts INTEGER NOT NULL)")
        con.execute(
            """CREATE TABLE IF NOT EXISTS if_samples (
                   ts INTEGER NOT NULL, name TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
                   dt INTEGER NOT NULL, up INTEGER NOT NULL,
                   PRIMARY KEY (ts, name)
               ) WITHOUT ROWID"""
        )
        # Wired ports, 15-minute totals. As for the Wi-Fi clients, rx = the DEVICE's download (what the router sends out of the port).
        con.execute(
            """CREATE TABLE IF NOT EXISTS port_q (
                   q INTEGER NOT NULL, name TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
                   PRIMARY KEY (q, name)
               ) WITHOUT ROWID"""
        )
        # What the VPN tunnels add to the WAN traffic (bytes of packet headers), 15-minute totals: rx = download, tx = upload
        con.execute("CREATE TABLE IF NOT EXISTS vpn_q (q INTEGER PRIMARY KEY, rx INTEGER NOT NULL, tx INTEGER NOT NULL)")
        con.execute(
            """CREATE TABLE IF NOT EXISTS if_events (
                   id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, name TEXT NOT NULL, up INTEGER NOT NULL)"""
        )
        cols = {r[1] for r in con.execute("PRAGMA table_info(clients)")}
        for col in ("limit_day_gb", "limit_month_gb"):
            if col not in cols:
                con.execute(f"ALTER TABLE clients ADD COLUMN {col} REAL")
        if "alias" not in cols:
            con.execute("ALTER TABLE clients ADD COLUMN alias TEXT")
        if "online_secs" not in cols:
            con.execute("ALTER TABLE clients ADD COLUMN online_secs INTEGER NOT NULL DEFAULT 0")
        # one-time backfill from existing raw data
        if not con.execute("SELECT 1 FROM samples_hourly LIMIT 1").fetchone():
            con.execute(
                """INSERT INTO samples_hourly
                   SELECT ts - ts % 3600, SUM(rx), SUM(tx) FROM samples GROUP BY ts - ts % 3600"""
            )
        if not con.execute("SELECT 1 FROM client_hourly LIMIT 1").fetchone():
            con.execute(
                """INSERT INTO client_hourly
                   SELECT ts - ts % 3600, mac, SUM(rx), SUM(tx) FROM client_samples
                   GROUP BY ts - ts % 3600, mac"""
            )
        if not con.execute("SELECT 1 FROM samples_q LIMIT 1").fetchone():
            con.execute("INSERT INTO samples_q SELECT ts - ts % 900, SUM(rx), SUM(tx) FROM samples GROUP BY 1")
        if not con.execute("SELECT 1 FROM client_q LIMIT 1").fetchone():
            con.execute("INSERT INTO client_q SELECT ts - ts % 900, mac, SUM(rx), SUM(tx) FROM client_samples GROUP BY 1, mac")
        if not con.execute("SELECT 1 FROM port_q LIMIT 1").fetchone():        # ports that were monitored already: their last days
            con.execute("INSERT INTO port_q SELECT ts - ts % 900, name, SUM(tx), SUM(rx) FROM if_samples "
                        "WHERE name LIKE 'ether%' AND name <> ? GROUP BY 1, name HAVING SUM(rx + tx) > 0", (IFACE,))


    init_settings()


def init_settings():
    if get_setting("secret_key") is None:
        set_setting("secret_key", secrets.token_hex(32))
    if get_setting("installed_at") is None:
        set_setting("installed_at", int(time.time()))
    if get_setting("admin_user") is None:
        env_pw = os.getenv("MT_ADMIN_PASSWORD")
        set_setting("admin_user", os.getenv("MT_ADMIN_USER", "admin"))
        set_setting("admin_hash", hash_pw(env_pw or "admin"))
        set_setting("pw_default", "0" if env_pw else "1")
        set_setting("pw_ver", 1)
    apply_display_tz()
