#!/usr/bin/env python3
"""
GateKeeperZ: MikroTik usage tracker (SNMP v2c, built-in Python SNMP client).

WAN usage
  - Polls the 64-bit rx/tx byte counters (IF-MIB ifHCInOctets / ifHCOutOctets) of one interface
  - Stores byte deltas in the SQLite table `samples`

Wi-Fi devices
  - Walks the MikroTik wireless registration table (one row per connected client)
  - Stores each client's byte deltas in the SQLite table `client_samples`
  - Remembers each client's IP (from the router's ARP table) in the table `clients`

Performance
  - Hourly roll-up tables (`samples_hourly`, `client_hourly`) are kept up to date by the
    pollers, so the week / hourly graphs read a few hundred rows instead of scanning
    every raw sample.  They are built automatically from existing data on first start.
  - Raw-sample queries use plain ts ranges (indexed), never strftime() in WHERE.
  - Short in-memory response cache on the API endpoints.

Existing data is never touched: new tables are only created if they do not exist yet.

Needs:  pip install flask     (SNMP is built in; the net-snmp tools are not needed)
Router: /snmp set enabled=yes ; /snmp community set [find default] name=<community> addresses=<this host>/32

Environment variables:
    MT_HOST            router IP                          (default 192.168.88.1)
    MT_SNMP_COMMUNITY  SNMP community                     (default public)
    MT_SNMP_PORT       SNMP port                          (default 161)
    MT_SNMP_VERSION    2c or 1                            (default 2c)
    MT_IFACE           WAN interface name                 (default ether2)
    MT_POLL            seconds between WAN samples        (default 10)
    MT_IF_POLL         seconds between Interfaces & tunnels samples (default 10, kept in full for 7 days)
    MT_KEEP_DAYS       days of raw WAN samples to keep    (default 90)
    MT_ADMIN_USER / MT_ADMIN_PASSWORD  first-start login for Settings / Database
                       (default admin / admin; change it on the Settings page afterwards)
    MT_PUBLIC          1 = dashboards are open, only Settings / Database need login (default)
                       0 = every page needs the login
    MT_HEALTH_POLL     seconds between router-health samples (CPU, memory, temperature) (default 60)
    MT_PING_POLL       seconds between latency checks (needs the `ping` command)  (default 30)
    MT_DNS_POLL        seconds between DNS checks (default 60; also editable on the Settings page)
    Telegram, alerts, the daily report, device limits and ping targets are set on the
    Settings page (they are stored in the database, not in environment variables).
    MT_HISTORY_DAYS    days of hourly history to keep, for both WAN and Wi-Fi; this is what the
                       month picker (/history) reads       (default 190 = about 6 months)
    WEB_PORT           dashboard port                     (default 8080)
    MT_NETFLOW_PORT    UDP port that receives NetFlow     (default 2055; switched on in Settings)
    MT_NETFLOW_DB      NetFlow database file              (default netflow.db next to usage.db)
    MT_DB              database file                      (default usage.db next to the script)

  Wi-Fi devices (all optional):
    MT_WIFI            1 = track Wi-Fi clients, 0 = off   (default 1)
    MT_WIFI_OID        registration table entry OID
                                         (default 1.3.6.1.4.1.14988.1.1.1.2.1 = mtxrWlRtabEntry;
                                          for CAPsMAN use 1.3.6.1.4.1.14988.1.1.1.9.1)
    MT_WIFI_COL_STRENGTH / _TX / _RX / _UPTIME   column numbers inside that entry
                                         (default 3 / 4 / 5 / 11)
    MT_WIFI_POLL       seconds between Wi-Fi samples      (default = MT_POLL)
    MT_WIFI_KEEP_DAYS  days of raw Wi-Fi samples to keep  (default 35)
    MT_WIFI_SWAP       1 = swap download/upload           (default 0)
    MT_WIFI_SOURCE     auto = SNMP, falling back to the REST API when the SNMP table is empty
                       snmp / rest = use only that           (default auto)
    REST fallback (RouterOS 7 `wifi` package has no SNMP client table):
      MT_URL           base URL, e.g. http://192.168.88.1     (default http://<MT_HOST>)
      MT_USER / MT_PASS  read-only router login               (default monitor / empty)
      MT_WIFI_PATH     REST path   (default interface/wifi/registration-table)
"""
import base64
import bisect
import gzip
import json
import csv
import hashlib
import hmac
import ipaddress
import html as htmllib
import io
import os
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import tarfile
import threading
import time
import http.client
import urllib.parse
import urllib.request
from array import array
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from functools import lru_cache, wraps
from pathlib import Path

from flask import (Flask, Response, after_this_request, jsonify, redirect, request, send_file,
                   send_from_directory, session)

HOST = os.getenv("MT_HOST", "192.168.88.1")
COMMUNITY = os.getenv("MT_SNMP_COMMUNITY", "public")
SNMP_PORT = os.getenv("MT_SNMP_PORT", "161")
SNMP_VERSION = os.getenv("MT_SNMP_VERSION", "2c")
IFACE = os.getenv("MT_IFACE", "ether2")          # your WAN interface
POLL_SECONDS = int(os.getenv("MT_POLL", "10"))
IF_POLL = max(5, int(os.getenv("MT_IF_POLL", "10")))   # Interfaces & tunnels sample interval
IF_RAW_DAYS = 7                                          # interface samples are kept this long (= longest chart window)
KEEP_DAYS = int(os.getenv("MT_KEEP_DAYS", "90"))
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))

WIFI_ENABLED = os.getenv("MT_WIFI", "1") == "1"
WIFI_OID = os.getenv("MT_WIFI_OID", "1.3.6.1.4.1.14988.1.1.1.2.1").strip(".")
COL_STRENGTH = int(os.getenv("MT_WIFI_COL_STRENGTH", "3"))
COL_TX = int(os.getenv("MT_WIFI_COL_TX", "4"))
COL_RX = int(os.getenv("MT_WIFI_COL_RX", "5"))
COL_UPTIME = int(os.getenv("MT_WIFI_COL_UPTIME", "11"))
WIFI_POLL = int(os.getenv("MT_WIFI_POLL", str(POLL_SECONDS)))
WIFI_KEEP_DAYS = int(os.getenv("MT_WIFI_KEEP_DAYS", "35"))
WIFI_SOURCE = os.getenv("MT_WIFI_SOURCE", "auto")
BASE_URL = os.getenv("MT_URL", f"http://{HOST}").rstrip("/")
REST_USER = os.getenv("MT_USER", "monitor")
REST_PASS = os.getenv("MT_PASS", "")
WIFI_PATH = os.getenv("MT_WIFI_PATH", "interface/wifi/registration-table").strip("/")
PUBLIC = os.getenv("MT_PUBLIC", "1") == "1"
HEALTH_POLL = int(os.getenv("MT_HEALTH_POLL", "60"))
HEALTH_KEEP_DAYS = 30
PING_POLL = int(os.getenv("MT_PING_POLL", "30"))
DNS_POLL = int(os.getenv("MT_DNS_POLL", "60"))
TG_API = os.getenv("MT_TG_API", "https://api.telegram.org").rstrip("/")
HISTORY_DAYS = int(os.getenv("MT_HISTORY_DAYS", "190"))
WIFI_SWAP = os.getenv("MT_WIFI_SWAP", "0") == "1"
PALETTE_SIZE = 10                                 # must match the palette in devices.html

OID_IFNAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HCIN = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HCOUT = "1.3.6.1.2.1.31.1.1.1.10"
OID_IP_IFINDEX = "1.3.6.1.2.1.4.20.1.2"      # ipAdEntIfIndex; the IP address is the OID suffix
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_HR_CPU = "1.3.6.1.2.1.25.3.3.1.2"             # hrProcessorLoad
OID_HR_STORAGE = "1.3.6.1.2.1.25.2.3.1"           # hrStorageEntry (3 descr, 4 units, 5 size, 6 used)
OID_MT_BOARD_TEMP = "1.3.6.1.4.1.14988.1.1.3.10.0"   # mtxrHlTemperature (0.1 C)
OID_MT_CPU_TEMP = "1.3.6.1.4.1.14988.1.1.3.11.0"     # mtxrHlProcessorTemperature (0.1 C)
OID_ARP_MAC = "1.3.6.1.2.1.4.22.1.2"             # ipNetToMediaPhysAddress.<ifIndex>.<ip>

BASE = Path(__file__).parent
DB_PATH = os.getenv("MT_DB", str(BASE / "usage.db"))
NF_DB_PATH = os.getenv("MT_NETFLOW_DB", str(Path(DB_PATH).with_name("netflow.db")))     # NetFlow lives in its own file

app = Flask(__name__, static_folder=None)


# ---------------------------------------------------------------- database
@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("PRAGMA synchronous=NORMAL")
    try:
        with con:                       # commit / rollback
            yield con
    finally:
        con.close()


@contextmanager
def nf_db():
    """Connection to the separate NetFlow database (site details), so its size and queries never touch usage.db."""
    con = sqlite3.connect(NF_DB_PATH, timeout=10)
    con.execute("PRAGMA synchronous=NORMAL")
    try:
        with con:
            yield con
    finally:
        con.close()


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
        con.execute("CREATE TABLE IF NOT EXISTS alert_state (key TEXT PRIMARY KEY, ts INTEGER NOT NULL)")
        con.execute(
            """CREATE TABLE IF NOT EXISTS if_samples (
                   ts INTEGER NOT NULL, name TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
                   dt INTEGER NOT NULL, up INTEGER NOT NULL,
                   PRIMARY KEY (ts, name)
               ) WITHOUT ROWID"""
        )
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


    init_settings()


# ----------------------------------------------------------- settings + login
def get_setting(key, default=None):
    with db() as con:
        r = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return r[0] if r else default


def set_setting(key, value):
    with db() as con:
        con.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, str(value)))


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
    return f"{salt}${h}"


def check_pw(pw, stored):
    try:
        salt, h = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(hash_pw(pw, salt).split("$")[1], h)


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


_BOOT_TZ = None


def boot_tz_name():
    """IANA name of the timezone the process started with (TZ env, else /etc/localtime, else /etc/timezone)."""
    global _BOOT_TZ
    if _BOOT_TZ is None:
        from zoneinfo import ZoneInfo
        cands = [os.environ.get("TZ", "").lstrip(":")]
        try:
            cands.append(os.path.realpath("/etc/localtime").split("zoneinfo/")[-1])
        except Exception:
            pass
        try:
            cands.append(Path("/etc/timezone").read_text().strip())
        except Exception:
            pass
        _BOOT_TZ = "UTC"
        for c in cands:
            try:
                if c:
                    ZoneInfo(c)
                    _BOOT_TZ = c
                    break
            except Exception:
                continue
    return _BOOT_TZ


def apply_display_tz():
    """Make the whole process (day boundaries, hourly buckets, "Today", reports, alerts) follow the
    Display time zone chosen in Settings. "server" and "browser" use the server's own zone."""
    boot = boot_tz_name()                       # must be read before TZ is overwritten
    choice = get_setting("display_tz", "server") or "server"
    tz = boot if choice in ("server", "browser") else choice
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(tz)
    except Exception:
        tz = boot
    os.environ["TZ"] = tz
    time.tzset()


def day_start(d):
    """Unix time of local midnight at the start of date d."""
    return int(datetime.combine(d, datetime.min.time()).timestamp())


# -------------------------------------------------------------- tiny TTL cache
_cache = {}


def cached(ttl):
    """Cache a GET endpoint's JSON for `ttl` seconds (keyed by the full URL)."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            key = request.full_path
            hit = _cache.get(key)
            now = time.time()
            if hit and now - hit[0] < ttl:
                return app.response_class(hit[1], mimetype="application/json")
            resp = fn(*a, **kw)
            if len(_cache) > 200:
                _cache.clear()
            if not isinstance(resp, tuple):          # (response, status) = error: don't cache
                _cache[key] = (now, resp.get_data())
            return resp
        return wrapper
    return deco


# ------------------------------------------------------------- router access (SNMP)
# ------------------------------------------------------------- SNMP client (pure Python, v1 / v2c)
# Talks to the router directly over UDP; the net-snmp command-line tools are no longer needed.
SNMP_TIMEOUT, SNMP_RETRIES, SNMP_BULK = 3, 1, 25


def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_int(n, tag=0x02):
    return _tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def _ber_oid(oid):
    p = [int(x) for x in oid.strip(".").split(".")]
    out = bytearray([40 * p[0] + p[1]])
    for n in p[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _ber_read(buf, pos):
    """One TLV at `pos` -> (tag, start of value, end of value)."""
    tag, n = buf[pos], buf[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    if pos + n > len(buf):
        raise ValueError("truncated SNMP packet")
    return tag, pos, pos + n


def _ber_items(buf, start, end):
    """The TLVs inside a constructed value -> [(tag, value start, value end)]."""
    out = []
    while start < end:
        t, s, e = _ber_read(buf, start)
        out.append((t, s, e))
        start = e
    return out


def _oid_str(b):
    first = b[0]
    p, n = [min(first // 40, 2), first - 40 * min(first // 40, 2)], 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(n)
            n = 0
    return ".".join(map(str, p))


def _snmp_value(tag, raw, hex_out=False):
    """Value -> the text net-snmp's `-Oq -Ot` used to print, so the callers did not have to change."""
    if tag == 0x02:
        return str(int.from_bytes(raw, "big", signed=True))
    if tag in (0x41, 0x42, 0x43, 0x46, 0x47):              # Counter32, Gauge32, TimeTicks, Counter64, UInteger32
        return str(int.from_bytes(raw, "big"))
    if tag == 0x04:
        if not hex_out:
            try:
                s = raw.decode("utf-8")
                if all(ch.isprintable() or ch in "\t\r\n" for ch in s.rstrip("\x00")):
                    return s.rstrip("\x00")
            except UnicodeDecodeError:
                pass
        return " ".join(f"{x:02X}" for x in raw)
    if tag == 0x06:
        return _oid_str(raw)
    if tag == 0x40:
        return ".".join(str(x) for x in raw)
    return ""


class SnmpError(RuntimeError):
    pass


_snmp_ids = iter(range(1, 1 << 31))
_snmp_id_lock = threading.Lock()


def _next_id():
    with _snmp_id_lock:
        return next(_snmp_ids)


def _pdu(tag, req_id, oids, a=0, b=0):
    vbs = b"".join(_tlv(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
    return _tlv(tag, _ber_int(req_id) + _ber_int(a) + _ber_int(b) + _tlv(0x30, vbs))


def _parse_pdu(pdu, hex_out):
    """PDU bytes -> (request id, error status, error index, [(oid, value tag, value text)])."""
    _, s, e = _ber_read(pdu, 0)
    rid, est, eix, vbl = _ber_items(pdu, s, e)
    out = []
    for _, vs, ve in _ber_items(pdu, vbl[1], vbl[2]):
        (_, os_, oe), (vt, xs, xe) = _ber_items(pdu, vs, ve)
        out.append((_oid_str(pdu[os_:oe]), vt, _snmp_value(vt, pdu[xs:xe], hex_out)))
    num = lambda t: int.from_bytes(pdu[t[1]:t[2]], "big", signed=True)
    return num(rid), num(est), num(eix), out


def _snmp_request(pdu_fn, hex_out=False):
    """Send one request, wait for its response (retrying on timeout) -> (error status, error index, varbinds)."""
    rid = _next_id()
    ver = 0 if SNMP_VERSION == "1" else 1
    pkt = _tlv(0x30, _ber_int(ver) + _tlv(0x04, COMMUNITY.encode()) + pdu_fn(rid))
    addr = (HOST, int(SNMP_PORT))
    with socket.socket(socket.AF_INET6 if ":" in HOST else socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(SNMP_RETRIES + 1):
            s.sendto(pkt, addr)
            deadline = time.monotonic() + SNMP_TIMEOUT
            while (left := deadline - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    data, _ = s.recvfrom(65535)
                except socket.timeout:
                    break
                try:
                    _, ms, me = _ber_read(data, 0)
                    items = _ber_items(data, ms, me)             # version, community, PDU
                    r, est, eix, vbs = _parse_pdu(data[items[1][2]:items[2][2]], hex_out)
                except (ValueError, IndexError):
                    continue                                    # not a valid SNMP reply: ignore it
                if r == rid:
                    return est, eix, vbs
    raise SnmpError(f"Timeout: no response from {HOST}:{SNMP_PORT}")


def snmp_get(*oids, hex_out=False):
    """{oid: value text} for the OIDs the router has (missing ones are left out)."""
    want = list(oids)
    while want:
        est, eix, vbs = _snmp_request(lambda rid: _pdu(0xA0, rid, want), hex_out)
        if est == 2 and SNMP_VERSION == "1" and 0 < eix <= len(want):    # v1 noSuchName: drop that OID, ask again
            want.pop(eix - 1)
            continue
        if est:
            raise SnmpError(f"SNMP error status {est}")
        return {o: v for o, t, v in vbs if t not in (0x80, 0x81, 0x82)}
    return {}


def snmp_walk(oid, hex_out=False):
    """[(oid, value text)] for everything under `oid` (GETBULK on v2c, GETNEXT on v1)."""
    base = oid.strip(".")
    prefix, rows, cur, reps = base + ".", [], base, SNMP_BULK
    key = lambda o: tuple(int(x) for x in o.split("."))
    while True:
        if SNMP_VERSION == "1":
            est, _, vbs = _snmp_request(lambda rid: _pdu(0xA1, rid, [cur]), hex_out)
            if est == 2:                         # noSuchName = end of the MIB
                return rows
        else:
            est, _, vbs = _snmp_request(lambda rid: _pdu(0xA5, rid, [cur], 0, reps), hex_out)
            if est == 1 and reps > 1:            # tooBig: ask for fewer rows at a time
                reps = max(1, reps // 2)
                continue
        if est:
            raise SnmpError(f"SNMP error status {est}")
        if not vbs:
            return rows
        for o, t, v in vbs:
            if t == 0x82 or not o.startswith(prefix) or key(o) <= key(cur):
                return rows
            rows.append((o, v))
            cur = o


def _int(value, default=0):
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return default


_if_index = None


def wan_if_index():
    """ifIndex of the WAN interface, looked up by name once and cached."""
    global _if_index
    if _if_index is None:
        for oid, name in snmp_walk(OID_IFNAME):
            if name == IFACE:
                _if_index = oid.rsplit(".", 1)[1]
                break
        else:
            raise RuntimeError(f"Interface {IFACE!r} not found on router")
    return _if_index


def wan_ips():
    """IPv4 address(es) configured on the WAN interface (the NATed / public side), via SNMP."""
    idx = str(wan_if_index())
    pre = OID_IP_IFINDEX + "."
    return [oid[len(pre):] for oid, val in snmp_walk(OID_IP_IFINDEX) if oid.startswith(pre) and val.strip() == idx]


def read_counters():
    global _if_index
    idx = wan_if_index()
    o_in, o_out = f"{OID_IF_HCIN}.{idx}", f"{OID_IF_HCOUT}.{idx}"
    try:
        vals = snmp_get(o_in, o_out)
        return int(vals[o_in]), int(vals[o_out])
    except (KeyError, ValueError):
        _if_index = None            # interface list changed? look it up again next time
        raise RuntimeError("Could not read interface counters")


def _fmt_uptime(ticks):
    secs = _int(ticks, 0) // 100
    d, r = divmod(secs, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d{h}h{m}m{s}s"
    return f"{h}h{m}m{s}s" if h else f"{m}m{s}s"


def read_arp():
    """{MAC: IP} from the router's ARP table."""
    arp = {}
    for oid, val in snmp_walk(OID_ARP_MAC, hex_out=True):
        parts = oid[len(OID_ARP_MAC) + 1:].split(".")          # ifIndex, a, b, c, d
        hexmac = val.replace(" ", "").upper()
        if len(parts) == 5 and len(hexmac) == 12:
            mac = ":".join(hexmac[i:i + 2] for i in range(0, 12, 2))
            arp.setdefault(mac, ".".join(parts[1:]))
    return arp


# --------------------------------------------- Wi-Fi via REST (fallback, wifi package)
_AUTH = "Basic " + base64.b64encode(f"{REST_USER}:{REST_PASS}".encode()).decode()


def rest_get(path):
    req = urllib.request.Request(f"{BASE_URL}/rest/{path}", headers={"Authorization": _AUTH})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.load(resp)


def fill_missing_ip_and_name(clients):
    """Fill missing IP / hostname from the DHCP lease list and ARP table (matched by MAC)."""
    need = [m for m, c in clients.items() if not c["ip"] or not c["name"]]
    if not need:
        return
    leases, arp = {}, {}
    try:
        for r in rest_get("ip/dhcp-server/lease"):
            mac = str(r.get("mac-address", "")).upper()
            if mac:
                leases[mac] = (r.get("active-address") or r.get("address") or "", r.get("host-name") or "")
    except Exception as exc:
        _warn_once("dhcp", f"Could not read the DHCP lease list ({exc})")
    try:
        for r in rest_get("ip/arp"):
            mac = str(r.get("mac-address", "")).upper()
            if (mac and r.get("address") and r.get("invalid") != "true"
                    and r.get("status") not in ("failed", "incomplete")):
                arp.setdefault(mac, r["address"])
    except Exception as exc:
        _warn_once("arp-rest", f"Could not read the ARP table ({exc})")
    for mac in need:
        c = clients[mac]
        lease_ip, lease_name = leases.get(mac, ("", ""))
        c["ip"] = c["ip"] or lease_ip or arp.get(mac, "")
        c["name"] = c["name"] or lease_name


def read_wifi_clients_rest():
    clients = {}
    for row in rest_get(WIFI_PATH):
        mac = str(row.get("mac-address", "")).upper()
        if not mac:
            continue
        if "tx-bytes" in row and "rx-bytes" in row:
            tx, rx = _int(row["tx-bytes"]), _int(row["rx-bytes"])
        else:
            parts = str(row.get("bytes", "0,0")).replace(" ", "").split(",")
            tx = _int(parts[0])
            rx = _int(parts[1]) if len(parts) > 1 else 0
        dl, ul = (rx, tx) if WIFI_SWAP else (tx, rx)
        clients[mac] = {
            "name": row.get("dhcp-hostname") or "",
            "ip": row.get("dhcp-address") or row.get("last-ip") or "",
            "signal": _int(row.get("signal"), None),
            "uptime": row.get("uptime") or "",
            "dl": dl,
            "ul": ul,
        }
    fill_missing_ip_and_name(clients)
    return clients


def _warn_once(key, msg):
    if key not in _warned:
        _warned.add(key)
        print(msg)


def read_wifi_clients_snmp():
    """Returns {MAC: {name, ip, signal, uptime, dl, ul}} for every connected Wi-Fi client.

    The router reports its own point of view: tx = router -> client = the client's download.
    """
    prefix = WIFI_OID + "."
    cols = {}                                    # mac -> {column: value}
    for oid, val in snmp_walk(WIFI_OID):
        if not oid.startswith(prefix):
            continue
        parts = oid[len(prefix):].split(".")     # column, 6 MAC octets, ifIndex(, ...)
        if len(parts) < 8:
            continue
        try:
            mac = ":".join(f"{int(o):02X}" for o in parts[1:7])
        except ValueError:
            continue
        cols.setdefault(mac, {})[_int(parts[0], -1)] = val

    if not cols and WIFI_SOURCE == "snmp":
        _warn_once("empty", f"Wi-Fi table {WIFI_OID} returned no clients over SNMP "
                            f"(try MT_WIFI_OID=1.3.6.1.4.1.14988.1.1.1.9.1, or MT_WIFI_SOURCE=auto)")
    clients = {}
    for mac, c in cols.items():
        tx, rx = _int(c.get(COL_TX)), _int(c.get(COL_RX))
        dl, ul = (rx, tx) if WIFI_SWAP else (tx, rx)
        clients[mac] = {
            "name": "",
            "ip": "",
            "signal": _int(c.get(COL_STRENGTH), None),
            "uptime": _fmt_uptime(c[COL_UPTIME]) if COL_UPTIME in c else "",
            "dl": dl,
            "ul": ul,
        }
    if clients:
        try:
            arp = read_arp()
            for mac, c in clients.items():
                c["ip"] = arp.get(mac, "")
        except Exception as exc:                 # IP lookup is optional
            if "arp" not in _warned:
                _warned.add("arp")
                print(f"Could not read the ARP table ({exc}); IP lookup skipped")
    return clients




_warned = set()


def read_wifi_clients():
    if WIFI_SOURCE == "rest":
        return read_wifi_clients_rest()
    clients = read_wifi_clients_snmp()
    if clients or WIFI_SOURCE == "snmp":
        return clients
    _warn_once("fallback", "SNMP Wi-Fi table is empty; using the REST API for Wi-Fi clients")
    return read_wifi_clients_rest()


# ------------------------------------------------------------------ pollers
SNMP_STATE = {"last_ok": 0, "error": None, "error_ts": 0}    # how the WAN poller is doing (for the SNMP tile)


def poller():
    """WAN interface totals."""
    last = None  # (time, rx, tx)
    last_prune = 0
    was_ok = False
    fails, first_fail = 0, 0
    with db() as con:
        outage_open = con.execute("SELECT 1 FROM outages WHERE end_ts IS NULL").fetchone() is not None
    while True:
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


@app.route("/api/snmp/test")
@cached(5)
def api_snmp_test():
    """Live SNMP check for the WAN page tile: one GET to the router right now (timed), plus how the
    background WAN poller has been doing."""
    t0 = time.monotonic()
    try:
        v = snmp_get(OID_SYS_UPTIME, OID_SYS_NAME)
        ok, err = bool(v), (None if v else "the router answered but returned no data")
    except Exception as exc:
        v, ok, err = {}, False, str(exc)
    ticks = _int(v.get(OID_SYS_UPTIME), None)
    return jsonify(ok=ok, error=err, ms=round((time.monotonic() - t0) * 1000), version=SNMP_VERSION,
                   target=f"{HOST}:{SNMP_PORT}", sys_name=v.get(OID_SYS_NAME, ""),
                   uptime=ticks // 100 if ticks is not None else None, now=int(time.time()),
                   poll_seconds=POLL_SECONDS, poll_last_ok=SNMP_STATE["last_ok"],
                   poll_error=SNMP_STATE["error"], poll_error_ts=SNMP_STATE["error_ts"])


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



# ------------------------------------------------------------------ login
def logged_in():
    return bool(session.get("u")) and session.get("v") == get_setting("pw_ver")


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if logged_in():
            return fn(*a, **kw)
        if request.path.startswith("/api/"):
            return jsonify(error="login required"), 401
        return redirect("/login?next=" + request.path)
    return wrapper


OPEN_PATHS = {"/login", "/api/login", "/api/auth", "/style.css", "/common.js", "/tz.js"}


_acl_cache = (None, [])


def parse_acl(text):
    """'192.168.1.0/24, 10.0.0.5, 192.168.2.10-192.168.2.50' -> list of networks. Raises ValueError on bad entries."""
    nets = []
    for item in re.split(r"[,\s;]+", text or ""):
        if not item:
            continue
        if "-" in item:
            a, b = (ipaddress.ip_address(x) for x in item.split("-", 1))
            nets.extend(ipaddress.summarize_address_range(a, b))
        else:
            nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def ip_allowed(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback or any(addr.version == n.version and addr in n for n in nets)


def acl_nets():
    global _acl_cache
    try:
        text = get_setting("allowed_ips", "") or ""
    except Exception:
        return []
    if _acl_cache[0] != text:
        try:
            _acl_cache = (text, parse_acl(text))
        except ValueError:
            _acl_cache = (text, [])
    return _acl_cache[1]


DENIED_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Permission Denied</title>
<style>
:root { --bg:#f3f5f9; --card:#ffffff; --text:#172033; --muted:#6a7488; --border:#e3e7ee; --bad:#d92d20; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f131a; --card:#171c26; --text:#e8ebf2; --muted:#8c95a9; --border:#262d3b; --bad:#ff6b6b; color-scheme:dark; } }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; display:grid; place-items:center; padding:16px; background:var(--bg); color:var(--text);
  font-family:Inter, "Segoe UI", system-ui, -apple-system, Roboto, sans-serif; line-height:1.5; }
main { width:100%; max-width:440px; background:var(--card); border:1px solid var(--border); border-radius:16px; padding:32px 28px; text-align:center; }
.icon { width:56px; height:56px; margin:0 auto 14px; border-radius:50%; display:grid; place-items:center; font-size:28px; color:var(--bad);
  background:color-mix(in srgb, var(--bad) 14%, transparent); }
h1 { margin:0 0 6px; font-size:1.4rem; letter-spacing:-.01em; }
p { margin:0 0 14px; color:var(--muted); }
code { display:inline-block; padding:3px 10px; border-radius:8px; border:1px solid var(--border); font-size:.95rem; color:var(--text); }
small { color:var(--muted); }
</style></head>
<body><main>
<div class="icon" aria-hidden="true">&#9940;</div>
<h1>Permission Denied</h1>
<p>Your IP address is not allowed to view this page.</p>
<p><code>__IP__</code></p>
<small>Error 403. If you need access, ask the administrator to add your address to the access list.</small>
</main></body></html>"""


@app.before_request
def ip_gate():
    nets = acl_nets()
    if nets and not ip_allowed(request.remote_addr, nets):
        if request.path.startswith(("/api/", "/export/")):
            return jsonify(error="Permission denied: your IP address is not allowed"), 403
        resp = Response(DENIED_PAGE.replace("__IP__", htmllib.escape(str(request.remote_addr))), 403, mimetype="text/html")
        resp.headers["Cache-Control"] = "no-store"
        return resp


@app.before_request
def gate():
    if PUBLIC or request.path in OPEN_PATHS or logged_in():
        return None
    if request.path.startswith("/api/") or request.path.startswith("/export/"):
        return jsonify(error="login required"), 401
    return redirect("/login?next=" + request.path)


def json_body():
    """POST bodies must be JSON: a cross-site HTML form cannot send that."""
    if not request.is_json:
        return None
    return request.get_json(silent=True) or {}


_fails = {}          # ip -> (failed attempts, first failure time)


@app.route("/login")
def login_page():
    return send_from_directory(BASE, "login.html")


@app.route("/settings")
@login_required
def settings_page():
    return send_from_directory(BASE, "settings.html")


@app.route("/common.js")
def common_js():
    return send_from_directory(BASE, "common.js")


@app.route("/chart-hover.js")
def chart_hover_js():
    return send_from_directory(BASE, "chart-hover.js")


def server_tz_name():
    return boot_tz_name()


@app.route("/tz.js")
def tz_js():
    body = f'window.SERVER_TZ = {json.dumps(server_tz_name())};\nwindow.CONFIG_TZ = {json.dumps(get_setting("display_tz", "server") or "server")};\n' + (Path(BASE) / "tz.js").read_text()
    return Response(body, mimetype="application/javascript", headers={"Cache-Control": "no-store"})


@app.route("/api/auth")
def auth_status():
    ok = logged_in()
    return jsonify(logged_in=ok, user=session.get("u") if ok else None,
                   default_password=get_setting("pw_default") == "1", public=PUBLIC)


@app.route("/api/login", methods=["POST"])
def api_login():
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    ip, now = request.remote_addr, time.time()
    n, first = _fails.get(ip, (0, now))
    if now - first > 300:
        n, first = 0, now
    if n >= 5:
        return jsonify(error="Too many attempts. Try again in a few minutes."), 429
    pw_ok = check_pw(str(body.get("password", "")), get_setting("admin_hash", ""))
    if pw_ok and str(body.get("user", "")) == get_setting("admin_user"):
        _fails.pop(ip, None)
        session.clear()
        session["u"] = get_setting("admin_user")
        session["v"] = get_setting("pw_ver")
        session.permanent = True
        return jsonify(ok=True)
    _fails[ip] = (n + 1, first)
    return jsonify(error="Wrong user name or password"), 401


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify(ok=True)


@app.route("/api/account", methods=["POST"])
@login_required
def api_account():
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    if not check_pw(str(body.get("current_password", "")), get_setting("admin_hash", "")):
        return jsonify(error="Current password is wrong"), 403
    user = str(body.get("user") or get_setting("admin_user")).strip()
    new_pw = str(body.get("new_password") or "")
    if not user or len(user) > 40:
        return jsonify(error="User name must be 1-40 characters"), 400
    if new_pw:
        if len(new_pw) < 6:
            return jsonify(error="New password must be at least 6 characters"), 400
        if new_pw == "admin":
            return jsonify(error="Choose a password other than the default"), 400
        set_setting("admin_hash", hash_pw(new_pw))
        set_setting("pw_default", "0")
    elif get_setting("pw_default") == "1":
        return jsonify(error="Enter a new password"), 400
    set_setting("admin_user", user)
    set_setting("pw_ver", int(get_setting("pw_ver", 1)) + 1)       # logs out every other session
    session["u"], session["v"] = user, get_setting("pw_ver")
    return jsonify(ok=True)


HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
# key -> (type, default, min, max)
SCHEMA = {
    "cap_gb": ("float", 0, 0, 100000), "cycle_day": ("int", 1, 1, 28), "keep_months": ("int", 0, 0, 120),
    "week_start": ("int", 5, 0, 6),                    # first day of the week: 0 = Monday ... 5 = Saturday, 6 = Sunday
    "tg_token": ("str", ""), "tg_chat": ("str", ""),
    "allowed_ips": ("acl", ""),
    "display_tz": ("tz", "server"),                   # timezone the pages display: "server", "browser" or an IANA name
    "nf_on": ("bool", False), "nf_keep_days": ("int", 14, 1, 90),
    "report_on": ("bool", False), "report_time": ("time", "22:00"),
    "tg_cmds": ("bool", True),                        # answer "report" etc. typed to the bot in the saved chat
    "a_router": ("bool", True), "a_newdev": ("bool", True), "a_cap": ("bool", True), "a_health": ("bool", True),
    "a_limits": ("bool", True), "a_unusual": ("bool", True), "a_latency": ("bool", True),
    "cpu_high": ("int", 90, 10, 100), "temp_high": ("int", 80, 30, 120),
    "unusual_min_mb": ("int", 300, 10, 100000),
    "bk_daily": ("bool", False), "bk_weekly": ("bool", False), "bk_monthly": ("bool", False),
    "bk_time": ("time", "03:00"),
    "a_disk": ("bool", True), "disk_warn_pct": ("int", 80, 50, 99),
    "a_iface": ("bool", True), "if_remind_min": ("int", 30, 0, 1440),
    "bk_keep_daily": ("int", 3, 1, 365), "bk_keep_weekly": ("int", 4, 1, 104), "bk_keep_monthly": ("int", 12, 1, 120),
    "ping_net": ("host", "1.1.1.1"), "ping_lan": ("host", HOST), "lat_high_ms": ("int", 150, 10, 5000),
    "ping_interval": ("int", PING_POLL, 5, 3600),
    "dns_servers": ("host", f"{HOST}, 1.1.1.1, 8.8.8.8"),   # resolvers to test; empty = DNS checks off
    "dns_name": ("host", "google.com, youtube.com, facebook.com, wikipedia.org, amazon.com"),
                                                       # test names; each check picks one at random (uncached = <random>.<name>)
    "dns_interval": ("int", DNS_POLL, 10, 3600),
    "dns_high_ms": ("int", 200, 10, 5000),
    "dns_keep_days": ("int", 7, 1, 90),                # days of DNS records to keep (dns_latency, dns_router)
    "a_dns": ("bool", True),
    "rf_dns": ("int", 60, 2, 86400),
    "rf_live": ("int", 5, 2, 86400),
    "rf_totals": ("int", 30, 2, 86400),
    "rf_now": ("int", 5, 2, 86400),
    "rf_usage": ("int", 30, 2, 86400),
    "rf_wanip": ("int", 1800, 2, 86400),
    "wanip_keep": ("int", 10, 1, 100),           # NAT addresses kept and shown, per list
    "if_keep_days": ("int", 30, 7, 365),         # days of interface up/down logs to keep
    "rf_health": ("int", 30, 2, 86400),
    "rf_latency": ("int", 30, 2, 86400),
    "rf_quality": ("int", 60, 2, 86400),
    "rf_ifaces": ("int", 15, 2, 86400),
    "rf_ifchart": ("int", 30, 2, 86400),
    "rf_disk": ("int", 60, 2, 86400),
    "rf_heat": ("int", 300, 2, 86400),
    "rf_outages": ("int", 60, 2, 86400),      # seconds between latency checks
}


def cfg_all():
    with db() as con:
        raw = dict(con.execute("SELECT key, value FROM settings").fetchall())
    out = {}
    for k, spec in SCHEMA.items():
        typ, default, v = spec[0], spec[1], raw.get(k)
        if v is None:
            out[k] = default
        elif typ == "int":
            out[k] = int(float(v))
        elif typ == "float":
            out[k] = float(v)
        elif typ == "bool":
            out[k] = v == "1"
        else:
            out[k] = v
    return out


def _settings_view():
    c = cfg_all()
    token_set = bool(c.pop("tg_token"))
    return {**c, "tg_token_set": token_set, "user": get_setting("admin_user"),
            "default_password": get_setting("pw_default") == "1"}


@app.route("/api/settings", methods=["GET", "POST"])
@login_required
def api_settings():
    if request.method == "POST":
        body = json_body()
        if body is None:
            return jsonify(error="JSON body required"), 415
        updates = {}
        for k, v in body.items():
            if k not in SCHEMA:
                continue
            typ, _, *rng = SCHEMA[k]
            try:
                if k == "tg_token":
                    if v:
                        updates[k] = str(v).strip()
                    elif body.get("tg_token_clear"):
                        updates[k] = ""
                    continue
                if typ == "bool":
                    updates[k] = "1" if v in (True, 1, "1", "true") else "0"
                elif typ in ("int", "float"):
                    n = float(v if v not in ("", None) else SCHEMA[k][1])
                    if not rng[0] <= n <= rng[1]:
                        raise ValueError
                    updates[k] = str(int(n) if typ == "int" else n)
                elif typ == "time":
                    if not TIME_RE.match(str(v)):
                        raise ValueError
                    updates[k] = str(v)
                elif typ == "acl":
                    nets = parse_acl(str(v or ""))
                    if nets and not ip_allowed(request.remote_addr, nets):
                        return jsonify(error=f"Your own address ({request.remote_addr}) is not in the list; saving would lock you out"), 400
                    updates[k] = ", ".join(x for x in re.split(r"[,\s;]+", str(v or "")) if x)[:2000]
                elif typ == "tz":
                    v = str(v or "server").strip()
                    if v not in ("server", "browser"):
                        from zoneinfo import ZoneInfo
                        ZoneInfo(v)               # raises on an unknown zone
                    updates[k] = v
                elif typ == "host":
                    parts = [h.strip() for h in re.split(r"[,\s;]+", str(v or "")) if h.strip()]
                    if ((len(parts) > 1 and k not in ("ping_net", "dns_servers", "dns_name"))
                            or len(parts) > (20 if k == "dns_name" else 8) or not all(HOST_RE.match(h) for h in parts)):
                        raise ValueError
                    updates[k] = ", ".join(parts)
                else:
                    updates[k] = str(v or "").strip()[:200]
            except (TypeError, ValueError, KeyError, OSError):
                return jsonify(error=f"Invalid value for {k}"), 400
        with db() as con:
            for k, v in updates.items():
                con.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (k, v))
        if "display_tz" in updates:
            apply_display_tz()
        _cache.clear()
    return jsonify(_settings_view())


# ------------------------------------------------------------- Telegram + alert plumbing
NOTIFY_Q = queue.Queue()
esc_html = lambda t: htmllib.escape(str(t), quote=False)


def tg_send(text, token, chat):
    """Send one Telegram message. Returns (ok, error text)."""
    data = json.dumps({"chat_id": chat, "text": text[:4000], "parse_mode": "HTML",
                       "disable_web_page_preview": True}).encode()
    req = urllib.request.Request(f"{TG_API}/bot{token}/sendMessage", data=data,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r).get("ok", False), ""
    except urllib.error.HTTPError as e:
        try:
            return False, json.load(e).get("description", f"HTTP {e.code}")
        except Exception:
            return False, f"HTTP {e.code}"
    except Exception as e:
        return False, str(e)


def notify(text):
    c = cfg_all()
    if c["tg_token"] and c["tg_chat"]:
        NOTIFY_Q.put(text)


def notifier():
    """Sends queued messages in the background so a slow Telegram never blocks polling."""
    while True:
        text = NOTIFY_Q.get()
        c = cfg_all()
        for attempt in range(3):
            ok, err = tg_send(text, c["tg_token"], c["tg_chat"])
            if ok:
                break
            print("Telegram send failed:", err)
            time.sleep(5 * (attempt + 1))


def fire(key, cooldown=None):
    """True the first time `key` is seen (or again after `cooldown` seconds). Prevents repeat alerts."""
    now = int(time.time())
    with db() as con:
        r = con.execute("SELECT ts FROM alert_state WHERE key = ?", (key,)).fetchone()
        if r and (cooldown is None or now - r[0] < cooldown):
            return False
        con.execute("INSERT OR REPLACE INTO alert_state VALUES (?, ?)", (key, now))
    return True


def state_exists(key):
    with db() as con:
        return con.execute("SELECT 1 FROM alert_state WHERE key = ?", (key,)).fetchone() is not None


# ------------------------------------------------------------- latency (ping)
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
    ths = [threading.Thread(target=run, args=(i,)) for i in range(len(hl))]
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
        started = time.time()
        try:
            c = cfg_all()
            results = {}

            def run(tgt, host):
                results[tgt] = ping_multi(host)
            threads = [threading.Thread(target=run, args=(t, c[k])) for t, _, k in TARGETS if c[k]]
            [t.start() for t in threads]
            [t.join() for t in threads]
            ts = int(started)
            with db() as con:
                for tgt, (rtt, loss) in results.items():
                    mn, avg, mx, jit = rtt if rtt else (None,) * 4
                    con.execute("INSERT OR REPLACE INTO latency VALUES (?,?,?,?,?,?,?)", (ts, tgt, avg, mn, mx, jit, loss))
                if started - last_prune > 3600:
                    con.execute("DELETE FROM latency WHERE ts < ?", (ts - 30 * 86400,))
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


@app.route("/api/latency")
@cached(5)
def api_latency():
    """Latency series. `minutes` = the last N minutes, or `from` / `to` (unix time) for a zoomed range. At most ~600 points."""
    now = int(time.time())
    try:
        if request.args.get("from"):
            lo = max(int(request.args["from"]), now - 31 * 86400)
            hi = min(int(request.args.get("to", now)), now)
            if hi - lo < 60:
                lo = hi - 60
        else:
            hi, lo = now, now - max(5, min(int(request.args.get("minutes", 60)), 1440 * 30)) * 60
    except ValueError:
        return jsonify(error="bad parameters"), 400
    bucket = max(1, -(-(hi - lo) // 600))                       # ceil: never more than ~600 buckets
    c = cfg_all()
    out = []
    with db() as con:
        for tgt, name, key in TARGETS:
            series = [{"ts": t, "avg": a, "max": m, "loss": l, "worst": w} for t, a, m, l, w in con.execute(
                "SELECT ts - ts % ?, AVG(avg), MAX(mx), AVG(loss), MAX(loss) FROM latency WHERE tgt = ? AND ts >= ? AND ts <= ? "
                "GROUP BY 1 ORDER BY 1", (bucket, tgt, lo, hi))]
            st = con.execute("SELECT AVG(avg), MIN(mn), MAX(mx), AVG(loss), AVG(jit), "
                             "SUM(CASE WHEN loss >= 100 THEN 1 ELSE 0 END) FROM latency WHERE tgt = ? AND ts >= ? AND ts <= ?",
                             (tgt, lo, hi)).fetchone()
            raw = con.execute("SELECT ts, loss FROM latency WHERE tgt = ? AND ts >= ? AND ts <= ? ORDER BY ts", (tgt, lo, hi)).fetchall()
            outs = latency_outages(raw, c["ping_interval"], now, hi)
            last = con.execute("SELECT ts, avg, loss, jit FROM latency WHERE tgt = ? ORDER BY ts DESC LIMIT 1", (tgt,)).fetchone()
            r1 = lambda x: round(x, 1) if x is not None else None
            out.append({"id": tgt, "name": name, "host": c[key], "enabled": bool(c[key]),
                        "latest": {"ts": last[0], "avg": last[1], "loss": last[2], "jitter": last[3]} if last else None,
                        "stats": {"avg": r1(st[0]), "min": r1(st[1]), "max": r1(st[2]), "loss": r1(st[3]), "jitter": r1(st[4]),
                                  "down_samples": st[5] or 0},
                        "outages": outs, "outage_seconds": sum(o["seconds"] for o in outs),
                        "series": series})
    return jsonify(targets=out, high_ms=c["lat_high_ms"], **{"from": lo, "to": hi}, bucket=bucket, interval=c["ping_interval"])

# ------------------------------------------------------------- DNS response time
# Every resolver in Settings -> DNS checks is asked directly over UDP (no OS cache in between):
#   kind 0 "cached":   the test name (after one warm-up query), i.e. how fast the resolver itself answers;
#   kind 1 "uncached": a random name under the test name, so the resolver has to ask the internet.
DNS_KINDS = ((0, "cached"), (1, "uncached"))
_DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_DNS_NAMES = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google",
              "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
              "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard"}
DNS_ROUTER = {"ts": 0, "error": ""}         # the router's own DNS settings, read every 5 minutes over REST
_dns_down = {}                              # resolver -> unix time it stopped answering (for the alerts)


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
        started = time.time()
        try:
            c = cfg_all()
            name, results = secrets.choice(dns_names(c)), {}          # one random name per round, same for every server

            def run(res, kind):
                results[(res, kind)] = dns_check(res, name, kind)
            threads = [threading.Thread(target=run, args=(r, k)) for r in dns_list(c) for k, _ in DNS_KINDS]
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


@app.route("/api/dns")
@cached(5)
def api_dns():
    """DNS response times per resolver. Same `minutes` / `from` / `to` parameters as /api/latency."""
    now = int(time.time())
    try:
        if request.args.get("from"):
            lo = max(int(request.args["from"]), now - 31 * 86400)
            hi = min(int(request.args.get("to", now)), now)
            if hi - lo < 60:
                lo = hi - 60
        else:
            hi, lo = now, now - max(5, min(int(request.args.get("minutes", 60)), 1440 * cfg_all()["dns_keep_days"])) * 60
    except ValueError:
        return jsonify(error="bad parameters"), 400
    bucket = max(1, -(-(hi - lo) // 600))
    c = cfg_all()
    r1 = lambda x: round(x, 1) if x is not None else None
    out, servers = [], dns_list(c)
    with db() as con:
        last = con.execute("SELECT DISTINCT ts FROM dns_latency ORDER BY ts DESC LIMIT 10").fetchall()
        recent = [{"ts": t, "host": h, "name": dns_label(h), "kind": "cached" if k == 0 else "uncached", "avg": r1(a),
                   "fail": f, "rcode": rc, "asked": q} for t, h, k, a, f, rc, q in con.execute(
            "SELECT ts, res, kind, avg, fail, rcode, qname FROM dns_latency WHERE ts >= ? ORDER BY ts DESC, res, kind",
            (last[-1][0] if last else now,)) if h in servers]
    with db() as con:
        for res in dns_list(c):
            pts = {}
            for t, kind, a, m, f, w in con.execute(
                    "SELECT ts - ts % ?, kind, AVG(avg), MAX(mx), AVG(fail), MAX(fail) FROM dns_latency "
                    "WHERE res = ? AND ts >= ? AND ts <= ? GROUP BY 1, 2 ORDER BY 1", (bucket, res, lo, hi)):
                k = "c" if kind == 0 else "u"
                pts.setdefault(t, {"ts": t}).update({k + "_avg": a, k + "_max": m, k + "_fail": f, k + "_worst": w})
            stats, latest = {}, {}
            for kind, kn in DNS_KINDS:
                st = con.execute("SELECT AVG(avg), MIN(mn), MAX(mx), AVG(fail), COUNT(avg), SUM(CASE WHEN fail >= 100 THEN 1 ELSE 0 END) "
                                 "FROM dns_latency WHERE res = ? AND kind = ? AND ts >= ? AND ts <= ?", (res, kind, lo, hi)).fetchone()
                p95 = con.execute("SELECT avg FROM dns_latency WHERE res = ? AND kind = ? AND ts >= ? AND ts <= ? AND avg IS NOT NULL "
                                  "ORDER BY avg LIMIT 1 OFFSET ?", (res, kind, lo, hi, int(.95 * max(0, (st[4] or 0) - 1)))).fetchone()
                stats[kn] = {"avg": r1(st[0]), "min": r1(st[1]), "max": r1(st[2]), "fail": r1(st[3]),
                             "p95": r1(p95[0]) if p95 else None, "down_samples": st[5] or 0}
                l = con.execute("SELECT ts, avg, fail, rcode, qname FROM dns_latency WHERE res = ? AND kind = ? ORDER BY ts DESC LIMIT 1",
                                (res, kind)).fetchone()
                latest[kn] = {"ts": l[0], "avg": r1(l[1]), "fail": l[2], "rcode": l[3], "name": l[4]} if l else None
            raw = con.execute("SELECT ts, fail FROM dns_latency WHERE res = ? AND kind = 0 AND ts >= ? AND ts <= ? ORDER BY ts",
                              (res, lo, hi)).fetchall()
            outs = latency_outages(raw, c["dns_interval"], now, hi)
            out.append({"host": res, "name": dns_label(res), "latest": latest, "stats": stats, "outages": outs,
                        "outage_seconds": sum(o["seconds"] for o in outs), "series": list(pts.values())})
    return jsonify(enabled=bool(out), resolvers=out, test_names=dns_names(c), high_ms=c["dns_high_ms"],
                   keep_days=c["dns_keep_days"], recent=recent,
                   **{"from": lo, "to": hi}, bucket=bucket, interval=c["dns_interval"], router=dict(DNS_ROUTER))


@app.route("/api/dns/test", methods=["POST"])
@login_required
def api_dns_test():
    """Checks resolvers typed on the Settings page before they are saved: {"servers": "1.1.1.1, 9.9.9.9", "name": "google.com"}."""
    body = json_body() or {}
    servers = [h.strip() for h in re.split(r"[,\s;]+", str(body.get("servers", ""))) if h.strip()]
    names = [h.strip() for h in re.split(r"[,\s;]+", str(body.get("name") or "")) if h.strip()] or dns_names(cfg_all())
    if not servers or len(servers) > 8 or not all(HOST_RE.match(h) for h in servers):
        return jsonify(error="Enter 1 to 8 DNS server addresses, separated by commas"), 400
    if len(names) > 20 or not all(HOST_RE.match(h) for h in names):
        return jsonify(error="Enter 1 to 20 test names, separated by commas"), 400
    name, res = secrets.choice(names), {}

    def run(srv, kind):
        res[(srv, kind)] = dns_check(srv, name, kind)
    ths = [threading.Thread(target=run, args=(s, k)) for s in servers for k, _ in DNS_KINDS]
    [t.start() for t in ths]
    [t.join() for t in ths]
    r1 = lambda x: round(x, 1) if x is not None else None
    return jsonify(name=name, results=[{"host": s, "name": dns_label(s), **{kn: {
        "avg": r1(res[(s, k)][0][1]) if res[(s, k)][0] else None, "fail": round(res[(s, k)][1]), "rcode": res[(s, k)][2],
        "asked": res[(s, k)][3]}
        for k, kn in DNS_KINDS}} for s in servers])


def dns_alerts(c, hm, dur):
    """"Not answering" (3 failed checks in a row; skipped while the internet ping is down, which has its own
    alert), "answering again", and "slow" (5 cached checks in a row above the alert level, at most hourly)."""
    with db() as con:
        net = con.execute("SELECT loss FROM latency WHERE tgt = 0 ORDER BY ts DESC LIMIT 1").fetchone() if c["ping_net"] else None
        net_up = None if net is None else net[0] < 100
        for res in dns_list(c):
            rows = con.execute("SELECT avg, fail, ts, rcode FROM dns_latency WHERE res = ? AND kind = 0 ORDER BY ts DESC LIMIT 5",
                               (res,)).fetchall()
            if not rows:
                continue
            who = f"{esc_html(dns_label(res))} ({esc_html(res)})" if dns_label(res) != res else esc_html(res)
            if res not in _dns_down and len(rows) >= 3 and all(r[1] >= 100 for r in rows[:3]) and net_up is not False:
                _dns_down[res] = rows[2][2]
                why = f" ({esc_html(rows[0][3])})" if rows[0][3] else ""
                extra = (f"\nThe internet itself is up (ping to {esc_html(c['ping_net'])} works), so pages fail to load "
                         "only because names cannot be looked up." if net_up else "")
                notify(f"🔤 <b>DNS not answering: {who}</b>\nSince {hm(rows[2][2])}{why}.{extra}")
            elif res in _dns_down and rows[0][1] < 100:
                start = _dns_down.pop(res)
                notify(f"✅ <b>DNS answering again: {who}</b>\nAnswers in {rows[0][0]:.0f} ms.\n"
                       f"⏱ Downtime: <b>{dur(rows[0][2] - start)}</b> (from {hm(start)} to {hm(rows[0][2])}).")
            if (len(rows) == 5 and all(r[0] is not None and r[0] > c["dns_high_ms"] for r in rows)
                    and fire(f"dns:slow:{res}", 3600)):
                notify(f"🐢 <b>DNS is slow: {who}</b>\nLookups average {sum(r[0] for r in rows) / 5:.0f} ms over the last "
                       f"5 checks (alert level {c['dns_high_ms']} ms).")


def dns_report_line(c, lo, hi):
    """One line for the daily report, or None."""
    parts = []
    with db() as con:
        for res in dns_list(c):
            d = {k: (a, f) for k, a, f in con.execute("SELECT kind, AVG(avg), AVG(fail) FROM dns_latency "
                                                      "WHERE res = ? AND ts >= ? AND ts < ? GROUP BY kind", (res, lo, hi))}
            if d.get(0, (None,))[0] is None:
                continue
            u = f", uncached {d[1][0]:.0f} ms" if d.get(1, (None,))[0] is not None else ""
            parts.append(f"{esc_html(dns_label(res))} {d[0][0]:.0f} ms{u} ({d[0][1]:.1f}% failed)")
    return "🔤 <b>DNS:</b> " + " · ".join(parts) if parts else None


# ------------------------------------------------------------- router health (SNMP)
HEALTH = {"ts": 0}


def read_health():
    h = {"cpu": None, "mem_pct": None, "mem_total": None, "mem_used": None, "temp": None, "uptime": None, "descr": ""}
    try:
        v = snmp_get(OID_SYS_UPTIME, OID_SYS_DESCR, OID_MT_CPU_TEMP, OID_MT_BOARD_TEMP)
    except RuntimeError:
        v = {}
    t = _int(v.get(OID_SYS_UPTIME), None)
    h["uptime"] = t // 100 if t is not None else None
    h["descr"] = v.get(OID_SYS_DESCR, "").strip('"')
    for k in (OID_MT_CPU_TEMP, OID_MT_BOARD_TEMP):
        x = _int(v.get(k), None)
        if x and x > 0:
            h["temp"] = x / 10
            break
    try:
        loads = [_int(val, None) for _, val in snmp_walk(OID_HR_CPU)]
        loads = [x for x in loads if x is not None]
        if loads:
            h["cpu"] = round(sum(loads) / len(loads))
    except RuntimeError:
        pass
    try:
        tbl = {}
        for oid, val in snmp_walk(OID_HR_STORAGE):
            col, _, idx = oid[len(OID_HR_STORAGE) + 1:].partition(".")
            tbl.setdefault(idx, {})[col] = val
        for c in tbl.values():
            if "main memory" in c.get("3", "").lower():
                size, used, unit = _int(c.get("5")), _int(c.get("6")), _int(c.get("4"), 1)
                if size:
                    h["mem_pct"] = round(used * 100 / size, 1)
                    h["mem_total"] = size * unit
                    h["mem_used"] = used * unit
                break
    except RuntimeError:
        pass
    return h


def health_poller():
    global HEALTH
    last_prune, last_err = 0, None
    while True:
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


@app.route("/api/health")
@cached(5)
def api_health():
    minutes = max(5, min(int(request.args.get("minutes", 60)), 1440 * 7))
    since = int(time.time()) - minutes * 60
    with db() as con:
        rows = con.execute("SELECT ts, cpu, mem_pct, temp FROM router_health WHERE ts >= ? ORDER BY ts",
                           (since,)).fetchall()
    c = cfg_all()
    return jsonify(now=HEALTH, series=[{"ts": a, "cpu": b, "mem_pct": c, "temp": d} for a, b, c, d in rows],
                   alert={"on": c["a_health"], "cpu": c["cpu_high"], "temp": c["temp_high"]})   # drawn as threshold lines on the chart


@app.route("/api/events")
@cached(10)
def api_events():
    """Moments worth marking on the time charts, for the last `minutes` (default 24 h, at most 30 days):
    watched interfaces going down / up, the router becoming unreachable / reachable, router reboots
    (its uptime counter starting again) and WAN address changes."""
    try:
        minutes = max(5, min(int(request.args.get("minutes", 1440)), 1440 * 30))
    except ValueError:
        return jsonify(error="bad parameters"), 400
    now = int(time.time())
    since = now - minutes * 60
    ev = []
    watch = watched_names()
    with db() as con:
        for ts, name, up in con.execute("SELECT ts, name, up FROM if_events WHERE ts >= ? ORDER BY id DESC LIMIT 500", (since,)):
            if name in watch:
                ev.append({"ts": ts, "kind": "if_up" if up else "if_down", "label": f"{name} {'up' if up else 'down'}"})
        for start, end in con.execute(
                "SELECT start_ts, end_ts FROM outages WHERE start_ts >= ? OR end_ts >= ? OR end_ts IS NULL "
                "ORDER BY start_ts DESC LIMIT 200", (since, since)):
            if start >= since:
                ev.append({"ts": start, "kind": "router_down", "label": "router unreachable"})
            if end is not None and end >= since:
                ev.append({"ts": end, "kind": "router_up", "label": "router reachable again"})
        prev = None
        for ts, uptime in con.execute(
                "SELECT ts, uptime FROM router_health WHERE ts >= ? AND uptime IS NOT NULL ORDER BY ts", (since,)):
            if prev is not None and uptime < prev[1]:      # the counter went back: the router restarted in between
                ev.append({"ts": max(prev[0], min(ts, ts - int(uptime))), "kind": "reboot", "label": "router restarted"})
            prev = (ts, uptime)
    for key, what in (("wan_ip_log", "WAN address"), ("wan_ip_int_log", "internal NAT address")):
        try:
            log = json.loads(get_setting(key, "[]") or "[]")
        except ValueError:
            log = []
        for entry in log[:-1]:                             # newest first; the oldest entry is the first address seen, not a change
            if entry.get("ts", 0) >= since:
                ev.append({"ts": entry["ts"], "kind": "ip", "label": f"{what} changed to {entry.get('ip', '?')}"})
    ev.sort(key=lambda e: e["ts"])
    return jsonify(events=ev, **{"from": since, "to": now})


# ----------------------------------------------------------- maintenance (auto-cleanup)
def purge_before(cutoff):
    """Delete WAN / Wi-Fi data older than unix time `cutoff`. Returns number of rows removed."""
    n = 0
    with db() as con:
        for t in MONTH_TABLES:
            col = DB_TABLES[t][1]
            n += con.execute(f"DELETE FROM {t} WHERE {col} < ?", (cutoff,)).rowcount
        con.execute("DELETE FROM client_signal WHERE h < ?", (cutoff,))
    return n


def vacuum():
    con = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    try:
        con.execute("VACUUM")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con.close()


def if_prune(con, now=None):
    """Interface samples (one per MT_IF_POLL seconds) are kept for IF_RAW_DAYS days, which is also the longest chart window."""
    con.execute("DELETE FROM if_samples WHERE ts < ?", (int(now or time.time()) - IF_RAW_DAYS * 86400,))


def maintenance():
    """Hourly: if 'keep months' is set, drop everything older than that and compact the file."""
    while True:
        time.sleep(3600)
        try:
            with db() as con:
                con.execute("DELETE FROM alert_state WHERE ts < ?", (int(time.time()) - 40 * 86400,))
                # old up/down logs go, but each interface keeps its latest one: that is its current state
                con.execute("DELETE FROM if_events WHERE ts < ? AND id NOT IN (SELECT MAX(id) FROM if_events GROUP BY name)",
                            (int(time.time()) - cfg_all()["if_keep_days"] * 86400,))
                if_prune(con)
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
                    _cache.clear()
                    print(f"Auto-cleanup: removed {n} rows older than {d}")
        except Exception as exc:
            print("Auto-cleanup error:", exc)



# ------------------------------------------------------------- scheduled database backups
BACKUP_DIR = Path(os.getenv("MT_BACKUP_DIR", str(BASE / "backups")))
BACKUP_RE = re.compile(r"^usage-((daily|weekly|monthly)-[0-9W]{6,8}|manual-\d{8}-\d{6})\.db$")
FULL_RE = re.compile(r"^full-\d{8}-\d{6}\.tgz$")
FULL_KEEP = 10
_FULL_SKIP_DIRS = {"__pycache__", ".git", "venv", ".venv", "node_modules"}
_backup_lock = threading.Lock()


def _backup_key(kind, now):
    if kind == "manual":
        return f"{now:%Y%m%d-%H%M%S}"          # "Back up now": its own file every time, never replaced
    if kind == "daily":
        return f"{now:%Y%m%d}"
    if kind == "weekly":
        y, w, _ = now.isocalendar()
        return f"{y}W{w:02d}"
    return f"{now:%Y%m}"


def make_backup(kind, now=None, progress=None):
    """Consistent copy of usage.db into BACKUP_DIR (written to a temp name, then renamed).
    `progress(done, total)` is called while the pages are copied."""
    now = now or datetime.now()
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    final = BACKUP_DIR / f"usage-{kind}-{_backup_key(kind, now)}.db"
    tmp = final.with_suffix(".part")
    with _backup_lock:
        src = sqlite3.connect(DB_PATH, timeout=30)
        dst = sqlite3.connect(str(tmp))
        try:
            if progress:
                src.backup(dst, pages=200, progress=lambda st, rem, tot: progress(tot - rem, max(tot, 1)))
            else:
                src.backup(dst)
        finally:
            dst.close()
            src.close()
        os.replace(tmp, final)
    if progress:
        progress(1, 1)
    return final


class _ProgressReader:
    """File wrapper that reports how many bytes were read, so the archive step can drive a progress bar."""
    def __init__(self, f, cb):
        self.f, self.cb = f, cb

    def read(self, n=-1):
        data = self.f.read(n)
        self.cb(len(data))
        return data


def _full_files():
    out = []
    dbp = Path(DB_PATH).resolve()
    for root, dirs, files in os.walk(BASE):
        dirs[:] = [d for d in dirs if d not in _FULL_SKIP_DIRS and Path(root, d) != BACKUP_DIR]
        for fn in files:
            f = Path(root, fn)
            if fn.startswith(("usage.db", "netflow.db", "ip2asn")) or fn.endswith((".part", ".pyc")) or f.resolve() == dbp:
                continue
            out.append(f)
    return out


def make_full_backup(now=None, progress=None):
    """One .tgz with every program file next to the script, a consistent copy of the database and a readable
    dump of all settings. Written to a temp name, then renamed; only the newest FULL_KEEP are kept.
    `progress(done, total)` is called as the work advances (units are roughly bytes)."""
    now = now or datetime.now()
    progress = progress or (lambda d, t: None)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    final = BACKUP_DIR / f"full-{now:%Y%m%d-%H%M%S}.tgz"
    tmp = final.with_suffix(".part")
    flist = _full_files()
    dbsize = max(1, _file_size(DB_PATH))
    total = 2 * dbsize + sum(f.stat().st_size for f in flist if f.exists()) + 1
    done = [0]

    def bump(n):
        done[0] += n
        progress(min(done[0], total - 1), total)
    progress(0, total)
    with _backup_lock, tempfile.TemporaryDirectory() as td:
        snap = Path(td) / "usage.db"
        src, dst = sqlite3.connect(DB_PATH, timeout=30), sqlite3.connect(str(snap))
        try:
            def on_page(status, remaining, tot):
                done[0] = int(dbsize * (tot - remaining) / max(tot, 1))
                progress(min(done[0], total - 1), total)
            src.backup(dst, pages=200, progress=on_page)
            settings = dict(dst.execute("SELECT key, value FROM settings").fetchall())
        finally:
            dst.close()
            src.close()
        done[0] = dbsize
        progress(done[0], total)

        def add_text(t, name, text):
            data = text.encode()
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime = len(data), int(now.timestamp())
            t.addfile(ti, io.BytesIO(data))
        with tarfile.open(tmp, "w:gz") as t:
            for f in flist:
                try:
                    t.add(f, "files/" + str(f.relative_to(BASE)), recursive=False)
                    bump(f.stat().st_size)
                except FileNotFoundError:
                    pass
            ti = t.gettarinfo(str(snap), "usage.db")
            with open(snap, "rb") as fh:
                t.addfile(ti, _ProgressReader(fh, bump))
            add_text(t, "settings.json", json.dumps(settings, indent=2, sort_keys=True))
            add_text(t, "RESTORE.txt",
                     f"Full backup made {now:%Y-%m-%d %H:%M:%S}.\n"
                     "Unpack with: tar xzf <this file>\n"
                     "files/        program files (copy back next to mikrotik_usage.py)\n"
                     "usage.db      the database (history AND all settings; stop the service, replace usage.db, start it)\n"
                     "settings.json readable copy of the settings table (contains secrets: Telegram token, password hash)\n")
        os.replace(tmp, final)
    progress(total, total)
    for f in sorted(BACKUP_DIR.glob("full-*.tgz"), reverse=True)[FULL_KEEP:]:
        try:
            f.unlink()
        except OSError:
            pass
    return final


_full_state = {"running": False, "done": 0, "total": 1, "name": "", "error": ""}
_full_lock = threading.Lock()


def _full_job(make=None):
    def prog(d, t):
        _full_state["done"], _full_state["total"] = d, t
    try:
        f = (make or make_full_backup)(progress=prog)
        _full_state["name"] = f.name
    except Exception as exc:
        _full_state["error"] = str(exc) or exc.__class__.__name__
    finally:
        _full_state["running"] = False


def prune_backups(kind, keep):
    files = sorted(BACKUP_DIR.glob(f"usage-{kind}-*.db"), reverse=True)    # keys sort chronologically
    for f in files[keep:]:
        try:
            f.unlink()
        except OSError:
            pass


def list_backups():
    out = []
    if BACKUP_DIR.is_dir():
        for f in BACKUP_DIR.iterdir():
            if BACKUP_RE.match(f.name) or FULL_RE.match(f.name):
                st = f.stat()
                out.append({"name": f.name, "kind": f.name.split("-")[1] if f.name.startswith("usage") else "full", "bytes": st.st_size, "mtime": int(st.st_mtime)})
    return sorted(out, key=lambda b: b["mtime"], reverse=True)


def backup_loop():
    """Every minute: once the configured time has passed, create any backup that is due and not made yet
    (one per day / ISO week / month), then drop the oldest beyond the keep counts."""
    while True:
        time.sleep(60)
        try:
            c = cfg_all()
            now = datetime.now()
            if f"{now:%H:%M}" < c["bk_time"]:
                continue
            for kind in ("daily", "weekly", "monthly"):
                if not c[f"bk_{kind}"]:
                    continue
                if not (BACKUP_DIR / f"usage-{kind}-{_backup_key(kind, now)}.db").exists():
                    print("Backup created:", make_backup(kind, now))
                prune_backups(kind, c[f"bk_keep_{kind}"])
        except Exception as exc:
            print("Backup error:", exc)


@app.route("/api/backups")
@login_required
def api_backups():
    return jsonify(dir=str(BACKUP_DIR), files=list_backups())


@app.route("/api/backups/run", methods=["POST"])
@login_required
def api_backups_run():
    """Starts a database backup in the background ("Back up now" makes a new dated copy each time); poll
    /api/backups/full/status for progress."""
    if json_body() is None:
        return jsonify(error="JSON body required"), 415
    with _full_lock:
        if _full_state["running"]:
            return jsonify(error="A backup is already running"), 409
        _full_state.update(running=True, done=0, total=1, name="", error="")
    threading.Thread(target=_full_job, args=(lambda progress: make_backup("manual", progress=progress),), daemon=True).start()
    return jsonify(ok=True)


@app.route("/api/backups/full", methods=["POST"])
@login_required
def api_backups_full():
    """Starts a full backup in the background; poll /api/backups/full/status for progress."""
    if json_body() is None:
        return jsonify(error="JSON body required"), 415
    with _full_lock:
        if _full_state["running"]:
            return jsonify(error="A full backup is already running"), 409
        _full_state.update(running=True, done=0, total=1, name="", error="")
    threading.Thread(target=_full_job, daemon=True).start()
    return jsonify(ok=True)


@app.route("/api/backups/full/status")
@login_required
def api_backups_full_status():
    st = dict(_full_state)
    st["pct"] = round(st["done"] * 100 / max(st["total"], 1)) if st["running"] or st["name"] else 0
    return jsonify(st)


@app.route("/api/backups/delete", methods=["POST"])
@login_required
def api_backups_delete():
    body = json_body()
    names = body.get("names") if isinstance(body, dict) else None
    if not isinstance(names, list) or not names or len(names) > 500 or not all(isinstance(n, str) for n in names):
        return jsonify(error="names list required"), 400
    deleted, failed = [], []
    with _backup_lock:
        for n in set(names):
            f = BACKUP_DIR / n
            if (BACKUP_RE.match(n) or FULL_RE.match(n)) and f.is_file():
                try:
                    f.unlink()
                    deleted.append(n)
                    continue
                except OSError:
                    pass
            failed.append(n)
    return jsonify(ok=not failed, deleted=deleted, failed=failed)


@app.route("/api/backups/<name>")
@login_required
def api_backup_download(name):
    if not (BACKUP_RE.match(name) or FULL_RE.match(name)) or not (BACKUP_DIR / name).is_file():
        return jsonify(error="not found"), 404
    return send_from_directory(BACKUP_DIR, name, as_attachment=True)


# ------------------------------------------------------------- disk usage (/opt)
DISK_PATH = os.getenv("MT_DISK_PATH", "/opt")


def _tree_bytes(path):
    n = 0
    try:
        for f in Path(path).glob("*"):
            if f.is_file():
                n += f.stat().st_size
    except OSError:
        pass
    return n


def disk_status():
    try:
        u = shutil.disk_usage(DISK_PATH)
    except OSError:
        return None
    return {"path": DISK_PATH, "pct": round(u.used * 100 / u.total, 1), "total_gb": u.total / 1e9,
            "used_gb": u.used / 1e9, "free_gb": u.free / 1e9,
            "db_mb": (_file_size(DB_PATH) + _file_size(DB_PATH + "-wal")) / 1e6,
            "backup_mb": _tree_bytes(BACKUP_DIR) / 1e6}


@app.route("/api/disk")
@cached(10)
def api_disk():
    d = disk_status()
    if not d:
        return jsonify(error=f"cannot read {DISK_PATH}"), 500
    return jsonify({**d, "warn_pct": cfg_all()["disk_warn_pct"]})


# ------------------------------------------------------------- interface / tunnel monitor
OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_ADMIN = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER = "1.3.6.1.2.1.2.2.1.8"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
IF_TYPES = {6: "ethernet", 23: "ppp", 24: "loopback", 53: "virtual", 131: "tunnel", 135: "vlan", 136: "vlan",
            161: "lag", 209: "bridge", 71: "wifi"}
TUNNEL_RE = re.compile(r"pptp|l2tp|sstp|ovpn|openvpn|wireguard|wg|gre|eoip|ipip|ipsec|vpn|zerotier|pppoe", re.I)
IFACES = {"ts": 0, "list": [], "error": None}
_if_pending = {}
_if_counters = {}      # name -> (ts, rx counter, tx counter)


def is_tunnel(name, typ):
    return typ in (23, 131) or bool(TUNNEL_RE.search(name))


def read_interfaces():
    names, out = {}, {}
    for col, key in ((OID_IFNAME, "name"), (OID_IF_TYPE, "type"), (OID_IF_ADMIN, "admin"),
                     (OID_IF_OPER, "oper"), (OID_IF_ALIAS, "comment")):
        try:
            rows = snmp_walk(col)
        except RuntimeError:
            if key == "comment":
                continue
            raise
        for oid, val in rows:
            out.setdefault(oid.rsplit(".", 1)[1], {})[key] = val
    res = []
    for idx, r in out.items():
        name = r.get("name")
        if not name:
            continue
        typ = _int(r.get("type"), 0)
        res.append({"idx": idx, "name": name, "type": IF_TYPES.get(typ, f"type {typ}"), "tunnel": is_tunnel(name, typ),
                    "admin_up": _int(r.get("admin"), 1) == 1, "up": _int(r.get("oper"), 2) == 1,
                    "comment": r.get("comment", "")})
    return sorted(res, key=lambda i: (not i["tunnel"], i["name"].lower()))


def watched_names(lst=None):
    """Explicit list from Settings, or (until one is saved) every static tunnel / PPP interface.
    Dynamic server-side sessions such as <pptp-bob> come and go all day, so they are only watched if ticked."""
    raw = get_setting("if_watch")
    if raw is not None:
        return {n for n in raw.split(",") if n}
    return {i["name"] for i in (lst if lst is not None else IFACES["list"])
            if i["tunnel"] and not i["name"].startswith("<")}


def _last_if_state(con, name):
    r = con.execute("SELECT up FROM if_events WHERE name = ? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
    return None if r is None else bool(r[0])


def if_poller():
    """Every MT_IF_POLL s (10 by default) read all interfaces; record up/down changes for the watched ones (needs 2 equal readings in
    a row, and an interface that disappears -- e.g. a PPTP client that disconnected -- counts as down)."""
    last_err = None
    while True:
        started = time.time()
        try:
            lst = read_interfaces()
            IFACES.update(ts=int(started), list=lst, error=None)
            last_err = None
            present = {i["name"]: i for i in lst}
            now = int(started)
            watch = watched_names(lst)
            hc_in = hc_out = {}
            if watch & set(present):
                try:
                    hc_in = {o.rsplit(".", 1)[1]: _int(v, None) for o, v in snmp_walk(OID_IF_HCIN)}
                    hc_out = {o.rsplit(".", 1)[1]: _int(v, None) for o, v in snmp_walk(OID_IF_HCOUT)}
                except RuntimeError:
                    pass
            with db() as con:
                for name in watch:
                    i = present.get(name)
                    cur = (hc_in.get(i["idx"]), hc_out.get(i["idx"])) if i else (None, None)
                    prev_c = _if_counters.get(name)
                    if i and cur[0] is not None and cur[1] is not None:
                        _if_counters[name] = (now, *cur)
                        # (counters reset when a tunnel reconnects: skip that one interval)
                        if prev_c and cur[0] >= prev_c[1] and cur[1] >= prev_c[2] and now > prev_c[0]:
                            con.execute("INSERT OR REPLACE INTO if_samples VALUES (?,?,?,?,?,?)",
                                        (now, name, cur[0] - prev_c[1], cur[1] - prev_c[2], now - prev_c[0], int(i["up"])))
                    else:
                        _if_counters.pop(name, None)
                        con.execute("INSERT OR REPLACE INTO if_samples VALUES (?,?,0,0,?,0)", (now, name, IF_POLL))
                for name in watch:
                    i = present.get(name)
                    if i is not None and not i["admin_up"]:
                        continue                                # disabled on purpose: not an outage
                    up = bool(i and i["up"])
                    prev = _last_if_state(con, name)
                    if prev is None and up:
                        continue                                # first sight and healthy: nothing to record
                    if prev == up:
                        _if_pending.pop(name, None)
                        continue
                    pend = _if_pending.get(name)
                    if (pend is None or pend[0] != up) and prev is not None:
                        _if_pending[name] = (up, now)           # wait for a second matching reading
                        continue
                    ev_ts = pend[1] if pend and pend[0] == up else now      # the change began at the first reading
                    _if_pending.pop(name, None)
                    con.execute("INSERT INTO if_events (ts, name, up) VALUES (?,?,?)", (ev_ts, name, int(up)))
        except Exception as exc:
            IFACES["error"] = str(exc)
            if str(exc) != last_err:
                print("Interface poll error:", exc)
                last_err = str(exc)
        time.sleep(max(1, IF_POLL - (time.time() - started)))


@app.route("/api/interfaces")
@cached(5)
def api_interfaces():
    watch = watched_names()
    with db() as con:
        res = []
        for i in IFACES["list"]:
            r = con.execute("SELECT up, ts FROM if_events WHERE name = ? ORDER BY id DESC LIMIT 1", (i["name"],)).fetchone()
            res.append({**i, "watched": i["name"] in watch, "since": r[1] if r else None})
        gone = []
        for name in sorted(watch - {i["name"] for i in IFACES["list"]}):
            r = con.execute("SELECT up, ts FROM if_events WHERE name = ? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
            gone.append({"name": name, "type": "not present", "tunnel": True, "admin_up": True, "up": False,
                         "comment": "", "watched": True, "since": r[1] if r and not r[0] else None})
        events = [{"ts": t, "name": n, "up": bool(u)} for t, n, u in
                  con.execute("SELECT ts, name, up FROM if_events ORDER BY id DESC LIMIT 20")]
        for x in res + gone:                     # each watched interface's own last changes, newest first, for its tile
            if x["watched"]:
                x["events"] = [{"ts": t, "up": bool(u)} for t, u in
                               con.execute("SELECT ts, up FROM if_events WHERE name = ? ORDER BY id DESC LIMIT 7", (x["name"],))]
    return jsonify(ts=IFACES["ts"], error=IFACES["error"], explicit=get_setting("if_watch") is not None,
                   interfaces=res + gone, events=events)


def _mins(sec):
    m = sec / 60
    return "under 1 min" if sec < 30 else (f"{m:.1f} min" if m < 10 else f"{m:.0f} min")


def if_downtime(con, name, lo, hi):
    """(seconds down, number of outages) for one interface between unix times lo and hi."""
    total = inc = 0
    cur = None
    for ts, up in con.execute("SELECT ts, up FROM if_events WHERE name = ? AND ts < ? ORDER BY id", (name, hi)):
        if not up:
            cur = ts if cur is None else cur
        elif cur is not None:
            a, b = max(cur, lo), min(ts, hi)
            if b > a:
                total, inc = total + b - a, inc + 1
            cur = None
    if cur is not None and hi > max(cur, lo):
        total, inc = total + hi - max(cur, lo), inc + 1
    return int(total), inc


@app.route("/api/interfaces/downtime")
@cached(10)
def api_interfaces_downtime():
    now = int(time.time())
    out = []
    with db() as con:
        for name in sorted(watched_names()):
            r = con.execute("SELECT up, ts FROM if_events WHERE name = ? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
            i = next((x for x in IFACES["list"] if x["name"] == name), None)
            row = {"name": name, "status": "missing" if i is None else "disabled" if not i["admin_up"] else "up" if i["up"] else "down",
                   "down_since": r[1] if r and not r[0] else None}
            for label, secs in (("d1", 86400), ("d7", 7 * 86400), ("d30", 30 * 86400)):
                sec, n = if_downtime(con, name, now - secs, now)
                row[label] = {"minutes": round(sec / 60, 1), "outages": n}
            out.append(row)
    return jsonify(interfaces=out)


@app.route("/api/interfaces/history")
@cached(10)
def api_interfaces_history():
    """Speed (Mbps) and up/down per watched interface, bucketed so any window gives about 240 points.
    rx/tx_mbps = average over the bucket; pk_rx/pk_tx = the highest single-sample speed inside it."""
    minutes = max(10, min(int(request.args.get("minutes", 180)), 1440 * IF_RAW_DAYS))
    since = int(time.time()) - minutes * 60
    bucket = max(IF_POLL, -(-(minutes * 60 // 240) // IF_POLL) * IF_POLL)       # about 240 points, always a whole number of samples
    out = {}
    with db() as con:
        rows = con.execute(
            "SELECT name, ts / ? * ?, SUM(rx), SUM(tx), SUM(dt), MIN(up), MAX(rx * 8.0 / dt), MAX(tx * 8.0 / dt) "
            "FROM if_samples WHERE ts >= ? AND dt > 0 GROUP BY name, ts / ? ORDER BY 2", (bucket, bucket, since, bucket)).fetchall()
    watch = watched_names()                      # samples of interfaces removed in Settings stay in the DB, but are no longer charted
    for name, ts, rx, tx, dt, up, pk_rx, pk_tx in rows:
        if name not in watch:
            continue
        mb = lambda b: round((b or 0) * 8 / dt / 1e6, 3) if dt else 0.0
        out.setdefault(name, []).append({"ts": ts, "rx_mbps": mb(rx), "tx_mbps": mb(tx), "up": bool(up),
                                         "pk_rx": round((pk_rx or 0) / 1e6, 3), "pk_tx": round((pk_tx or 0) / 1e6, 3)})
    return jsonify(minutes=minutes, bucket=bucket, series=out)


@app.route("/api/interfaces/watch", methods=["POST"])
@login_required
def api_interfaces_watch():
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    names = body.get("names")
    if not isinstance(names, list) or len(names) > 100:
        return jsonify(error="names must be a list"), 400
    known = {i["name"] for i in IFACES["list"]} | watched_names()
    clean = [n for n in dict.fromkeys(str(x) for x in names) if n in known and "," not in n]
    set_setting("if_watch", ",".join(clean))
    _cache.clear()
    return jsonify(ok=True, watching=clean)


@app.route("/api/interfaces/reset", methods=["POST"])
@login_required
def api_interfaces_reset():
    if json_body() is None:
        return jsonify(error="JSON body required"), 415
    with db() as con:
        con.execute("DELETE FROM settings WHERE key = 'if_watch'")
    _cache.clear()
    return jsonify(ok=True)


# ------------------------------------------------------------- per-device limits + unusual activity
def device_limits():
    with db() as con:
        return {m: (ld, lm) for m, ld, lm in con.execute("SELECT mac, limit_day_gb, limit_month_gb FROM clients")}


_mu = {"t": 0, "v": {}}


def month_usage():
    """{mac: bytes used since the 1st of this month}"""
    if time.time() - _mu["t"] > 10:
        sums = _client_sums(day_start(date.today().replace(day=1)))
        _mu["v"], _mu["t"] = {m: rx + tx for m, (rx, tx) in sums.items()}, time.time()
    return _mu["v"]


def today_usage():
    with db() as con:
        return {m: b or 0 for m, b in con.execute(
            "SELECT mac, SUM(rx + tx) FROM client_samples WHERE ts >= ? GROUP BY mac", (day_start(date.today()),))}


_uf = {"t": 0, "v": {}}


def unusual_flags():
    """{mac: {...}} for devices whose last-60-minutes usage is far above their own normal hour.
    Normal = their hourly usage over the previous 14 days (needs at least 24 hours of history)."""
    if time.time() - _uf["t"] < 30:
        return _uf["v"]
    now = int(time.time())
    min_bytes = cfg_all()["unusual_min_mb"] * 1e6
    out = {}
    with db() as con:
        recent = {m: (b or 0) for m, b in con.execute(
            "SELECT mac, SUM(rx + tx) FROM client_samples WHERE ts >= ? GROUP BY mac", (now - 3600,))}
        base = {}
        for m, b in con.execute("SELECT mac, rx + tx FROM client_hourly WHERE h >= ? AND h < ?",
                                (now - 14 * 86400, now - now % 3600)):
            base.setdefault(m, []).append(b)
    for mac, used in recent.items():
        hrs = base.get(mac, [])
        if len(hrs) < 24 or used < min_bytes:
            continue
        mean = sum(hrs) / len(hrs)
        std = (sum((x - mean) ** 2 for x in hrs) / len(hrs)) ** 0.5
        if used > max(mean + 3 * std, mean * 3):
            out[mac] = {"last_hour_mb": round(used / 1e6), "usual_mb": round(mean / 1e6),
                        "times_usual": round(used / mean, 1) if mean else None}
    _uf["v"], _uf["t"] = out, time.time()
    return out


def limit_fields(mac, today_bytes, limits, month):
    ld, lm = limits.get(mac, (None, None))
    ld, lm = (ld or None), (lm or None)                  # 0 / empty = unlimited
    day_gb, month_gb = today_bytes / 1e9, month.get(mac, 0) / 1e9
    pd = round(day_gb * 100 / ld, 1) if ld else None
    pm = round(month_gb * 100 / lm, 1) if lm else None
    worst = max([x for x in (pd, pm) if x is not None], default=None)
    return {"limit_day_gb": ld, "limit_month_gb": lm, "month_gb": round(month_gb, 3), "day_pct": pd, "month_pct": pm,
            "limit_status": "unlimited" if worst is None else "over" if worst >= 100 else "warn" if worst >= 80 else "ok",
            "unusual": unusual_flags().get(mac)}


# ------------------------------------------------------------- alerts
def _names():
    with db() as con:
        return {m: _name(al, "", n, m) for m, n, al in con.execute("SELECT mac, name, alias FROM clients")}


def _dur(sec):
    sec = int(sec)
    return f"{sec // 3600}h {sec % 3600 // 60}m" if sec >= 3600 else f"{sec // 60}m {sec % 60}s" if sec >= 60 else f"{sec}s"


def _hm(ts):
    return datetime.fromtimestamp(ts).strftime("%H:%M")


_lat_down = {0: False, 1: False}


def check_alerts(c):
    now, names = int(time.time()), _names()

    if c["a_router"]:
        with db() as con:
            row = con.execute("SELECT id, start_ts, end_ts FROM outages ORDER BY id DESC LIMIT 1").fetchone()
        if row:
            oid, st, en = row
            if en is None and fire(f"out:{oid}:down"):
                notify(f"🔴 <b>Router unreachable</b>\nSince {_hm(st)} — the monitor cannot reach {esc_html(HOST)}.")
            elif en is not None and now - en < 86400 and state_exists(f"out:{oid}:down") and fire(f"out:{oid}:up"):
                notify(f"🟢 <b>Router reachable again</b>\nDown for {_dur(en - st)} (from {_hm(st)} to {_hm(en)}).")

    if c["a_newdev"]:
        with db() as con:
            rows = con.execute("SELECT mac, name, ip, first_seen FROM clients WHERE first_seen > ? AND first_seen > ?",
                               (now - 3600, int(get_setting("installed_at", 0) or 0) + 900)).fetchall()
        for mac, n, ip, fs in rows:
            if fire(f"newdev:{mac}"):
                notify(f"🆕 <b>New device on your network</b>\n{esc_html(names.get(mac, mac))}\nIP {esc_html(ip or '?')} · MAC {mac}")

    if c["a_cap"] and c["cap_gb"] > 0:
        start, end = cycle_bounds(date.today(), int(get_setting("cycle_day", 1) or 1))
        rx, tx = _sum_hourly(day_start(start), day_start(end))
        used = (rx + tx) / 1e9
        pct = used * 100 / c["cap_gb"]
        for th in (100, 80):
            if pct >= th:
                if fire(f"cap:{start}:{th}"):
                    notify(("🚨 <b>Data cap reached</b>" if th == 100 else "⚠️ <b>80% of your data cap used</b>")
                           + f"\n{used:.1f} GB of {c['cap_gb']:g} GB ({pct:.0f}%) · cycle ends {end}")
                break

    if c["a_health"]:
        with db() as con:
            last = con.execute("SELECT cpu, temp FROM router_health ORDER BY ts DESC LIMIT 3").fetchall()
        if len(last) == 3:
            if all(r[0] is not None and r[0] >= c["cpu_high"] for r in last) and fire("health:cpu", 3600):
                notify(f"🔥 <b>Router CPU high</b>\n{last[0][0]}% for the last few minutes (limit {c['cpu_high']}%).")
            if all(r[1] is not None and r[1] >= c["temp_high"] for r in last) and fire("health:temp", 3600):
                notify(f"🌡 <b>Router temperature high</b>\n{last[0][1]:.0f} °C (limit {c['temp_high']} °C).")

    if c["a_limits"]:
        limits, month, today = device_limits(), month_usage(), today_usage()
        dkey, mkey = date.today().isoformat(), date.today().strftime("%Y-%m")
        for mac in set(limits) & set(names):
            f = limit_fields(mac, today.get(mac, 0), limits, month)
            for per, used, lim, pct, key in (("daily", today.get(mac, 0) / 1e9, f["limit_day_gb"], f["day_pct"], dkey),
                                             ("monthly", f["month_gb"], f["limit_month_gb"], f["month_pct"], mkey)):
                if pct is None:
                    continue
                for th in (100, 80):
                    if pct >= th:
                        if fire(f"lim:{mac}:{per}:{key}:{th}"):
                            notify((f"🚫 <b>{esc_html(names[mac])} went over its {per} limit</b>" if th == 100
                                    else f"⚠️ <b>{esc_html(names[mac])} is close to its {per} limit</b>")
                                   + f"\n{used:.2f} GB of {lim:g} GB ({pct:.0f}%)")
                        break

    if c["a_disk"]:
        d = disk_status()
        if d:
            for th in (95, c["disk_warn_pct"]):
                if d["pct"] >= th:
                    if fire(f"disk:{th}", 6 * 3600):
                        notify(("🚨 <b>Disk almost full</b>" if th >= 95 else "⚠️ <b>Disk usage is high</b>")
                               + f"\n{d['path']} is {d['pct']:.0f}% full — {d['free_gb']:.1f} GB free of {d['total_gb']:.0f} GB."
                               + f"\nDatabase {d['db_mb']:.0f} MB, backups {d['backup_mb']:.0f} MB.")
                    break

    if c["a_iface"]:
        with db() as con:
            evs = con.execute("SELECT id, ts, name, up FROM if_events WHERE ts > ? ORDER BY id", (now - 7 * 86400,)).fetchall()
        last_down, latest = {}, {}
        for eid, ts, name, up in evs:
            latest[name] = (eid, ts, up)
            if not up:
                last_down[name] = (eid, ts)
                if ts > now - 86400 and fire(f"if:{eid}:down"):
                    notify(f"🔴 <b>▼ DOWN: {esc_html(name)}</b>\nSince {_hm(ts)}. "
                           + ("You will get reminders while it stays down, and the total downtime when it is back."
                              if c["if_remind_min"] else "You will get the total downtime when it is back."))
            elif name in last_down and ts > now - 86400 and state_exists(f"if:{last_down[name][0]}:down") \
                    and fire(f"if:{eid}:up"):
                d = ts - last_down[name][1]
                notify(f"🟢 <b>▲ UP: {esc_html(name)}</b> (back online)\n"
                       f"⏱ Downtime: <b>{_mins(d)}</b> ({_dur(d)}), from {_hm(last_down[name][1])} to {_hm(ts)}.")
        rem = c["if_remind_min"] * 60
        if rem:
            watch = watched_names()
            for name, (eid, ts, up) in latest.items():
                if not up and name in watch and now - ts >= rem and state_exists(f"if:{eid}:down") \
                        and fire(f"if:{eid}:rem", rem):
                    notify(f"🔴 <b>▼ STILL DOWN: {esc_html(name)}</b>\nDown for {_mins(now - ts)} so far (since {_hm(ts)}).")

    if c["a_unusual"]:
        for mac, u in unusual_flags().items():
            if fire(f"unusual:{mac}", 3 * 3600):
                notify(f"🔎 <b>Unusual activity: {esc_html(names.get(mac, mac))}</b>\n"
                       f"{u['last_hour_mb']} MB in the last hour — usually about {u['usual_mb']} MB per hour"
                       + (f" ({u['times_usual']}× normal)." if u["times_usual"] else "."))

    if c["a_latency"]:
        with db() as con:
            for tgt, name, key in TARGETS:
                if not c[key]:
                    continue
                rows = con.execute("SELECT avg, loss, ts FROM latency WHERE tgt = ? ORDER BY ts DESC LIMIT 5", (tgt,)).fetchall()
                if not rows:
                    continue
                if len(rows) >= 3 and all(r[1] >= 100 for r in rows[:3]) and not _lat_down[tgt]:
                    _lat_down[tgt] = True
                    start = rows[2][2]                      # first of the consecutive lost samples
                    set_setting(f"lat_down_since:{tgt}", start)
                    notify(f"📡 <b>{name} not reachable</b>\nSince {_hm(start)} — no ping replies from {esc_html(c[key])}.")
                elif _lat_down[tgt] and rows[0][1] < 100:
                    _lat_down[tgt] = False
                    start = int(get_setting(f"lat_down_since:{tgt}", 0) or 0)
                    set_setting(f"lat_down_since:{tgt}", 0)
                    d = f"\n⏱ Downtime: <b>{_dur(rows[0][2] - start)}</b> (from {_hm(start)} to {_hm(rows[0][2])})." if start else ""
                    notify(f"✅ <b>{name} reachable again</b>\n{esc_html(c[key])} answers in {rows[0][0]:.0f} ms.{d}")
                if (tgt == 0 and len(rows) == 5 and all(r[0] is not None and r[0] > c["lat_high_ms"] for r in rows)
                        and fire("lat:high", 3600)):
                    notify(f"🐢 <b>Internet is slow</b>\nPing to {esc_html(c[key])} averages {sum(r[0] for r in rows) / 5:.0f} ms "
                           f"(alert level {c['lat_high_ms']} ms).")

    if c["a_dns"]:
        dns_alerts(c, _hm, _dur)


# ------------------------------------------------------------- daily report
def build_report(day):
    lo, hi = day_start(day), day_start(day + timedelta(days=1))
    names, now = _names(), int(time.time())
    with db() as con:
        rx, tx = con.execute("SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM samples WHERE ts >= ? AND ts < ?", (lo, hi)).fetchone()
        prev = con.execute("SELECT COALESCE(SUM(rx+tx),0) FROM samples WHERE ts >= ? AND ts < ?",
                           (lo - 86400, hi - 86400)).fetchone()[0]
        devs = con.execute("SELECT mac, SUM(rx), SUM(tx) FROM client_samples WHERE ts >= ? AND ts < ? GROUP BY mac "
                           "ORDER BY SUM(rx + tx) DESC", (lo, hi)).fetchall()
        pk = {}
        for key in ("rx", "tx"):
            r = con.execute(f"SELECT ts, {key} * 8.0 / dt / 1e6 AS m FROM samples WHERE ts >= ? AND ts < ? ORDER BY m DESC LIMIT 1", (lo, hi)).fetchone()
            pk[key] = (round(r[1], 1), _hm(r[0])) if r else (0, "-")
        outs = con.execute("SELECT start_ts, COALESCE(end_ts, ?) FROM outages WHERE start_ts < ? AND COALESCE(end_ts, ?) > ?",
                           (now, hi, now, lo)).fetchall()
        lat = {t: con.execute("SELECT AVG(avg), AVG(loss) FROM latency WHERE tgt = ? AND ts >= ? AND ts < ?", (t, lo, hi)).fetchone()
               for t, _, _ in TARGETS}
    total = rx + tx
    gb = lambda b: f"{b / 1e9:.2f} GB" if b >= 1e8 else f"{b / 1e6:.0f} MB"
    cmp_txt = ""
    if prev:
        p = (total - prev) * 100 / prev
        cmp_txt = f"  ({'▲' if p >= 0 else '▼'} {abs(p):.0f}% vs previous day)"
    L = [f"📊 <b>Daily usage — {day.strftime('%a %d %b %Y')}</b>", "",
         "🌐 <b>Internet</b>", f"⬇ {gb(rx)}   ⬆ {gb(tx)}   Σ <b>{gb(total)}</b>{cmp_txt}",
         f"Peak: ⬇ {pk['rx'][0]} Mbps at {pk['rx'][1]} · ⬆ {pk['tx'][0]} Mbps at {pk['tx'][1]}", ""]
    if devs:
        dt = sum((r or 0) + (t or 0) for _, r, t in devs) or 1
        L.append(f"📱 <b>Devices</b> ({len(devs)} active)")
        for i, (m, r, t) in enumerate(devs[:10], 1):
            L.append(f"{i}. {esc_html(names.get(m, m))} — <b>{gb((r or 0) + (t or 0))}</b> "
                     f"(⬇{gb(r or 0)} ⬆{gb(t or 0)}) {((r or 0) + (t or 0)) * 100 / dt:.0f}%")
        if len(devs) > 10:
            L.append(f"… and {len(devs) - 10} more")
        L.append("")
    limits, month, today = device_limits(), month_usage(), today_usage()
    over = [f"{esc_html(names.get(m, m))} ({f['day_pct'] or f['month_pct']:.0f}%)" for m in limits
            if m in names and (f := limit_fields(m, today.get(m, 0), limits, month))["limit_status"] == "over"]
    if over:
        L += ["🚫 <b>Over limit:</b> " + ", ".join(over), ""]
    unu = [f"{esc_html(names.get(m, m))} ({u['last_hour_mb']} MB/h)" for m, u in unusual_flags().items()]
    if unu:
        L += ["🔎 <b>Unusual activity:</b> " + ", ".join(unu), ""]
    c = cfg_all()
    lat_parts = []
    for t, nm, key in TARGETS:
        if c[key] and lat[t][0] is not None:
            lat_parts.append(f"{nm} {lat[t][0]:.0f} ms ({lat[t][1]:.0f}% loss)")
    if lat_parts:
        L.append("📶 <b>Latency:</b> " + " · ".join(lat_parts))
    dline = dns_report_line(c, lo, hi)
    if dline:
        L.append(dline)
    q = quality_stats(lo, hi) if c["ping_net"] else None
    if q:
        L.append(f"🏅 <b>Internet quality:</b> {q['score']}/100 ({q['grade']}) · uptime {q['availability_pct']}%")
    L.append("🛑 <b>Outages:</b> " + (f"{len(outs)} ({_dur(sum(max(0, min(b, hi) - max(a, lo)) for a, b in outs))} total)" if outs else "none"))
    h = HEALTH
    if h.get("ts"):
        bits = [f"CPU {h['cpu']}%" if h.get("cpu") is not None else None,
                f"RAM {(h['mem_used'] or 0) / 1048576:.0f}/{h['mem_total'] / 1048576:.0f} MB" if h.get("mem_total") else None,
                f"{h['temp']:.0f} °C" if h.get("temp") is not None else None]
        L.append("🖥 <b>Router:</b> " + " · ".join(b for b in bits if b))
    with db() as con:
        dts = [(n, *if_downtime(con, n, lo, min(hi, now))) for n in sorted(watched_names())]
    dts = [d for d in dts if d[1] > 0]
    if dts:
        L.append("🔌 <b>Interface downtime:</b> " + " · ".join(f"{esc_html(n)} {_mins(sec)} ({k}×)" for n, sec, k in dts))
    if c["cap_gb"] > 0:
        start, end = cycle_bounds(date.today(), int(get_setting("cycle_day", 1) or 1))
        crx, ctx = _sum_hourly(day_start(start), day_start(end))
        used = (crx + ctx) / 1e9
        L.append(f"💳 <b>Cycle:</b> {used:.1f} / {c['cap_gb']:g} GB ({used * 100 / c['cap_gb']:.0f}%) · ends {end}")
    return "\n".join(L)


def report_day(report_time):
    """Reports sent in the early morning (before 06:00) cover yesterday, otherwise today."""
    today = date.today()
    return today - timedelta(days=1) if int(report_time[:2]) < 6 else today


def check_report(c):
    if not c["report_on"]:
        return
    now = datetime.now()
    hh, mm = map(int, c["report_time"].split(":"))
    if now >= now.replace(hour=hh, minute=mm, second=0, microsecond=0) and get_setting("last_report") != date.today().isoformat():
        set_setting("last_report", date.today().isoformat())      # mark first, so a crash never double-sends
        notify(build_report(report_day(c["report_time"])))


def alerts_loop():
    time.sleep(20)
    while True:
        try:
            c = cfg_all()
            if c["tg_token"] and c["tg_chat"]:
                for fn in (check_alerts, check_report):
                    try:
                        fn(c)
                    except Exception as exc:
                        print(f"{fn.__name__} error:", exc)
        except Exception as exc:
            print("Alerts loop error:", exc)
        time.sleep(30)


@app.route("/api/telegram/test", methods=["POST"])
@login_required
def telegram_test():
    body = json_body() or {}
    c = cfg_all()
    token, chat = (body.get("tg_token") or c["tg_token"]), (body.get("tg_chat") or c["tg_chat"])
    if not token or not chat:
        return jsonify(error="Enter the bot token and chat ID first"), 400
    ok, err = tg_send("✅ <b>GATEKEEPERZ</b>\nTelegram is connected. You will receive alerts and the daily report here.",
                      token, chat)
    return (jsonify(ok=True) if ok else (jsonify(error=err or "Telegram refused the message"), 400))


@app.route("/api/telegram/report", methods=["POST"])
@login_required
def telegram_report_now():
    c = cfg_all()
    if not c["tg_token"] or not c["tg_chat"]:
        return jsonify(error="Set the Telegram bot token and chat ID first"), 400
    ok, err = tg_send(build_report(date.today()), c["tg_token"], c["tg_chat"])
    return (jsonify(ok=True) if ok else (jsonify(error=err), 400))


# ------------------------------------------------------------- Telegram bot commands (chat -> app)
BOT_HELP = ("🤖 <b>GATEKEEPERZ bot</b>\n"
            "<b>report</b> — today's usage report\n"
            "<b>report yesterday</b> (or <b>yesterday</b>) — yesterday's report\n"
            "<b>report 2026-11-15</b> — the report for that day\n"
            "<b>help</b> — this list")
BOT_MAX_AGE = 300          # ignore messages older than this (e.g. sent while the app was down)
BOT_WAIT = 50              # seconds Telegram holds each getUpdates open when there is nothing new


class TgConn:
    """One kept-alive connection to the Telegram API, so each check skips the HTTPS handshake
    (that handshake, mostly the certificate, is the bulk of the traffic of an idle check)."""

    def __init__(self):
        u = urllib.parse.urlsplit(TG_API)
        self.secure, self.host, self.port = u.scheme == "https", u.hostname, u.port
        self.prefix = u.path.rstrip("/")
        self.conn = None

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None

    def call(self, token, method, payload, timeout):
        """POST one API call. Returns (HTTP status, parsed JSON). Reconnects once if Telegram
        closed the idle connection in the meantime."""
        body = json.dumps(payload).encode()
        for attempt in (1, 2):
            if self.conn is None:
                cls = http.client.HTTPSConnection if self.secure else http.client.HTTPConnection
                self.conn = cls(self.host, self.port, timeout=timeout)
            self.conn.timeout = timeout
            if self.conn.sock:
                self.conn.sock.settimeout(timeout)
            try:
                self.conn.request("POST", f"{self.prefix}/bot{token}/{method}", body,
                                  {"Content-Type": "application/json", "Connection": "keep-alive"})
                r = self.conn.getresponse()
                data = r.read()                 # read it all, or the connection can't be reused
                if r.getheader("Connection", "").lower() == "close":
                    self.close()
                return r.status, json.loads(data or b"{}")
            except (http.client.RemoteDisconnected, http.client.CannotSendRequest,
                    BrokenPipeError, ConnectionResetError) as exc:
                self.close()
                if attempt == 2:
                    raise exc
            except Exception:
                self.close()
                raise


def bot_reply(text):
    """Answer one message typed to the bot. Returns the reply text, or None to stay silent."""
    words = text.strip().lower().split()
    if not words:
        return None
    cmd = words[0].lstrip("/").split("@")[0]       # "/report@MyBot" -> "report"
    arg = words[1] if len(words) > 1 else ""
    if cmd in ("help", "start"):
        return BOT_HELP
    if cmd == "yesterday":
        cmd, arg = "report", "yesterday"
    if cmd != "report":
        return "I didn't understand that.\n\n" + BOT_HELP
    today = date.today()
    if arg in ("", "today"):
        day = today
    elif arg == "yesterday":
        day = today - timedelta(days=1)
    else:
        try:
            day = date.fromisoformat(arg)
        except ValueError:
            return "Use a date like <b>report 2026-11-15</b>."
        if day > today:
            return "That day hasn't happened yet."
    return build_report(day)


def bot_listener():
    """Long-polls Telegram for messages to the bot and answers commands from the saved chat only.
    Uses one kept-alive connection and a long wait, so an idle bot costs only a few MB a day."""
    time.sleep(15)
    tg, menu_for = TgConn(), None
    while True:
        c = cfg_all()
        token, chat = c["tg_token"], str(c["tg_chat"]).strip()
        if not (c["tg_cmds"] and token and chat):
            tg.close()
            time.sleep(30)
            continue
        bot_id = token.split(":")[0]
        try:
            if menu_for != token:              # show the commands in Telegram's "/" menu
                tg.call(token, "setMyCommands", {"commands": [
                    {"command": "report", "description": "Today's usage report"},
                    {"command": "yesterday", "description": "Yesterday's usage report"},
                    {"command": "help", "description": "List the commands"}]}, timeout=15)
                menu_for = token
            saved = (get_setting("tg_offset") or "").split(":")
            offset = int(saved[1]) if len(saved) == 2 and saved[0] == bot_id else 0
            status, res = tg.call(token, "getUpdates", {"offset": offset, "timeout": BOT_WAIT,
                                                        "allowed_updates": ["message"]}, timeout=BOT_WAIT + 15)
            if status == 409:                   # a webhook is set on this bot; getUpdates can't run alongside it
                print("Telegram bot commands: the bot has a webhook set; remove it (deleteWebhook) to use commands")
                tg.close()
                time.sleep(300)
                continue
            if status != 200:
                print("Telegram getUpdates failed:", res.get("description", f"HTTP {status}"))
                tg.close()
                time.sleep(30)
                continue
            for upd in res.get("result", []):
                set_setting("tg_offset", f"{bot_id}:{upd['update_id'] + 1}")   # mark first: never answer twice
                msg = upd.get("message") or {}
                if str(msg.get("chat", {}).get("id")) != chat or not msg.get("text"):
                    continue                    # only the saved chat may ask for reports
                if time.time() - msg.get("date", 0) > BOT_MAX_AGE:
                    continue
                try:
                    reply = bot_reply(msg["text"])
                except Exception as exc:
                    print("Bot command error:", exc)
                    reply = "⚠️ Could not build the report: " + esc_html(exc)
                if reply:                       # answer over the same open connection
                    st, out = tg.call(token, "sendMessage", {"chat_id": chat, "text": reply[:4000], "parse_mode": "HTML",
                                                             "disable_web_page_preview": True}, timeout=15)
                    if st != 200:
                        print("Telegram reply failed:", out.get("description", f"HTTP {st}"))
        except Exception as exc:
            print("Telegram getUpdates failed:", exc)
            tg.close()
            time.sleep(30)


# ------------------------------------------------------------- who is using bandwidth right now
@app.route("/api/now")
@cached(2)
def api_now():
    """Current speed per device and for the whole WAN. ?window=now|1m|5m"""
    win = {"1m": 60, "5m": 300}.get(request.args.get("window", "now"), max(15, WIFI_POLL * 2))
    since = int(time.time()) - win
    with db() as con:
        w = con.execute("SELECT SUM(rx), SUM(tx), SUM(dt) FROM samples WHERE ts > ?", (since,)).fetchone()
        rows = con.execute("SELECT mac, SUM(rx), SUM(tx), SUM(dt) FROM client_samples WHERE ts > ? GROUP BY mac",
                           (since,)).fetchall()
        meta = {m: (cid, n, ip, al) for cid, m, n, ip, al in con.execute("SELECT id, mac, name, ip, alias FROM clients")}
    with CURRENT_LOCK:
        online = set(CURRENT["clients"])
    mbps = lambda b, dt: round((b or 0) * 8 / dt / 1e6, 3) if dt else 0.0
    wan_rx, wan_tx = mbps(w[0], w[2]), mbps(w[1], w[2])
    devs = []
    for mac, rx, tx, dt in rows:
        cid, n, ip, al = meta.get(mac, (1, "", "", ""))
        r, t = mbps(rx, dt), mbps(tx, dt)           # the client's own download (rx) / upload (tx)
        if r + t >= 0.005:
            devs.append({"mac": mac, "name": _name(al, "", n, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
                         "online": mac in online, "rx_mbps": r, "tx_mbps": t, "total_mbps": round(r + t, 3)})
    devs.sort(key=lambda d: -d["total_mbps"])
    return jsonify(window=win, wan={"rx_mbps": wan_rx, "tx_mbps": wan_tx},
                   devices=devs, other={"rx_mbps": round(max(0, wan_rx - sum(d["rx_mbps"] for d in devs)), 3),
                                        "tx_mbps": round(max(0, wan_tx - sum(d["tx_mbps"] for d in devs)), 3)},
                   idle_online=max(0, len(online) - len([d for d in devs if d["online"]])))


# ------------------------------------------------------------- internet quality score
def _clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


def quality_stats(lo, hi):
    """Score 0-100 for the internet ping target between two unix times, or None if there is no data.
    Points: availability 50, packet loss 20, latency 20, jitter 10."""
    now = int(time.time())
    with db() as con:
        rows = con.execute("SELECT ts, avg, jit, loss FROM latency WHERE tgt = 0 AND ts >= ? AND ts < ?", (lo, hi)).fetchall()
        outs = con.execute("SELECT start_ts, COALESCE(end_ts, ?) FROM outages WHERE start_ts < ? AND COALESCE(end_ts, ?) > ?",
                           (now, hi, now, lo)).fetchall()
    if not rows:
        return None
    down, losses, lat, jit = 0, [], [], []
    for ts, avg, jt, loss in rows:
        if loss >= 100 or any(a <= ts < b for a, b in outs):      # no replies, or the router itself was unreachable
            down += 1
            continue
        losses.append(loss)
        if avg is not None:
            lat.append(avg)
        if jt is not None:
            jit.append(jt)
    n = len(rows)
    avail = (n - down) * 100 / n
    mean = lambda xs: sum(xs) / len(xs) if xs else None
    loss, ms, jt = mean(losses), mean(lat), mean(jit)
    pts = {"availability": round(_clamp((avail - 95) / 4.9) * 50, 1),
           "loss": round(_clamp(1 - (loss or 0) / 5) * 20 if losses else 0, 1),
           "latency": round(_clamp(1 - ((ms or 0) - 30) / 170) * 20 if lat else 0, 1),
           "jitter": round(_clamp(1 - ((jt or 0) - 5) / 45) * 10 if jit else 0, 1)}
    score = round(sum(pts.values()))
    srt = sorted(lat)
    return {"score": score, "grade": "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F",
            "availability_pct": round(avail, 2), "down_minutes": round(down * cfg_all()["ping_interval"] / 60, 1), "checks": n,
            "loss_pct": round(loss, 2) if loss is not None else None, "avg_ms": round(ms, 1) if ms is not None else None,
            "p95_ms": round(srt[int(.95 * (len(srt) - 1))], 1) if srt else None, "jitter_ms": round(jt, 1) if jt is not None else None,
            "points": pts}


@app.route("/api/quality")
@cached(30)
def api_quality():
    """?days=1|7|30. Includes a per-hour (1 day) or per-day series for the bars."""
    days = {1: 1, 7: 7, 30: 30}.get(int(request.args.get("days", 7)) if str(request.args.get("days", "7")).isdigit() else 7, 7)
    c, now = cfg_all(), int(time.time())
    if not c["ping_net"]:
        return jsonify(enabled=False)
    total = quality_stats(now - days * 86400, now + 1)
    series = []
    if days == 1:
        h0 = now - now % 3600
        for i in range(23, -1, -1):
            q = quality_stats(h0 - i * 3600, h0 - i * 3600 + 3600)
            series.append({"label": datetime.fromtimestamp(h0 - i * 3600).strftime("%H:00"), "q": q})
    else:
        for i in range(days - 1, -1, -1):
            d = date.today() - timedelta(days=i)
            series.append({"label": d.strftime("%a %d %b"), "q": quality_stats(day_start(d), day_start(d + timedelta(days=1)))})
    with db() as con:
        first = con.execute("SELECT MIN(ts) FROM latency WHERE tgt = 0").fetchone()[0]
        outs = con.execute("SELECT COUNT(*) FROM outages WHERE start_ts >= ?", (now - days * 86400,)).fetchone()[0]
    return jsonify(enabled=True, host=c["ping_net"], days=days, total=total, series=series, router_outages=outs, since=first)


# ------------------------------------------------------------------ API: pages
@app.route("/")
def index():
    return send_from_directory(BASE, "index.html")


@app.route("/style.css")
def stylesheet():
    return send_from_directory(BASE, "style.css")


@app.route("/devices")
def devices_page():
    return send_from_directory(BASE, "devices.html")


@app.route("/api/info")
def info():
    c = cfg_all()
    return jsonify(interface=IFACE, router=HOST, poll_seconds=POLL_SECONDS,
                   wifi=WIFI_ENABLED, wifi_poll_seconds=WIFI_POLL,
                   refresh={k[3:]: v for k, v in c.items() if k.startswith("rf_")})



# ------------------------------------------------------------ API: WAN usage
@app.route("/api/live")
@cached(2)
def live():
    minutes = min(int(request.args.get("minutes", 30)), 1440)
    since = int(time.time()) - minutes * 60
    with db() as con:
        rows = con.execute(
            "SELECT ts, dt, rx, tx FROM samples WHERE ts >= ? ORDER BY ts", (since,)
        ).fetchall()
    return jsonify(
        [
            {"ts": ts, "rx_mbps": rx * 8 / dt / 1e6, "tx_mbps": tx * 8 / dt / 1e6, "rx_bytes": rx, "tx_bytes": tx}
            for ts, dt, rx, tx in rows
        ]
    )


def _daily_hourly(rows_sql, params):
    """Helper: {(date_iso, hour): (rx, tx)} from hourly roll-up rows."""
    out = {}
    with db() as con:
        for h, rx, tx in con.execute(rows_sql, params):
            t = datetime.fromtimestamp(h)
            out[(t.date().isoformat(), t.hour)] = (rx or 0, tx or 0)
    return out


def _wan_hourly(lo, hi):
    """{(date_iso, local_hour): (rx, tx)} for WAN traffic in [lo, hi), bucketed by LOCAL clock hour.
    Built from the raw samples (the same source as the "Today" tile). The hourly roll-up is UTC-hour
    aligned, so in half-hour time zones its buckets straddle local hours; it is only used when the raw
    samples for the range have already been pruned."""
    out = {}
    with db() as con:
        first = con.execute("SELECT MIN(q) FROM samples_q").fetchone()[0]
        hmin = con.execute("SELECT MIN(h) FROM samples_hourly").fetchone()[0]
        if first is not None and (lo >= first or hmin is None or first < hmin + 3600):
            # read from the 15-minute roll-up (every time zone offset is a multiple of 15 min) and slotted into local hours
            for ts, rx, tx in con.execute("SELECT q, rx, tx FROM samples_q WHERE q >= ? AND q < ?", (lo - lo % 900, hi)):
                t = datetime.fromtimestamp(ts)
                k = (t.date().isoformat(), t.hour)
                a = out.get(k, (0, 0))
                out[k] = (a[0] + (rx or 0), a[1] + (tx or 0))
            return out
    return _daily_hourly("SELECT h, rx, tx FROM samples_hourly WHERE h >= ? AND h < ?", (lo, hi))


def _client_hourly(lo, hi, macs=None):
    """[(local_hour_start, mac, rx, tx)] for Wi-Fi clients in [lo, hi), bucketed by LOCAL clock hour.
    Built from the raw client_samples (same source as the "Today" figures). The hourly roll-up is UTC-hour
    aligned, so in half-hour time zones its buckets straddle local hours; it is only used for the older
    period whose raw samples have already been pruned."""
    mf, mp = (f" AND mac IN ({','.join('?' * len(macs))})", list(macs)) if macs else ("", [])
    acc = {}
    with db() as con:
        first = con.execute("SELECT MIN(q) FROM client_q").fetchone()[0]
        cut = lo if first is None else min(max(lo, -(-first // 3600) * 3600), hi)   # raw is complete from here on
        if cut > lo:
            for h, mac, rx, tx in con.execute(f"SELECT h, mac, rx, tx FROM client_hourly WHERE h >= ? AND h < ?{mf}", [lo, cut, *mp]):
                acc[(h, mac)] = [rx or 0, tx or 0]
        if cut < hi:
            # read from the 15-minute roll-up (every time zone offset is a multiple of 15 min) and slotted into local hours
            for ts, mac, rx, tx in con.execute(
                    f"SELECT q, mac, rx, tx FROM client_q WHERE q >= ? AND q < ?{mf}", [cut - cut % 900, hi, *mp]):
                t = datetime.fromtimestamp(ts)
                a = acc.setdefault((ts - t.minute * 60 - t.second, mac), [0, 0])
                a[0] += rx or 0
                a[1] += tx or 0
    return [(h, mac, rx, tx) for (h, mac), (rx, tx) in acc.items()]


def week_days(view):
    """The 7 dates to show: view = week (this week, starting on your first day of the week),
    last (the previous week) or rolling (the 7 days ending today)."""
    today = date.today()
    if view == "rolling":
        start = today - timedelta(days=6)
    else:
        start = today - timedelta(days=(today.weekday() - cfg_all()["week_start"]) % 7)
        if view == "last":
            start -= timedelta(days=7)
    return [start + timedelta(days=i) for i in range(7)]


def _view():
    v = request.args.get("view", "week")
    return v if v in ("week", "last", "rolling") else "week"


@app.route("/api/week")
@cached(15)
def week():
    """Totals per day (GB) for ?view=week (default) | last | rolling."""
    days = week_days(_view())
    totals = {}
    for (d, _), (rx, tx) in _wan_hourly(day_start(days[0]), day_start(days[-1] + timedelta(days=1))).items():
        a = totals.get(d, (0, 0))
        totals[d] = (a[0] + rx, a[1] + tx)
    out = []
    for d in days:
        rx, tx = totals.get(d.isoformat(), (0, 0))
        out.append(
            {
                "date": d.isoformat(),
                "weekday": d.strftime("%a"),
                "rx_gb": round(rx / 1e9, 3),
                "tx_gb": round(tx / 1e9, 3),
                "total_gb": round((rx + tx) / 1e9, 3),   # download + upload
                "future": d > date.today(),              # days of the week that have not happened yet
            }
        )
    return jsonify(out)


@app.route("/api/hourly")
@cached(15)
def hourly():
    """Hour-by-hour usage (MB) for one day: /api/hourly?date=YYYY-MM-DD"""
    try:
        d = date.fromisoformat(request.args.get("date", date.today().isoformat()))
    except ValueError:
        return jsonify(error="date must be YYYY-MM-DD"), 400
    cells = _wan_hourly(day_start(d), day_start(d + timedelta(days=1)))
    rx, tx = [0] * 24, [0] * 24
    for (ds, hr), (r, t) in cells.items():
        if ds == d.isoformat():
            rx[hr] += r
            tx[hr] += t
    mb = lambda b: round(b / 1e6, 2)
    return jsonify(
        date=d.isoformat(),
        rx_mb=[mb(b) for b in rx],
        tx_mb=[mb(b) for b in tx],
        total_mb=[mb(a + b) for a, b in zip(rx, tx)],
        day_rx_mb=mb(sum(rx)),
        day_tx_mb=mb(sum(tx)),
        day_total_mb=mb(sum(rx) + sum(tx)),
    )


# ------------------------------------------------------- API: Wi-Fi devices
@app.route("/api/devices")
@cached(2)
def devices():
    """Every client seen in the last 7 days, with online state, live speed and today's usage."""
    week0 = day_start(date.today() - timedelta(days=6))
    today0 = day_start(date.today())
    with db() as con:
        known = con.execute(
            "SELECT id, mac, name, ip, last_seen, alias, first_seen, online_secs FROM clients "
            "WHERE last_seen >= ? ORDER BY id", (week0,)
        ).fetchall()
        today = {
            mac: (rx or 0, tx or 0)
            for mac, rx, tx in con.execute(
                "SELECT mac, SUM(rx), SUM(tx) FROM client_samples WHERE ts >= ? GROUP BY mac", (today0,)
            )
        }
    with CURRENT_LOCK:
        online = dict(CURRENT["clients"])

    out = []
    installed = int(get_setting("installed_at", 0) or 0)
    now_ts = time.time()
    for cid, mac, name, ip, last_seen, alias, first_seen, online_secs in known:
        c = online.get(mac)
        rx, tx = today.get(mac, (0, 0))
        out.append(
            {
                "mac": mac,
                "name": _name(alias, (c or {}).get("name"), name, mac),
                "alias": alias or "",
                "ip": (c or {}).get("ip") or ip or "",
                "online": c is not None,
                "signal": c["signal"] if c else None,
                "uptime": c["uptime"] if c else "",
                "last_seen": last_seen,
                "first_seen": first_seen,
                "online_secs": online_secs or 0,
                "is_new": bool(first_seen and first_seen > installed + 900 and now_ts - first_seen < 86400),
                "color_index": (cid - 1) % PALETTE_SIZE,
                "rx_mbps": round(c["rx_mbps"], 3) if c else 0,
                "tx_mbps": round(c["tx_mbps"], 3) if c else 0,
                "today_rx_gb": round(rx / 1e9, 3),
                "today_tx_gb": round(tx / 1e9, 3),
                "today_gb": round((rx + tx) / 1e9, 3),
            }
        )
    limits, month = device_limits(), month_usage()
    for o in out:
        t = today.get(o["mac"], (0, 0))
        o.update(limit_fields(o["mac"], t[0] + t[1], limits, month))
    return jsonify(out)



@app.route("/api/devices/known")
@cached(5)
def devices_known():
    """Every device in the database: names, limits, first / last seen and total time online."""
    installed = int(get_setting("installed_at", 0) or 0)
    now = time.time()
    with CURRENT_LOCK:
        online = set(CURRENT["clients"])
    with db() as con:
        rows = con.execute("SELECT id, mac, name, ip, alias, first_seen, last_seen, online_secs, limit_day_gb, limit_month_gb "
                           "FROM clients ORDER BY last_seen DESC").fetchall()
    return jsonify([{
        "mac": m, "name": _name(al, "", n, m), "hostname": n or "", "alias": al or "", "ip": ip or "",
        "color_index": (cid - 1) % PALETTE_SIZE, "online": m in online, "first_seen": fs, "last_seen": ls,
        "online_secs": os_ or 0, "is_new": bool(fs and fs > installed + 900 and now - fs < 86400),
        "limit_day_gb": ld or None, "limit_month_gb": lm or None,
    } for cid, m, n, ip, al, fs, ls, os_, ld, lm in rows])


@app.route("/api/devices/alias", methods=["POST"])
@login_required
def devices_alias():
    """Update a device: any of alias, limit_day_gb, limit_month_gb (empty / 0 = unlimited)."""
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    mac = str(body.get("mac", "")).upper()
    sets, vals = [], []
    if "alias" in body:
        sets.append("alias = ?"); vals.append(str(body["alias"] or "").strip()[:60] or None)
    for k in ("limit_day_gb", "limit_month_gb"):
        if k in body:
            try:
                v = float(body[k]) if body[k] not in ("", None) else 0.0
                if not 0 <= v <= 100000:
                    raise ValueError
            except (TypeError, ValueError):
                return jsonify(error=f"{k} must be a number of GB (empty = unlimited)"), 400
            sets.append(f"{k} = ?"); vals.append(v or None)
    if not sets:
        return jsonify(error="nothing to update"), 400
    with db() as con:
        n = con.execute(f"UPDATE clients SET {', '.join(sets)} WHERE mac = ?", (*vals, mac)).rowcount
    if not n:
        return jsonify(error="unknown device"), 404
    _cache.clear()
    _mu["t"] = _uf["t"] = 0
    return jsonify(ok=True)


@app.route("/api/devices/top")
@cached(5)
def devices_top():
    """Top talkers: ?period=today|week|month|cycle"""
    period = request.args.get("period", "today")
    today = date.today()
    if period == "today":
        sql, lo = "SELECT mac, SUM(rx), SUM(tx) FROM client_samples WHERE ts >= ? GROUP BY mac", day_start(today)
    else:
        if period == "week":
            lo = day_start(today - timedelta(days=6))
        elif period == "thisweek":
            lo = day_start(week_days("week")[0])
        elif period == "cycle":
            lo = day_start(cycle_bounds(today, int(get_setting("cycle_day", 1) or 1))[0])
        else:
            lo = day_start(today.replace(day=1))
        sql = None
    with db() as con:
        rows = con.execute(sql, (lo,)).fetchall() if sql else [(m, rx, tx) for m, (rx, tx) in _client_sums(lo).items()]
        meta = {m: (cid, n, ip, al) for cid, m, n, ip, al in con.execute("SELECT id, mac, name, ip, alias FROM clients")}
    tot = sum((rx or 0) + (tx or 0) for _, rx, tx in rows) or 1
    out = []
    for mac, rx, tx in rows:
        cid, n, ip, al = meta.get(mac, (1, "", "", ""))
        out.append({"mac": mac, "name": _name(al, "", n, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
                    "rx_gb": round((rx or 0) / 1e9, 3), "tx_gb": round((tx or 0) / 1e9, 3),
                    "total_gb": round(((rx or 0) + (tx or 0)) / 1e9, 3), "share": round(((rx or 0) + (tx or 0)) * 100 / tot, 1)})
    out.sort(key=lambda d: -d["total_gb"])
    return jsonify(period=period, total_gb=round(tot / 1e9, 3) if rows else 0, devices=out)


@app.route("/api/devices/signal")
@cached(30)
def devices_signal():
    """Hourly average signal (dBm) per device for the last N hours (default 24)."""
    hours = max(1, min(int(request.args.get("hours", 24)), 24 * 14))
    now_h = int(time.time()) - int(time.time()) % 3600
    since = now_h - hours * 3600
    with db() as con:
        rows = con.execute("SELECT h, mac, s, n FROM client_signal WHERE h >= ?", (since,)).fetchall()
        meta = {m: (cid, n, al) for cid, m, n, al in con.execute("SELECT id, mac, name, alias FROM clients")}
    stamps = list(range(since, now_h + 1, 3600))
    pos = {t: i for i, t in enumerate(stamps)}
    devs = {}
    for h, mac, sm, n in rows:
        if h in pos and n:
            cid, name, al = meta.get(mac, (1, "", ""))
            d = devs.setdefault(mac, {"name": _name(al, "", name, mac), "color_index": (cid - 1) % PALETTE_SIZE,
                                      "dbm": [None] * len(stamps)})
            d["dbm"][pos[h]] = round(sm / n, 1)
    return jsonify(ts=stamps, devices=devs)


@app.route("/api/devices/totals")
@cached(60)
def devices_totals():
    """Totals over the whole retained history (see MT_HISTORY_DAYS)."""
    with db() as con:
        wan = con.execute("SELECT MIN(h), SUM(rx), SUM(tx) FROM samples_hourly").fetchone()
        rows = con.execute("SELECT mac, MIN(h), SUM(rx), SUM(tx) FROM client_hourly GROUP BY mac").fetchall()
        meta = {m: (cid, n, ip, al) for cid, m, n, ip, al in con.execute("SELECT id, mac, name, ip, alias FROM clients")}
    devs = []
    for mac, since, rx, tx in rows:
        cid, n, ip, al = meta.get(mac, (1, "", "", ""))
        devs.append({"mac": mac, "name": _name(al, "", n, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
                     "since": since, "rx_gb": round((rx or 0) / 1e9, 2), "tx_gb": round((tx or 0) / 1e9, 2),
                     "total_gb": round(((rx or 0) + (tx or 0)) / 1e9, 2)})
    devs.sort(key=lambda d: -d["total_gb"])
    return jsonify(wan={"since": wan[0], "rx_gb": round((wan[1] or 0) / 1e9, 2), "tx_gb": round((wan[2] or 0) / 1e9, 2),
                        "total_gb": round(((wan[1] or 0) + (wan[2] or 0)) / 1e9, 2)}, devices=devs,
                   history_days=HISTORY_DAYS)


@app.route("/api/devices/week")
@cached(15)
def devices_week():
    """Daily total (download + upload, GB) per device: ?view=week (default) | last | rolling."""
    days = week_days(_view())
    pos = {d.isoformat(): i for i, d in enumerate(days)}
    rows = _client_hourly(day_start(days[0]), day_start(days[-1] + timedelta(days=1)))
    sums = {}
    for h, mac, rx, tx in rows:
        d = datetime.fromtimestamp(h).date().isoformat()
        if d in pos:
            arr = sums.setdefault(mac, [0] * 7)
            arr[pos[d]] += (rx or 0) + (tx or 0)
    devs = {mac: [round(v / 1e9, 3) for v in arr] for mac, arr in sums.items()}
    return jsonify(
        days=[{"date": d.isoformat(), "weekday": d.strftime("%a"), "future": d > date.today()} for d in days],
        devices=devs,
    )


@app.route("/api/devices/hourly")
@cached(15)
def devices_hourly():
    """Hour-by-hour usage (MB) per device for one day: /api/devices/hourly?date=YYYY-MM-DD"""
    try:
        day = date.fromisoformat(request.args.get("date", date.today().isoformat()))
    except ValueError:
        return jsonify(error="date must be YYYY-MM-DD"), 400
    rows = _client_hourly(day_start(day), day_start(day + timedelta(days=1)))
    devs = {}
    for h, mac, rx, tx in rows:
        t = datetime.fromtimestamp(h)
        if t.date() != day:
            continue
        d = devs.setdefault(mac, {"rx_mb": [0.0] * 24, "tx_mb": [0.0] * 24})
        d["rx_mb"][t.hour] = round((rx or 0) / 1e6, 2)
        d["tx_mb"][t.hour] = round((tx or 0) / 1e6, 2)
    return jsonify(date=day.isoformat(), devices=devs)


@app.route("/api/devices/live")
@cached(2)
def devices_live():
    """Recent speed (Mbps) per device. Lists are aligned with `ts`; null = device not connected."""
    minutes = min(int(request.args.get("minutes", 15)), 180)
    since = int(time.time()) - minutes * 60
    with db() as con:
        rows = con.execute(
            "SELECT ts, mac, dt, rx, tx FROM client_samples WHERE ts >= ? ORDER BY ts", (since,)
        ).fetchall()
    stamps = sorted({r[0] for r in rows})
    where = {t: i for i, t in enumerate(stamps)}
    devs = {}
    for ts, mac, dt, rx, tx in rows:
        d = devs.setdefault(mac, {"rx_mbps": [None] * len(stamps), "tx_mbps": [None] * len(stamps)})
        d["rx_mbps"][where[ts]] = round(rx * 8 / dt / 1e6, 3)
        d["tx_mbps"][where[ts]] = round(tx * 8 / dt / 1e6, 3)
    return jsonify(ts=stamps, devices=devs)


# ------------------------------------------------------- API: month history
def _month_range(arg):
    """'YYYY-MM' -> (first day, first day of next month); default = current month."""
    try:
        first = datetime.strptime(arg, "%Y-%m").date() if arg else date.today().replace(day=1)
    except ValueError:
        return None
    nxt = (first.replace(day=28) + timedelta(days=4)).replace(day=1)
    return first, nxt


@app.route("/history")
def history_page():
    return send_from_directory(BASE, "history.html")


@app.route("/api/months")
@cached(30)
def months():
    """Months that have data (newest first), for the month picker."""
    with db() as con:
        lo = con.execute("SELECT MIN(h) FROM samples_hourly").fetchone()[0]
        lo2 = con.execute("SELECT MIN(h) FROM client_hourly").fetchone()[0]
    starts = [x for x in (lo, lo2) if x]
    first = datetime.fromtimestamp(min(starts)).date().replace(day=1) if starts else date.today().replace(day=1)
    out, d = [], date.today().replace(day=1)
    while d >= first:
        out.append(d.strftime("%Y-%m"))
        d = (d - timedelta(days=1)).replace(day=1)
    return jsonify(months=out, history_days=HISTORY_DAYS)


def _wan_month(first, nxt):
    cells = _wan_hourly(day_start(first), day_start(nxt))
    tot = {}
    for (d, _), (rx, tx) in cells.items():
        a = tot.get(d, (0, 0))
        tot[d] = (a[0] + rx, a[1] + tx)
    days, d = [], first
    while d < nxt:
        rx, tx = tot.get(d.isoformat(), (0, 0))
        days.append({"date": d.isoformat(), "weekday": d.strftime("%a"), "rx_gb": round(rx / 1e9, 3),
                     "tx_gb": round(tx / 1e9, 3), "total_gb": round((rx + tx) / 1e9, 3)})
        d += timedelta(days=1)
    return days


def _name(alias, live, stored, mac):
    return alias or live or stored or mac


def _devices_month(first, nxt):
    n = (nxt - first).days
    rows = _client_hourly(day_start(first), day_start(nxt))
    with db() as con:
        meta = {m: (cid, name, ip, alias) for cid, m, name, ip, alias in
                con.execute("SELECT id, mac, name, ip, alias FROM clients")}
    sums = {}
    for h, mac, rx, tx in rows:
        d = datetime.fromtimestamp(h).date()
        if first <= d < nxt:
            a = sums.setdefault(mac, {"rx": [0] * n, "tx": [0] * n})
            a["rx"][(d - first).days] += rx or 0
            a["tx"][(d - first).days] += tx or 0
    devs = {}
    for mac, a in sums.items():
        cid, name, ip, alias = meta.get(mac, (1, "", "", ""))
        devs[mac] = {
            "name": _name(alias, "", name, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
            "daily_gb": [round((x + y) / 1e9, 3) for x, y in zip(a["rx"], a["tx"])],
            "daily_rx": a["rx"], "daily_tx": a["tx"],
            "rx_gb": round(sum(a["rx"]) / 1e9, 3), "tx_gb": round(sum(a["tx"]) / 1e9, 3),
            "total_gb": round((sum(a["rx"]) + sum(a["tx"])) / 1e9, 3),
        }
    return [(first + timedelta(days=i)).isoformat() for i in range(n)], devs


@app.route("/api/month")
@cached(30)
def month_wan():
    """WAN totals per day for one month: /api/month?month=YYYY-MM  (GB)."""
    r = _month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days = _wan_month(*r)
    return jsonify(month=r[0].strftime("%Y-%m"), days=days,
                   rx_gb=round(sum(x["rx_gb"] for x in days), 3),
                   tx_gb=round(sum(x["tx_gb"] for x in days), 3),
                   total_gb=round(sum(x["total_gb"] for x in days), 3))


@app.route("/api/devices/month")
@cached(30)
def devices_month():
    """Per-device daily totals (download + upload, GB) for one month: ?month=YYYY-MM"""
    r = _month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days, devs = _devices_month(*r)
    for d in devs.values():
        d.pop("daily_rx"), d.pop("daily_tx")
    return jsonify(month=r[0].strftime("%Y-%m"), days=days, devices=devs)


# ------------------------------------------------------------ CSV export
def _csv(filename, header, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


@app.route("/export/wan-daily.csv")
def export_wan_daily():
    r = _month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days = _wan_month(*r)
    return _csv(f"wan-daily-{r[0]:%Y-%m}.csv", ["date", "weekday", "download_gb", "upload_gb", "total_gb"],
                [[d["date"], d["weekday"], d["rx_gb"], d["tx_gb"], d["total_gb"]] for d in days])


@app.route("/export/devices-daily.csv")
def export_devices_daily():
    r = _month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days, devs = _devices_month(*r)
    rows = []
    for mac, d in devs.items():
        for i, day in enumerate(days):
            rows.append([day, mac, d["name"], d["ip"], round(d["daily_rx"][i] / 1e9, 4),
                         round(d["daily_tx"][i] / 1e9, 4)])
    return _csv(f"devices-daily-{r[0]:%Y-%m}.csv",
                ["date", "mac", "name", "ip", "download_gb", "upload_gb"], rows)


@app.route("/export/hourly.csv")
def export_hourly():
    r = _month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    lo, hi = day_start(r[0]), day_start(r[1])
    rows = []
    with db() as con:
        names = {m: _name(al, "", n, m) for m, n, al in con.execute("SELECT mac, name, alias FROM clients")}
        for h, rx, tx in con.execute("SELECT h, rx, tx FROM samples_hourly WHERE h >= ? AND h < ? ORDER BY h", (lo, hi)):
            rows.append(["wan", "", "", datetime.fromtimestamp(h).strftime("%Y-%m-%d %H:00"), round(rx / 1e6, 2), round(tx / 1e6, 2)])
        for h, mac, rx, tx in con.execute("SELECT h, mac, rx, tx FROM client_hourly WHERE h >= ? AND h < ? ORDER BY h, mac", (lo, hi)):
            rows.append(["device", mac, names.get(mac, mac), datetime.fromtimestamp(h).strftime("%Y-%m-%d %H:00"),
                         round(rx / 1e6, 2), round(tx / 1e6, 2)])
    return _csv(f"hourly-{r[0]:%Y-%m}.csv", ["scope", "mac", "name", "hour", "download_mb", "upload_mb"], rows)


# --------------------------------------------------------- WAN analytics
def cycle_bounds(today, day):
    day = max(1, min(28, day))
    start = today.replace(day=day) if today.day >= day else (today.replace(day=1) - timedelta(days=1)).replace(day=day)
    nxt = (start.replace(day=28) + timedelta(days=4)).replace(day=day)
    return start, nxt


def _sum_hourly(lo, hi):
    """WAN (rx, tx) bytes in [lo, hi). Whole hours come from the hourly roll-up; the partial hours at either
    end come from the raw samples, so the range starts exactly at local midnight even in half-hour time zones."""
    a, b = -(-lo // 3600) * 3600, hi - hi % 3600
    with db() as con:
        if a >= b:
            r = con.execute("SELECT SUM(rx), SUM(tx) FROM samples WHERE ts >= ? AND ts < ?", (int(lo), int(hi))).fetchone()
            return r[0] or 0, r[1] or 0
        rx, tx = con.execute("SELECT SUM(rx), SUM(tx) FROM samples_hourly WHERE h >= ? AND h < ?", (a, b)).fetchone()
        rx, tx = rx or 0, tx or 0
        for x, y in ((lo, a), (b, hi)):
            r = con.execute("SELECT SUM(rx), SUM(tx) FROM samples WHERE ts >= ? AND ts < ?", (int(x), int(y))).fetchone()
            rx += r[0] or 0
            tx += r[1] or 0
    return rx, tx


def _client_sums(lo, macs=None):
    """{mac: (rx, tx)} for Wi-Fi clients from `lo` (a local midnight) until now. Whole hours come from the hourly
    roll-up and the partial first hour from the raw samples, so the period starts exactly at `lo`."""
    a = -(-lo // 3600) * 3600
    mf, mp = (f" AND mac IN ({','.join('?' * len(macs))})", list(macs)) if macs else ("", [])
    out = {}
    with db() as con:
        for tbl, col, lo_, hi_ in (("client_hourly", "h", a, None), ("client_samples", "ts", lo, a)):
            cond, prm = (f"{col} >= ?", [lo_]) if hi_ is None else (f"{col} >= ? AND {col} < ?", [lo_, hi_])
            if hi_ is not None and lo_ >= hi_:
                continue
            for mac, rx, tx in con.execute(f"SELECT mac, SUM(rx), SUM(tx) FROM {tbl} WHERE {cond}{mf} GROUP BY mac", [*prm, *mp]):
                o = out.get(mac, (0, 0))
                out[mac] = (o[0] + (rx or 0), o[1] + (tx or 0))
    return out


def _sum_raw(lo, hi):
    with db() as con:
        r = con.execute("SELECT SUM(rx + tx) FROM samples WHERE ts >= ? AND ts < ?", (int(lo), int(hi))).fetchone()
    return r[0] or 0


def _pct(a, b):
    return round((a - b) * 100 / b, 1) if b else None


_wanip_try = 0
_RE_IPNUM = re.compile(r'<div class="ip">\s*([0-9a-fA-F:.]{3,45})\s*</div>')


def _fetch_ip(url, parse):
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(req, timeout=8) as r:
        body = r.read(200000).decode("utf-8", "replace")
    return parse(body)


def fetch_public_ip():
    """The NATed (public) address as seen from the internet, from ifconfig.me."""
    def parse(b):
        ip = b.strip()
        if not re.fullmatch(r"[0-9a-fA-F:.]{3,45}", ip):
            raise ValueError("unexpected reply")
        return ip
    return _fetch_ip("https://ifconfig.me/ip", parse)


def fetch_internal_ip():
    """The address as seen from inside the national network, from ipnumberia.com."""
    def parse(b):
        m = _RE_IPNUM.search(b)
        if not m:
            raise ValueError("address not found on page")
        return m.group(1)
    return _fetch_ip("https://ipnumberia.com/", parse)


def _ip_country(ip):
    """Two-letter country code of a public IP from the offline owner list (nothing is asked online). "" if unknown."""
    off = asn_lookup(ip)
    return off["country"].upper() if off else ""


def _log_ip(key, ip, now):
    log = json.loads(get_setting(key, "[]") or "[]")
    changed = not log or log[0]["ip"] != ip
    if changed:
        log = [{"ip": ip, "ts": now}] + log
    keep = cfg_all()["wanip_keep"]
    changed = changed or len(log) > keep
    log = log[:keep]
    for e in log:                                   # fill in the country of any entry that lacks one (new or older)
        if not e.get("cc"):                          # from the offline owner list; tried again until it is loaded
            cc = _ip_country(e["ip"])
            if cc:
                e["cc"] = cc
                changed = True
    if changed:
        set_setting(key, json.dumps(log))


@app.route("/api/wan/ip")
def wan_ip_api():
    """Public IP (ifconfig.me) and internal NAT IP (ipnumberia.com), each looked up at most every `rf_wanip`
    seconds, with the last `wanip_keep` addresses of each."""
    global _wanip_try
    now = int(time.time())
    if now - _wanip_try >= max(60, cfg_all()["rf_wanip"]):
        _wanip_try = now
        for key, fn in (("wan_ip_log", fetch_public_ip), ("wan_ip_int_log", fetch_internal_ip)):
            try:
                _log_ip(key, fn(), now)
            except Exception as exc:
                print(f"IP lookup failed ({key}):", exc)
    keep = cfg_all()["wanip_keep"]
    log = json.loads(get_setting("wan_ip_log", "[]") or "[]")[:keep]
    ilog = json.loads(get_setting("wan_ip_int_log", "[]") or "[]")[:keep]
    return jsonify(wan_ip=log[0]["ip"] if log else "", wan_iface=IFACE, history=log,
                   int_ip=ilog[0]["ip"] if ilog else "", int_history=ilog)


@app.route("/api/wan/summary")
@cached(10)
def wan_summary():
    """Billing-cycle usage + projection + cap, and today compared with yesterday / last week."""
    now, today = time.time(), date.today()
    cap = float(get_setting("cap_gb", 0) or 0)
    cday = int(get_setting("cycle_day", 1) or 1)
    start, end = cycle_bounds(today, cday)
    pstart, _ = cycle_bounds(start - timedelta(days=1), cday)
    lo, hi = day_start(start), day_start(end)
    rx, tx = _sum_hourly(lo, hi)
    prx, ptx = _sum_hourly(day_start(pstart), lo)
    elapsed = max(now - lo, 1)
    used = (rx + tx) / 1e9
    proj = used * (hi - lo) / elapsed if elapsed >= 86400 else None

    t0 = day_start(today)
    el = now - t0
    y0, w0 = day_start(today - timedelta(days=1)), day_start(today - timedelta(days=7))
    today_v = _sum_raw(t0, now + 1)
    y_same, w_same = _sum_raw(y0, y0 + el), _sum_raw(w0, w0 + el)
    return jsonify(
        cycle={"start": start.isoformat(), "end": end.isoformat(), "days_left": (end - today).days,
               "used_gb": round(used, 2), "rx_gb": round(rx / 1e9, 2), "tx_gb": round(tx / 1e9, 2),
               "previous_gb": round((prx + ptx) / 1e9, 2), "projected_gb": round(proj, 1) if proj else None,
               "cap_gb": cap, "cap_pct": round(used * 100 / cap, 1) if cap else None},
        today={"gb": round(today_v / 1e9, 3), "yesterday_same_time_gb": round(y_same / 1e9, 3),
               "yesterday_gb": round(_sum_raw(y0, t0) / 1e9, 3), "last_week_same_time_gb": round(w_same / 1e9, 3),
               "vs_yesterday_pct": _pct(today_v, y_same), "vs_last_week_pct": _pct(today_v, w_same)})


@app.route("/api/peak")
@cached(10)
def api_peak():
    try:
        d = date.fromisoformat(request.args.get("date", date.today().isoformat()))
    except ValueError:
        return jsonify(error="date must be YYYY-MM-DD"), 400
    lo, hi = day_start(d), day_start(d + timedelta(days=1))
    out = {"date": d.isoformat()}
    with db() as con:
        for key, col in (("rx", "rx"), ("tx", "tx")):
            r = con.execute(f"SELECT ts, {col} * 8.0 / dt / 1e6 AS m FROM samples WHERE ts >= ? AND ts < ? "
                            f"ORDER BY m DESC LIMIT 1", (lo, hi)).fetchone()
            out[key + "_mbps"], out[key + "_ts"] = (round(r[1], 2), r[0]) if r else (0, None)
    return jsonify(out)


def _heat_params(args):
    days = max(1, min(int(args.get("days", 7)), 180))      # 1 = today only
    metric = args.get("metric", "total")
    metric = metric if metric in ("total", "rx", "tx") else "total"
    measure = "speed" if args.get("measure") == "speed" else "volume"
    mode = "total" if args.get("mode") == "total" else "avg"
    device = [m for m in re.split(r"[,;\s]+", str(args.get("device", "")).upper()) if m]       # one or more MACs, combined
    if len(device) > 50 or not all(re.fullmatch(r"[0-9A-F:]{11,17}", m) for m in device):
        raise ValueError("bad device")
    device = sorted(set(device))
    if measure == "speed":                        # speed needs the raw samples, which are kept for less time
        days = min(days, WIFI_KEEP_DAYS if device else KEEP_DAYS)
    return days, metric, measure, mode, device


def _heat_values(days, metric, measure, device):
    """[(start of hour, value)]; value is MB (volume) or the highest Mbps seen in that hour (speed)."""
    since = day_start(date.today() - timedelta(days=days - 1))
    extra, params = ((f" AND mac IN ({','.join('?' * len(device))})", (since, *device)) if device else ("", (since,)))
    with db() as con:
        if measure == "volume":
            if not device:
                hi = day_start(date.today() + timedelta(days=1))
                cells = _wan_hourly(since, hi)
                pick = {"total": lambda r, t: r + t, "rx": lambda r, t: r, "tx": lambda r, t: t}[metric]
                return [(day_start(date.fromisoformat(ds)) + hr * 3600, pick(r, t) / 1e6) for (ds, hr), (r, t) in cells.items()]
            rows = [(h, rx, tx) for h, _, rx, tx in _client_hourly(since, day_start(date.today() + timedelta(days=1)), device)]
            pick = {"total": lambda r, t: r + t, "rx": lambda r, t: r, "tx": lambda r, t: t}[metric]
            return [(h, pick(r or 0, t or 0) / 1e6) for h, r, t in rows]
        expr = {"total": "(rx + tx)", "rx": "rx", "tx": "tx"}[metric]
        table = "client_samples" if device else "samples"
        # several devices: add their speeds together at each poll, then take the highest in each hour
        rows = con.execute(f"SELECT ts - ts % 3600, MAX(s) FROM (SELECT ts, SUM({expr} * 8.0 / dt) / 1e6 AS s FROM {table} "
                           f"WHERE ts >= ?{extra} GROUP BY ts) GROUP BY 1", params).fetchall()
        return [(h, v or 0) for h, v in rows]


def _heat_grid(days, metric, measure, mode, device):
    """(grid[7][24], weekday-dates-with-data) for one measure."""
    cells = [[[] for _ in range(24)] for _ in range(7)]
    seen = [set() for _ in range(7)]
    for h, v in _heat_values(days, metric, measure, device):
        t = datetime.fromtimestamp(h)
        cells[t.weekday()][t.hour].append(v)
        seen[t.weekday()].add(t.date())

    def agg(lst, w):
        if not lst:
            return 0
        if measure == "volume":
            return sum(lst) / (max(1, len(seen[w])) if mode == "avg" else 1)
        return sum(lst) / len(lst) if mode == "avg" else max(lst)
    return [[round(agg(cells[w][h], w), 2) for h in range(24)] for w in range(7)], seen


@app.route("/api/wan/heatmap")
@cached(30)
def wan_heatmap():
    """Weekday x hour grid. Options: days, metric (total|rx|tx), measure (volume|speed),
    mode (avg|total), device (MAC, empty = whole WAN). `alt_grid` holds the other measure."""
    try:
        days, metric, measure, mode, device = _heat_params(request.args)
    except ValueError:
        return jsonify(error="bad parameters"), 400
    grid, seen = _heat_grid(days, metric, measure, mode, device)
    other = "speed" if measure == "volume" else "volume"
    odays = min(days, (WIFI_KEEP_DAYS if device else KEEP_DAYS)) if other == "speed" else days
    alt_grid, _ = _heat_grid(odays, metric, other, mode, device)
    comb = sum if measure == "volume" else max
    row_tot = [round(comb(r), 2) for r in grid]
    col_tot = [round(comb([grid[w][h] for w in range(7)]), 2) for h in range(24)]
    flat = sorted(((grid[w][h], w, h) for w in range(7) for h in range(24) if seen[w]), reverse=True)
    slot = lambda x: {"value": x[0], "alt": alt_grid[x[1]][x[2]], "weekday": x[1], "hour": x[2]}
    top = [slot(x) for x in flat[:5] if x[0] > 0]
    total = sum(col_tot)
    name = None
    if device:
        with db() as con:
            rows = {m: (n, al) for m, n, al in con.execute(
                f"SELECT mac, name, alias FROM clients WHERE mac IN ({','.join('?' * len(device))})", device)}
        name = ", ".join(_name(rows[m][1], "", rows[m][0], m) if m in rows else m for m in device)
    return jsonify(days=days, metric=metric, measure=measure, mode=mode, device=device, device_name=name,
                   unit="MB" if measure == "volume" else "Mbps", alt_unit="Mbps" if measure == "volume" else "MB",
                   week_start=cfg_all()["week_start"], grid=grid, alt_grid=alt_grid, row_totals=row_tot, col_totals=col_tot,
                   top=top, busiest=top[0] if top else None, quietest=slot(flat[-1]) if flat else None,
                   evening_pct=round(sum(col_tot[18:]) * 100 / total) if measure == "volume" and total else None)


@app.route("/api/wan/heatmap/slot")
@cached(30)
def wan_heatmap_slot():
    """One weekday + hour across the recent weeks (what you get when clicking a cell)."""
    try:
        days, metric, measure, _, device = _heat_params(request.args)
        wd, hr = int(request.args["weekday"]), int(request.args["hour"])
        if not (0 <= wd <= 6 and 0 <= hr <= 23):
            raise ValueError
    except (ValueError, KeyError):
        return jsonify(error="bad parameters"), 400
    other = "speed" if measure == "volume" else "volume"
    def pick(m):
        d = {}
        for h, v in _heat_values(min(days, (WIFI_KEEP_DAYS if device else KEEP_DAYS)) if m == "speed" else days, metric, m, device):
            t = datetime.fromtimestamp(h)
            if t.weekday() == wd and t.hour == hr:
                d[t.date().isoformat()] = round(v, 2)
        return d
    main, alt = pick(measure), pick(other)
    out = [{"date": d, "value": v, "alt": alt.get(d)} for d, v in main.items()]
    out.sort(key=lambda x: x["date"], reverse=True)
    return jsonify(weekday=wd, hour=hr, unit="MB" if measure == "volume" else "Mbps",
                   alt_unit="Mbps" if measure == "volume" else "MB", days=days, items=out)


@app.route("/api/outages")
@cached(10)
def api_outages():
    days = max(1, min(int(request.args.get("days", 30)), 400))
    since = int(time.time()) - days * 86400
    with db() as con:
        rows = con.execute("SELECT start_ts, end_ts FROM outages WHERE start_ts >= ? OR end_ts IS NULL "
                           "ORDER BY start_ts DESC LIMIT 200", (since,)).fetchall()
    now = int(time.time())
    out = [{"start": a, "end": b, "seconds": (b or now) - a, "ongoing": b is None} for a, b in rows]
    return jsonify(outages=out, count=len(out), total_seconds=sum(o["seconds"] for o in out), days=days)


# ------------------------------------------------------- API: database browser / cleanup
DB_TABLES = {   # table -> (ORDER BY for newest first, time column used for the date range)
    "samples":         ("ts DESC", "ts"),
    "samples_hourly":  ("h DESC", "h"),
    "client_samples":  ("ts DESC, mac", "ts"),
    "client_hourly":   ("h DESC, mac", "h"),
    "samples_q":       ("q DESC", "q"),
    "client_q":        ("q DESC, mac", "q"),
    "clients":         ("id", "last_seen"),
    "latency":         ("ts DESC, tgt", "ts"),
    "dns_latency":     ("ts DESC, res, kind", "ts"),
    "dns_router":      ("ts DESC", "ts"),
}
MONTH_TABLES = ("samples", "samples_hourly", "samples_q", "client_samples", "client_hourly", "client_q", "latency",
                "dns_latency", "dns_router")


@app.route("/database")
@login_required
def database_page():
    return send_from_directory(BASE, "database.html")


def _file_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _table_bytes(con, name):
    try:
        return con.execute("SELECT SUM(pgsize) FROM dbstat WHERE name = ?", (name,)).fetchone()[0] or 0
    except sqlite3.Error:
        return None            # dbstat not compiled in


@app.route("/api/db/tables")
@login_required
def db_tables():
    out = []
    with db() as con:
        for name, (_, tcol) in DB_TABLES.items():
            n, lo, hi = con.execute(f"SELECT COUNT(*), MIN({tcol}), MAX({tcol}) FROM {name}").fetchone()
            out.append({"name": name, "rows": n, "oldest": lo, "newest": hi, "bytes": _table_bytes(con, name)})
    return jsonify(tables=out, file_bytes=_file_size(DB_PATH), wal_bytes=_file_size(DB_PATH + "-wal"),
                   path=DB_PATH)


@app.route("/api/db/rows")
@login_required
def db_rows():
    table = request.args.get("table", "")
    if table not in DB_TABLES:
        return jsonify(error="unknown table"), 400
    limit = max(1, min(int(request.args.get("limit", 100)), 500))
    offset = max(0, int(request.args.get("offset", 0)))
    with db() as con:
        total = con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        cur = con.execute(f"SELECT * FROM {table} ORDER BY {DB_TABLES[table][0]} LIMIT ? OFFSET ?",
                          (limit, offset))
        cols = [c[0] for c in cur.description]
        rows = cur.fetchall()
    return jsonify(table=table, columns=cols, rows=rows, total=total, offset=offset, limit=limit)


@app.route("/api/db/months")
@login_required
def db_months():
    """Row counts (and an estimate of the disk space) per month, for the cleanup list."""
    with db() as con:
        lows = [r[0] for r in (con.execute("SELECT MIN(ts) FROM samples").fetchone(),
                               con.execute("SELECT MIN(h) FROM samples_hourly").fetchone(),
                               con.execute("SELECT MIN(ts) FROM client_samples").fetchone(),
                               con.execute("SELECT MIN(h) FROM client_hourly").fetchone()) if r[0]]
        if not lows:
            return jsonify(months=[])
        first = datetime.fromtimestamp(min(lows)).date().replace(day=1)
        totals = {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in MONTH_TABLES}
        tbytes = {t: _table_bytes(con, t) for t in MONTH_TABLES}
        fsize = _file_size(DB_PATH)
        all_rows = sum(totals.values()) or 1
        months_out, d = [], date.today().replace(day=1)
        while d >= first:
            nxt = (d.replace(day=28) + timedelta(days=4)).replace(day=1)
            lo, hi = day_start(d), day_start(nxt)
            counts, est = {}, 0.0
            for t in MONTH_TABLES:
                col = DB_TABLES[t][1]
                c = con.execute(f"SELECT COUNT(*) FROM {t} WHERE {col} >= ? AND {col} < ?", (lo, hi)).fetchone()[0]
                counts[t] = c
                if totals[t]:
                    est += (tbytes[t] if tbytes[t] is not None else fsize * totals[t] / all_rows) * c / totals[t]
            months_out.append({"month": d.strftime("%Y-%m"), "rows": counts, "total_rows": sum(counts.values()),
                               "est_bytes": int(est), "current": d == date.today().replace(day=1)})
            d = (d - timedelta(days=1)).replace(day=1)
    return jsonify(months=[m for m in months_out if m["total_rows"] > 0])


@app.route("/api/db/delete", methods=["POST"])
@login_required
def db_delete():
    """Delete all samples of the given months, then VACUUM to give the disk space back.
    Body: {"months": ["2026-05", ...], "confirm": "DELETE"}   (login required)"""
    if not request.is_json:                       # blocks cross-site form posts
        return jsonify(error="JSON body required"), 415
    body = request.get_json(silent=True) or {}
    if body.get("confirm") != "DELETE":
        return jsonify(error='Type DELETE to confirm'), 400
    ranges = []
    for m in body.get("months") or []:
        r = _month_range(str(m))
        if not r:
            return jsonify(error=f"bad month {m!r}"), 400
        ranges.append((m, day_start(r[0]), day_start(r[1])))
    if not ranges:
        return jsonify(error="no months selected"), 400

    before = _file_size(DB_PATH) + _file_size(DB_PATH + "-wal")
    deleted = {t: 0 for t in MONTH_TABLES}
    with db() as con:
        for _, lo, hi in ranges:
            for t in MONTH_TABLES:
                col = DB_TABLES[t][1]
                deleted[t] += con.execute(f"DELETE FROM {t} WHERE {col} >= ? AND {col} < ?", (lo, hi)).rowcount
        # forget devices that now have no data at all and are not connected
        con.execute("""DELETE FROM clients WHERE mac NOT IN (SELECT DISTINCT mac FROM client_hourly)
                       AND mac NOT IN (SELECT DISTINCT mac FROM client_samples)
                       AND last_seen < ?""", (int(time.time()) - 3600,))
    vacuum_error = None
    try:                                         # VACUUM cannot run inside a transaction
        con = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        con.execute("VACUUM")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.close()
    except sqlite3.Error as exc:
        vacuum_error = str(exc)
    _cache.clear()
    after = _file_size(DB_PATH) + _file_size(DB_PATH + "-wal")
    print(f"Database cleanup: removed {[m for m, _, _ in ranges]} rows={deleted} "
          f"size {before} -> {after} bytes")
    return jsonify(ok=True, deleted=deleted, bytes_before=before, bytes_after=after, vacuum_error=vacuum_error)


@app.route("/api/db/backup")
@login_required
def db_backup():
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    src = sqlite3.connect(DB_PATH, timeout=30)
    dst = sqlite3.connect(tmp)
    try:
        src.backup(dst)                         # consistent copy even while the pollers write
    finally:
        dst.close()
        src.close()

    @after_this_request
    def cleanup(resp):
        try:
            os.remove(tmp)
        except OSError:
            pass
        return resp
    return send_file(tmp, as_attachment=True, download_name=f"usage-{datetime.now():%Y%m%d-%H%M}.db")


# ------------------------------------------------------------- NetFlow: top sites / apps per device
# The router exports flow records (NetFlow v5 / v9 or IPFIX) to this host. Each flow is matched to a Wi-Fi device
# by its IP address and added to hourly totals per (device, remote IP, protocol, service port).
# Remote IPs are turned into site names from the router's DNS cache and, failing that, reverse DNS.
NF_PORT = int(os.getenv("MT_NETFLOW_PORT", "2055"))
_nf = {"on": False, "listening": False, "pkts": 0, "flows": 0, "bytes": 0, "last": 0, "exporters": {},
       "versions": set(), "err": "", "notpl": 0, "dns": "", "dns_ts": 0}
_nf_buf = {}               # (hour, mac, remote ip, proto, port) -> [download bytes, upload bytes]
_nf_lock = threading.Lock()
_nf_tpl = {}               # (exporter ip, observation domain, template id) -> [(field id, length)]
_nf_ips = {"ts": 0, "map": {}}
_NF_WANT = {1, 4, 7, 8, 11, 12, 23, 27, 28, 85}      # bytes, protocol, ports, addresses (v4 + v6)


def _nf_ipmap():
    """{IP: MAC} of the known Wi-Fi devices, refreshed every 30 seconds."""
    if time.time() - _nf_ips["ts"] > 30:
        try:
            with db() as con:
                m = {ip: mac for mac, ip in con.execute("SELECT mac, ip FROM clients WHERE ip IS NOT NULL AND ip != ''")}
            _nf_ips.update(ts=time.time(), map=m)
        except sqlite3.Error:
            pass
    return _nf_ips["map"]


def _nf_account(src, dst, sport, dport, proto, nbytes, now):
    m = _nf_ipmap()
    ms, md = m.get(src), m.get(dst)
    if ms and not md:
        mac, remote, rport, up = ms, dst, dport, True
    elif md and not ms:
        mac, remote, rport, up = md, src, sport, False
    else:
        return                                              # LAN-to-LAN, the router itself, or an unknown device
    try:
        ra = ipaddress.ip_address(remote)
    except ValueError:
        return
    if not ra.is_global or ra.is_multicast:                 # only real internet destinations count as "sites"
        return
    port = rport if proto in (6, 17) and rport < 10000 else 0
    key = ((now - now % 3600), mac, remote, proto, port)
    with _nf_lock:
        e = _nf_buf.setdefault(key, [0, 0])
        e[1 if up else 0] += nbytes
    _nf["bytes"] += nbytes


def _nf_record(rec, mult, now):
    src, dst = rec.get(8) or rec.get(27), rec.get(12) or rec.get(28)
    b = rec.get(1) or rec.get(85) or rec.get(23)
    if not src or not dst or not b:
        return
    try:
        s, d = str(ipaddress.ip_address(bytes(src))), str(ipaddress.ip_address(bytes(dst)))
    except ValueError:
        return
    _nf["flows"] += 1
    _nf_account(s, d, int.from_bytes(rec.get(7, b""), "big"), int.from_bytes(rec.get(11, b""), "big"),
                rec[4][0] if rec.get(4) else 0, int.from_bytes(b, "big") * mult, now)


def _nf_templates(body, ipfix):
    out, i = {}, 0
    while i + 4 <= len(body):
        tid, cnt = struct.unpack_from("!HH", body, i)
        i += 4
        fields = []
        for _ in range(cnt):
            if i + 4 > len(body):
                return out
            ft, fl = struct.unpack_from("!HH", body, i)
            i += 4
            if ipfix and ft & 0x8000:                       # enterprise-specific field: keep its length, ignore its meaning
                i += 4
                ft = -1
            fields.append((ft, fl))
        if tid >= 256:
            out[tid] = fields
    return out


def _nf_data(body, fields):
    fixed = all(fl != 0xFFFF for _, fl in fields)
    size = sum(fl for _, fl in fields)
    i = 0
    while len(body) - i >= 4 and (not fixed or len(body) - i >= size):
        rec, j = {}, i
        for ft, fl in fields:
            if fl == 0xFFFF:                                # IPFIX variable-length field
                if j >= len(body):
                    return
                fl, j = body[j], j + 1
                if fl == 255:
                    if j + 2 > len(body):
                        return
                    fl, j = struct.unpack_from("!H", body, j)[0], j + 2
            if j + fl > len(body):
                return
            if ft in _NF_WANT:
                rec[ft] = body[j:j + fl]
            j += fl
        if j == i:
            return
        yield rec
        i = j


def _nf_packet(data, exporter):
    now = int(time.time())
    ver = struct.unpack_from("!H", data, 0)[0]
    _nf["versions"].add(ver)
    if ver == 5:
        count, = struct.unpack_from("!H", data, 2)
        interval = struct.unpack_from("!H", data, 22)[0] & 0x3FFF
        mult = max(1, interval)                             # sampled export: scale the counters back up
        for k in range(min(count, (len(data) - 24) // 48)):
            (src, dst, _nh, _in, _out, _pk, octets, _f, _l, sport, dport, _p, _fl, proto,
             *_rest) = struct.unpack_from("!4s4s4sHHIIIIHHBBBBHHBBH", data, 24 + 48 * k)
            _nf["flows"] += 1
            _nf_account(str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst)), sport, dport, proto, octets * mult, now)
        return
    if ver == 9:
        domain, i, end, tset = struct.unpack_from("!I", data, 16)[0], 20, len(data), 0
    elif ver == 10:
        domain, i, end, tset = struct.unpack_from("!I", data, 12)[0], 16, min(len(data), struct.unpack_from("!H", data, 2)[0]), 2
    else:
        return
    while i + 4 <= end:
        sid, slen = struct.unpack_from("!HH", data, i)
        if slen < 4:
            break
        body, i = data[i + 4:i + slen], i + slen
        if sid == tset:
            for tid, fields in _nf_templates(body, ver == 10).items():
                _nf_tpl[(exporter, domain, tid)] = fields
        elif sid >= 256:
            fields = _nf_tpl.get((exporter, domain, sid))
            if fields is None:
                _nf["notpl"] += 1                           # data arrived before its template; the router resends templates
                continue
            for rec in _nf_data(body, fields):
                _nf_record(rec, 1, now)


def _nf_flush():
    with _nf_lock:
        items = list(_nf_buf.items())
        _nf_buf.clear()
    if not items:
        return
    with nf_db() as con:
        con.executemany(
            "INSERT INTO nf_hourly (h, mac, ip, proto, port, rx, tx) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(h, mac, ip, proto, port) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx",
            [(h, mac, ip, proto, port, rx, tx) for (h, mac, ip, proto, port), (rx, tx) in items])


def netflow_listener():
    """Listens on UDP while 'NetFlow' is switched on in Settings; stops listening when it is switched off."""
    sock, last_check, last_flush = None, 0, time.time()
    while True:
        now = time.time()
        if now - last_check > 3:
            last_check = now
            try:
                _nf["on"] = get_setting("nf_on", "0") == "1"
            except sqlite3.Error:
                _nf["on"] = False
        if _nf["on"] and sock is None:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("0.0.0.0", NF_PORT))
                sock.settimeout(2)
                _nf.update(listening=True, err="")
            except OSError as exc:
                sock = None
                _nf.update(listening=False, err=f"Cannot listen on UDP port {NF_PORT}: {exc}")
                time.sleep(10)
                continue
        if not _nf["on"]:
            if sock:
                sock.close()
                sock = None
                _nf["listening"] = False
            time.sleep(3)
            continue
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            data = None
        except OSError:
            sock.close()
            sock = None
            _nf["listening"] = False
            continue
        if data and len(data) >= 16:
            _nf["pkts"] += 1
            _nf["last"] = int(time.time())
            _nf["exporters"][addr[0]] = _nf["last"]
            try:
                _nf_packet(data, addr[0])
            except Exception as exc:                        # a malformed packet must never stop the collector
                _nf["err"] = f"Bad flow packet from {addr[0]}: {exc}"
        if time.time() - last_flush > 30:
            last_flush = time.time()
            try:
                _nf_flush()
            except sqlite3.Error as exc:
                _nf["err"] = f"Could not save flows: {exc}"


# ---- turning remote IPs into names
_BRANDS = {}
for _label, _doms in {
    "YouTube": "youtube.com youtu.be googlevideo.com ytimg.com ggpht.com youtube-nocookie.com",
    "Google": "dns.google google.com gstatic.com googleapis.com 1e100.net googleusercontent.com gvt1.com gvt2.com googleadservices.com doubleclick.net googlesyndication.com google-analytics.com",
    "Netflix": "netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net netflix.net",
    "Facebook": "facebook.com fbcdn.net fbsbx.com facebook.net fb.com",
    "Instagram": "instagram.com cdninstagram.com",
    "WhatsApp": "whatsapp.com whatsapp.net",
    "TikTok": "tiktok.com tiktokcdn.com tiktokv.com byteoversea.com ibytedtos.com musical.ly bytedance.com",
    "Spotify": "spotify.com scdn.co spotifycdn.com spotilocal.com",
    "Apple": "apple.com icloud.com mzstatic.com aaplimg.com apple-dns.net cdn-apple.com",
    "Microsoft": "microsoft.com windowsupdate.com msftconnecttest.com live.com office.com office365.com microsoftonline.com msedge.net azureedge.net azure.com xboxlive.com bing.com skype.com msn.com windows.com",
    "Amazon": "amazon.com media-amazon.com ssl-images-amazon.com",
    "Prime Video": "primevideo.com amazonvideo.com aiv-cdn.net aiv-delivery.net pv-cdn.net",
    "Amazon AWS": "amazonaws.com cloudfront.net awsstatic.com",
    "Cloudflare": "cloudflare.com cloudflare.net cloudflarestream.com one.one.one.one",
    "Akamai (CDN)": "akamaitechnologies.com akamai.net akamaiedge.net akamaihd.net edgekey.net edgesuite.net",
    "Fastly (CDN)": "fastly.net fastlylb.net fastly.com",
    "Telegram": "telegram.org t.me telegram.me",
    "Twitch": "twitch.tv ttvnw.net jtvnw.net twitchcdn.net",
    "Steam": "steampowered.com steamcontent.com steamstatic.com steamserver.net valve.net steamcommunity.com",
    "Discord": "discord.com discordapp.com discord.gg discord.media discordapp.net",
    "Zoom": "zoom.us zoom.com zoomgov.com",
    "X (Twitter)": "twitter.com x.com twimg.com t.co",
    "Reddit": "reddit.com redd.it redditmedia.com redditstatic.com",
    "Snapchat": "snapchat.com sc-cdn.net snap-dev.net",
    "GitHub": "github.com githubusercontent.com githubassets.com",
    "Dropbox": "dropbox.com dropboxstatic.com dropboxusercontent.com",
    "OpenAI": "openai.com chatgpt.com oaistatic.com oaiusercontent.com",
    "Anthropic": "anthropic.com claude.ai claudeusercontent.com",
    "Wikipedia": "wikipedia.org wikimedia.org",
    "Samsung": "samsung.com samsungcloud.com samsungosp.com samsungqbe.com",
    "Quad9 DNS": "quad9.net",
    "OpenDNS": "opendns.com",
}.items():
    for _d in _doms.split():
        _BRANDS[_d] = _label
_KNOWN_IPS = {                     # public DNS resolvers: stable addresses, never in the router's DNS cache
    "8.8.8.8": "dns.google", "8.8.4.4": "dns.google", "1.1.1.1": "one.one.one.one", "1.0.0.1": "one.one.one.one",
    "9.9.9.9": "dns.quad9.net", "149.112.112.112": "dns.quad9.net", "208.67.222.222": "resolver1.opendns.com",
    "208.67.220.220": "resolver2.opendns.com",
}
_SLD = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz", "co.jp", "co.in", "co.za", "com.br", "com.tr", "com.cn", "com.mx", "com.sa", "com.eg", "co.il", "com.ua"}


def site_label(name, ip):
    """Friendly site / app name for a remote IP, from its DNS name; the plain IP if it has no name."""
    if not name:
        return ip
    n = name.lower().rstrip(".")
    parts = n.split(".")
    for i in range(len(parts)):
        hit = _BRANDS.get(".".join(parts[i:]))
        if hit:
            return hit
    if len(parts) >= 3 and ".".join(parts[-2:]) in _SLD:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


_SERVICES = {
    (6, 443): "HTTPS", (17, 443): "QUIC / HTTP3", (6, 80): "HTTP", (17, 80): "QUIC / HTTP3 (80)", (6, 8080): "HTTP (8080)",
    (6, 8443): "HTTPS (8443)", (17, 53): "DNS", (6, 53): "DNS", (6, 853): "DNS over TLS", (17, 123): "NTP (time)",
    (6, 22): "SSH", (6, 25): "Mail (SMTP)", (6, 465): "Mail (SMTP)", (6, 587): "Mail (SMTP)", (6, 110): "Mail (POP3)",
    (6, 995): "Mail (POP3)", (6, 143): "Mail (IMAP)", (6, 993): "Mail (IMAP)", (6, 5228): "Google push (FCM)",
    (6, 5222): "Chat (XMPP / WhatsApp)", (6, 1935): "Live video (RTMP)", (17, 51820): "VPN (WireGuard)",
    (17, 1194): "VPN (OpenVPN)", (6, 1194): "VPN (OpenVPN)", (17, 500): "VPN (IPsec)", (17, 4500): "VPN (IPsec)",
    (6, 3389): "Remote Desktop", (6, 445): "File sharing (SMB)", (6, 554): "Camera / video (RTSP)",
    (6, 1883): "MQTT (smart home)", (6, 8883): "MQTT (smart home)", (17, 5060): "VoIP (SIP)", (6, 5060): "VoIP (SIP)",
    (6, 5061): "VoIP (SIP)", (17, 3478): "Calls (STUN)", (17, 3479): "Calls (STUN)", (17, 3480): "Calls (STUN)",
    (17, 3481): "Calls (STUN)", (6, 3478): "Calls (STUN)",
}
_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "IPsec ESP"}


def service_label(proto, port):
    if (proto, port) in _SERVICES:
        return _SERVICES[(proto, port)]
    if proto in (6, 17) and 6881 <= port <= 6889:
        return "BitTorrent"
    if proto == 17 and 19302 <= port <= 19309:
        return "Calls (Google Meet / WebRTC)"
    if proto in (6, 17):
        return f"{_PROTOS[proto]} {port}" if port else f"{_PROTOS[proto]} (other ports)"
    return _PROTOS.get(proto, f"Protocol {proto}")


def nf_dns_cache():
    """Learn IP -> name from the router's DNS cache (needs the REST login). Follows CNAME chains back to the name asked for."""
    if not REST_PASS:
        _nf["dns"] = "Router DNS cache not used (set MT_PASS to enable); reverse DNS only"
        return
    try:
        rows = rest_get("ip/dns/cache")
    except Exception as exc:
        _nf["dns"] = f"Could not read the router DNS cache ({exc})"
        return
    alias = {}
    for r in rows:
        if r.get("type") == "CNAME" and r.get("data") and r.get("name"):
            alias.setdefault(str(r["data"]).lower().rstrip("."), str(r["name"]))
    now, out = int(time.time()), []
    for r in rows:
        if r.get("type") in ("A", "AAAA") and r.get("data") and r.get("name"):
            cur = str(r["name"])
            for _ in range(6):
                nxt = alias.get(cur.lower().rstrip("."))
                if not nxt or nxt == cur:
                    break
                cur = nxt
            out.append((r["data"], cur.lower().rstrip("."), "dns", now))
    with nf_db() as con:
        con.executemany("INSERT INTO nf_names (ip, name, src, ts) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(ip) DO UPDATE SET name = excluded.name, src = excluded.src, ts = excluded.ts", out)
    _nf.update(dns=f"Router DNS cache: {len(out)} names read", dns_ts=now)


def _rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def nf_reverse_dns():
    """Reverse-lookup the busiest remote IPs that still have no name (a few per round, results are remembered)."""
    since = int(time.time()) - 2 * 86400
    with nf_db() as con:
        todo = [r[0] for r in con.execute(
            "SELECT ip FROM nf_hourly WHERE h >= ? AND ip NOT IN (SELECT ip FROM nf_names WHERE name != '' OR ts > ?) "
            "GROUP BY ip ORDER BY SUM(rx + tx) DESC LIMIT 40", (since, int(time.time()) - 7 * 86400))]
    if not todo:
        return
    from concurrent.futures import ThreadPoolExecutor, wait
    pool = ThreadPoolExecutor(max_workers=8)
    futs = {pool.submit(_rdns, ip): ip for ip in todo}
    done, _ = wait(futs, timeout=8)
    now = int(time.time())
    rows = [(futs[f], f.result().lower(), "rdns", now) for f in done]
    pool.shutdown(wait=False)
    if rows:
        with nf_db() as con:
            con.executemany("INSERT INTO nf_names (ip, name, src, ts) VALUES (?, ?, ?, ?) "
                            "ON CONFLICT(ip) DO UPDATE SET name = CASE WHEN nf_names.src = 'dns' AND nf_names.name != '' "
                            "THEN nf_names.name ELSE excluded.name END, ts = excluded.ts", rows)


def nf_names_loop():
    time.sleep(20)
    while True:
        try:
            if get_setting("nf_on", "0") == "1":
                nf_dns_cache()
                nf_reverse_dns()
        except Exception as exc:
            print("NetFlow name lookup error:", exc)
        time.sleep(20)


def nf_purge():
    keep = int(get_setting("nf_keep_days", 14) or 14)
    with nf_db() as con:
        con.execute("DELETE FROM nf_hourly WHERE h < ?", (int(time.time()) - keep * 86400,))
        con.execute("DELETE FROM nf_names WHERE ts < ?", (int(time.time()) - 60 * 86400,))
        con.execute("DELETE FROM nf_owner WHERE ts < ?", (int(time.time()) - 90 * 86400,))
        con.execute("PRAGMA incremental_vacuum").fetchall()         # give the freed space back to the disk (frees a page per row read)


@app.route("/api/netflow/status")
def nf_status():
    now = int(time.time())
    today = day_start(date.today())
    with nf_db() as con:
        nf_b, nf_macs = con.execute("SELECT COALESCE(SUM(rx + tx), 0), COUNT(DISTINCT mac) FROM nf_hourly WHERE h >= ?", (today,)).fetchone()
        macs = [r[0] for r in con.execute("SELECT DISTINCT mac FROM nf_hourly WHERE h >= ?", (today,))]
        names = con.execute("SELECT COUNT(*) FROM nf_names WHERE name != ''").fetchone()[0]
        rows = con.execute("SELECT COUNT(*) FROM nf_hourly").fetchone()[0]
    snmp_b = 0
    if macs:                                                        # what the router counted for the same devices (usage.db)
        with db() as con:
            snmp_b = sum(rx + tx for rx, tx in _client_sums(today, macs).values())
    return jsonify(
        enabled=_nf["on"], listening=_nf["listening"], port=NF_PORT, packets=_nf["pkts"], flows=_nf["flows"],
        last_packet_age=(now - _nf["last"]) if _nf["last"] else None, error=_nf["err"],
        exporters=sorted(_nf["exporters"]), versions=sorted(_nf["versions"]), missing_templates=_nf["notpl"],
        today_bytes=nf_b, devices_today=nf_macs, coverage_pct=round(nf_b * 100 / snmp_b) if snmp_b else None,
        names=names, rows=rows, dns=_nf["dns"],
        owner_list={"ranges": _asn["rows"], "updated": _asn["updated"], "error": _asn["err"]})


@app.route("/api/netflow/top")
@cached(15)
def nf_top():
    """Top 10 sites (by=site) or services (by=service) for one device (mac) or all devices; days = 1 is today."""
    try:
        days = max(1, min(int(request.args.get("days", 1)), 90))
    except ValueError:
        return jsonify(error="bad parameters"), 400
    mac = str(request.args.get("mac", "")).upper()
    by = "service" if request.args.get("by") == "service" else "site"
    direction = request.args.get("dir") if request.args.get("dir") in ("rx", "tx") else "total"
    since = day_start(date.today() - timedelta(days=days - 1))
    sql = "SELECT ip, proto, port, SUM(rx), SUM(tx) FROM nf_hourly WHERE h >= ?" + (" AND mac = ?" if mac else "") + " GROUP BY ip, proto, port"
    with nf_db() as con:
        rows = con.execute(sql, (since, mac) if mac else (since,)).fetchall()
        names = dict(con.execute("SELECT ip, name FROM nf_names WHERE name != ''").fetchall())
    groups, tot_rx, tot_tx, named = {}, 0, 0, 0
    for ip, proto, port, rx, tx in rows:
        tot_rx, tot_tx = tot_rx + rx, tot_tx + tx
        if ip in names or ip in _KNOWN_IPS or asn_owner(ip):
            named += rx + tx
        host = names.get(ip) or _KNOWN_IPS.get(ip) or ip
        # no DNS name: use the owner from the offline owner list, otherwise show the IP
        site, svc = (site_label(host, ip) if host != ip else asn_owner(ip) or ip), service_label(proto, port)
        g = groups.setdefault(svc if by == "service" else site, {"rx": 0, "tx": 0, "a": {}, "c": {}})
        g["rx"] += rx
        g["tx"] += tx
        a = site if by == "service" else svc
        g["a"][a] = g["a"].get(a, 0) + rx + tx
        g["c"][ip] = g["c"].get(ip, 0) + rx + tx
    val = {"total": lambda g: g["rx"] + g["tx"], "rx": lambda g: g["rx"], "tx": lambda g: g["tx"]}[direction]
    ranked = sorted(groups.items(), key=lambda kv: val(kv[1]), reverse=True)
    grand = sum(val(g) for _, g in ranked) or 1
    top3 = lambda d: [k for k, _ in sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:3]]
    items = [{"label": k, "rx": g["rx"], "tx": g["tx"], "share": round(val(g) * 100 / grand, 1),
              "related": top3(g["a"]),
              "ips": [{"ip": i, "name": names.get(i) or _KNOWN_IPS.get(i) or "", "owner": asn_owner(i)} for i in top3(g["c"])]} for k, g in ranked[:10]]
    return jsonify(days=days, mac=mac, by=by, dir=direction, total_rx=tot_rx, total_tx=tot_tx, items=items,
                   more=max(0, len(ranked) - 10), named_pct=round(named * 100 / (tot_rx + tot_tx)) if tot_rx + tot_tx else None)



@app.route("/api/netflow/by-device")
@cached(15)
def nf_by_device():
    """Every device side by side: its busiest sites (by=site) or services (by=service). Options: days, dir, limit (1-10)."""
    try:
        days = max(1, min(int(request.args.get("days", 1)), 90))
        limit = max(1, min(int(request.args.get("limit", 5)), 10))
    except ValueError:
        return jsonify(error="bad parameters"), 400
    by = "service" if request.args.get("by") == "service" else "site"
    direction = request.args.get("dir") if request.args.get("dir") in ("rx", "tx") else "total"
    since = day_start(date.today() - timedelta(days=days - 1))
    with nf_db() as con:
        rows = con.execute("SELECT mac, ip, proto, port, SUM(rx), SUM(tx) FROM nf_hourly WHERE h >= ? GROUP BY mac, ip, proto, port", (since,)).fetchall()
        names = dict(con.execute("SELECT ip, name FROM nf_names WHERE name != ''").fetchall())
    with db() as con:
        info = {m: (n, al, ip, cid) for m, n, al, ip, cid in con.execute("SELECT mac, name, alias, ip, id FROM clients")}
    devs, everyone = {}, {"rx": 0, "tx": 0, "g": {}}
    for mac, ip, proto, port, rx, tx in rows:
        host = names.get(ip) or _KNOWN_IPS.get(ip) or ip
        site = site_label(host, ip) if host != ip else asn_owner(ip) or ip
        key = service_label(proto, port) if by == "service" else site
        for d in (devs.setdefault(mac, {"rx": 0, "tx": 0, "g": {}}), everyone):      # per device, and all devices together
            d["rx"] += rx
            d["tx"] += tx
            g = d["g"].setdefault(key, [0, 0])
            g[0] += rx
            g[1] += tx
    val = {"total": lambda g: g[0] + g[1], "rx": lambda g: g[0], "tx": lambda g: g[1]}[direction]
    def card(d):
        ranked = sorted(d["g"].items(), key=lambda kv: val(kv[1]), reverse=True)
        grand = sum(val(g) for _, g in ranked) or 1
        row = lambda k, g: {"label": k, "rx": g[0], "tx": g[1], "share": round(val(g) * 100 / grand, 1)}
        return {"rx": d["rx"], "tx": d["tx"], "more": max(0, len(ranked) - limit),
                "items": [row(k, g) for k, g in ranked[:limit]],
                "extra": [row(k, g) for k, g in ranked[limit:limit + 40]]}       # shown when "+ N more" is clicked
    out = []
    for mac, d in devs.items():
        n, al, ip, cid = info.get(mac, (None, None, "", 1))
        out.append({"mac": mac, "name": _name(al, "", n, mac), "ip": ip or "", "color_index": ((cid or 1) - 1) % PALETTE_SIZE, **card(d)})
    out.sort(key=lambda x: x["rx"] + x["tx"], reverse=True)
    return jsonify(days=days, by=by, dir=direction, limit=limit, devices=out, everyone=card(everyone) if devs else None)


# ---- offline IP owner list (iptoasn.com, public domain): names bare IPs with no online lookups.
# The list (about 11 MB) is downloaded on the schedule chosen in Settings (manual / daily / weekly / monthly) while NetFlow is on. A separate low-priority process turns it into a
# compact binary file (ip2asn.bin: sorted arrays), which the app loads in well under a second, so a slow board never
# stalls the web pages while the text list is parsed (that takes over a minute on a small ARM board).
ASN_URL = os.getenv("MT_ASN_URL", "https://iptoasn.com/data/ip2asn-combined.tsv.gz")
ASN_PATH = Path(DB_PATH).with_name("ip2asn.tsv.gz")
ASN_BIN = Path(DB_PATH).with_name("ip2asn.bin")
ASN_SCHEDULES = {"manual": None, "daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400}


def asn_schedule():
    """How often the list is downloaded: manual (only with the Settings button), daily, weekly (default) or monthly."""
    v = get_setting("asn_schedule", "weekly") or "weekly"
    return v if v in ASN_SCHEDULES else "weekly"
_ASN_MAGIC = b"ASNB1\n"
_asn = {"v4": None, "v6": None, "names": {}, "rows": 0, "updated": 0, "err": "", "tried": 0, "state": "idle", "got": 0, "total": 0}
_asn_lock = threading.Lock()                 # one refresh at a time (weekly loop or the Settings button)


def _asn_build(src, dst):
    """Text list (gz) -> binary file. Runs in its own process (python mikrotik_usage.py --build-asn SRC DST)."""
    v4s, v4e, v4a, v4c = array("I"), array("I"), array("I"), bytearray()
    v6s, v6e, v6a, v6c = array("Q"), array("Q"), array("I"), bytearray()
    names = {}
    pton, i4, i6 = socket.inet_pton, socket.AF_INET, socket.AF_INET6
    with gzip.open(src, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 5 or p[2] == "0":                       # AS 0 = not routed
                continue
            try:
                asn = int(p[2])
                cc = p[3].encode("ascii", "replace")[:2] if len(p[3]) == 2 else b"  "
                if ":" in p[0]:                                  # IPv6: keep the top 64 bits (owner ranges are never finer)
                    v6s.append(int.from_bytes(pton(i6, p[0])[:8], "big")); v6e.append(int.from_bytes(pton(i6, p[1])[:8], "big"))
                    v6a.append(asn); v6c += cc
                else:
                    v4s.append(int.from_bytes(pton(i4, p[0]), "big")); v4e.append(int.from_bytes(pton(i4, p[1]), "big"))
                    v4a.append(asn); v4c += cc
            except (OSError, ValueError, OverflowError):
                continue
            if asn not in names:
                names[asn] = p[4]
    if len(v4s) < 100000:
        raise ValueError(f"only {len(v4s)} IPv4 ranges, the file looks incomplete")
    tmp = Path(str(dst) + ".part")
    with open(tmp, "wb") as f:
        f.write(_ASN_MAGIC + struct.pack("<II", len(v4s), len(v6s)))
        for a in (v4s, v4e, v4a):
            a.tofile(f)
        f.write(v4c)
        for a in (v6s, v6e, v6a):
            a.tofile(f)
        f.write(v6c)
        f.write(json.dumps(names, separators=(",", ":")).encode())
    os.replace(tmp, dst)


def _asn_read(path):
    with open(path, "rb") as f:
        if f.read(len(_ASN_MAGIC)) != _ASN_MAGIC:
            raise ValueError("not an owner-list file")
        n4, n6 = struct.unpack("<II", f.read(8))
        def arr(code, n):
            a = array(code)
            a.fromfile(f, n)
            return a
        v4 = (arr("I", n4), arr("I", n4), arr("I", n4), f.read(2 * n4).decode("ascii", "replace"))
        v6 = (arr("Q", n6), arr("Q", n6), arr("I", n6), f.read(2 * n6).decode("ascii", "replace"))
        names = {int(k): v for k, v in json.loads(f.read().decode()).items()}
    return {"v4": v4, "v6": v6, "names": names, "rows": n4 + n6}


def _asn_run_build(src, dst):
    """Build the binary file in a separate, low-priority process so the web app keeps answering."""
    r = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--build-asn", str(src), str(dst)],
                       capture_output=True, text=True, timeout=1800, preexec_fn=lambda: os.nice(15))
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else f"exit {r.returncode}")


def _asn_use(path):
    _asn.update(_asn_read(path), updated=int(ASN_PATH.stat().st_mtime if ASN_PATH.exists() else path.stat().st_mtime), err="")
    asn_lookup.cache_clear()
    _cache.clear()


def _asn_refresh(force=False):
    """Load the list, building the binary file from the saved text list when needed, and download a new text list when
    it is missing or older than a week (at most one download try per 6 h). force = download now (Settings button)."""
    if not _asn_lock.acquire(blocking=False):
        return
    try:
        _asn_refresh_locked(force)
    finally:
        _asn["state"] = "idle"
        _asn_lock.release()


def _asn_refresh_locked(force):
    now = time.time()
    have = ASN_PATH.exists()
    if have and (not ASN_BIN.exists() or ASN_BIN.stat().st_mtime < ASN_PATH.stat().st_mtime):
        _asn["state"] = "building"
        try:
            _asn_run_build(ASN_PATH, ASN_BIN)
            _asn["v4"] = None
        except Exception as exc:
            _asn["err"] = f"could not read the saved list ({exc})"
            have = False
    if ASN_BIN.exists() and _asn["v4"] is None:
        try:
            _asn_use(ASN_BIN)
        except Exception as exc:
            _asn["err"] = f"could not read the saved list ({exc})"
            have = False
    age = ASN_SCHEDULES[asn_schedule()]
    auto = age is not None and get_setting("nf_on", "0") == "1"        # downloads on a schedule only while NetFlow is on
    stale = not have or (age is not None and now - ASN_PATH.stat().st_mtime > age)
    if not force and (not auto or not stale or now - _asn["tried"] < 6 * 3600):
        return
    _asn["tried"] = now
    _asn["state"] = "downloading"
    tmp = ASN_PATH.with_name(ASN_PATH.name + ".part")
    try:
        req = urllib.request.Request(ASN_URL, headers={"User-Agent": "traffic-checker"})
        with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
            _asn["got"], _asn["total"] = 0, int(r.headers.get("Content-Length") or 0)
            while True:                                              # in pieces, so Settings can show how far it is
                chunk = r.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                _asn["got"] += len(chunk)
        _asn["state"] = "building"
        _asn_run_build(tmp, ASN_BIN)                                 # also checks the download before it replaces the old one
        os.replace(tmp, ASN_PATH)
        _asn_use(ASN_BIN)
        print(f"IP owner list updated: {_asn['rows']} ranges")
    except Exception as exc:
        _asn["err"] = f"download failed ({exc})"
        print("IP owner list:", _asn["err"])
        tmp.unlink(missing_ok=True)


@lru_cache(maxsize=65536)                     # the same remote IPs come back in every list: answer them from memory
def asn_lookup(ip):
    """{"asn", "name", "org", "country", "range"} for a public IP from the offline list, or None."""
    try:
        if ":" in ip:
            tab, key = _asn["v6"], int.from_bytes(socket.inet_pton(socket.AF_INET6, ip)[:8], "big")
        else:
            tab, key = _asn["v4"], int.from_bytes(socket.inet_pton(socket.AF_INET, ip), "big")
    except (OSError, ValueError, TypeError):
        return None
    if not tab:
        return None
    starts, ends, asns, ccs = tab
    i = bisect.bisect_right(starts, key) - 1
    if i < 0 or key > ends[i]:
        return None                                    # private, reserved and unrouted addresses are not in the list
    full = _asn["names"].get(asns[i], "")
    short, _, org = full.partition(" - ")
    if not org:                                         # "AKAMAI-ASN1 Akamai International B.V.": drop the leading handle
        m = re.match(r"[A-Z0-9_.-]+ (.*[a-z].*)$", full)
        org = m.group(1) if m else ""
    cc = ccs[2 * i:2 * i + 2].strip()
    if tab is _asn["v4"]:
        rng = f"{ipaddress.IPv4Address(starts[i])} - {ipaddress.IPv4Address(ends[i])}"
    else:
        rng = f"{ipaddress.IPv6Address(starts[i] << 64)} - {ipaddress.IPv6Address((ends[i] << 64) | (2 ** 64 - 1))}"
    return {"asn": asns[i], "name": short.strip(), "org": (org or short).strip(), "country": cc, "range": rng}


def asn_owner(ip):
    """Short owner name for labels ("Google LLC"), "" if the IP is not in the list."""
    r = asn_lookup(ip)
    return r["org"] if r else ""


@app.route("/api/netflow/owner-list")
@login_required
def owner_list_status():
    """The offline IP owner list, for Settings: where it comes from, where it is saved, how old it is."""
    gz = ASN_PATH.stat() if ASN_PATH.exists() else None
    return jsonify(url=ASN_URL, path=str(ASN_PATH), bin_path=str(ASN_BIN), ranges=_asn["rows"], updated=_asn["updated"],
                   size=gz.st_size if gz else 0, schedule=asn_schedule(),
                   next_update=(int(gz.st_mtime + ASN_SCHEDULES[asn_schedule()]) if gz else int(time.time()))
                   if ASN_SCHEDULES[asn_schedule()] and get_setting("nf_on", "0") == "1" else None,
                   last_try=int(_asn["tried"]) or None, error=_asn["err"], state=_asn["state"],
                   got=_asn["got"], total=_asn["total"],
                   active=get_setting("nf_on", "0") == "1" or bool(gz))


@app.route("/api/netflow/owner-list/update", methods=["POST"])
@login_required
def owner_list_update():
    """Download the list now (in the background); the Settings page polls the status above."""
    if _asn["state"] != "idle":
        return jsonify(ok=True, state=_asn["state"])
    _asn["state"] = "downloading"
    threading.Thread(target=_asn_refresh, kwargs={"force": True}, daemon=True).start()
    return jsonify(ok=True, state="downloading")


@app.route("/api/netflow/owner-list/schedule", methods=["POST"])
@login_required
def owner_list_schedule():
    v = str((request.get_json(silent=True) or {}).get("schedule", ""))
    if v not in ASN_SCHEDULES:
        return jsonify(error="schedule must be manual, daily, weekly or monthly"), 400
    set_setting("asn_schedule", v)
    return jsonify(ok=True, schedule=v)


def asn_loop():
    time.sleep(5)
    while True:
        try:
            _asn_refresh()                                   # loads the saved list; downloads only on the chosen schedule
        except Exception as exc:
            print("IP owner list error:", exc)
        time.sleep(300)                               # cheap: only checks the file dates


# ---- who owns an IP: answered only from the offline owner list on this server (nothing is asked online)
@app.route("/api/netflow/owner")
def nf_owner():
    ip = str(request.args.get("ip", "")).strip()
    try:
        ok = ipaddress.ip_address(ip).is_global
    except ValueError:
        ok = False
    if not ok:
        return jsonify(error="Only public IP addresses can be looked up"), 400
    if _asn["v4"] is None:
        return jsonify(error="The offline owner list is not loaded yet (see Settings → NetFlow)"), 503
    off = asn_lookup(ip)
    if not off:
        return jsonify(error="Not in the offline owner list"), 404
    return jsonify(ip=ip, holder=off["org"], network=f"AS{off['asn']} {off['name']}", handle=f"AS{off['asn']}",
                   country=off["country"], range=off["range"], source="offline")


if __name__ == "__main__" and sys.argv[1:2] == ["--build-asn"]:   # helper process: build the IP owner list file, then exit
    _asn_build(sys.argv[2], sys.argv[3])
    sys.exit(0)

if __name__ == "__main__":
    init_db()
    init_nf_db()
    app.secret_key = get_setting("secret_key")
    app.config.update(SESSION_COOKIE_NAME="mtmonitor_session", SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True,
                      PERMANENT_SESSION_LIFETIME=timedelta(days=14))
    threading.Thread(target=poller, daemon=True).start()
    threading.Thread(target=health_poller, daemon=True).start()
    threading.Thread(target=maintenance, daemon=True).start()
    threading.Thread(target=backup_loop, daemon=True).start()
    threading.Thread(target=if_poller, daemon=True).start()
    threading.Thread(target=latency_poller, daemon=True).start()
    threading.Thread(target=dns_poller, daemon=True).start()
    threading.Thread(target=notifier, daemon=True).start()
    threading.Thread(target=alerts_loop, daemon=True).start()
    threading.Thread(target=bot_listener, daemon=True).start()
    threading.Thread(target=netflow_listener, daemon=True).start()
    threading.Thread(target=nf_names_loop, daemon=True).start()
    threading.Thread(target=asn_loop, daemon=True).start()
    if WIFI_ENABLED:
        threading.Thread(target=wifi_poller, daemon=True).start()
    print(f"Dashboard: http://<this-host>:{WEB_PORT}/")
    app.run(host="0.0.0.0", port=WEB_PORT, threaded=True)
