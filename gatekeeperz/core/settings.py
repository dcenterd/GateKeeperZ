"""Settings stored in the database: definition, defaults and access."""
import json
import re
import secrets
import threading
import time
import urllib.parse

from gatekeeperz.config import DNS_POLL, HOST, PING_POLL
from gatekeeperz.core.database import db

SNAPSHOT_SECONDS = 5       # upper limit for noticing a change made outside the app (e.g. with the sqlite3 tool)
_snapshot = None           # (time read, {key: text value}); None = read again on next use
_snapshot_lock = threading.Lock()


def _settings():
    """The settings table, held in memory. Pages, pollers and the access checks read settings many times per
    second; every write below drops the snapshot, so a saved change is seen by the very next read."""
    global _snapshot
    snap = _snapshot
    if snap and 0 <= time.monotonic() - snap[0] < SNAPSHOT_SECONDS:
        return snap
    with _snapshot_lock:
        snap = _snapshot
        if not snap or not 0 <= time.monotonic() - snap[0] < SNAPSHOT_SECONDS:
            now = time.monotonic()
            with db() as con:
                raw = dict(con.execute("SELECT key, value FROM settings").fetchall())
            snap = _snapshot = (now, raw)
    return snap


def _forget_snapshot():
    global _snapshot
    with _snapshot_lock:       # waits for a read in progress, which may still hold the old values
        _snapshot = None


def get_setting(key, default=None):
    return _settings()[1].get(key, default)


def set_settings(values):
    """Save several settings in one transaction."""
    try:
        with db() as con:
            con.executemany("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                            [(k, str(v)) for k, v in values.items()])
    finally:
        _forget_snapshot()


def set_setting(key, value):
    set_settings({key: value})


def delete_setting(key):
    try:
        with db() as con:
            con.execute("DELETE FROM settings WHERE key = ?", (key,))
    finally:
        _forget_snapshot()


HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
MAX_SERVERS = 8


def read_servers(value):
    """The speed test servers as [{"id", "name", "role", "url"}], from the saved text or a list typed in Settings.
    Rows without an address are left out. A row keeps its id when it is renamed, and with it its results.
    Raises ValueError with a readable reason."""
    rows = json.loads(value or "[]") if isinstance(value, str) else value
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ValueError("the server list cannot be read")
    out, used = [], set()
    for r in rows:
        url, name, role, sid = str(r.get("url") or "").strip(), str(r.get("name") or "").strip()[:40], r.get("role"), str(r.get("id") or "")
        if not url:
            continue
        u = urllib.parse.urlsplit(url if "//" in url else "https://" + url)
        if u.scheme not in ("http", "https") or not HOST_RE.match(u.hostname or "") or re.search(r"[\s\x00-\x1f\x7f]", url) or not url.isascii() or len(url) > 500:
            raise ValueError(f"{name or url[:60]}: enter a web address such as https://speed.example.com")
        if u.username is not None or u.password is not None:
            raise ValueError(f"{name or 'server'}: an address with a user name or password cannot be used")
        u.port                                        # raises on an impossible port
        if role not in ("internal", "external"):
            raise ValueError(f"{name or url[:60]}: choose Internal or External")
        if not re.fullmatch(r"[a-z0-9]{1,16}", sid) or sid in used:
            sid = secrets.token_hex(4)
        used.add(sid)
        out.append({"id": sid, "name": name or u.hostname[:40], "role": role, "url": urllib.parse.urlunsplit(u._replace(fragment=""))})
    if len(out) > MAX_SERVERS:
        raise ValueError(f"at most {MAX_SERVERS} speed test servers")
    return out


# key -> (type, default, min, max); for "choice": (type, default, allowed values...)
SCHEMA = {
    "cap_gb": ("float", 0, 0, 100000), "cycle_day": ("int", 1, 1, 28), "keep_months": ("int", 0, 0, 120),
    "week_start": ("int", 5, 0, 6),                    # first day of the week: 0 = Monday ... 5 = Saturday, 6 = Sunday
    "tg_token": ("str", ""), "tg_chat": ("str", ""),
    "allowed_ips": ("acl", ""),
    "display_tz": ("tz", "server"),                   # timezone the pages display: "server", "browser" or an IANA name
    "nf_on": ("bool", False), "nf_keep_days": ("int", 14, 1, 90),
    "report_on": ("bool", False), "report_time": ("time", "22:00"),
    "report_week": ("bool", False), "report_month": ("bool", False), "period_time": ("time", "08:00"),   # weekly / monthly report
    "st_on": ("bool", False), "st_every": ("int", 24, 1, 24), "st_time": ("time", "04:00"),    # speed test schedule
    "st_secs": ("int", 8, 5, 30),                     # seconds per direction; shorter reads too low on distant servers
    "st_servers": ("servers", json.dumps([{"id": "cloudflare", "name": "Cloudflare", "role": "external", "url": "https://speed.cloudflare.com"}])),
    "a_update": ("bool", True), "ros_channel": ("choice", "stable", "stable", "long-term", "off"),   # RouterOS update check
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
    "a_dnsfail": ("bool", True), "dnsfail_pct": ("int", 30, 5, 100), "dnsfail_min": ("int", 15, 0, 1440),   # lookups failing: level, repeat
    "rf_dns": ("int", 60, 2, 86400),
    "rf_speed": ("int", 60, 2, 86400),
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


def _typed(raw):
    """Every setting in SCHEMA converted to its type, with defaults for the ones never saved."""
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


def cfg_all():
    """All settings as {key: typed value}, in a new dict the caller may change."""
    return _typed(_settings()[1])
