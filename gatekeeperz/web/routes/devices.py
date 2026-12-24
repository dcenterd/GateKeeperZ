"""Wi-Fi device endpoints."""
import time
from datetime import date, datetime, timedelta

from flask import Blueprint, jsonify, request

from gatekeeperz.config import HISTORY_DAYS, PALETTE_SIZE
from gatekeeperz.core.cache import cached, clear_cache
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import get_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.monitors.wifi import online_clients
from gatekeeperz.services.devices import device_limits, forget_usage_cache, limit_fields, month_usage
from gatekeeperz.services.usage import client_hourly_local, client_sums, cycle_bounds, display_name, week_days
from gatekeeperz.web.auth import json_body, login_required
from gatekeeperz.web.params import int_arg, requested_view

bp = Blueprint("devices", __name__)


@bp.route("/api/devices")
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
    online = online_clients()

    out = []
    installed = int(get_setting("installed_at", 0) or 0)
    now_ts = time.time()
    for cid, mac, name, ip, last_seen, alias, first_seen, online_secs in known:
        c = online.get(mac)
        rx, tx = today.get(mac, (0, 0))
        out.append(
            {
                "mac": mac,
                "name": display_name(alias, (c or {}).get("name"), name, mac),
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


@bp.route("/api/devices/known")
@cached(5)
def devices_known():
    """Every device in the database: names, limits, first / last seen and total time online."""
    installed = int(get_setting("installed_at", 0) or 0)
    now = time.time()
    online = set(online_clients())
    with db() as con:
        rows = con.execute("SELECT id, mac, name, ip, alias, first_seen, last_seen, online_secs, limit_day_gb, limit_month_gb "
                           "FROM clients ORDER BY last_seen DESC").fetchall()
    return jsonify([{
        "mac": m, "name": display_name(al, "", n, m), "hostname": n or "", "alias": al or "", "ip": ip or "",
        "color_index": (cid - 1) % PALETTE_SIZE, "online": m in online, "first_seen": fs, "last_seen": ls,
        "online_secs": os_ or 0, "is_new": bool(fs and fs > installed + 900 and now - fs < 86400),
        "limit_day_gb": ld or None, "limit_month_gb": lm or None,
    } for cid, m, n, ip, al, fs, ls, os_, ld, lm in rows])


@bp.route("/api/devices/alias", methods=["POST"])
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
    clear_cache()
    forget_usage_cache()
    return jsonify(ok=True)


@bp.route("/api/devices/top")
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
        rows = con.execute(sql, (lo,)).fetchall() if sql else [(m, rx, tx) for m, (rx, tx) in client_sums(lo).items()]
        meta = {m: (cid, n, ip, al) for cid, m, n, ip, al in con.execute("SELECT id, mac, name, ip, alias FROM clients")}
    tot = sum((rx or 0) + (tx or 0) for _, rx, tx in rows) or 1
    out = []
    for mac, rx, tx in rows:
        cid, n, ip, al = meta.get(mac, (1, "", "", ""))
        out.append({"mac": mac, "name": display_name(al, "", n, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
                    "rx_gb": round((rx or 0) / 1e9, 3), "tx_gb": round((tx or 0) / 1e9, 3),
                    "total_gb": round(((rx or 0) + (tx or 0)) / 1e9, 3), "share": round(((rx or 0) + (tx or 0)) * 100 / tot, 1)})
    out.sort(key=lambda d: -d["total_gb"])
    return jsonify(period=period, total_gb=round(tot / 1e9, 3) if rows else 0, devices=out)


@bp.route("/api/devices/signal")
@cached(30)
def devices_signal():
    """Hourly average signal (dBm) per device for the last N hours (default 24)."""
    hours = max(1, min(int_arg("hours", 24), 24 * 14))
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
            d = devs.setdefault(mac, {"name": display_name(al, "", name, mac), "color_index": (cid - 1) % PALETTE_SIZE,
                                      "dbm": [None] * len(stamps)})
            d["dbm"][pos[h]] = round(sm / n, 1)
    return jsonify(ts=stamps, devices=devs)


@bp.route("/api/devices/totals")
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
        devs.append({"mac": mac, "name": display_name(al, "", n, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
                     "since": since, "rx_gb": round((rx or 0) / 1e9, 2), "tx_gb": round((tx or 0) / 1e9, 2),
                     "total_gb": round(((rx or 0) + (tx or 0)) / 1e9, 2)})
    devs.sort(key=lambda d: -d["total_gb"])
    return jsonify(wan={"since": wan[0], "rx_gb": round((wan[1] or 0) / 1e9, 2), "tx_gb": round((wan[2] or 0) / 1e9, 2),
                        "total_gb": round(((wan[1] or 0) + (wan[2] or 0)) / 1e9, 2)}, devices=devs,
                   history_days=HISTORY_DAYS)


@bp.route("/api/devices/week")
@cached(15)
def devices_week():
    """Daily total (download + upload, GB) per device: ?view=week (default) | last | rolling."""
    days = week_days(requested_view())
    pos = {d.isoformat(): i for i, d in enumerate(days)}
    rows = client_hourly_local(day_start(days[0]), day_start(days[-1] + timedelta(days=1)))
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


@bp.route("/api/devices/hourly")
@cached(15)
def devices_hourly():
    """Hour-by-hour usage (MB) per device for one day: /api/devices/hourly?date=YYYY-MM-DD"""
    try:
        day = date.fromisoformat(request.args.get("date", date.today().isoformat()))
    except ValueError:
        return jsonify(error="date must be YYYY-MM-DD"), 400
    rows = client_hourly_local(day_start(day), day_start(day + timedelta(days=1)))
    devs = {}
    for h, mac, rx, tx in rows:
        t = datetime.fromtimestamp(h)
        if t.date() != day:
            continue
        d = devs.setdefault(mac, {"rx_mb": [0.0] * 24, "tx_mb": [0.0] * 24})
        d["rx_mb"][t.hour] = round((rx or 0) / 1e6, 2)
        d["tx_mb"][t.hour] = round((tx or 0) / 1e6, 2)
    return jsonify(date=day.isoformat(), devices=devs)


@bp.route("/api/devices/live")
@cached(2)
def devices_live():
    """Recent speed (Mbps) per device. Lists are aligned with `ts`; null = device not connected."""
    minutes = min(int_arg("minutes", 15), 180)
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
