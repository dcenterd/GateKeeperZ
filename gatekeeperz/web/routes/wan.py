"""WAN usage endpoints."""
import json
import time
from datetime import date, datetime, timedelta

from flask import Blueprint, jsonify, request

from gatekeeperz.config import (
    HOST, IFACE, KEEP_DAYS, PALETTE_SIZE, POLL_SECONDS, WIFI_ENABLED, WIFI_KEEP_DAYS, WIFI_POLL)
from gatekeeperz.core.cache import cached
from gatekeeperz.core.database import db
from gatekeeperz.core.formatting import percent_change
from gatekeeperz.core.settings import cfg_all, get_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.monitors.wifi import online_clients
from gatekeeperz.services.heatmap import heat_grid, heat_leaders, heat_params, heat_values, slot_leaders
from gatekeeperz.services.usage import cycle_bounds, display_name, sum_hourly, sum_raw, wan_hourly, week_days
from gatekeeperz.services.wan_ip import refresh_wan_ips
from gatekeeperz.web.params import int_arg, requested_view

bp = Blueprint("wan", __name__)


@bp.route("/api/now")
@cached(2)
def api_now():
    """Current speed per device and for the whole WAN. ?window=now|1m|5m|15m|30m|1h"""
    win = {"1m": 60, "5m": 300, "15m": 900, "30m": 1800, "1h": 3600}.get(request.args.get("window", "now"), max(15, WIFI_POLL * 2))
    since = int(time.time()) - win
    with db() as con:
        w = con.execute("SELECT SUM(rx), SUM(tx), SUM(dt) FROM samples WHERE ts > ?", (since,)).fetchone()
        rows = con.execute("SELECT mac, SUM(rx), SUM(tx), SUM(dt) FROM client_samples WHERE ts > ? GROUP BY mac",
                           (since,)).fetchall()
        meta = {m: (cid, n, ip, al) for cid, m, n, ip, al in con.execute("SELECT id, mac, name, ip, alias FROM clients")}
    online = set(online_clients())
    mbps = lambda b, dt: round((b or 0) * 8 / dt / 1e6, 3) if dt else 0.0
    wan_rx, wan_tx = mbps(w[0], w[2]), mbps(w[1], w[2])
    devs = []
    for mac, rx, tx, dt in rows:
        cid, n, ip, al = meta.get(mac, (1, "", "", ""))
        if win >= 900:                              # average over the whole time, not only while this device was connected
            dt = max(dt or 0, w[2] or 0)
        r, t = mbps(rx, dt), mbps(tx, dt)           # the client's own download (rx) / upload (tx)
        if r + t >= 0.005:
            devs.append({"mac": mac, "name": display_name(al, "", n, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
                         "online": mac in online, "rx_mbps": r, "tx_mbps": t, "total_mbps": round(r + t, 3)})
    devs.sort(key=lambda d: -d["total_mbps"])
    return jsonify(window=win, wan={"rx_mbps": wan_rx, "tx_mbps": wan_tx},
                   devices=devs, other={"rx_mbps": round(max(0, wan_rx - sum(d["rx_mbps"] for d in devs)), 3),
                                        "tx_mbps": round(max(0, wan_tx - sum(d["tx_mbps"] for d in devs)), 3)},
                   idle_online=max(0, len(online) - len([d for d in devs if d["online"]])))


@bp.route("/api/info")
def info():
    c = cfg_all()
    return jsonify(interface=IFACE, router=HOST, poll_seconds=POLL_SECONDS,
                   wifi=WIFI_ENABLED, wifi_poll_seconds=WIFI_POLL,
                   refresh={k[3:]: v for k, v in c.items() if k.startswith("rf_")})


@bp.route("/api/live")
@cached(2)
def live():
    minutes = min(int_arg("minutes", 30), 1440)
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


@bp.route("/api/week")
@cached(15)
def week():
    """Totals per day (GB) for ?view=week (default) | last | rolling."""
    days = week_days(requested_view())
    totals = {}
    for (d, _), (rx, tx) in wan_hourly(day_start(days[0]), day_start(days[-1] + timedelta(days=1))).items():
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


@bp.route("/api/hourly")
@cached(15)
def hourly():
    """Hour-by-hour usage (MB) for one day: /api/hourly?date=YYYY-MM-DD"""
    try:
        d = date.fromisoformat(request.args.get("date", date.today().isoformat()))
    except ValueError:
        return jsonify(error="date must be YYYY-MM-DD"), 400
    cells = wan_hourly(day_start(d), day_start(d + timedelta(days=1)))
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


@bp.route("/api/wan/ip")
def wan_ip_api():
    """Public IP (ifconfig.me) and internal NAT IP (ipnumberia.com), each looked up at most every `rf_wanip`
    seconds, with the last `wanip_keep` addresses of each."""
    refresh_wan_ips()
    keep = cfg_all()["wanip_keep"]
    log = json.loads(get_setting("wan_ip_log", "[]") or "[]")[:keep]
    ilog = json.loads(get_setting("wan_ip_int_log", "[]") or "[]")[:keep]
    return jsonify(wan_ip=log[0]["ip"] if log else "", wan_iface=IFACE, history=log,
                   int_ip=ilog[0]["ip"] if ilog else "", int_history=ilog)


@bp.route("/api/wan/summary")
@cached(10)
def wan_summary():
    """Billing-cycle usage + projection + cap, and today compared with yesterday / last week."""
    now, today = time.time(), date.today()
    cap = float(get_setting("cap_gb", 0) or 0)
    cday = int(get_setting("cycle_day", 1) or 1)
    start, end = cycle_bounds(today, cday)
    pstart, _ = cycle_bounds(start - timedelta(days=1), cday)
    lo, hi = day_start(start), day_start(end)
    rx, tx = sum_hourly(lo, hi)
    prx, ptx = sum_hourly(day_start(pstart), lo)
    elapsed = max(now - lo, 1)
    used = (rx + tx) / 1e9
    proj = used * (hi - lo) / elapsed if elapsed >= 86400 else None

    t0 = day_start(today)
    el = now - t0
    y0, w0 = day_start(today - timedelta(days=1)), day_start(today - timedelta(days=7))
    today_v = sum_raw(t0, now + 1)
    y_same, w_same = sum_raw(y0, y0 + el), sum_raw(w0, w0 + el)
    return jsonify(
        cycle={"start": start.isoformat(), "end": end.isoformat(), "days_left": (end - today).days,
               "used_gb": round(used, 2), "rx_gb": round(rx / 1e9, 2), "tx_gb": round(tx / 1e9, 2),
               "previous_gb": round((prx + ptx) / 1e9, 2), "projected_gb": round(proj, 1) if proj else None,
               "cap_gb": cap, "cap_pct": round(used * 100 / cap, 1) if cap else None},
        today={"gb": round(today_v / 1e9, 3), "yesterday_same_time_gb": round(y_same / 1e9, 3),
               "yesterday_gb": round(sum_raw(y0, t0) / 1e9, 3), "last_week_same_time_gb": round(w_same / 1e9, 3),
               "vs_yesterday_pct": percent_change(today_v, y_same), "vs_last_week_pct": percent_change(today_v, w_same)})


@bp.route("/api/peak")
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


@bp.route("/api/wan/heatmap")
@cached(30)
def wan_heatmap():
    """Weekday x hour grid. Options: days, metric (total|rx|tx), measure (volume|speed),
    mode (avg|total), device (MAC, empty = whole WAN). `alt_grid` holds the other measure."""
    try:
        days, metric, measure, mode, device = heat_params(request.args)
    except ValueError:
        return jsonify(error="bad parameters"), 400
    grid, seen = heat_grid(days, metric, measure, mode, device)
    other = "speed" if measure == "volume" else "volume"
    odays = min(days, (WIFI_KEEP_DAYS if device else KEEP_DAYS)) if other == "speed" else days
    alt_grid, _ = heat_grid(odays, metric, other, mode, device)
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
        name = ", ".join(display_name(rows[m][1], "", rows[m][0], m) if m in rows else m for m in device)
    return jsonify(days=days, metric=metric, measure=measure, mode=mode, device=device, device_name=name,
                   unit="MB" if measure == "volume" else "Mbps", alt_unit="Mbps" if measure == "volume" else "MB",
                   week_start=cfg_all()["week_start"], grid=grid, alt_grid=alt_grid, row_totals=row_tot, col_totals=col_tot,
                   top=top, busiest=top[0] if top else None, quietest=slot(flat[-1]) if flat else None,
                   evening_pct=round(sum(col_tot[18:]) * 100 / total) if measure == "volume" and total else None)


@bp.route("/api/wan/heatmap/devices")
@cached(30)
def wan_heatmap_devices():
    """Which Wi-Fi devices used the most: over the period and per weekday + hour, or with `weekday` and `hour` for that hour only."""
    try:
        days, metric, _, _, device = heat_params(request.args)
        if "weekday" in request.args:
            wd, hr = int(request.args["weekday"]), int(request.args["hour"])
            if not (0 <= wd <= 6 and 0 <= hr <= 23):
                raise ValueError
            return jsonify(days=days, **slot_leaders(days, metric, device, wd, hr))
    except (ValueError, KeyError):
        return jsonify(error="bad parameters"), 400
    return jsonify(days=days, **heat_leaders(days, metric, device))


@bp.route("/api/wan/heatmap/slot")
@cached(30)
def wan_heatmap_slot():
    """One weekday + hour across the recent weeks (what you get when clicking a cell)."""
    try:
        days, metric, measure, _, device = heat_params(request.args)
        wd, hr = int(request.args["weekday"]), int(request.args["hour"])
        if not (0 <= wd <= 6 and 0 <= hr <= 23):
            raise ValueError
    except (ValueError, KeyError):
        return jsonify(error="bad parameters"), 400
    other = "speed" if measure == "volume" else "volume"
    def pick(m):
        d = {}
        for h, v in heat_values(min(days, (WIFI_KEEP_DAYS if device else KEEP_DAYS)) if m == "speed" else days, metric, m, device):
            t = datetime.fromtimestamp(h)
            if t.weekday() == wd and t.hour == hr:
                d[t.date().isoformat()] = round(v, 2)
        return d
    main, alt = pick(measure), pick(other)
    out = [{"date": d, "value": v, "alt": alt.get(d)} for d, v in main.items()]
    out.sort(key=lambda x: x["date"], reverse=True)
    return jsonify(weekday=wd, hour=hr, unit="MB" if measure == "volume" else "Mbps",
                   alt_unit="Mbps" if measure == "volume" else "MB", days=days, items=out)
