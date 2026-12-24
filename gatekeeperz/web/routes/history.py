"""Month history and CSV export."""
import csv
import io
from datetime import date, datetime, timedelta

from flask import Blueprint, Response, jsonify, request

from gatekeeperz.config import HISTORY_DAYS
from gatekeeperz.core.cache import cached
from gatekeeperz.core.database import db
from gatekeeperz.core.timezone import day_start
from gatekeeperz.monitors.interfaces import wired_ports
from gatekeeperz.services.usage import device_month_totals, display_name, month_range, port_month_totals, vpn_overhead, wan_month_totals

bp = Blueprint("history", __name__)


@bp.route("/api/months")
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


@bp.route("/api/month")
@cached(30)
def month_wan():
    """WAN totals per day for one month: /api/month?month=YYYY-MM  (GB)."""
    r = month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days, vpn = wan_month_totals(*r), vpn_overhead(*r)
    return jsonify(month=r[0].strftime("%Y-%m"), days=days, vpn=vpn and {"gb": vpn["gb"], "estimated": vpn["estimated"]},
                   rx_gb=round(sum(x["rx_gb"] for x in days), 3),
                   tx_gb=round(sum(x["tx_gb"] for x in days), 3),
                   total_gb=round(sum(x["total_gb"] for x in days), 3))


def _ports():
    """[{name, comment, since}] of the wired ports that are in use or have data; since = first counted moment."""
    with db() as con:
        since = dict(con.execute("SELECT name, MIN(q) FROM port_q GROUP BY name"))
    now = {i["name"]: i for i in wired_ports()}
    return [{"name": n, "comment": now.get(n, {}).get("comment", ""), "since": since.get(n)}
            for n in sorted(since.keys() | {n for n, i in now.items() if i["up"]})]


def _month_with_ports(r):
    """Month totals of the Wi-Fi devices, plus the wired ports asked for with ?port=ether3 (may be repeated)
    and the VPN overhead with ?vpn=1."""
    days, devs = device_month_totals(*r)
    known = _ports()
    asked = [p["name"] for p in known if p["name"] in request.args.getlist("port")]
    if asked:
        devs.update(port_month_totals(*r, asked))
    if request.args.get("vpn") == "1" and (vpn := vpn_overhead(*r)):
        devs["vpn"] = vpn["row"]
    return days, devs, known


@bp.route("/api/devices/month")
@cached(30)
def devices_month():
    """Per-device daily totals (download + upload, GB) for one month: ?month=YYYY-MM[&port=ether3&vpn=1]"""
    r = month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days, devs, ports = _month_with_ports(r)
    for d in devs.values():
        d.pop("daily_rx"), d.pop("daily_tx")
    return jsonify(month=r[0].strftime("%Y-%m"), days=days, devices=devs, ports=ports)


def _csv(filename, header, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


@bp.route("/export/wan-daily.csv")
def export_wan_daily():
    r = month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days = wan_month_totals(*r)
    return _csv(f"wan-daily-{r[0]:%Y-%m}.csv", ["date", "weekday", "download_gb", "upload_gb", "total_gb"],
                [[d["date"], d["weekday"], d["rx_gb"], d["tx_gb"], d["total_gb"]] for d in days])


@bp.route("/export/devices-daily.csv")
def export_devices_daily():
    r = month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    days, devs, _ = _month_with_ports(r)
    rows = []
    for mac, d in devs.items():
        for i, day in enumerate(days):
            rows.append([day, mac, d["name"], d["ip"], round(d["daily_rx"][i] / 1e9, 4),
                         round(d["daily_tx"][i] / 1e9, 4)])
    return _csv(f"devices-daily-{r[0]:%Y-%m}.csv",
                ["date", "mac", "name", "ip", "download_gb", "upload_gb"], rows)


@bp.route("/export/hourly.csv")
def export_hourly():
    r = month_range(request.args.get("month"))
    if not r:
        return jsonify(error="month must be YYYY-MM"), 400
    lo, hi = day_start(r[0]), day_start(r[1])
    rows = []
    with db() as con:
        names = {m: display_name(al, "", n, m) for m, n, al in con.execute("SELECT mac, name, alias FROM clients")}
        for h, rx, tx in con.execute("SELECT h, rx, tx FROM samples_hourly WHERE h >= ? AND h < ? ORDER BY h", (lo, hi)):
            rows.append(["wan", "", "", datetime.fromtimestamp(h).strftime("%Y-%m-%d %H:00"), round(rx / 1e6, 2), round(tx / 1e6, 2)])
        for h, mac, rx, tx in con.execute("SELECT h, mac, rx, tx FROM client_hourly WHERE h >= ? AND h < ? ORDER BY h, mac", (lo, hi)):
            rows.append(["device", mac, names.get(mac, mac), datetime.fromtimestamp(h).strftime("%Y-%m-%d %H:00"),
                         round(rx / 1e6, 2), round(tx / 1e6, 2)])
    return _csv(f"hourly-{r[0]:%Y-%m}.csv", ["scope", "mac", "name", "hour", "download_mb", "upload_mb"], rows)
