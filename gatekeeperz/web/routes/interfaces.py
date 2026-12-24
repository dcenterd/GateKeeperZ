"""Interface / tunnel endpoints."""
import time

from flask import Blueprint, jsonify

from gatekeeperz.config import IF_POLL, IF_RAW_DAYS, IFACE
from gatekeeperz.core.cache import cached, clear_cache
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import delete_setting, get_setting, set_setting
from gatekeeperz.monitors.interfaces import IFACES, if_downtime, watched_names
from gatekeeperz.web.auth import json_body, login_required
from gatekeeperz.web.params import int_arg

bp = Blueprint("interfaces", __name__)

LOCAL_TYPES = ("ethernet", "bridge", "wifi")


def local_side():
    """Names of the interfaces that face your own devices. What the router sends out there is the devices' download; on the
    WAN port and on tunnels it is what comes in."""
    return {i["name"] for i in IFACES["list"] if i["type"] in LOCAL_TYPES and not i["tunnel"] and i["name"] != IFACE}


@bp.route("/api/interfaces")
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


@bp.route("/api/interfaces/downtime")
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


@bp.route("/api/interfaces/history")
@cached(10)
def api_interfaces_history():
    """Speed (Mbps) and up/down per watched interface, bucketed so any window gives about 240 points.
    rx = download, tx = upload, seen from your devices (if_samples holds the router's own in / out).
    rx/tx_mbps = average over the bucket; pk_rx/pk_tx = the highest single-sample speed inside it."""
    minutes = max(10, min(int_arg("minutes", 180), 1440 * IF_RAW_DAYS))
    since = int(time.time()) - minutes * 60
    bucket = max(IF_POLL, -(-(minutes * 60 // 240) // IF_POLL) * IF_POLL)       # about 240 points, always a whole number of samples
    out = {}
    with db() as con:
        rows = con.execute(
            "SELECT name, ts / ? * ?, SUM(rx), SUM(tx), SUM(dt), MIN(up), MAX(rx * 8.0 / dt), MAX(tx * 8.0 / dt) "
            "FROM if_samples WHERE ts >= ? AND dt > 0 GROUP BY name, ts / ? ORDER BY 2", (bucket, bucket, since, bucket)).fetchall()
    local = local_side()
    watch = watched_names()                      # samples of interfaces removed in Settings stay in the DB, but are no longer charted
    for name, ts, rx, tx, dt, up, pk_rx, pk_tx in rows:
        if name not in watch:
            continue
        if name in local:
            rx, tx, pk_rx, pk_tx = tx, rx, pk_tx, pk_rx
        mb = lambda b: round((b or 0) * 8 / dt / 1e6, 3) if dt else 0.0
        out.setdefault(name, []).append({"ts": ts, "rx_mbps": mb(rx), "tx_mbps": mb(tx), "up": bool(up),
                                         "pk_rx": round((pk_rx or 0) / 1e6, 3), "pk_tx": round((pk_tx or 0) / 1e6, 3)})
    return jsonify(minutes=minutes, bucket=bucket, series=out)


@bp.route("/api/interfaces/watch", methods=["POST"])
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
    clear_cache()
    return jsonify(ok=True, watching=clean)


@bp.route("/api/interfaces/reset", methods=["POST"])
@login_required
def api_interfaces_reset():
    if json_body() is None:
        return jsonify(error="JSON body required"), 415
    delete_setting("if_watch")
    clear_cache()
    return jsonify(ok=True)
