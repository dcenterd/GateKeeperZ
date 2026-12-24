"""Speed test results, and the buttons that start a test."""
import time
from datetime import datetime

from flask import Blueprint, jsonify

from gatekeeperz.core.cache import cached
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all, read_servers
from gatekeeperz.monitors.speedtest import JOB, connect_time, probe, reason, slots, start_speed_test
from gatekeeperz.web.auth import json_body, login_required
from gatekeeperz.web.params import int_arg

bp = Blueprint("speedtest", __name__)


@bp.route("/api/speedtest")
@cached(5)
def api_speedtest():
    """Results of the last `days` per server. Open to viewers, so the server addresses are left out."""
    days, now = max(1, min(int_arg("days", 30), 366)), int(time.time())
    c, out = cfg_all(), []
    with db() as con:
        for s in read_servers(c["st_servers"]):
            last = con.execute("SELECT ts, down, up, ping, error, bytes FROM speedtest WHERE sid = ? ORDER BY ts DESC LIMIT 1", (s["id"],)).fetchone()
            rows = con.execute("SELECT ts, down, up, ping, error FROM speedtest WHERE sid = ? AND ts >= ? ORDER BY ts", (s["id"], now - days * 86400)).fetchall()
            names = ("ts", "down", "up", "ping", "error", "bytes")
            out.append({"id": s["id"], "name": s["name"], "role": s["role"], "latest": dict(zip(names, last)) if last else None,
                        "series": [dict(zip(names, r)) for r in rows]})
    return jsonify(servers=out, scheduled=c["st_on"], every=c["st_every"], **{"from": now - days * 86400, "to": now},
                   next=int(slots(c, datetime.now())[1].timestamp()) if c["st_on"] else None)


@bp.route("/api/speedtest/status")
def api_speedtest_status():
    return jsonify(JOB)


@bp.route("/api/speedtest/run", methods=["POST"])
@login_required
def api_speedtest_run():
    """{"server": id} tests one server, {"server": "all"} every one of them in turn."""
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    servers = read_servers(cfg_all()["st_servers"])
    if body.get("server") != "all":
        servers = [s for s in servers if s["id"] == body.get("server")]
    if not servers:
        return jsonify(error="No such speed test server. Add one in Settings."), 404
    if not start_speed_test(servers):
        return jsonify(error="A speed test is already running"), 409
    return jsonify(ok=True)


@bp.route("/api/speedtest/check", methods=["POST"])
@login_required
def api_speedtest_check():
    """Can this address be used? Finds out what kind of server it is, without a full test."""
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    try:
        servers = read_servers([{"name": "check", "role": "external", "url": body.get("url")}])
        if not servers:
            return jsonify(error="Enter an address first"), 400
        what = probe(servers[0]["url"])
        return jsonify(kind=what["kind"], upload=bool(what["up"]), ping=round(connect_time(what["down"]), 1))
    except Exception as exc:
        text = str(exc) if type(exc) is ValueError else reason(exc)
        return jsonify(error=text[:1].upper() + text[1:]), 400
