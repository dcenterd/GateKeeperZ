"""Health, latency, DNS, quality, events, outages, disk and SNMP endpoints."""
import json
import re
import secrets
import threading
import time
from datetime import date, datetime, timedelta

from flask import Blueprint, jsonify, request

from gatekeeperz import tracing
from gatekeeperz.config import DISK_PATH, HOST, POLL_SECONDS, SNMP_PORT, SNMP_VERSION
from gatekeeperz.core.cache import cached
from gatekeeperz.core.database import db
from gatekeeperz.core.formatting import to_int
from gatekeeperz.core.settings import HOST_RE, cfg_all, get_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.monitors.dns import DNS_KINDS, DNS_ROUTER, dns_check, dns_label, dns_list, dns_names
from gatekeeperz.monitors.health import latest_health
from gatekeeperz.monitors.interfaces import watched_names
from gatekeeperz.monitors.latency import TARGETS, latency_outages
from gatekeeperz.monitors.routeros import routeros_state
from gatekeeperz.monitors.wan import SNMP_STATE
from gatekeeperz.router.oids import OID_SYS_NAME, OID_SYS_UPTIME
from gatekeeperz.router.snmp import snmp_get
from gatekeeperz.services.disk import disk_status
from gatekeeperz.services.quality import quality_stats
from gatekeeperz.web.auth import json_body, login_required
from gatekeeperz.web.params import int_arg

bp = Blueprint("monitoring", __name__)


@bp.route("/api/snmp/test")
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
    ticks = to_int(v.get(OID_SYS_UPTIME), None)
    return jsonify(ok=ok, error=err, ms=round((time.monotonic() - t0) * 1000), version=SNMP_VERSION,
                   target=f"{HOST}:{SNMP_PORT}", sys_name=v.get(OID_SYS_NAME, ""),
                   uptime=ticks // 100 if ticks is not None else None, now=int(time.time()),
                   poll_seconds=POLL_SECONDS, poll_last_ok=SNMP_STATE["last_ok"],
                   poll_error=SNMP_STATE["error"], poll_error_ts=SNMP_STATE["error_ts"])


@bp.route("/api/latency")
@cached(5)
def api_latency():
    """Latency series. `minutes` = the last N minutes, or `from` / `to` (unix time) for a zoomed range. At most ~600 points."""
    now = int(time.time())
    try:
        if request.args.get("from"):
            lo = max(int(request.args["from"]), now - 31 * 86400)
            hi = min(int_arg("to", now), now)
            if hi - lo < 60:
                lo = hi - 60
        else:
            hi, lo = now, now - max(5, min(int_arg("minutes", 60), 1440 * 30)) * 60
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


@bp.route("/api/dns")
@cached(5)
def api_dns():
    """DNS response times per resolver. Same `minutes` / `from` / `to` parameters as /api/latency."""
    now = int(time.time())
    try:
        if request.args.get("from"):
            lo = max(int(request.args["from"]), now - 31 * 86400)
            hi = min(int_arg("to", now), now)
            if hi - lo < 60:
                lo = hi - 60
        else:
            hi, lo = now, now - max(5, min(int_arg("minutes", 60), 1440 * cfg_all()["dns_keep_days"])) * 60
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


@bp.route("/api/dns/test", methods=["POST"])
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
    ths = [threading.Thread(target=tracing.carry(run), args=(s, k)) for s in servers for k, _ in DNS_KINDS]
    [t.start() for t in ths]
    [t.join() for t in ths]
    r1 = lambda x: round(x, 1) if x is not None else None
    return jsonify(name=name, results=[{"host": s, "name": dns_label(s), **{kn: {
        "avg": r1(res[(s, k)][0][1]) if res[(s, k)][0] else None, "fail": round(res[(s, k)][1]), "rcode": res[(s, k)][2],
        "asked": res[(s, k)][3]}
        for k, kn in DNS_KINDS}} for s in servers])


@bp.route("/api/health")
@cached(5)
def api_health():
    minutes = max(5, min(int_arg("minutes", 60), 1440 * 7))
    since = int(time.time()) - minutes * 60
    with db() as con:
        rows = con.execute("SELECT ts, cpu, mem_pct, temp FROM router_health WHERE ts >= ? ORDER BY ts",
                           (since,)).fetchall()
    c = cfg_all()
    return jsonify(now=latest_health(), routeros=routeros_state(), series=[{"ts": a, "cpu": b, "mem_pct": c, "temp": d} for a, b, c, d in rows],
                   alert={"on": c["a_health"], "cpu": c["cpu_high"], "temp": c["temp_high"]})   # drawn as threshold lines on the chart


@bp.route("/api/events")
@cached(10)
def api_events():
    """Moments worth marking on the time charts, for the last `minutes` (default 24 h, at most 30 days):
    watched interfaces going down / up, the router becoming unreachable / reachable, router reboots
    (its uptime counter starting again) and WAN address changes."""
    try:
        minutes = max(5, min(int_arg("minutes", 1440), 1440 * 30))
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


@bp.route("/api/disk")
@cached(10)
def api_disk():
    d = disk_status()
    if not d:
        return jsonify(error=f"cannot read {DISK_PATH}"), 500
    return jsonify({**d, "warn_pct": cfg_all()["disk_warn_pct"]})


@bp.route("/api/quality")
@cached(30)
def api_quality():
    """?days=0 (today since midnight) |1|7|30. Includes a per-hour (0 and 1) or per-day series, the score of the same
    span just before it, and for today / 24 hours the times without internet."""
    days = {0: 0, 1: 1, 7: 7, 30: 30}.get(int_arg("days", 7) if str(request.args.get("days", "7")).isdigit() else 7, 7)
    c, now = cfg_all(), int(time.time())
    if not c["ping_net"]:
        return jsonify(enabled=False)
    lo = now - days * 86400 if days else day_start(date.today())
    total = quality_stats(lo, now + 1)
    before = quality_stats(lo - 86400, now - 86400) if days < 2 else quality_stats(lo - 7 * 86400, lo) if days == 7 else None   # today: yesterday until this time
    series = []
    if days == 0:
        for h in range(lo, day_start(date.today() + timedelta(days=1)), 3600):
            series.append({"label": datetime.fromtimestamp(h).strftime("%H:00"), "q": quality_stats(h, h + 3600) if h <= now else None, "future": h > now})
    elif days == 1:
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
        outs = con.execute("SELECT COUNT(*) FROM outages WHERE start_ts >= ?", (lo,)).fetchone()[0]
        raw = con.execute("SELECT ts, loss FROM latency WHERE tgt = 0 AND ts >= ? ORDER BY ts", (lo,)).fetchall() if days < 2 else []
    events = [p for p in latency_outages(raw, c["ping_interval"], now, now) if p["kind"] == "down"]
    return jsonify(enabled=True, host=c["ping_net"], days=days, total=total, before=before, series=series, events=events,
                   router_outages=outs, since=first)


@bp.route("/api/outages")
@cached(10)
def api_outages():
    days = max(1, min(int_arg("days", 30), 400))
    since = int(time.time()) - days * 86400
    with db() as con:
        rows = con.execute("SELECT start_ts, end_ts FROM outages WHERE start_ts >= ? OR end_ts IS NULL "
                           "ORDER BY start_ts DESC LIMIT 200", (since,)).fetchall()
    now = int(time.time())
    out = [{"start": a, "end": b, "seconds": (b or now) - a, "ongoing": b is None} for a, b in rows]
    return jsonify(outages=out, count=len(out), total_seconds=sum(o["seconds"] for o in out), days=days)
