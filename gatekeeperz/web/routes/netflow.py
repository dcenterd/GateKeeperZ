"""NetFlow endpoints."""
import ipaddress
import threading
import time
from datetime import date, timedelta

from flask import Blueprint, jsonify, request

from gatekeeperz import tracing
from gatekeeperz.config import ASN_BIN, ASN_PATH, ASN_URL, NF_PORT, PALETTE_SIZE
from gatekeeperz.core.cache import cached
from gatekeeperz.core.database import db, nf_db
from gatekeeperz.core.settings import get_setting, set_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.netflow.collector import COLLECTOR
from gatekeeperz.netflow.names import KNOWN_IPS, app_label, service_label, site_label
from gatekeeperz.netflow.owners import ASN_SCHEDULES, OWNER_LIST, asn_lookup, asn_owner, asn_schedule, refresh_owner_list
from gatekeeperz.services.usage import client_sums, display_name
from gatekeeperz.web.auth import login_required
from gatekeeperz.web.params import int_arg

bp = Blueprint("netflow", __name__)


@bp.route("/api/netflow/status")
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
            snmp_b = sum(rx + tx for rx, tx in client_sums(today, macs).values())
    return jsonify(
        enabled=COLLECTOR["on"], listening=COLLECTOR["listening"], port=NF_PORT, packets=COLLECTOR["pkts"], flows=COLLECTOR["flows"],
        last_packet_age=(now - COLLECTOR["last"]) if COLLECTOR["last"] else None, error=COLLECTOR["err"],
        exporters=sorted(COLLECTOR["exporters"]), versions=sorted(COLLECTOR["versions"]), missing_templates=COLLECTOR["notpl"],
        today_bytes=nf_b, devices_today=nf_macs, coverage_pct=round(nf_b * 100 / snmp_b) if snmp_b else None,
        names=names, rows=rows, dns=COLLECTOR["dns"],
        owner_list={"ranges": OWNER_LIST["rows"], "updated": OWNER_LIST["updated"], "error": OWNER_LIST["err"]})


@bp.route("/api/netflow/top")
@cached(15)
def nf_top():
    """Top 10 sites (by=site) or services (by=service) for one device (mac) or all devices; days = 1 is today."""
    try:
        days = max(1, min(int_arg("days", 1), 90))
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
        if ip in names or ip in KNOWN_IPS or asn_owner(ip):
            named += rx + tx
        host = names.get(ip) or KNOWN_IPS.get(ip) or ip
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
              "ips": [{"ip": i, "name": names.get(i) or KNOWN_IPS.get(i) or "", "owner": asn_owner(i)} for i in top3(g["c"])]} for k, g in ranked[:10]]
    return jsonify(days=days, mac=mac, by=by, dir=direction, total_rx=tot_rx, total_tx=tot_tx, items=items,
                   more=max(0, len(ranked) - 10), named_pct=round(named * 100 / (tot_rx + tot_tx)) if tot_rx + tot_tx else None)


@bp.route("/api/netflow/by-device")
@cached(15)
def nf_by_device():
    """Every device side by side: its busiest sites (by=site), services (by=service) or apps (by=app). Options: days, dir, limit (1-10)."""
    try:
        days = max(1, min(int_arg("days", 1), 90))
        limit = max(1, min(int_arg("limit", 5), 10))
    except ValueError:
        return jsonify(error="bad parameters"), 400
    by = request.args.get("by") if request.args.get("by") in ("service", "app") else "site"
    direction = request.args.get("dir") if request.args.get("dir") in ("rx", "tx") else "total"
    since = day_start(date.today() - timedelta(days=days - 1))
    with nf_db() as con:
        rows = con.execute("SELECT mac, ip, proto, port, SUM(rx), SUM(tx) FROM nf_hourly WHERE h >= ? GROUP BY mac, ip, proto, port", (since,)).fetchall()
        names = dict(con.execute("SELECT ip, name FROM nf_names WHERE name != ''").fetchall())
    with db() as con:
        info = {m: (n, al, ip, cid) for m, n, al, ip, cid in con.execute("SELECT mac, name, alias, ip, id FROM clients")}
    devs, everyone, users = {}, {"rx": 0, "tx": 0, "g": {}}, {}
    for mac, ip, proto, port, rx, tx in rows:
        name = names.get(ip) or KNOWN_IPS.get(ip) or ""
        if by == "service":
            key = service_label(proto, port)
        elif by == "app":
            key = app_label(name, asn_owner(ip), proto, port)
            u = users.setdefault(key, {}).setdefault(mac, [0, 0])
            u[0] += rx
            u[1] += tx
        else:
            key = site_label(name, ip) if name else asn_owner(ip) or ip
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
        out.append({"mac": mac, "name": display_name(al, "", n, mac), "ip": ip or "", "color_index": ((cid or 1) - 1) % PALETTE_SIZE, **card(d)})
    out.sort(key=lambda x: x["rx"] + x["tx"], reverse=True)
    total = card(everyone) if devs else None
    if total and by == "app":                                        # which devices used each app
        for i in total["items"] + total["extra"]:
            i["devices"] = [{"mac": m, "rx": g[0], "tx": g[1]} for m, g in sorted(users[i["label"]].items(), key=lambda kv: val(kv[1]), reverse=True)]
    return jsonify(days=days, by=by, dir=direction, limit=limit, devices=out, everyone=total)


@bp.route("/api/netflow/owner-list")
@login_required
def owner_list_status():
    """The offline IP owner list, for Settings: where it comes from, where it is saved, how old it is."""
    gz = ASN_PATH.stat() if ASN_PATH.exists() else None
    return jsonify(url=ASN_URL, path=str(ASN_PATH), bin_path=str(ASN_BIN), ranges=OWNER_LIST["rows"], updated=OWNER_LIST["updated"],
                   size=gz.st_size if gz else 0, schedule=asn_schedule(),
                   next_update=(int(gz.st_mtime + ASN_SCHEDULES[asn_schedule()]) if gz else int(time.time()))
                   if ASN_SCHEDULES[asn_schedule()] and get_setting("nf_on", "0") == "1" else None,
                   last_try=int(OWNER_LIST["tried"]) or None, error=OWNER_LIST["err"], state=OWNER_LIST["state"],
                   got=OWNER_LIST["got"], total=OWNER_LIST["total"],
                   active=get_setting("nf_on", "0") == "1" or bool(gz))


@bp.route("/api/netflow/owner-list/update", methods=["POST"])
@login_required
def owner_list_update():
    """Download the list now (in the background); the Settings page polls the status above."""
    if OWNER_LIST["state"] != "idle":
        return jsonify(ok=True, state=OWNER_LIST["state"])
    OWNER_LIST["state"] = "downloading"
    threading.Thread(target=tracing.carry(refresh_owner_list), kwargs={"force": True}, daemon=True).start()
    return jsonify(ok=True, state="downloading")


@bp.route("/api/netflow/owner-list/schedule", methods=["POST"])
@login_required
def owner_list_schedule():
    v = str((request.get_json(silent=True) or {}).get("schedule", ""))
    if v not in ASN_SCHEDULES:
        return jsonify(error="schedule must be manual, daily, weekly or monthly"), 400
    set_setting("asn_schedule", v)
    return jsonify(ok=True, schedule=v)


@bp.route("/api/netflow/owner")
def nf_owner():
    ip = str(request.args.get("ip", "")).strip()
    try:
        ok = ipaddress.ip_address(ip).is_global
    except ValueError:
        ok = False
    if not ok:
        return jsonify(error="Only public IP addresses can be looked up"), 400
    if OWNER_LIST["v4"] is None:
        return jsonify(error="The offline owner list is not loaded yet (see Settings → NetFlow)"), 503
    off = asn_lookup(ip)
    if not off:
        return jsonify(error="Not in the offline owner list"), 404
    return jsonify(ip=ip, holder=off["org"], network=f"AS{off['asn']} {off['name']}", handle=f"AS{off['asn']}",
                   country=off["country"], range=off["range"], source="offline")
