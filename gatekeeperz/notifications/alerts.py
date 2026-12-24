"""Alert rules, checked every 30 seconds."""
import time
from collections import Counter
from datetime import date

from gatekeeperz import tracing
from gatekeeperz.config import HOST
from gatekeeperz.core.database import db
from gatekeeperz.core.formatting import esc_html, format_duration, format_minutes
from gatekeeperz.core.settings import cfg_all, get_setting, set_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.monitors.dns import dns_label, dns_list
from gatekeeperz.monitors.interfaces import watched_names
from gatekeeperz.monitors.latency import TARGETS
from gatekeeperz.monitors.routeros import routeros_state
from gatekeeperz.notifications.dns_chart import dns_chart
from gatekeeperz.notifications.period_report import check_period_reports
from gatekeeperz.notifications.report import check_report
from gatekeeperz.notifications.telegram import notify
from gatekeeperz.notifications.template import INFO, PROBLEM, RESOLVED, WARNING, facts, message, period, when
from gatekeeperz.services.devices import device_limits, device_names, limit_fields, month_usage, today_usage, unusual_flags
from gatekeeperz.services.disk import disk_status
from gatekeeperz.services.usage import cycle_bounds, sum_hourly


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


_dns_down = {}                              # resolver -> unix time it stopped answering (for the alerts)


def dns_alerts(c):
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
            who = f"{dns_label(res)} ({res})" if dns_label(res) != res else res
            if res not in _dns_down and len(rows) >= 3 and all(r[1] >= 100 for r in rows[:3]) and net_up is not False:
                _dns_down[res] = rows[2][2]
                note = (f"The internet itself is up (ping to {c['ping_net']} works), so pages fail to load only because "
                        "names cannot be looked up." if net_up else "")
                notify(message(PROBLEM, "DNS not answering", who, [("Since", when(rows[2][2])), ("Reason", rows[0][3])], note))
            elif res in _dns_down and rows[0][1] < 100:
                start = _dns_down.pop(res)
                notify(message(RESOLVED, "DNS answering again", who, [
                    ("Downtime", format_duration(rows[0][2] - start)), ("Period", period(start, rows[0][2])),
                    ("Answers in", f"{rows[0][0]:.0f} ms")]))
            if (len(rows) == 5 and all(r[0] is not None and r[0] > c["dns_high_ms"] for r in rows)
                    and fire(f"dns:slow:{res}", 3600)):
                notify(message(WARNING, "DNS is slow", who, [
                    ("Average, last 5 checks", f"{sum(r[0] for r in rows) / 5:.0f} ms"), ("Alert level", f"{c['dns_high_ms']} ms")]))


def _state(key):
    with db() as con:
        r = con.execute("SELECT ts FROM alert_state WHERE key = ?", (key,)).fetchone()
    return r[0] if r else None


def _set_state(key, ts):
    with db() as con:
        if ts is None:
            con.execute("DELETE FROM alert_state WHERE key = ?", (key,))
        else:
            con.execute("INSERT OR REPLACE INTO alert_state VALUES (?, ?)", (key, int(ts)))


def dns_lookup_alerts(c):
    """"DNS lookups failing": the uncached lookups (kind 1) of a server fail. Starts when at least dnsfail_pct % of the last 5
    checks failed (in 2 checks or more), ends when it is below half of that. One message with the chart for all failing servers,
    repeated every dnsfail_min minutes. alert_state holds since when a server fails, so a restart changes nothing."""
    now = int(time.time())
    with db() as con:
        net = con.execute("SELECT loss FROM latency WHERE tgt = 0 ORDER BY ts DESC LIMIT 1").fetchone() if c["ping_net"] else None
        if net and net[0] >= 100:
            return                                      # the internet itself is down: that has its own alert
        # checks from before the internet came back say nothing about the DNS server
        cut = (con.execute("SELECT MAX(ts) FROM latency WHERE tgt = 0 AND loss >= 100").fetchone()[0] or 0) if c["ping_net"] else 0
    failing, started = [], False
    for res in dns_list(c):
        key, who = f"dnsfail:{res}", f"{dns_label(res)} ({res})" if dns_label(res) != res else res
        since = _state(key)
        with db() as con:
            rows = con.execute("SELECT ts, fail, rcode FROM dns_latency WHERE res = ? AND kind = 1 AND ts > ? ORDER BY ts DESC LIMIT 5",
                               (res, cut)).fetchall()
            if len(rows) < 3 or now - rows[0][0] > 3 * c["dns_interval"] + 60:
                continue                                # too few checks to judge, or the checks have stopped
            bad, pct = [r for r in rows if r[1] > 0], sum(r[1] for r in rows) / len(rows)
            if since is None and pct >= c["dnsfail_pct"] and len(bad) >= 2:
                since, started = bad[-1][0], True
            elif since is not None and len(rows) == 5 and pct < c["dnsfail_pct"] / 2:
                last = con.execute("SELECT MAX(ts) FROM dns_latency WHERE res = ? AND kind = 1 AND fail > 0", (res,)).fetchone()[0] or since
                end = con.execute("SELECT MIN(ts) FROM dns_latency WHERE res = ? AND kind = 1 AND ts > ?", (res, last)).fetchone()[0] or rows[0][0]
            if since is None:
                continue
            recent = con.execute("SELECT AVG(fail) FROM dns_latency WHERE res = ? AND kind = 1 AND ts >= ?",
                                 (res, max(since, cut + 1, now - 60 * (c["dnsfail_min"] or 15)))).fetchone()[0]
        if len(rows) == 5 and pct < c["dnsfail_pct"] / 2:
            _set_state(key, None)
            if now - end < 3600 + 5 * c["dns_interval"]:      # older: it ended while this alert was off or the program stopped
                notify(message(RESOLVED, "DNS lookups working again", who, [
                    ("Downtime", format_duration(end - since)), ("Period", period(since, end))]))
            continue
        _set_state(key, since)
        reasons = Counter(r[2] for r in bad if r[2]).most_common(1)
        failing.append((who, [("Since", when(since)), ("Failed", f"{pct if recent is None else recent:.0f}% of new names"),
                              ("Reason", reasons[0][0] if reasons else "")]))
    if not failing:
        return
    sent = _state("dnsfail_sent") or 0
    if not started and not (c["dnsfail_min"] and now - sent >= 60 * c["dnsfail_min"]):
        return
    _set_state("dnsfail_sent", now)
    text, listed = message(PROBLEM, "DNS lookups failing", *failing[0]), 1
    for who, rows in failing[1:]:
        block = f"\n\n{esc_html(who)}\n{facts(rows)}"
        if len(text) + len(block) > 980:                # Telegram allows 1024 characters under a picture
            break
        text, listed = text + block, listed + 1
    if listed < len(failing):
        text += f"\n\nand {len(failing) - listed} more"
    try:
        photo = dns_chart(c, now)
    except Exception as exc:                            # the text must arrive even if the chart cannot be drawn
        print("DNS chart not drawn:", exc)
        photo = None
    notify(text, photo)


_lat_down = {0: False, 1: False}


def _router_alerts(c):
    now = int(time.time())
    with db() as con:
        row = con.execute("SELECT id, start_ts, end_ts FROM outages ORDER BY id DESC LIMIT 1").fetchone()
    if row:
        oid, st, en = row
        if en is None and fire(f"out:{oid}:down"):
            notify(message(PROBLEM, "Router unreachable", HOST, [("Since", when(st))]))
        elif en is not None and now - en < 86400 and state_exists(f"out:{oid}:down") and fire(f"out:{oid}:up"):
            notify(message(RESOLVED, "Router reachable again", HOST, [("Downtime", format_duration(en - st)), ("Period", period(st, en))]))


def _newdev_alerts(c):
    now = int(time.time())
    names = device_names()
    with db() as con:
        rows = con.execute("SELECT mac, name, ip, first_seen FROM clients WHERE first_seen > ? AND first_seen > ?",
                           (now - 3600, int(get_setting("installed_at", 0) or 0) + 900)).fetchall()
    for mac, n, ip, fs in rows:
        if fire(f"newdev:{mac}"):
            notify(message(INFO, "New device on your network", names.get(mac, mac),
                           [("IP", ip or "unknown"), ("MAC", mac), ("First seen", when(fs))]))


def _cap_alerts(c):
    if not (c["cap_gb"] > 0):
        return
    start, end = cycle_bounds(date.today(), int(get_setting("cycle_day", 1) or 1))
    rx, tx = sum_hourly(day_start(start), day_start(end))
    used = (rx + tx) / 1e9
    pct = used * 100 / c["cap_gb"]
    for th in (100, 80):
        if pct >= th:
            if fire(f"cap:{start}:{th}"):
                notify(message(PROBLEM if th == 100 else WARNING, "Data cap reached" if th == 100 else "80% of your data cap used", rows=[
                    ("Used", f"{used:.1f} of {c['cap_gb']:g} GB ({pct:.0f}%)"), ("Cycle ends", f"{end.day} {end:%b}")]))
            break


def _health_alerts(c):
    with db() as con:
        last = con.execute("SELECT cpu, temp FROM router_health ORDER BY ts DESC LIMIT 3").fetchall()
    if len(last) == 3:
        if all(r[0] is not None and r[0] >= c["cpu_high"] for r in last) and fire("health:cpu", 3600):
            notify(message(WARNING, "Router CPU high", rows=[("Now", f"{last[0][0]}%"), ("Alert level", f"{c['cpu_high']}%")],
                           note="High for the last few minutes."))
        if all(r[1] is not None and r[1] >= c["temp_high"] for r in last) and fire("health:temp", 3600):
            notify(message(WARNING, "Router temperature high", rows=[("Now", f"{last[0][1]:.0f} °C"), ("Alert level", f"{c['temp_high']} °C")]))


def _limits_alerts(c):
    names = device_names()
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
                        notify(message(PROBLEM if th == 100 else WARNING,
                                       f"{per.capitalize()} limit reached" if th == 100 else f"Close to the {per} limit",
                                       names[mac], [("Used", f"{used:.2f} of {lim:g} GB ({pct:.0f}%)")]))
                    break


def _disk_alerts(c):
    d = disk_status()
    if d:
        for th in (95, c["disk_warn_pct"]):
            if d["pct"] >= th:
                if fire(f"disk:{th}", 6 * 3600):
                    notify(message(PROBLEM if th >= 95 else WARNING, "Disk almost full" if th >= 95 else "Disk usage is high", d["path"], [
                        ("Used", f"{d['pct']:.0f}%"), ("Free", f"{d['free_gb']:.1f} of {d['total_gb']:.0f} GB"),
                        ("Database", f"{d['db_mb']:.0f} MB"), ("Backups", f"{d['backup_mb']:.0f} MB")]))
                break


def _iface_alerts(c):
    now = int(time.time())
    with db() as con:
        evs = con.execute("SELECT id, ts, name, up FROM if_events WHERE ts > ? ORDER BY id", (now - 7 * 86400,)).fetchall()
    last_down, latest = {}, {}
    for eid, ts, name, up in evs:
        latest[name] = (eid, ts, up)
        if not up:
            last_down[name] = (eid, ts)
            if ts > now - 86400 and fire(f"if:{eid}:down"):
                notify(message(PROBLEM, "Interface down", name, [("Since", when(ts))],
                               f"A reminder follows every {c['if_remind_min']} min while it stays down." if c["if_remind_min"] else ""))
        elif name in last_down and ts > now - 86400 and state_exists(f"if:{last_down[name][0]}:down") \
                and fire(f"if:{eid}:up"):
            d = ts - last_down[name][1]
            notify(message(RESOLVED, "Interface up again", name, [
                ("Downtime", f"{format_minutes(d)} ({format_duration(d)})"), ("Period", period(last_down[name][1], ts))]))
    rem = c["if_remind_min"] * 60
    if rem:
        watch = watched_names()
        for name, (eid, ts, up) in latest.items():
            if not up and name in watch and now - ts >= rem and state_exists(f"if:{eid}:down") \
                    and fire(f"if:{eid}:rem", rem):
                notify(message(PROBLEM, "Interface still down", name, [("Down for", format_minutes(now - ts)), ("Since", when(ts))]))


def _unusual_alerts(c):
    names = device_names()
    for mac, u in unusual_flags().items():
        if fire(f"unusual:{mac}", 3 * 3600):
            notify(message(WARNING, "Unusual activity", names.get(mac, mac), [
                ("Last hour", f"{u['last_hour_mb']} MB"),
                ("Usual", f"{u['usual_mb']} MB per hour" + (f" (now {u['times_usual']}×)" if u["times_usual"] else ""))]))


def _latency_alerts(c):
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
                notify(message(PROBLEM, f"{name} not reachable", c[key], [("Since", when(start))], "No ping replies."))
            elif _lat_down[tgt] and rows[0][1] < 100:
                _lat_down[tgt] = False
                start = int(get_setting(f"lat_down_since:{tgt}", 0) or 0)
                set_setting(f"lat_down_since:{tgt}", 0)
                down = [("Downtime", format_duration(rows[0][2] - start)), ("Period", period(start, rows[0][2]))] if start else []
                notify(message(RESOLVED, f"{name} reachable again", c[key], down + [("Answers in", f"{rows[0][0]:.0f} ms")]))
            if (tgt == 0 and len(rows) == 5 and all(r[0] is not None and r[0] > c["lat_high_ms"] for r in rows)
                    and fire("lat:high", 3600)):
                notify(message(WARNING, "Internet is slow", c[key], [
                    ("Average ping", f"{sum(r[0] for r in rows) / 5:.0f} ms"), ("Alert level", f"{c['lat_high_ms']} ms")]))


def _update_alerts(c):
    ros = routeros_state()
    if ros["update"] and get_setting("ros_notified") != ros["latest"]:      # a setting: alert_state forgets after 40 days
        set_setting("ros_notified", ros["latest"])
        notify(message(INFO, "RouterOS update available", rows=[
            ("Installed", ros["installed"]), ("Available", f"{ros['latest']} ({ros['channel']})")]))


# (setting that switches the rule on, rule)
RULES = (
    ("a_router", _router_alerts),
    ("a_newdev", _newdev_alerts),
    ("a_cap", _cap_alerts),
    ("a_health", _health_alerts),
    ("a_limits", _limits_alerts),
    ("a_disk", _disk_alerts),
    ("a_iface", _iface_alerts),
    ("a_unusual", _unusual_alerts),
    ("a_latency", _latency_alerts),
    ("a_dns", dns_alerts),
    ("a_dnsfail", dns_lookup_alerts),
    ("a_update", _update_alerts),
)


def check_alerts(c):
    for key, rule in RULES:
        if c[key]:
            try:
                rule(c)
            except Exception as exc:                # one failing rule must not silence the others
                print(f"{rule.__name__.strip('_')} error:", exc)


def alerts_loop():
    time.sleep(20)
    while True:
        tracing.cycle()
        try:
            c = cfg_all()
            if c["tg_token"] and c["tg_chat"]:
                for fn in (check_alerts, check_report, check_period_reports):
                    try:
                        fn(c)
                    except Exception as exc:
                        print(f"{fn.__name__} error:", exc)
        except Exception as exc:
            print("Alerts loop error:", exc)
        time.sleep(30)
