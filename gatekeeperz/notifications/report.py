"""Daily usage report."""
import time
from datetime import date, datetime, timedelta

from gatekeeperz.core.database import db
from gatekeeperz.core.formatting import format_duration, format_minutes, format_time
from gatekeeperz.core.settings import cfg_all, get_setting, set_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.monitors.dns import dns_label, dns_list
from gatekeeperz.monitors.health import latest_health
from gatekeeperz.monitors.interfaces import if_downtime, watched_names
from gatekeeperz.monitors.latency import TARGETS
from gatekeeperz.notifications.telegram import notify
from gatekeeperz.notifications.template import fit, section, size, usage_list
from gatekeeperz.services.devices import device_limits, device_names, limit_fields, month_usage, today_usage, unusual_flags
from gatekeeperz.services.quality import quality_stats
from gatekeeperz.services.usage import cycle_bounds, sum_hourly


def dns_report_lines(c, lo, hi):
    """One line per DNS server; uncached = the time for a name the server had to look up first."""
    lines = []
    with db() as con:
        for res in dns_list(c):
            d = {k: (a, f) for k, a, f in con.execute("SELECT kind, AVG(avg), AVG(fail) FROM dns_latency "
                                                      "WHERE res = ? AND ts >= ? AND ts < ? GROUP BY kind", (res, lo, hi))}
            if d.get(0, (None,))[0] is None:
                continue
            uncached = f", uncached {d[1][0]:.0f} ms" if d.get(1, (None,))[0] is not None else ""
            failed = f", {d[0][1]:.1f}% failed" if d[0][1] >= .05 else ""
            lines.append(f"{dns_label(res)} · {d[0][0]:.0f} ms{uncached}{failed}")
    return lines


def build_report(day):
    lo, hi = day_start(day), day_start(day + timedelta(days=1))
    names, now = device_names(), int(time.time())
    with db() as con:
        rx, tx = con.execute("SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM samples WHERE ts >= ? AND ts < ?", (lo, hi)).fetchone()
        prev = con.execute("SELECT COALESCE(SUM(rx+tx),0) FROM samples WHERE ts >= ? AND ts < ?",
                           (lo - 86400, hi - 86400)).fetchone()[0]
        devs = con.execute("SELECT mac, SUM(rx), SUM(tx) FROM client_samples WHERE ts >= ? AND ts < ? GROUP BY mac "
                           "ORDER BY SUM(rx + tx) DESC", (lo, hi)).fetchall()
        pk = {}
        for key in ("rx", "tx"):
            r = con.execute(f"SELECT ts, {key} * 8.0 / dt / 1e6 AS m FROM samples WHERE ts >= ? AND ts < ? ORDER BY m DESC LIMIT 1", (lo, hi)).fetchone()
            pk[key] = (round(r[1], 1), format_time(r[0])) if r else (0, "-")
        outs = con.execute("SELECT start_ts, COALESCE(end_ts, ?) FROM outages WHERE start_ts < ? AND COALESCE(end_ts, ?) > ?",
                           (now, hi, now, lo)).fetchall()
        lat = {t: con.execute("SELECT AVG(avg), AVG(loss) FROM latency WHERE tgt = ? AND ts >= ? AND ts < ?", (t, lo, hi)).fetchone()
               for t, _, _ in TARGETS}
    c, total = cfg_all(), rx + tx
    change = f"   {'▲' if total >= prev else '▼'} {abs(total - prev) * 100 / prev:.0f}% vs previous day" if prev else ""
    parts = [f"📊 <b>Daily report</b>\n{day:%A}, {day.day} {day:%B %Y}",
             section("🌐 Internet", [f"↓ {size(rx)}   ↑ {size(tx)}{change}", *(f"Peak {arrow} {pk[k][0]} Mbps at {pk[k][1]}" for arrow, k in (("↓", "rx"), ("↑", "tx")) if pk[k][0])],
                     size(total))]
    if devs:
        parts.append(section("📱 Devices", [], f"{len(devs)} active · {size(sum((r or 0) + (t or 0) for _, r, t in devs))}")
                     + "\n" + usage_list([(names.get(m, m), r or 0, t or 0) for m, r, t in devs]))

    limits, month, today, over = device_limits(), month_usage(), today_usage(), []
    for m in limits:
        if m in names and (f := limit_fields(m, today.get(m, 0), limits, month))["limit_status"] == "over":
            over.append(f"{names[m]} · {f['day_pct'] or f['month_pct']:.0f}% of the limit")
    if over:
        parts.append(section("⚠️ Over the limit", over))
    if unusual := unusual_flags():
        parts.append(section("⚠️ Unusual activity", [f"{names.get(m, m)} · {u['last_hour_mb']} MB in an hour" for m, u in unusual.items()]))

    q = quality_stats(lo, hi) if c["ping_net"] else None
    outage = sum(max(0, min(b, hi) - max(a, lo)) for a, b in outs)
    with db() as con:
        downtime = [(n, *if_downtime(con, n, lo, min(hi, now))) for n in sorted(watched_names())]
    parts.append(section("📶 Connection", [
        (f"Uptime {q['availability_pct']}% · " if q else "") + (f"{len(outs)} router outage{'s' if len(outs) > 1 else ''}, {format_duration(outage)}" if outs else "no outages"),
        *(f"{nm} {lat[t][0]:.0f} ms, {lat[t][1]:.0f}% loss" for t, nm, key in TARGETS if c[key] and lat[t][0] is not None),
        *(f"{n} down {format_minutes(sec)} ({k}×)" for n, sec, k in downtime if sec > 0)], f"{q['score']}/100, grade {q['grade']}" if q else ""))
    if dns := dns_report_lines(c, lo, hi):
        parts.append(section("🔤 DNS", dns))

    h = latest_health()
    if h.get("ts"):
        state = [f"CPU {h['cpu']}%" if h.get("cpu") is not None else "",
                 f"RAM {(h['mem_used'] or 0) / 1048576:.0f} of {h['mem_total'] / 1048576:.0f} MB" if h.get("mem_total") else "",
                 f"{h['temp']:.0f} °C" if h.get("temp") is not None else ""]
        if any(state):
            parts.append(section("🖥 Router", [" · ".join(filter(None, state))]))
    if c["cap_gb"] > 0:
        start, end = cycle_bounds(date.today(), int(get_setting("cycle_day", 1) or 1))
        cycle = sum(sum_hourly(day_start(start), day_start(end))) / 1e9
        parts.append(section("📅 Billing cycle", [f"{cycle:.1f} of {c['cap_gb']:g} GB ({cycle * 100 / c['cap_gb']:.0f}%) · ends {end.day} {end:%b}"]))
    return fit(parts)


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
