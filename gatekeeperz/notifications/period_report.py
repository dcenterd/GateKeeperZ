"""Weekly and monthly usage reports. Traffic comes from the roll-up tables, which are kept for months."""
import time
from datetime import date, datetime, timedelta

from gatekeeperz.core.database import db
from gatekeeperz.core.formatting import format_duration, format_minutes
from gatekeeperz.core.settings import cfg_all, get_setting, read_servers, set_setting
from gatekeeperz.core.timezone import day_start
from gatekeeperz.monitors.interfaces import if_downtime, watched_names
from gatekeeperz.notifications.telegram import notify
from gatekeeperz.notifications.template import fit, section, size, usage_list
from gatekeeperz.services.quality import quality_stats
from gatekeeperz.services.usage import device_month_totals, month_range, wan_month_totals, week_days

CATCH_UP = timedelta(days=2)       # a report missed while the program was off is still sent within this time


def last_period(kind):
    """(first day, day after the last) of the last complete week or month."""
    if kind == "week":
        first = week_days("last")[0]
        return first, first + timedelta(days=7)
    return month_range((date.today().replace(day=1) - timedelta(days=1)).strftime("%Y-%m"))


def _period_before(kind, first):
    return first - timedelta(days=7) if kind == "week" else (first - timedelta(days=1)).replace(day=1)


def _title(kind, first, last):
    if kind == "month":
        return f"📊 <b>Monthly report</b>\n{first:%B %Y}"
    start = f"{first.day}" + ("" if first.month == last.month else f" {first:%B}") + ("" if first.year == last.year else f" {first.year}")
    return f"📊 <b>Weekly report</b>\n{start} – {last.day} {last:%B %Y}"


def speed_section(c, lo, hi):
    """Average and lowest speed per server, or None without tests."""
    lines, counts = [], []
    with db() as con:
        for s in read_servers(c["st_servers"]):
            n, down, up, low, failed = con.execute(
                "SELECT COUNT(*), AVG(down), AVG(up), MIN(down), SUM(error IS NOT NULL) FROM speedtest WHERE sid = ? AND ts >= ? AND ts < ?",
                (s["id"], lo, hi)).fetchone()
            if not n:
                continue
            counts.append(n)
            speed = " ".join(f"{arrow} {v:.0f}" for arrow, v in (("↓", down), ("↑", up)) if v is not None)
            lines.append(f"{s['name']} ({s['role']}) · " + (f"{speed} Mbps, lowest ↓ {low:.0f}" if down is not None else "no result")
                         + (f", {failed} failed" if failed else ""))
    if not lines:
        return None
    n = counts[0]
    same = len(counts) > 1 and len(set(counts)) == 1
    return section("🚀 Speed test", lines, f"{n} test{'s' if n > 1 else ''} per server" if same else f"{sum(counts)} test{'s' if sum(counts) > 1 else ''}")


def build_period_report(kind, first=None, nxt=None):
    """kind = "week" or "month"; the last complete one unless the days are given."""
    if first is None:
        first, nxt = last_period(kind)
    c, now = cfg_all(), int(time.time())
    lo, hi, before = day_start(first), day_start(nxt), _period_before(kind, first)
    with db() as con:
        begin = con.execute("SELECT MIN(q) FROM samples_q").fetchone()[0]
        outs = con.execute("SELECT start_ts, COALESCE(end_ts, ?) FROM outages WHERE start_ts < ? AND COALESCE(end_ts, ?) > ?",
                           (now, hi, now, lo)).fetchall()
        pinged = con.execute("SELECT MIN(ts) FROM latency WHERE tgt = 0 AND ts >= ? AND ts < ?", (lo, hi)).fetchone()[0]
        downtime = [(n, *if_downtime(con, n, lo, min(hi, now))) for n in sorted(watched_names())]
    parts = [_title(kind, first, nxt - timedelta(days=1))]
    if begin is None or begin >= hi:
        return fit([*parts, "No traffic was recorded in this period."])
    if begin >= lo + 3600:
        d = datetime.fromtimestamp(begin)
        parts[0] += f"\nRecorded from {d.day} {d:%B} only"

    days = wan_month_totals(first, nxt)
    rx, tx = (sum(d[k] for d in days) * 1e9 for k in ("rx_gb", "tx_gb"))
    change = ""
    if begin < day_start(before) + 3600:             # compare with complete periods only
        prev = sum(d["total_gb"] for d in wan_month_totals(before, first)) * 1e9
        if prev:
            change = f"   {'▲' if rx + tx >= prev else '▼'} {abs(rx + tx - prev) * 100 / prev:.0f}% vs previous {kind}"
    top = max(days, key=lambda d: d["total_gb"])
    top_day = date.fromisoformat(top["date"])
    recorded = max(1, (nxt - max(first, date.fromtimestamp(begin))).days)
    parts.append(section("🌐 Internet", [
        f"↓ {size(rx)}   ↑ {size(tx)}{change}",
        f"Average {size((rx + tx) / recorded)} a day · busiest {top_day:%A}{f' {top_day.day} {top_day:%b}' if kind == 'month' else ''}, {size(top['total_gb'] * 1e9)}"],
        size(rx + tx)))

    devs = sorted(((d["name"], sum(d["daily_rx"]), sum(d["daily_tx"])) for d in device_month_totals(first, nxt)[1].values()),
                  key=lambda d: -(d[1] + d[2]))
    if devs:
        parts.append(section("📱 Devices", [], f"{len(devs)} active · {size(sum(r + t for _, r, t in devs))}") + "\n" + usage_list(devs))

    q = quality_stats(lo, hi) if c["ping_net"] else None
    outage = sum(max(0, min(b, hi) - max(a, lo)) for a, b in outs)
    kept = c["if_keep_days"]                         # interface events are deleted after this many days
    logged = datetime.fromtimestamp(now - kept * 86400)
    late = datetime.fromtimestamp(pinged) if pinged and pinged > max(lo, begin) + 86400 else None      # ping results reach back 35 days
    parts.append(section("📶 Connection", [
        (f"Uptime {q['availability_pct']}% · " if q else "") + (f"{len(outs)} router outage{'s' if len(outs) > 1 else ''}, {format_duration(outage)}" if outs else "no outages"),
        *(f"{n} down {format_minutes(sec)} ({k}×)" for n, sec, k in downtime if sec > 0),
        f"Uptime and grade measured from {late.day} {late:%b} only" if q and late else "",
        f"Interface up/down log kept from {logged.day} {logged:%b} only" if downtime and logged.timestamp() > lo else ""], f"{q['score']}/100, grade {q['grade']}" if q else ""))
    parts.append(speed_section(c, lo, hi))
    return fit(parts)


def check_period_reports(c):
    """Send the weekly report on the first day of the week and the monthly one on the 1st, at period_time."""
    for kind, on in (("week", c["report_week"]), ("month", c["report_month"])):
        if not on:
            continue
        first, nxt = last_period(kind)
        due = datetime.combine(nxt, datetime.strptime(c["period_time"], "%H:%M").time())
        if due <= datetime.now() < due + CATCH_UP and get_setting(f"last_report_{kind}") != first.isoformat():
            set_setting(f"last_report_{kind}", first.isoformat())      # mark first, so a crash never double-sends
            notify(build_period_report(kind, first, nxt))
