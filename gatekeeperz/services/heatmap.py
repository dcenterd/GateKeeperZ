"""Weekday x hour usage grid."""
import re
from datetime import date, datetime, timedelta

from gatekeeperz.config import KEEP_DAYS, PALETTE_SIZE, WIFI_KEEP_DAYS
from gatekeeperz.core.database import db
from gatekeeperz.core.timezone import day_start
from gatekeeperz.services.usage import client_hourly_local, display_name, wan_hourly


def heat_params(args):
    days = max(1, min(int(args.get("days", 7)), 180))      # 1 = today only
    metric = args.get("metric", "total")
    metric = metric if metric in ("total", "rx", "tx") else "total"
    measure = "speed" if args.get("measure") == "speed" else "volume"
    mode = "total" if args.get("mode") == "total" else "avg"
    device = [m for m in re.split(r"[,;\s]+", str(args.get("device", "")).upper()) if m]       # one or more MACs, combined
    if len(device) > 50 or not all(re.fullmatch(r"[0-9A-F:]{11,17}", m) for m in device):
        raise ValueError("bad device")
    device = sorted(set(device))
    if measure == "speed":                        # speed needs the raw samples, which are kept for less time
        days = min(days, WIFI_KEEP_DAYS if device else KEEP_DAYS)
    return days, metric, measure, mode, device


def heat_values(days, metric, measure, device):
    """[(start of hour, value)]; value is MB (volume) or the highest Mbps seen in that hour (speed)."""
    since = day_start(date.today() - timedelta(days=days - 1))
    extra, params = ((f" AND mac IN ({','.join('?' * len(device))})", (since, *device)) if device else ("", (since,)))
    with db() as con:
        if measure == "volume":
            if not device:
                hi = day_start(date.today() + timedelta(days=1))
                cells = wan_hourly(since, hi)
                pick = {"total": lambda r, t: r + t, "rx": lambda r, t: r, "tx": lambda r, t: t}[metric]
                return [(day_start(date.fromisoformat(ds)) + hr * 3600, pick(r, t) / 1e6) for (ds, hr), (r, t) in cells.items()]
            rows = [(h, rx, tx) for h, _, rx, tx in client_hourly_local(since, day_start(date.today() + timedelta(days=1)), device)]
            pick = {"total": lambda r, t: r + t, "rx": lambda r, t: r, "tx": lambda r, t: t}[metric]
            return [(h, pick(r or 0, t or 0) / 1e6) for h, r, t in rows]
        expr = {"total": "(rx + tx)", "rx": "rx", "tx": "tx"}[metric]
        table = "client_samples" if device else "samples"
        # several devices: add their speeds together at each poll, then take the highest in each hour
        rows = con.execute(f"SELECT ts - ts % 3600, MAX(s) FROM (SELECT ts, SUM({expr} * 8.0 / dt) / 1e6 AS s FROM {table} "
                           f"WHERE ts >= ?{extra} GROUP BY ts) GROUP BY 1", params).fetchall()
        return [(h, v or 0) for h, v in rows]


def heat_grid(days, metric, measure, mode, device):
    """(grid[7][24], weekday-dates-with-data) for one measure."""
    cells = [[[] for _ in range(24)] for _ in range(7)]
    seen = [set() for _ in range(7)]
    for h, v in heat_values(days, metric, measure, device):
        t = datetime.fromtimestamp(h)
        cells[t.weekday()][t.hour].append(v)
        seen[t.weekday()].add(t.date())

    def agg(lst, w):
        if not lst:
            return 0
        if measure == "volume":
            return sum(lst) / (max(1, len(seen[w])) if mode == "avg" else 1)
        return sum(lst) / len(lst) if mode == "avg" else max(lst)
    return [[round(agg(cells[w][h], w), 2) for h in range(24)] for w in range(7)], seen


LEADERS = 5                # devices shown by name and colour; the rest are added up as "others"
PICK = {"total": lambda r, t: (r or 0) + (t or 0), "rx": lambda r, t: r or 0, "tx": lambda r, t: t or 0}


def _ranking(sums):
    """The biggest devices of {mac: bytes} and the others together, with colours that differ from each other.
    A device keeps the colour it has on the other pages, unless a bigger one here already uses it."""
    order = sorted((m for m in sums if sums[m] > 0), key=lambda m: (-sums[m], m))
    with db() as con:
        meta = {m: (cid, display_name(alias, "", name, m)) for cid, m, name, alias in con.execute("SELECT id, mac, name, alias FROM clients")}
    total, used, top = sum(sums[m] for m in order), set(), []
    for m in order[:LEADERS]:
        cid, name = meta.get(m, (1, m))
        color = next(c for i in range(PALETTE_SIZE) if (c := (cid - 1 + i) % PALETTE_SIZE) not in used)
        used.add(color)
        top.append({"mac": m, "name": name, "color": color, "mb": round(sums[m] / 1e6, 2), "pct": round(sums[m] * 100 / total, 1)})
    rest = sum(sums[m] for m in order[LEADERS:])
    others = {"count": len(order) - LEADERS, "mb": round(rest / 1e6, 2), "pct": round(rest * 100 / total, 1)} if len(order) > LEADERS else None
    return {"devices": top, "others": others, "total_mb": round(total / 1e6, 2)}, {m: meta.get(m, (1, m))[1] for m in order}


def busy_hours(hours):
    """(first hour, hour after the last) of the shortest stretch of the day, past midnight if need be, that holds at least
    half of the traffic in hours[24]. None when that takes more than 8 hours: used all through the day."""
    need = sum(hours) / 2
    if need <= 0:
        return None
    for n in range(1, 9):
        best = max(range(24), key=lambda a: sum(hours[(a + i) % 24] for i in range(n)))
        if sum(hours[(best + i) % 24] for i in range(n)) >= need:
            return best, (best + n) % 24
    return None


def heat_leaders(days, metric, device):
    """Who used the most: the ranking of the period, and the leading Wi-Fi device of every weekday + hour as
    grid[7][24] of {"mac", "name", "pct" (its share of that hour), "mb" (all devices)} or None."""
    pick, sums, by_hour = PICK[metric], {}, {}
    cells = [[{} for _ in range(24)] for _ in range(7)]
    where = {}                                       # start of hour -> (weekday, hour): the same few hours come back for every device
    for h, mac, rx, tx in client_hourly_local(day_start(date.today() - timedelta(days=days - 1)), day_start(date.today() + timedelta(days=1)), device):
        v = pick(rx, tx)
        if h not in where:
            t = datetime.fromtimestamp(h)
            where[h] = t.weekday(), t.hour
        w, hr = where[h]
        cells[w][hr][mac] = cells[w][hr].get(mac, 0) + v
        sums[mac] = sums.get(mac, 0) + v
        by_hour.setdefault(mac, [0] * 24)[hr] += v
    out, names = _ranking(sums)
    for d in out["devices"]:
        d["busy"] = busy_hours(by_hour[d["mac"]])

    def lead(cell):
        total = sum(cell.values())
        if total <= 0:
            return None
        mac = min(cell, key=lambda m: (-cell[m], m))
        return {"mac": mac, "name": names[mac], "pct": round(cell[mac] * 100 / total), "mb": round(total / 1e6, 2)}
    out["grid"] = [[lead(c) for c in row] for row in cells]
    return out


def slot_leaders(days, metric, device, weekday, hour):
    """The ranking for one weekday + hour, added up over the period. Reads only those hours."""
    pick, sums = PICK[metric], {}
    for i in range(days):
        d = date.today() - timedelta(days=i)
        if d.weekday() == weekday:
            lo = int(datetime(d.year, d.month, d.day, hour).timestamp())
            for _, mac, rx, tx in client_hourly_local(lo, lo + 3600, device):
                sums[mac] = sums.get(mac, 0) + pick(rx, tx)
    return _ranking(sums)[0]
