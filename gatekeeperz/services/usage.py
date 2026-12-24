"""Usage totals per hour, day, week, month and billing cycle."""
from datetime import date, datetime, timedelta

from gatekeeperz.config import PALETTE_SIZE
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all, get_setting
from gatekeeperz.core.timezone import day_start


def _daily_hourly(rows_sql, params):
    """Helper: {(date_iso, hour): (rx, tx)} from hourly roll-up rows."""
    out = {}
    with db() as con:
        for h, rx, tx in con.execute(rows_sql, params):
            t = datetime.fromtimestamp(h)
            out[(t.date().isoformat(), t.hour)] = (rx or 0, tx or 0)
    return out


def wan_hourly(lo, hi):
    """{(date_iso, local_hour): (rx, tx)} for WAN traffic in [lo, hi), bucketed by LOCAL clock hour.
    Built from the raw samples (the same source as the "Today" tile). The hourly roll-up is UTC-hour
    aligned, so in half-hour time zones its buckets straddle local hours; it is only used when the raw
    samples for the range have already been pruned."""
    out = {}
    with db() as con:
        first = con.execute("SELECT MIN(q) FROM samples_q").fetchone()[0]
        hmin = con.execute("SELECT MIN(h) FROM samples_hourly").fetchone()[0]
        if first is not None and (lo >= first or hmin is None or first < hmin + 3600):
            # read from the 15-minute roll-up (every time zone offset is a multiple of 15 min) and slotted into local hours
            for ts, rx, tx in con.execute("SELECT q, rx, tx FROM samples_q WHERE q >= ? AND q < ?", (lo - lo % 900, hi)):
                t = datetime.fromtimestamp(ts)
                k = (t.date().isoformat(), t.hour)
                a = out.get(k, (0, 0))
                out[k] = (a[0] + (rx or 0), a[1] + (tx or 0))
            return out
    return _daily_hourly("SELECT h, rx, tx FROM samples_hourly WHERE h >= ? AND h < ?", (lo, hi))


def client_hourly_local(lo, hi, macs=None):
    """[(local_hour_start, mac, rx, tx)] for Wi-Fi clients in [lo, hi), bucketed by LOCAL clock hour.
    Built from the raw client_samples (same source as the "Today" figures). The hourly roll-up is UTC-hour
    aligned, so in half-hour time zones its buckets straddle local hours; it is only used for the older
    period whose raw samples have already been pruned."""
    mf, mp = (f" AND mac IN ({','.join('?' * len(macs))})", list(macs)) if macs else ("", [])
    acc = {}
    with db() as con:
        first = con.execute("SELECT MIN(q) FROM client_q").fetchone()[0]
        cut = lo if first is None else min(max(lo, -(-first // 3600) * 3600), hi)   # raw is complete from here on
        if cut > lo:
            for h, mac, rx, tx in con.execute(f"SELECT h, mac, rx, tx FROM client_hourly WHERE h >= ? AND h < ?{mf}", [lo, cut, *mp]):
                acc[(h, mac)] = [rx or 0, tx or 0]
        if cut < hi:
            # read from the 15-minute roll-up (every time zone offset is a multiple of 15 min) and slotted into local hours
            for ts, mac, rx, tx in con.execute(
                    f"SELECT q, mac, rx, tx FROM client_q WHERE q >= ? AND q < ?{mf}", [cut - cut % 900, hi, *mp]):
                t = datetime.fromtimestamp(ts)
                a = acc.setdefault((ts - t.minute * 60 - t.second, mac), [0, 0])
                a[0] += rx or 0
                a[1] += tx or 0
    return [(h, mac, rx, tx) for (h, mac), (rx, tx) in acc.items()]


def week_days(view):
    """The 7 dates to show: view = week (this week, starting on your first day of the week),
    last (the previous week) or rolling (the 7 days ending today)."""
    today = date.today()
    if view == "rolling":
        start = today - timedelta(days=6)
    else:
        start = today - timedelta(days=(today.weekday() - cfg_all()["week_start"]) % 7)
        if view == "last":
            start -= timedelta(days=7)
    return [start + timedelta(days=i) for i in range(7)]


def month_range(arg):
    """'YYYY-MM' -> (first day, first day of next month); default = current month."""
    try:
        first = datetime.strptime(arg, "%Y-%m").date() if arg else date.today().replace(day=1)
    except ValueError:
        return None
    nxt = (first.replace(day=28) + timedelta(days=4)).replace(day=1)
    return first, nxt


def wan_month_totals(first, nxt):
    cells = wan_hourly(day_start(first), day_start(nxt))
    tot = {}
    for (d, _), (rx, tx) in cells.items():
        a = tot.get(d, (0, 0))
        tot[d] = (a[0] + rx, a[1] + tx)
    days, d = [], first
    while d < nxt:
        rx, tx = tot.get(d.isoformat(), (0, 0))
        days.append({"date": d.isoformat(), "weekday": d.strftime("%a"), "rx_gb": round(rx / 1e9, 3),
                     "tx_gb": round(tx / 1e9, 3), "total_gb": round((rx + tx) / 1e9, 3)})
        d += timedelta(days=1)
    return days


def display_name(alias, live, stored, mac):
    return alias or live or stored or mac


def device_month_totals(first, nxt):
    n = (nxt - first).days
    rows = client_hourly_local(day_start(first), day_start(nxt))
    with db() as con:
        meta = {m: (cid, name, ip, alias) for cid, m, name, ip, alias in
                con.execute("SELECT id, mac, name, ip, alias FROM clients")}
    sums = {}
    for h, mac, rx, tx in rows:
        d = datetime.fromtimestamp(h).date()
        if first <= d < nxt:
            a = sums.setdefault(mac, {"rx": [0] * n, "tx": [0] * n})
            a["rx"][(d - first).days] += rx or 0
            a["tx"][(d - first).days] += tx or 0
    devs = {}
    for mac, a in sums.items():
        cid, name, ip, alias = meta.get(mac, (1, "", "", ""))
        devs[mac] = {
            "name": display_name(alias, "", name, mac), "ip": ip or "", "color_index": (cid - 1) % PALETTE_SIZE,
            "daily_gb": [round((x + y) / 1e9, 3) for x, y in zip(a["rx"], a["tx"])],
            "daily_rx": a["rx"], "daily_tx": a["tx"],
            "rx_gb": round(sum(a["rx"]) / 1e9, 3), "tx_gb": round(sum(a["tx"]) / 1e9, 3),
            "total_gb": round((sum(a["rx"]) + sum(a["tx"])) / 1e9, 3),
        }
    return [(first + timedelta(days=i)).isoformat() for i in range(n)], devs


def port_month_totals(first, nxt, names):
    """The same as device_month_totals for wired ports, with "port:<name>" in place of the MAC."""
    n, sums = (nxt - first).days, {p: ([0] * (nxt - first).days, [0] * (nxt - first).days) for p in names}
    with db() as con:
        for q, name, rx, tx in con.execute(f"SELECT q, name, rx, tx FROM port_q WHERE q >= ? AND q < ? AND name IN ({','.join('?' * len(names))})",
                                           [day_start(first), day_start(nxt), *names]):
            i = (datetime.fromtimestamp(q).date() - first).days
            if 0 <= i < n:
                sums[name][0][i] += rx
                sums[name][1][i] += tx
    return {f"port:{p}": {**_month_row(f"{p} (wired)", PALETTE_SIZE - 1 - k % PALETTE_SIZE, rx, tx), "port": p}
            for k, (p, (rx, tx)) in enumerate(sums.items())}


def vpn_overhead(first, nxt):
    """What the VPN tunnels added to the WAN traffic of a month, or None: {"gb", "estimated", "row"}, row being like one of
    device_month_totals. Total WAN includes it, the devices do not. In the month the counting began, the days before are
    estimated from the tunnels' average share."""
    lo, hi, n = day_start(first), day_start(nxt), (nxt - first).days
    rx, tx, estimated = [0] * n, [0] * n, False
    with db() as con:
        begin = con.execute("SELECT MIN(q) FROM vpn_q").fetchone()[0]
        if begin is None or begin >= hi:
            return None
        parts = [(con.execute("SELECT q, rx, tx FROM vpn_q WHERE q >= ? AND q < ?", (lo, hi)).fetchall(), 1, 1)]
        if (share := get_setting("vpn_share")) and begin > lo:
            parts.append((con.execute("SELECT q, rx, tx FROM samples_q WHERE q >= ? AND q < ?", (lo, begin)).fetchall(), *map(float, share.split(","))))
            estimated = bool(parts[1][0])
    for rows, f_rx, f_tx in parts:
        for q, a, b in rows:
            i = (datetime.fromtimestamp(q).date() - first).days
            if 0 <= i < n:
                rx[i] += round(a * f_rx)
                tx[i] += round(b * f_tx)
    if not sum(rx) + sum(tx):
        return None
    row = _month_row("VPN overhead", PALETTE_SIZE - 2, rx, tx)
    return {"gb": round((sum(rx) + sum(tx)) / 1e9, 2), "estimated": estimated, "row": {**row, "vpn": True}}


def _month_row(name, color_index, rx, tx):
    """Something that is not a Wi-Fi device in the shape of device_month_totals, from bytes per day."""
    return {"name": name, "ip": "", "color_index": color_index, "daily_gb": [round((x + y) / 1e9, 3) for x, y in zip(rx, tx)],
            "daily_rx": rx, "daily_tx": tx, "rx_gb": round(sum(rx) / 1e9, 3), "tx_gb": round(sum(tx) / 1e9, 3),
            "total_gb": round((sum(rx) + sum(tx)) / 1e9, 3)}


def cycle_bounds(today, day):
    day = max(1, min(28, day))
    start = today.replace(day=day) if today.day >= day else (today.replace(day=1) - timedelta(days=1)).replace(day=day)
    nxt = (start.replace(day=28) + timedelta(days=4)).replace(day=day)
    return start, nxt


def sum_hourly(lo, hi):
    """WAN (rx, tx) bytes in [lo, hi). Whole hours come from the hourly roll-up; the partial hours at either
    end come from the raw samples, so the range starts exactly at local midnight even in half-hour time zones."""
    a, b = -(-lo // 3600) * 3600, hi - hi % 3600
    with db() as con:
        if a >= b:
            r = con.execute("SELECT SUM(rx), SUM(tx) FROM samples WHERE ts >= ? AND ts < ?", (int(lo), int(hi))).fetchone()
            return r[0] or 0, r[1] or 0
        rx, tx = con.execute("SELECT SUM(rx), SUM(tx) FROM samples_hourly WHERE h >= ? AND h < ?", (a, b)).fetchone()
        rx, tx = rx or 0, tx or 0
        for x, y in ((lo, a), (b, hi)):
            r = con.execute("SELECT SUM(rx), SUM(tx) FROM samples WHERE ts >= ? AND ts < ?", (int(x), int(y))).fetchone()
            rx += r[0] or 0
            tx += r[1] or 0
    return rx, tx


def client_sums(lo, macs=None):
    """{mac: (rx, tx)} for Wi-Fi clients from `lo` (a local midnight) until now. Whole hours come from the hourly
    roll-up and the partial first hour from the raw samples, so the period starts exactly at `lo`."""
    a = -(-lo // 3600) * 3600
    mf, mp = (f" AND mac IN ({','.join('?' * len(macs))})", list(macs)) if macs else ("", [])
    out = {}
    with db() as con:
        for tbl, col, lo_, hi_ in (("client_hourly", "h", a, None), ("client_samples", "ts", lo, a)):
            cond, prm = (f"{col} >= ?", [lo_]) if hi_ is None else (f"{col} >= ? AND {col} < ?", [lo_, hi_])
            if hi_ is not None and lo_ >= hi_:
                continue
            for mac, rx, tx in con.execute(f"SELECT mac, SUM(rx), SUM(tx) FROM {tbl} WHERE {cond}{mf} GROUP BY mac", [*prm, *mp]):
                o = out.get(mac, (0, 0))
                out[mac] = (o[0] + (rx or 0), o[1] + (tx or 0))
    return out


def sum_raw(lo, hi):
    with db() as con:
        r = con.execute("SELECT SUM(rx + tx) FROM samples WHERE ts >= ? AND ts < ?", (int(lo), int(hi))).fetchone()
    return r[0] or 0
