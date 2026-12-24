"""Per-device limits, usage and unusual activity."""
import time
from datetime import date

from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all
from gatekeeperz.core.timezone import day_start
from gatekeeperz.services.usage import client_sums, display_name


def device_limits():
    with db() as con:
        return {m: (ld, lm) for m, ld, lm in con.execute("SELECT mac, limit_day_gb, limit_month_gb FROM clients")}


_mu = {"t": 0, "v": {}}


def month_usage():
    """{mac: bytes used since the 1st of this month}"""
    if time.time() - _mu["t"] > 10:
        sums = client_sums(day_start(date.today().replace(day=1)))
        _mu["v"], _mu["t"] = {m: rx + tx for m, (rx, tx) in sums.items()}, time.time()
    return _mu["v"]


def today_usage():
    with db() as con:
        return {m: b or 0 for m, b in con.execute(
            "SELECT mac, SUM(rx + tx) FROM client_samples WHERE ts >= ? GROUP BY mac", (day_start(date.today()),))}


_uf = {"t": 0, "v": {}}


def unusual_flags():
    """{mac: {...}} for devices whose last-60-minutes usage is far above their own normal hour.
    Normal = their hourly usage over the previous 14 days (needs at least 24 hours of history)."""
    if time.time() - _uf["t"] < 30:
        return _uf["v"]
    now = int(time.time())
    min_bytes = cfg_all()["unusual_min_mb"] * 1e6
    out = {}
    with db() as con:
        recent = {m: (b or 0) for m, b in con.execute(
            "SELECT mac, SUM(rx + tx) FROM client_samples WHERE ts >= ? GROUP BY mac", (now - 3600,))}
        base = {}
        for m, b in con.execute("SELECT mac, rx + tx FROM client_hourly WHERE h >= ? AND h < ?",
                                (now - 14 * 86400, now - now % 3600)):
            base.setdefault(m, []).append(b)
    for mac, used in recent.items():
        hrs = base.get(mac, [])
        if len(hrs) < 24 or used < min_bytes:
            continue
        mean = sum(hrs) / len(hrs)
        std = (sum((x - mean) ** 2 for x in hrs) / len(hrs)) ** 0.5
        if used > max(mean + 3 * std, mean * 3):
            out[mac] = {"last_hour_mb": round(used / 1e6), "usual_mb": round(mean / 1e6),
                        "times_usual": round(used / mean, 1) if mean else None}
    _uf["v"], _uf["t"] = out, time.time()
    return out


def limit_fields(mac, today_bytes, limits, month):
    ld, lm = limits.get(mac, (None, None))
    ld, lm = (ld or None), (lm or None)                  # 0 / empty = unlimited
    day_gb, month_gb = today_bytes / 1e9, month.get(mac, 0) / 1e9
    pd = round(day_gb * 100 / ld, 1) if ld else None
    pm = round(month_gb * 100 / lm, 1) if lm else None
    worst = max([x for x in (pd, pm) if x is not None], default=None)
    return {"limit_day_gb": ld, "limit_month_gb": lm, "month_gb": round(month_gb, 3), "day_pct": pd, "month_pct": pm,
            "limit_status": "unlimited" if worst is None else "over" if worst >= 100 else "warn" if worst >= 80 else "ok",
            "unusual": unusual_flags().get(mac)}


def device_names():
    with db() as con:
        return {m: display_name(al, "", n, m) for m, n, al in con.execute("SELECT mac, name, alias FROM clients")}


def forget_usage_cache():
    """Recalculate month usage and unusual activity on the next request."""
    _mu["t"] = _uf["t"] = 0
