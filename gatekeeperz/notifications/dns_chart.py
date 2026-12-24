"""The picture sent with "DNS lookups failing": the uncached DNS chart of the WAN usage page, for the last hour."""
import math
from datetime import datetime

from gatekeeperz.core.database import db
from gatekeeperz.monitors.dns import dns_label, dns_list
from gatekeeperz.notifications.picture import Picture

# the light theme of static/style.css
COLORS = ("#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647")
TEXT, MUTED, GRID, LANE = "#1b2430", "#5d6878", "#e3e7ed", "#eef1f5"
ALL_FAILED, SOME_FAILED = "#d92d20", "#f59e0b"
WIDTH, LEFT, RIGHT, TOP, PLOT, ROW = 1080, 100, 30, 118, 400, 74


def _step(top):
    """A round distance between grid lines, for about four of them."""
    raw = max(top, 1) / 4
    unit = 10 ** math.floor(math.log10(raw))
    return next(m * unit for m in (1, 2, 5, 10) if m * unit >= raw)


def dns_chart(c, now, seconds=3600):
    """PNG bytes. On top the answer times, one line per DNS server; below, one bar per server that shows when its lookups failed."""
    lo, series = now - seconds, []
    with db() as con:
        for res in dns_list(c):
            series.append((res, con.execute("SELECT ts, avg, fail FROM dns_latency WHERE res = ? AND kind = 1 AND ts >= ? AND ts <= ? ORDER BY ts",
                                            (res, lo, now)).fetchall()))
    bottom = TOP + PLOT
    p = Picture(WIDTH, bottom + 60 + ROW * len(series) + 56)
    span, right = c["dns_interval"], WIDTH - RIGHT
    step = _step(max((avg for _, rows in series for _, avg, _ in rows if avg is not None), default=100))
    top = step * max(1, math.ceil(max((avg for _, rows in series for _, avg, _ in rows if avg is not None), default=100) / step))

    def px(ts):
        return LEFT + (min(ts, now) - lo) * (right - LEFT) / seconds

    def py(ms):
        return bottom - ms * PLOT / top

    p.text(30, 16, "DNS lookups of new names", TEXT, "title")
    p.text(30, 66, f"Answer time in ms, {datetime.fromtimestamp(lo):%H:%M} to {datetime.fromtimestamp(now):%H:%M}", MUTED)
    # the same check can fail on several servers: the background is coloured once, by the worst of them
    worst = {}
    for _, rows in series:
        for ts, _, fail in rows:
            worst[ts] = max(worst.get(ts, 0), fail)
    for ts, fail in worst.items():
        if fail:
            p.rect(px(ts), TOP, min(right, max(px(ts + span), px(ts) + 2)), bottom, ALL_FAILED if fail >= 100 else SOME_FAILED, .14)
    for i in range(round(top / step) + 1):
        y = py(i * step)
        p.rect(LEFT, y, right, y + 1, GRID if i else MUTED)
        p.text(LEFT - 12, y - 16, f"{i * step:g}", MUTED, align="right")
    minute = 60 * max(1, round(seconds / 360))
    for ts in range(int(lo - lo % minute + minute), int(now) + 1, minute):
        if LEFT + 20 < px(ts) < right - 20:
            p.rect(px(ts), TOP, px(ts) + 1, bottom, GRID)
            p.text(px(ts), bottom + 10, f"{datetime.fromtimestamp(ts):%H:%M}", MUTED, align="center")
    for n, (_, rows) in enumerate(series):
        part, last = [], None
        for ts, avg, fail in [*rows, (None, None, 0)]:
            if part and (avg is None or ts - last > 2.5 * span + 10):         # no answer, or no check for a while: a gap
                p.line(part, COLORS[n % len(COLORS)], 3 if len(part) > 1 else 8)
                part = []
            if avg is not None:
                part.append((px(ts), py(avg)))
                last = ts
    for n, (res, rows) in enumerate(series):
        y, name = bottom + 60 + ROW * n, f"{dns_label(res)} ({res})" if dns_label(res) != res else res
        name = name if len(name) <= 32 else name[:30] + ".."
        p.rect(LEFT, y + 9, LEFT + 18, y + 27, COLORS[n % len(COLORS)])
        p.text(LEFT + 28, y + 2, name, TEXT)
        failed = sum(r[2] for r in rows) / len(rows) if rows else None
        p.text(right, y + 2, "no checks" if failed is None else (f"{failed:.0f}%" if failed >= .5 or not failed else "<1%") + " failed in this hour",
               ALL_FAILED if failed else MUTED, align="right")
        p.rect(LEFT, y + 40, right, y + 58, LANE)
        for ts, _, fail in rows:
            if fail:
                p.rect(px(ts), y + 40, min(right, max(px(ts + span), px(ts) + 2)), y + 58, ALL_FAILED if fail >= 100 else SOME_FAILED)
    y = p.h - 46
    for x, color, label in ((LEFT, ALL_FAILED, "all lookups failed"), (LEFT + 320, SOME_FAILED, "some failed")):
        p.rect(x, y + 7, x + 18, y + 25, color)
        p.text(x + 28, y, label, MUTED)
    return p.png()
