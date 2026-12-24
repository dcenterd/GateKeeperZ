"""Internet quality score."""
import time

from gatekeeperz.core.database import db
from gatekeeperz.core.formatting import clamp
from gatekeeperz.core.settings import cfg_all


def quality_stats(lo, hi):
    """Score 0-100 for the internet ping target between two unix times, or None if there is no data.
    Points: availability 50, packet loss 20, latency 20, jitter 10."""
    now = int(time.time())
    with db() as con:
        rows = con.execute("SELECT ts, avg, jit, loss FROM latency WHERE tgt = 0 AND ts >= ? AND ts < ?", (lo, hi)).fetchall()
        outs = con.execute("SELECT start_ts, COALESCE(end_ts, ?) FROM outages WHERE start_ts < ? AND COALESCE(end_ts, ?) > ?",
                           (now, hi, now, lo)).fetchall()
    if not rows:
        return None
    down, losses, lat, jit = 0, [], [], []
    for ts, avg, jt, loss in rows:
        if loss >= 100 or any(a <= ts < b for a, b in outs):      # no replies, or the router itself was unreachable
            down += 1
            continue
        losses.append(loss)
        if avg is not None:
            lat.append(avg)
        if jt is not None:
            jit.append(jt)
    n = len(rows)
    avail = (n - down) * 100 / n
    mean = lambda xs: sum(xs) / len(xs) if xs else None
    loss, ms, jt = mean(losses), mean(lat), mean(jit)
    pts = {"availability": round(clamp((avail - 95) / 4.9) * 50, 1),
           "loss": round(clamp(1 - (loss or 0) / 5) * 20 if losses else 0, 1),
           "latency": round(clamp(1 - ((ms or 0) - 30) / 170) * 20 if lat else 0, 1),
           "jitter": round(clamp(1 - ((jt or 0) - 5) / 45) * 10 if jit else 0, 1)}
    score = round(sum(pts.values()))
    srt = sorted(lat)
    return {"score": score, "grade": "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F",
            "availability_pct": round(avail, 2), "down_minutes": round(down * cfg_all()["ping_interval"] / 60, 1), "checks": n,
            "loss_pct": round(loss, 2) if loss is not None else None, "avg_ms": round(ms, 1) if ms is not None else None,
            "p95_ms": round(srt[int(.95 * (len(srt) - 1))], 1) if srt else None, "jitter_ms": round(jt, 1) if jt is not None else None,
            "points": pts}
