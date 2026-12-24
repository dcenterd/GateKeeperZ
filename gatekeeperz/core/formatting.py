"""Small conversion and text helpers shared by every layer."""
import html as htmllib
from datetime import datetime


def to_int(value, default=0):
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return default


def format_uptime(ticks):
    secs = to_int(ticks, 0) // 100
    d, r = divmod(secs, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d{h}h{m}m{s}s"
    return f"{h}h{m}m{s}s" if h else f"{m}m{s}s"


esc_html = lambda t: htmllib.escape(str(t), quote=False)


def format_minutes(sec):
    m = sec / 60
    return "under 1 min" if sec < 30 else (f"{m:.1f} min" if m < 10 else f"{m:.0f} min")


def format_duration(sec):
    sec = int(sec)
    return f"{sec // 3600}h {sec % 3600 // 60}m" if sec >= 3600 else f"{sec // 60}m {sec % 60}s" if sec >= 60 else f"{sec}s"


def format_time(ts):
    return datetime.fromtimestamp(ts).strftime("%H:%M")


def clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


def percent_change(a, b):
    return round((a - b) * 100 / b, 1) if b else None
