"""The look of every Telegram message, in one place.

    🔴 <b>Interface down</b>          status and title: this line is what the phone shows on its lock screen
    wg-office                        what it is about
    ┃ Since: 20:13                   the facts, one per line, in a quote block
    Reminders follow every 30 min.   optional note, in italics

Values are escaped here, so callers pass plain text.
"""
from datetime import date, datetime

from gatekeeperz.core.formatting import esc_html

PROBLEM, WARNING, RESOLVED, INFO = "🔴", "🟠", "🟢", "🔵"
MAX_LENGTH = 4000                        # Telegram refuses more than 4096 characters


def when(ts):
    """20:13 today, otherwise 21 Dec 20:13."""
    d = datetime.fromtimestamp(ts)
    return f"{d:%H:%M}" if d.date() == date.today() else f"{d.day} {d:%b %H:%M}"


def period(start, end):
    return f"{when(start)} → {when(end)}"


def size(n_bytes):
    return f"{n_bytes / 1e9:.2f} GB" if n_bytes >= 1e8 else f"{n_bytes / 1e6:.0f} MB"


def facts(rows):
    """Quote block of "label: value" lines; rows without a value are left out."""
    lines = [f"{esc_html(k)}: <b>{esc_html(v)}</b>" for k, v in rows if v not in (None, "")]
    return "<blockquote>" + "\n".join(lines) + "</blockquote>" if lines else ""


def message(status, title, subject="", rows=(), note=""):
    parts = [f"{status} <b>{esc_html(title)}</b>", esc_html(subject), facts(rows), f"<i>{esc_html(note)}</i>" if note else ""]
    return "\n".join(p for p in parts if p)


def section(title, lines, extra=""):
    """Bold title, optionally with a figure beside it, and plain lines below. Empty lines are left out."""
    head = f"<b>{esc_html(title)}</b>" + (f" · {esc_html(extra)}" if extra else "")
    return "\n".join([head, *(esc_html(x) for x in lines if x)])


NAME_WIDTH = 12


def usage_list(devices, listed=20):
    """Table of (name, download, upload) in bytes, biggest first: GB down, up and in total, and the share of all devices.
    Plain characters only: arrows, "…" and the like can be wider than a letter in Telegram's font and shift a column."""
    all_rx, all_tx = sum(d[1] for d in devices), sum(d[2] for d in devices)

    def gb(n_bytes):
        v = n_bytes / 1e9
        return f"{v:.2f}" if v < 9.995 else f"{v:.1f}" if v < 99.95 else f"{v:.0f}"

    def line(name, rx, tx):
        share = (rx + tx) * 100 / (all_rx + all_tx or 1)
        name = name if len(name) <= NAME_WIDTH else name[:NAME_WIDTH - 2] + ".."
        return f"{name:<{NAME_WIDTH}}  {gb(rx):>4}   {gb(tx):>4}  {gb(rx + tx):>5}{f'{share:.0f}%' if share >= 1 or not rx + tx else '<1%':>5}"

    lines = [f"{'Device (GB)':<{NAME_WIDTH}}  {'Down':>4}   {'Up':>4}  {'Total':>5}{'%':>5}", *(line(*d) for d in devices[:listed])]
    if rest := devices[listed:]:
        lines.append(line(f"{len(rest)} others", sum(d[1] for d in rest), sum(d[2] for d in rest)))
    lines.append(line("Total", all_rx, all_tx))
    return "<pre>" + esc_html(f"\n{'-' * len(lines[0])}\n".join(lines)) + "</pre>"


def fit(sections, limit=MAX_LENGTH):
    """Join sections with blank lines. Whole sections are dropped when it gets too long: a cut tag makes Telegram refuse the message."""
    out = ""
    for s in filter(None, sections):
        if len(out) + len(s) + 2 > limit:
            break
        out += ("\n\n" if out else "") + s
    return out
