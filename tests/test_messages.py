"""Makes every Telegram alert fire once and checks that Telegram would accept the text."""
import os
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT = Path(__file__).resolve().parent.parent
# its own process: the database path is read once at start-up
SCRIPT = r'''
import json, os, sys, tempfile, time
from datetime import date
tmp = tempfile.TemporaryDirectory()
os.environ.update(MT_DB=tmp.name + "/usage.db", MT_BACKUP_DIR=tmp.name + "/b", MT_HOST="192.168.88.1", MT_ADMIN_PASSWORD="x" * 8)
os.environ.pop("MT_NETFLOW_DB", None)
from gatekeeperz.core.schema import init_db, init_nf_db
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all, set_setting
from gatekeeperz.notifications import alerts, bot
from gatekeeperz.notifications.report import build_report
from gatekeeperz.notifications.telegram import NOTIFY_Q
init_db(); init_nf_db()
now, out = int(time.time()), []
for k, v in dict(tg_token="1:t", tg_chat="1", cap_gb=100, if_watch="wg-office,l2tp-backup", installed_at=now - 90 * 86400, ping_net="1.1.1.1", ping_lan="192.168.88.1",
                 dns_servers="1.1.1.1", dns_high_ms=100, lat_high_ms=100, disk_warn_pct=80, if_remind_min=30).items(): set_setting(k, str(v))
hour = now - now % 3600
with db() as con:
    for i, (n, ip, gb) in enumerate((("Living room TV", "192.168.88.20", 15.4), ("Ana & <Bob>'s very long laptop name", "192.168.88.21", 9.8), ("printer-hp", None, .17),
                                      ("Office PC", "192.168.88.23", 6.2), ("galaxy-s26", "192.168.88.24", 3.1), ("Kitchen tablet", "192.168.88.25", 1.4), ("Camera front", "192.168.88.26", .9))):
        mac = f"A4:83:E7:10:22:1{i}"
        con.execute("INSERT INTO clients (mac, name, ip, first_seen, last_seen, alias, limit_day_gb) VALUES (?,?,?,?,?,?,?)", (mac, n, ip, now - (600 if i == 2 else 9e6), now, None, {0: 12, 1: 11}.get(i)))
        con.execute("INSERT INTO client_samples VALUES (?,?,10,?,?)", (max(hour, now - 60), mac, int(gb * .86e9), int(gb * .14e9)))
        con.execute("INSERT OR REPLACE INTO client_hourly VALUES (?,?,?,?)", (hour, mac, int(gb * .86e9), int(gb * .14e9)))
        con.execute("INSERT OR REPLACE INTO client_q VALUES (?,?,?,?)", (now - now % 900, mac, int(gb * .86e9), int(gb * .14e9)))
        for h in range(1, 40):                                                  # a normal past, so the last hour stands out
            con.execute("INSERT OR REPLACE INTO client_hourly VALUES (?,?,?,?)", (hour - h * 3600, mac, 40000000, 9000000))
    con.execute("INSERT INTO samples VALUES (?,10,?,?)", (now - 60, int(24e9), int(3.6e9)))
    con.execute("INSERT INTO samples VALUES (?,10,?,?)", (now - 86400, int(20e9), int(3e9)))
    con.execute("INSERT INTO samples_hourly VALUES (?,?,?)", (hour, int(84e9), int(3.6e9)))
    con.execute("INSERT INTO outages (start_ts, end_ts) VALUES (?, NULL)", (now - 900,))
    for k in range(4): con.execute("INSERT INTO router_health VALUES (?,?,?,?,?)", (now - k * 60, 97, 41.0, 86.0, 999))
    con.execute("INSERT INTO if_events (ts, name, up) VALUES (?,?,0)", (now - 2400, "l2tp-backup"))
    con.execute("INSERT INTO if_events (ts, name, up) VALUES (?,?,0)", (now - 1500, "wg-office"))
def lat(ts, tgt, ms): 
    with db() as con: con.execute("INSERT OR REPLACE INTO latency VALUES (?,?,?,?,?,?,?)", (ts, tgt, ms, ms, ms, 1, 0) if ms else (ts, tgt, None, None, None, None, 100))
def dns(ts, ms):
    with db() as con: con.execute("INSERT INTO dns_latency (ts,res,kind,avg,mn,mx,fail,rcode,qname) VALUES (?,?,0,?,?,?,?,?,'google.com')", (ts, "1.1.1.1", ms, ms, ms, 0 if ms else 100, None if ms else "timeout"))
import gatekeeperz.notifications.alerts as A
A.disk_status = lambda: dict(path="/opt", pct=96, free_gb=1.2, total_gb=29, db_mb=410, backup_mb=1900)
def step():
    A.check_alerts(cfg_all())
    while not NOTIFY_Q.empty(): out.append(NOTIFY_Q.get())
for k in range(5): lat(now - 150 + k * 30, 0, 180); lat(now - 150 + k * 30, 1, 0); dns(now - 150 + k * 30, 0)
step()
with db() as con:
    con.execute("UPDATE outages SET end_ts = ?", (now - 60,)); con.execute("INSERT INTO if_events (ts, name, up) VALUES (?,?,1)", (now - 20, "wg-office"))
for k in range(5): lat(now + k, 1, 2); dns(now + k, 140); lat(now + k, 0, 0)
A.disk_status = lambda: dict(path="/opt", pct=85, free_gb=4.4, total_gb=29, db_mb=410, backup_mb=1900); step()
for k in range(5): lat(now + 10 + k, 0, 20)
step()
from gatekeeperz.monitors import routeros
from gatekeeperz.notifications import period_report as pr
from gatekeeperz.core.timezone import day_start
routeros.ROS.update(installed="7.24.1", latest="7.25.3", channel="stable")
step()
with db() as con:
    con.execute("DELETE FROM samples_q"); con.execute("DELETE FROM client_q")
    for kind in ("week", "month"):
        first, nxt = pr.last_period(kind)
        for lo, hi, k in ((pr._period_before(kind, first), first, 1), (first, nxt, 1.1)):
            for q in range(int(day_start(lo)), int(day_start(hi)), 86400):
                con.execute("INSERT OR REPLACE INTO samples_q VALUES (?,?,?)", (q - q % 900 + 900, int(9e9 * k), int(1e9 * k)))
                for i in range(30): con.execute("INSERT OR IGNORE INTO clients (mac, name) VALUES (?,?)", (f"B{i}", f"<Device & {i}>")); con.execute("INSERT OR REPLACE INTO client_q VALUES (?,?,?,?)", (q - q % 900 + 900, f"B{i}", int(3e8 / (i + 1)), int(4e7)))
        con.execute("INSERT OR REPLACE INTO speedtest VALUES (?,'cloudflare',92.4,18.1,14,1,NULL,1)", (int(day_start(first)) + 14400,))
        con.execute("INSERT INTO outages (start_ts, end_ts) VALUES (?,?)", (int(day_start(first)) + 5000, int(day_start(first)) + 5850))
out += [pr.build_period_report("week"), pr.build_period_report("month")]
out += [build_report(date.today()), bot.bot_reply("help"), bot.bot_reply("hello"), bot.bot_reply("report 2099-01-01"), bot.bot_reply("report x")]
print("\n@@" + json.dumps(out))
'''
EXPECTED = ("Router unreachable", "Router reachable again", "New device on your network", "80% of your data cap used", "Router CPU high",
            "Router temperature high", "Daily limit reached", "Close to the daily limit", "Disk almost full", "Disk usage is high", "Interface down",
            "Interface still down", "Interface up again", "Unusual activity", "Internet is slow", "DNS not answering", "DNS answering again",
            "DNS is slow", "Local network not reachable", "Local network reachable again", "Internet not reachable", "Internet reachable again",
            "Daily report", "Weekly report", "Monthly report", "Speed test", "vs previous month", "RouterOS update available", "GateKeeperZ commands")


class TelegramHtml(HTMLParser):
    """Raises on anything Telegram's HTML mode would refuse."""
    def __init__(self):
        super().__init__()
        self.open = []

    def handle_starttag(self, tag, attrs):
        assert tag in ("b", "i", "pre", "blockquote") and (not attrs or (tag, attrs) == ("blockquote", [("expandable", None)])), tag
        self.open.append(tag)

    def handle_endtag(self, tag):
        assert self.open.pop() == tag, tag


def messages():
    import json
    r = subprocess.run([sys.executable, "-B", "-c", SCRIPT], cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)}, capture_output=True, text=True)
    if "@@" not in r.stdout:
        raise AssertionError(r.stdout + r.stderr)
    if " error:" in r.stdout.split("@@")[0]:
        raise AssertionError(r.stdout.split("@@")[0])
    return json.loads(r.stdout.split("@@")[1])


class MessageTests(unittest.TestCase):
    def test_every_message(self):
        texts = messages()
        for title in EXPECTED:
            self.assertTrue(any(title in t for t in texts), "never sent: " + title)
        for t in texts:
            p = TelegramHtml()
            p.feed(t)
            p.close()
            self.assertEqual(p.open, [], t)
            self.assertLess(len(t), 4000)
            self.assertNotIn("<Bob>", t)


class UsageListTests(unittest.TestCase):
    def test_one_aligned_line_per_device(self):
        from gatekeeperz.notifications.template import usage_list
        text = usage_list([("A <very> long device name", 9 * 10 ** 9, 10 ** 9), ("VAHIK_TABLET", 5 * 10 ** 7, 0), ("ALEXA", 0, 0)] + [(f"d{i}", 1000, 0) for i in range(30)])
        rows = text[5:-6].replace("&lt;", "<").replace("&gt;", ">").split("\n")
        self.assertEqual(rows[0], "Device (GB)   Down     Up  Total    %")
        self.assertEqual(rows[2], "A <very> l..  9.00   1.00   10.0 100%")
        self.assertEqual(rows[4], "VAHIK_TABLET  0.05   0.00   0.05  <1%")
        self.assertEqual({len(r) for r in rows}, {37})
        self.assertEqual(len(rows), 2 * (1 + 20 + 1 + 1) - 1)             # a dashed line between all of them
        self.assertTrue(rows[-3].startswith("13 others ") and rows[-1].startswith("Total "))
        self.assertIn("  0%", usage_list([("ALEXA", 0, 0)]))



if __name__ == "__main__":
    unittest.main()
