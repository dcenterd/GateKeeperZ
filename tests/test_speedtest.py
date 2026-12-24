"""Run with:  python -m unittest discover tests      Speed test, RouterOS update check, weekly and monthly reports."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import date, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
if "gatekeeperz.config" not in sys.modules:         # else another test file has already set up the temporary database
    _tmp = tempfile.TemporaryDirectory()
    os.environ.pop("MT_NETFLOW_DB", None)            # never a real database, also where these are already set (the container)
    os.environ.update(MT_DB=_tmp.name + "/usage.db", MT_BACKUP_DIR=_tmp.name + "/backups", MT_ADMIN_PASSWORD="first-password",
                      MT_HOST="127.0.0.1", MT_PUBLIC="1", WEB_HTTPS="0")

from gatekeeperz.app import create_app                                   # noqa: E402
from gatekeeperz.core import settings                                    # noqa: E402
from gatekeeperz.core.database import db                                 # noqa: E402
from gatekeeperz.core.timezone import day_start                          # noqa: E402
from gatekeeperz.monitors import routeros, speedtest                     # noqa: E402
from gatekeeperz.notifications import alerts, period_report              # noqa: E402

app = create_app()
RATE = 2_000_000           # bytes per second and connection: 4 connections = 64 Mbps


class Fake(BaseHTTPRequestHandler):
    """One small web server playing every kind, chosen by the first part of the path."""
    protocol_version = "HTTP/1.1"
    busy, most = 0, 0
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def start(self, code, size, kind="application/octet-stream", **more):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(size))
        for k, v in more.items():
            self.send_header(k, v)
        self.end_headers()

    def page(self, code=404):
        self.start(code, 5, "text/html")
        self.wfile.write(b"hello")

    def slowly(self, size, cut=None):
        self.start(200, size)
        t0, sent = time.time(), 0
        while sent < min(size, cut or size):
            sent += self.wfile.write(b"x" * min(20000, size - sent))
            time.sleep(max(0, sent / RATE - (time.time() - t0)))
        if cut:
            self.close_connection = True

    def do_GET(self):
        what, _, rest = self.path.strip("/").partition("/")
        name, _, query = rest.partition("?")
        try:
            if what in ("cf", "cfcut", "cf429", "cfstall") and name == "__down":
                size = int(query.split("=")[1])
                if what == "cf429" and size > 1000:
                    return self.page(429)
                self.slowly(size, 1_500_000 if what == "cfcut" and size > 1000 else None)
            elif what == "libre" and name == "backend/garbage.php" or what == "bare" and name == "garbage":
                self.slowly(int(query.split("=")[1]) * 1_000_000)
            elif what == "file.bin":
                self.slowly(30_000_000)
            elif what == "five.bin":
                self.slowly(5_000_000)
            elif what == "small.bin":
                self.slowly(200_000)
            elif what == "moved":
                self.start(302, 0, Location="/file.bin")
            elif what == "round":
                self.start(302, 0, Location="/round")
            else:
                self.page(200 if not name else 404)
        except OSError:
            self.close_connection = True

    def do_POST(self):
        cls, left, t0, got = type(self), int(self.headers["Content-Length"]), time.time(), 0
        try:
            if "/cfstall/" in self.path:
                time.sleep(4)
                self.close_connection = True
                return
            while got < left:
                got += len(self.rfile.read(min(20000, left - got)))
                time.sleep(max(0, got / RATE - (time.time() - t0)))
            self.start(200, 0)
        except OSError:
            self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *a):
        pass


def setUpModule():
    global server, BASE
    Server.request_queue_size = 32
    server = Server(("127.0.0.1", 0), Fake)
    server.socket.setsockopt(1, 8, 65536)                # small receive buffer, as on a real distant server
    BASE = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()


def tearDownModule():
    server.shutdown()


def put(**values):
    settings.set_settings(values)


def wait():
    end = time.time() + 30
    while speedtest.JOB["running"] and time.time() < end:
        time.sleep(.05)


class MeasureTests(unittest.TestCase):
    def test_every_kind_of_server(self):
        want = RATE * 4 * 8 / 1e6
        for path, uploads in (("cf", True), ("libre", True), ("libre/backend/garbage.php", True), ("bare/", True), ("libre/index.html", True), ("file.bin", False), ("moved", False)):
            with self.subTest(path):
                r = speedtest.speed_test(f"{BASE}/{path}", 2)
                self.assertIsNone(r["error"])
                self.assertAlmostEqual(r["down"], want, delta=want * .15)
                if uploads:
                    self.assertAlmostEqual(r["up"], want, delta=want * .2)
                else:
                    self.assertIsNone(r["up"])
                self.assertLess(r["ping"], 50)
                self.assertGreater(r["bytes"], want * 1e6 / 8 * 1.5)

    def test_connections_are_used_again(self):
        """More than one request per connection: a fast line, or a small file."""
        with mock.patch.object(speedtest, "DOWN_BYTES", 1_000_000), mock.patch.object(speedtest, "UP_BYTES", 1_000_000):
            for path in ("cf", "libre"):
                r = speedtest.speed_test(f"{BASE}/{path}", 3)
                self.assertIsNone(r["error"], path)
                self.assertAlmostEqual(r["down"], 64, delta=13)
                self.assertAlmostEqual(r["up"], 64, delta=15)
        r = speedtest.speed_test(f"{BASE}/five.bin", 4)
        self.assertIsNone(r["error"])
        self.assertGreater(r["bytes"], 4 * 5_000_000)
        self.assertAlmostEqual(r["down"], 64, delta=13)

    def test_failures_have_a_reason(self):
        before = threading.active_count()
        for path, text in (("page", "no speed test server"), ("small.bin", "too small"), ("round", "keeps redirecting"),
                           ("cf429", "download: the server is limiting"), ("cfcut", "download: the server closed the connection")):
            with self.subTest(path):
                r = speedtest.speed_test(f"{BASE}/{path}", 2)
                self.assertIn(text, r["error"] or "")
                self.assertIsNone(r["down"])
        self.assertIn("refused", speedtest.speed_test("http://127.0.0.1:1", 2)["error"])
        time.sleep(.3)
        self.assertLessEqual(len([t for t in threading.enumerate() if "Stream" in repr(getattr(t, "_target", ""))]), 0, before)

    def test_stalled_upload_ends_in_time_and_keeps_the_download(self):
        t0 = time.time()
        r = speedtest.speed_test(f"{BASE}/cfstall", 2)
        self.assertLess(time.time() - t0, 8)
        self.assertIsNotNone(r["down"])
        self.assertTrue(r["error"] is not None and r["up"] is None or r["up"] < 25, r)


class RunTests(unittest.TestCase):
    def setUp(self):
        self.admin, self.anon = app.test_client(), app.test_client()
        self.admin.post("/api/login", json={"user": "admin", "password": "first-password"})
        rows = [{"id": "", "name": "Inside", "role": "internal", "url": f"{BASE}/cf"}, {"name": "Outside", "role": "external", "url": f"{BASE}/file.bin"},
                {"name": "empty row", "role": "external", "url": ""}]
        r = self.admin.post("/api/settings", json={"st_servers": rows, "st_on": False})
        put(st_secs=3)                                   # shorter than Settings allows, to keep the test quick
        self.servers = json.loads(r.get_json()["st_servers"])
        with db() as con:
            con.execute("DELETE FROM speedtest")

    def test_server_list(self):
        self.assertEqual([(s["name"], s["role"]) for s in self.servers], [("Inside", "internal"), ("Outside", "external")])
        renamed = [{**self.servers[0], "name": "New name"}]
        saved = json.loads(self.admin.post("/api/settings", json={"st_servers": renamed}).get_json()["st_servers"])
        self.assertEqual(saved[0]["id"], self.servers[0]["id"])
        for url in ("ftp://x.example", "https://user:pw@x.example", "http://x.example:99999", "https://a b.example", "javascript:alert(1)", "http://x.example/\r\nX: 1"):
            r = self.admin.post("/api/settings", json={"st_servers": [{"name": "x", "role": "internal", "url": url}]})
            self.assertEqual(r.status_code, 400, url)
        self.assertEqual(self.admin.post("/api/settings", json={"st_servers": [{"url": "https://x.example"}] * 9}).status_code, 400)
        self.assertEqual(self.admin.post("/api/settings", json={"ros_channel": "beta"}).status_code, 400)

    def test_run_one_and_all(self):
        self.assertEqual(self.anon.post("/api/speedtest/run", json={"server": "all"}).status_code, 401)
        self.assertEqual(self.admin.post("/api/speedtest/run", json={"server": "nope"}).status_code, 404)
        self.assertEqual(self.admin.post("/api/speedtest/run", json={"server": self.servers[1]["id"]}).status_code, 200)
        self.assertEqual(self.admin.post("/api/speedtest/run", json={"server": "all"}).status_code, 409)
        self.assertFalse(speedtest.scheduled_round())
        wait()
        got = self.anon.get("/api/speedtest?days=1").get_json()["servers"]
        self.assertEqual([len(s["series"]) for s in got], [0, 1])
        self.assertEqual(self.admin.post("/api/speedtest/run", json={"server": "all"}).status_code, 200)
        wait()
        text = self.anon.get("/api/speedtest?days=1").get_data(as_text=True)
        self.assertEqual([len(s["series"]) for s in json.loads(text)["servers"]], [1, 2])
        self.assertNotIn("127.0.0.1", text)              # viewers do not get the addresses
        self.assertNotIn("127.0.0.1", self.anon.get("/api/speedtest/status").get_data(as_text=True))

    def test_check_before_saving(self):
        ok = self.admin.post("/api/speedtest/check", json={"url": f"{BASE}/libre"}).get_json()
        self.assertEqual((ok["kind"], ok["upload"]), ("librespeed", True))
        for url in ("", "ftp://x", f"{BASE}/page"):
            self.assertEqual(self.admin.post("/api/speedtest/check", json={"url": url}).status_code, 400)

    def test_schedule(self):
        c = {"st_time": "04:00", "st_every": 6}
        at = lambda h, m=0, d=5: datetime(2026, 12, d, h, m)
        self.assertEqual(speedtest.slots(c, at(4)), (at(4), at(10)))
        self.assertEqual(speedtest.slots(c, at(3, 59)), (at(22, d=4), at(4)))
        self.assertEqual(speedtest.slots(c, at(23)), (at(22), at(4, d=6)))
        self.assertEqual(speedtest.slots({"st_time": "04:00", "st_every": 24}, at(12)), (at(4), at(4, d=6)))
        now = datetime.now()
        with mock.patch.object(speedtest, "speed_test", return_value={"down": 1.0, "up": None, "ping": 1.0, "bytes": 5, "error": None}) as test:
            put(st_time=f"{now:%H:%M}", st_every=24, st_slot=0, st_on=0)
            self.assertFalse(speedtest.scheduled_round())                   # switched off
            put(st_on=1)
            self.assertTrue(speedtest.scheduled_round())
            self.assertFalse(speedtest.scheduled_round())                   # once per slot, also after a restart
            self.assertEqual(test.call_count, 2)
            put(st_slot=0, st_time=f"{now - timedelta(hours=2):%H:%M}")
            self.assertFalse(speedtest.scheduled_round())                   # switched on later in the day: waits for the next time
        put(st_on=0)


class RouterOsTests(unittest.TestCase):
    def test_versions(self):
        order = ["7.9", "7.10beta5", "7.10rc1", "7.10", "7.10.1", "7.25.3"]
        self.assertEqual(sorted(order, key=routeros.parse_version), order)
        self.assertEqual(routeros.parse_version("7.24.1 (stable)"), routeros.parse_version("7.24.1"))
        self.assertIsNone(routeros.parse_version("RouterOS RB5009"))

    def test_notice_once_per_version(self):
        put(ros_notified="", a_update=1)
        sent = []
        with mock.patch.object(alerts, "notify", sent.append), mock.patch.dict(routeros.ROS, installed="7.24.1", latest="7.25.3", channel="stable"):
            alerts._update_alerts({})
            with db() as con:
                con.execute("DELETE FROM alert_state")
            alerts._update_alerts({})
            self.assertEqual(len(sent), 1)
            routeros.ROS["latest"] = "7.25.4"
            alerts._update_alerts({})
            self.assertEqual(len(sent), 2)
            for have, new in (("7.25.4", "7.25.4"), ("7.26beta1", "7.25.4"), ("6.49.18", "7.25.4"), (None, "7.25.4"), ("7.24.1", None)):
                routeros.ROS.update(installed=have, latest=new)
                self.assertFalse(routeros.routeros_state()["update"], (have, new))

    def test_asks_once_a_day(self):
        put(ros_channel="stable")
        with mock.patch.object(routeros, "installed_version", return_value="7.24.1"), mock.patch.dict(routeros.ROS, channel=None, error=""), \
                mock.patch.object(routeros, "latest_version", return_value="7.25.3") as ask:
            routeros.check_routeros()
            routeros.check_routeros()
            self.assertEqual(ask.call_count, 1)
            put(ros_channel="long-term")
            routeros.check_routeros()
            self.assertEqual(ask.call_args.args, ("long-term",))
            put(ros_channel="off")
            routeros.check_routeros()
            self.assertEqual((ask.call_count, routeros.ROS["latest"]), (2, None))
        put(ros_channel="stable")


class PeriodReportTests(unittest.TestCase):
    TABLES = ("samples_q", "client_q", "clients", "speedtest", "outages", "latency")

    def setUp(self):
        with db() as con:
            for t in self.TABLES:
                con.execute(f"DELETE FROM {t}")

    def fill(self, first, days, gb):
        with db() as con:
            con.execute("INSERT OR IGNORE INTO clients (mac, name, first_seen, last_seen) VALUES ('AA:AA:AA:AA:AA:01', 'Office <PC>', 1, 1)")
            for i in range(days):
                d = first + timedelta(days=i)
                for q in (day_start(d), day_start(d + timedelta(days=1)) - 900):          # the first and last quarter of the day
                    con.execute("INSERT INTO samples_q VALUES (?,?,?)", (q, int(gb * .4e9), int(gb * .1e9)))
                    con.execute("INSERT INTO client_q VALUES (?,?,?,?)", (q, "AA:AA:AA:AA:AA:01", int(gb * .4e9), int(gb * .1e9)))

    def test_week_counts_exactly_its_days(self):
        first = date(2026, 12, 12)
        self.fill(first - timedelta(days=7), 7, 1)
        self.fill(first, 7, 2)
        self.fill(first + timedelta(days=7), 1, 50)
        text = period_report.build_period_report("week", first, first + timedelta(days=7))
        for part in ("Weekly report", "12 – 18 December 2026", "Internet</b> · 14.00 GB", "▲ 100% vs previous week", "Average 2.00 GB a day", "Office &lt;PC&gt;"):
            self.assertIn(part, text)

    def test_month_across_the_year(self):
        self.fill(date(2026, 12, 1), 31, 1)
        self.fill(date(2027, 1, 1), 31, .5)
        text = period_report.build_period_report("month", date(2027, 1, 1), date(2027, 2, 1))
        self.assertIn("January 2027", text)
        self.assertIn("15.50 GB", text)
        self.assertIn("▼ 50% vs previous month", text)

    def test_incomplete_periods(self):
        first = date(2026, 12, 12)
        self.assertIn("No traffic", period_report.build_period_report("week", first, first + timedelta(days=7)))
        self.fill(first + timedelta(days=3), 4, 1)
        text = period_report.build_period_report("week", first, first + timedelta(days=7))
        self.assertIn("Recorded from 15 December only", text)
        self.assertIn("Average 1.00 GB a day", text)
        self.assertNotIn("vs previous", text)

    def test_missing_measurements_are_named(self):
        put(if_keep_days=30, ping_net="1.1.1.1")
        now = int(time.time())
        first = date.today() - timedelta(days=40)
        nxt = first + timedelta(days=31)
        self.fill(first, 31, 1)
        with db() as con:
            for d in range(20, 31):
                con.execute("INSERT INTO latency VALUES (?,0,10,9,11,1,0)", (day_start(first + timedelta(days=d)) + 60,))
        start = first + timedelta(days=20)
        with mock.patch.object(period_report, "watched_names", return_value={"wg"}):
            text = period_report.build_period_report("month", first, nxt)
            self.assertIn(f"Uptime and grade measured from {start.day} {start:%b} only", text)
            self.assertIn("Interface up/down log kept from", text)
            with db() as con:
                con.execute("INSERT INTO latency VALUES (?,0,10,9,11,1,0)", (day_start(first) + 60,))
            put(if_keep_days=60)
            text = period_report.build_period_report("month", first, nxt)
            self.assertNotIn("only", text)
        put(if_keep_days=30)

    def test_speed_lines(self):
        put(st_servers=json.dumps([{"id": "in", "name": "ISP", "role": "internal", "url": "http://x"}, {"id": "out", "name": "CF", "role": "external", "url": "http://y"}]))
        with db() as con:
            for ts, sid, down, up, err in ((10, "in", 90, None, None), (20, "in", 70, None, None), (10, "out", 40, 10, None), (20, "out", None, None, "x"), (99, "out", 1, 1, None)):
                con.execute("INSERT INTO speedtest VALUES (?,?,?,?,1,1,?,1)", (ts, sid, down, up, err))
        text = period_report.speed_section(settings.cfg_all(), 0, 50)
        self.assertIn("2 tests per server", text)
        self.assertIn("ISP (internal) · ↓ 80 Mbps, lowest ↓ 70", text)
        self.assertIn("CF (external) · ↓ 40 ↑ 10 Mbps, lowest ↓ 40, 1 failed", text)

    def test_sent_once_and_only_when_due(self):
        put(period_time="08:00", week_start=5, last_report_week="", last_report_month="")
        sent = []

        class Clock(datetime):
            at = None

            @classmethod
            def now(cls, tz=None):
                return cls.at

        class Day(date):
            @classmethod
            def today(cls):
                return Clock.at.date()
        c = {"report_week": True, "report_month": True, "period_time": "08:00"}
        from gatekeeperz.services import usage
        with mock.patch.object(period_report, "datetime", Clock), mock.patch.object(period_report, "date", Day), mock.patch.object(usage, "date", Day), \
                mock.patch.object(period_report, "notify", sent.append), mock.patch.object(period_report, "build_period_report", lambda k, a, b: (k, str(a), str(b))):
            for when in ((2027, 1, 1, 7, 59), (2027, 1, 1, 8, 0), (2027, 1, 1, 8, 1), (2027, 1, 2, 7, 0), (2027, 1, 2, 8, 0), (2027, 1, 3, 8, 0), (2027, 1, 6, 8, 0)):
                Clock.at = Clock(*when)
                period_report.check_period_reports(c)
            self.assertEqual(sent, [("month", "2026-12-01", "2027-01-01"), ("week", "2026-12-26", "2027-01-02")])
            put(last_report_week="")
            Clock.at = Clock(2027, 1, 6, 8, 0)                             # switched on in the middle of the week: nothing old is sent
            period_report.check_period_reports(c)
            self.assertEqual(len(sent), 2)


if __name__ == "__main__":
    unittest.main()
