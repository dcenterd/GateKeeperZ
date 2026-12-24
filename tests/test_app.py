"""Run with:  python -m unittest discover tests      (needs only Flask; uses a temporary database)"""
import gzip
import os
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
_tmp = tempfile.TemporaryDirectory()
os.environ.update(MT_DB=_tmp.name + "/usage.db", MT_BACKUP_DIR=_tmp.name + "/backups", MT_ADMIN_PASSWORD="first-password",
                  MT_HOST="127.0.0.1", MT_PUBLIC="1", WEB_HTTPS="0")
os.environ.pop("MT_NETFLOW_DB", None)

from gatekeeperz.app import create_app                                    # noqa: E402
from gatekeeperz.core import settings                                     # noqa: E402
from gatekeeperz.core.cache import clear_cache                            # noqa: E402
from gatekeeperz.core.database import db, nf_db                                  # noqa: E402
from gatekeeperz.core.timezone import day_start                          # noqa: E402
from gatekeeperz.services import usage                                    # noqa: E402
from gatekeeperz.monitors import interfaces                              # noqa: E402
from gatekeeperz.netflow import names, owner_builder, owners                     # noqa: E402
from gatekeeperz.notifications import alerts                              # noqa: E402
from gatekeeperz.router import snmp                                       # noqa: E402
from gatekeeperz.web.server import HttpsServer, self_signed, tls_context   # noqa: E402

app = create_app()


class WebTests(unittest.TestCase):
    def setUp(self):
        self.anon, self.admin = app.test_client(), app.test_client()
        r = self.admin.post("/api/login", json={"user": "admin", "password": "first-password"})
        self.assertEqual(r.status_code, 200)

    def test_every_page_answers(self):
        for rule in app.url_map.iter_rules():
            if "GET" in rule.methods and "<" not in rule.rule and rule.rule not in ("/api/wan/ip", "/api/netflow/owner", "/api/wan/heatmap/slot"):
                with self.subTest(rule.rule):
                    r = self.admin.get(rule.rule)
                    self.assertLess(r.status_code, 500 if rule.rule != "/api/disk" else 501)
                    r.close()

    def test_app_names(self):
        for name, owner, proto, port, app_name in (
                ("whatsapp-cdn-shv-01-abc1.fbcdn.net", "Facebook, Inc.", 6, 443, "WhatsApp"),
                ("whatsapp-chatd-edge-shv-01-abc1.facebook.com", "Facebook, Inc.", 6, 5222, "WhatsApp"),
                ("edgeray-wa-wasp-shv-01-abc1.facebook.com", "Facebook, Inc.", 17, 3478, "WhatsApp"),
                ("", "Facebook, Inc.", 6, 5222, "WhatsApp"),
                ("instagram-p3-shv-01-abc1.fbcdn.net", "Facebook, Inc.", 17, 443, "Instagram"),
                ("edge-ig-dgw-shv-01-abc1.facebook.com", "Facebook, Inc.", 6, 443, "Instagram"),
                ("edge-star-mini-shv-01-abc1.facebook.com", "Facebook, Inc.", 6, 443, "Meta (shared)"),
                ("xx-fbcdn-shv-01-abc1.fbcdn.net", "Facebook, Inc.", 6, 443, "Meta (shared)"),
                ("", "Facebook, Inc.", 17, 443, "Meta (shared)"), ("www.facebook.com", "Facebook, Inc.", 6, 443, "Facebook"),
                ("", "Telegram Telegram Messenger Inc", 6, 443, "Telegram"), ("", "Telegram_Messenger Telegram Messenger Inc", 6, 443, "Telegram"),
                ("", "Anthropic, PBC", 6, 443, "Claude"), ("", "Google LLC", 17, 443, "Google"), ("ra-in-f188.1e100.net", "Google LLC", 6, 5228, "Google"),
                ("rr3.googlevideo.com", "Google LLC", 17, 443, "YouTube"), ("1.2.0.192.bc.googleusercontent.com", "Google LLC", 6, 443, "Google Cloud"),
                ("srv1.hosting-company.example", "Hosting Company Ltd.", 6, 443, "hosting-company.example"),
                ("", "Metaphor Limited.", 6, 443, "Metaphor Limited."), ("", "", 6, 443, "Unknown")):
            self.assertEqual(names.app_label(name, owner, proto, port), app_name, (name, owner))

    def test_apps_per_device(self):
        now, macs = int(time.time()), ("AA:00:00:00:00:81", "AA:00:00:00:00:82")
        with nf_db() as con:
            con.executemany("INSERT INTO nf_names (ip, name, src, ts) VALUES (?, ?, 'rdns', ?)",
                            [("157.240.0.1", "whatsapp-cdn-shv-01-abc1.fbcdn.net", now), ("157.240.0.2", "instagram-p3-shv-01-abc1.fbcdn.net", now)])
            con.executemany("INSERT INTO nf_hourly (h, mac, ip, proto, port, rx, tx) VALUES (?, ?, ?, 6, 443, ?, ?)",
                            [(now, macs[0], "157.240.0.1", 600, 100), (now, macs[0], "157.240.0.2", 200, 0), (now, macs[1], "157.240.0.1", 100, 0)])
        clear_cache()
        try:
            apps, sites = (self.admin.get("/api/netflow/by-device?by=" + by).get_json() for by in ("app", "site"))
            self.assertEqual([(i["label"], i["rx"] + i["tx"], i["share"]) for i in apps["everyone"]["items"]], [("WhatsApp", 800, 80), ("Instagram", 200, 20)])
            self.assertEqual([(d["mac"], d["rx"] + d["tx"]) for d in apps["everyone"]["items"][0]["devices"]], [(macs[0], 700), (macs[1], 100)])
            self.assertEqual([(d["rx"], d["tx"]) for d in apps["devices"]], [(d["rx"], d["tx"]) for d in sites["devices"]])
            self.assertEqual([i["label"] for i in sites["everyone"]["items"]], ["Facebook"])          # the Sites tab is as before
        finally:
            with nf_db() as con:
                con.execute("DELETE FROM nf_hourly")
                con.execute("DELETE FROM nf_names")
            clear_cache()

    def test_admin_pages_need_login(self):
        for path in ("/api/settings", "/api/db/tables", "/api/backups", "/api/db/backup"):
            self.assertEqual(self.anon.get(path).status_code, 401, path)
        self.assertEqual(self.anon.get("/settings").status_code, 302)

    def test_bad_number_is_400(self):
        self.assertEqual(self.anon.get("/api/live?minutes=x").status_code, 400)

    def test_bandwidth_over_longer_times(self):
        """A device that was connected for one minute of the hour is averaged over the hour, like the internet line."""
        now = int(time.time())
        with db() as con:
            con.executemany("INSERT OR REPLACE INTO samples (ts, dt, rx, tx) VALUES (?, 60, 7500000, 0)", [(now - 60 * i - 30,) for i in range(60)])      # 1 Mbps all the time
            con.execute("INSERT INTO client_samples (ts, mac, dt, rx, tx) VALUES (?, 'AA:00:00:00:00:77', 60, 7500000, 0)", (now - 600,))                   # 1 Mbps for one minute
        try:
            for name, seconds, speed in (("15m", 900, 1 / 15), ("30m", 1800, 1 / 30), ("1h", 3600, 1 / 60)):
                r = self.admin.get("/api/now?window=" + name).get_json()
                mine = [d for d in r["devices"] if d["mac"] == "AA:00:00:00:00:77"]
                self.assertEqual((r["window"], len(mine)), (seconds, 1), name)
                self.assertAlmostEqual(mine[0]["rx_mbps"], speed, delta=speed * .1)
                self.assertAlmostEqual(r["wan"]["rx_mbps"], 1, delta=.05)
                self.assertAlmostEqual(r["other"]["rx_mbps"], 1 - speed, delta=.05)
        finally:
            with db() as con:
                con.execute("DELETE FROM client_samples WHERE mac = 'AA:00:00:00:00:77'")
                con.execute("DELETE FROM samples WHERE ts > ?", (now - 3700,))

    def test_saved_setting_is_visible_at_once(self):
        self.assertEqual(settings.cfg_all()["cpu_high"], 90)
        self.assertEqual(self.admin.post("/api/settings", json={"cpu_high": 77}).get_json()["cpu_high"], 77)
        self.assertEqual(settings.cfg_all()["cpu_high"], 77)
        self.assertEqual(self.admin.post("/api/interfaces/reset", json={}).status_code, 200)
        self.assertIsNone(settings.get_setting("if_watch"))

    def test_access_list(self):
        self.assertEqual(self.admin.post("/api/settings", json={"allowed_ips": "127.0.0.1"}).status_code, 200)
        try:
            self.assertEqual(self.anon.get("/", environ_overrides={"REMOTE_ADDR": "10.1.1.1"}).status_code, 403)
        finally:
            self.admin.post("/api/settings", json={"allowed_ips": ""})
        self.anon.get("/", environ_overrides={"REMOTE_ADDR": "10.1.1.1"}).close()


class AlertTests(unittest.TestCase):
    def test_one_failing_rule_does_not_stop_the_others(self):
        ran, saved = [], alerts.RULES

        def broken(c):
            raise RuntimeError("test")
        alerts.RULES = (("a_router", broken), ("a_dns", ran.append))
        try:
            alerts.check_alerts({"a_router": True, "a_dns": True})
        finally:
            alerts.RULES = saved
        self.assertEqual(len(ran), 1)


class SnmpTests(unittest.TestCase):
    def test_get_over_udp(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))

        def answer():
            data, addr = srv.recvfrom(9999)
            _, s, e = snmp._ber_read(data, 0)
            parts = snmp._ber_items(data, s, e)
            rid, _, _, vbs = snmp._parse_pdu(data[parts[1][2]:parts[2][2]], False)
            vb = snmp._tlv(0x30, snmp._ber_oid(vbs[0][0]) + snmp._tlv(0x46, (2 ** 40).to_bytes(6, "big")))
            pdu = snmp._tlv(0xA2, snmp._ber_int(rid) + snmp._ber_int(0) * 2 + snmp._tlv(0x30, vb))
            srv.sendto(snmp._tlv(0x30, snmp._ber_int(1) + snmp._tlv(4, b"public") + pdu), addr)
        threading.Thread(target=answer, daemon=True).start()
        old, snmp.SNMP_PORT = snmp.SNMP_PORT, srv.getsockname()[1]
        try:
            self.assertEqual(snmp.snmp_get("1.3.6.1.2.1.31.1.1.1.6.2"), {"1.3.6.1.2.1.31.1.1.1.6.2": str(2 ** 40)})
        finally:
            snmp.SNMP_PORT = old
            srv.close()


class OwnerListTests(unittest.TestCase):
    def test_build_and_look_up(self):
        src, dst = Path(_tmp.name, "list.gz"), Path(_tmp.name, "list.bin")
        with gzip.open(src, "wt") as f:
            for i in range(100001):
                a = (20 << 24) + i * 256
                ip = ".".join(str(a >> s & 255) for s in (24, 16, 8))
                f.write(f"{ip}.0\t{ip}.255\t{i + 1}\tUS\tNET{i} - Owner {i}\n")
        owners._asn_run_build(src, dst)                # the real helper process
        with open(dst, "rb") as f:
            self.assertEqual(f.read(6), owner_builder.MAGIC)
        owners._asn_use(dst)
        self.assertEqual(owners.asn_lookup("20.0.1.77")["org"], "Owner 1")
        self.assertIsNone(owners.asn_lookup("10.0.0.1"))


class DatabaseTests(unittest.TestCase):
    def test_schema(self):
        con = sqlite3.connect(os.environ["MT_DB"])
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        con.close()
        self.assertTrue({"samples", "clients", "settings", "if_events", "dns_latency"} <= tables)


class PortTests(unittest.TestCase):
    def test_wired_ports(self):
        ports = [{"idx": n[-1], "name": n, "type": t, "tunnel": False, "up": True, "comment": ""}
                 for n, t in (("ether1", "ethernet"), (interfaces.IFACE, "ethernet"), ("ether3", "ethernet"), ("bridge9", "bridge"))]
        wired = interfaces.wired_ports(ports)
        self.assertEqual([i["name"] for i in wired], ["ether1", "ether3"])               # neither the WAN port nor the bridge
        now = int(time.time())
        with db() as con:
            for ago, up, down in ((40, 1000, 50000), (30, 1000 + 10 ** 9, 50000 + 4 * 10 ** 9), (20, 5, 7), (10, 5, 7 + 10 ** 9)):
                interfaces.count_ports(con, wired, {"3": up}, {"3": down}, now - ago)     # the third reading is a counter reset
            self.assertEqual(con.execute("SELECT name, SUM(rx), SUM(tx) FROM port_q GROUP BY name").fetchall(), [("ether3", 5 * 10 ** 9, 10 ** 9)])
        web = app.test_client()
        self.assertNotIn("port:ether3", web.get("/api/devices/month").get_json()["devices"])
        month = f"{datetime.fromtimestamp(now - 30):%Y-%m}"
        j = web.get(f"/api/devices/month?month={month}&port=ether3&port=nope").get_json()
        self.assertEqual([p["name"] for p in j["ports"]], ["ether3"])
        d = j["devices"]["port:ether3"]
        self.assertEqual((d["rx_gb"], d["tx_gb"], d["total_gb"], round(sum(d["daily_gb"]), 3)), (5, 1, 6, 6))
        self.assertNotIn("port:nope", j["devices"])
        self.assertIn("ether3 (wired)", web.get(f"/export/devices-daily.csv?month={month}&port=ether3").text)

    def test_chart_direction(self):
        """The same movement of bytes: download on the WAN port and tunnels, upload on a port towards the devices."""
        def port(name, kind, tunnel=False):
            return {"idx": name, "name": name, "type": kind, "tunnel": tunnel, "admin_up": True, "up": True, "comment": ""}
        old, now = interfaces.IFACES["list"], int(time.time())
        names = ("ether2", "ether3", "bridge", "pptp-out1")
        interfaces.IFACES["list"] = [port("ether2", "ethernet"), port("ether3", "ethernet"), port("bridge", "bridge"), port("pptp-out1", "ppp", True)]
        try:
            with db() as con:
                con.executemany("INSERT OR REPLACE INTO if_samples VALUES (?,?,?,?,?,?)", [(now - 60, n, 8_000_000, 1_000_000, 10, 1) for n in names])
            settings.set_setting("if_watch", ",".join(names))
            clear_cache()
            series = app.test_client().get("/api/interfaces/history?minutes=10").get_json()["series"]
            for n in names:
                p = series[n][0]
                self.assertEqual(p["rx_mbps"] > p["tx_mbps"], n in ("ether2", "pptp-out1"), n)
                self.assertEqual(p["pk_rx"] > p["pk_tx"], n in ("ether2", "pptp-out1"), n)
        finally:
            interfaces.IFACES["list"] = old
            settings.delete_setting("if_watch")
            with db() as con:
                con.execute("DELETE FROM if_samples WHERE ts = ?", (now - 60,))
            clear_cache()


class VpnTests(unittest.TestCase):
    def test_overhead(self):
        lst = [{"idx": "5", "name": "PPTP_VXLAN_230", "tunnel": True}, {"idx": "6", "name": "<pptp-bob>", "tunnel": True}, {"idx": "2", "name": "bridge", "tunnel": False}]
        tun = interfaces.vpn_tunnels(lst)
        self.assertEqual([(i["name"], b) for i, b in tun], [("PPTP_VXLAN_230", 50)])
        now, first = int(time.time()), datetime.now().date().replace(day=1)
        month = (first, (first.replace(day=28) + timedelta(days=4)).replace(day=1))
        self.assertIsNone(usage.vpn_overhead(*month))
        with db() as con:
            share = interfaces.count_vpn(con, tun, {"PPTP_VXLAN_230": (90247582, 36563676)}, (111438318931, 18278841765), now - 20)       # the user's router
            self.assertEqual([round(s, 3) for s in share], [.04, .1])
            interfaces.count_vpn(con, tun, {"PPTP_VXLAN_230": (90247582 + 10 ** 7, 36563676 + 10 ** 7)}, (None, None), now - 10)
            self.assertIsNone(interfaces.count_vpn(con, tun, {"PPTP_VXLAN_230": (5, 5)}, (100, 100), now))                                # reset: not counted
            self.assertEqual(con.execute("SELECT SUM(rx), SUM(tx) FROM vpn_q").fetchone(), (5 * 10 ** 8, 5 * 10 ** 8))
            con.execute("DELETE FROM vpn_q")
            con.execute("INSERT INTO vpn_q VALUES (?,?,?)", (int(day_start(first)) + 900, 5 * 10 ** 8, 5 * 10 ** 8))
            con.execute("INSERT OR REPLACE INTO samples_q VALUES (?,?,?)", (int(day_start(first)), 10 ** 11, 10 ** 10))
        v = usage.vpn_overhead(*month)
        self.assertEqual((v["gb"], v["estimated"]), (1.0, False))
        settings.set_setting("vpn_share", "0.04,0.1")
        v = usage.vpn_overhead(*month)
        self.assertEqual((v["gb"], v["estimated"], v["row"]["daily_gb"][0]), (6.0, True, 6.0))        # 1 counted + 4 + 1 estimated
        web = app.test_client()
        self.assertNotIn("vpn", web.get(f"/api/devices/month?month={first:%Y-%m}").get_json()["devices"])
        self.assertEqual(web.get(f"/api/devices/month?month={first:%Y-%m}&vpn=1").get_json()["devices"]["vpn"]["total_gb"], 6)
        self.assertEqual(app.test_client().get(f"/api/month?month={first:%Y-%m}").get_json()["vpn"]["gb"], 6.0)
        before = (first - timedelta(days=1)).replace(day=1)
        self.assertIsNone(usage.vpn_overhead(before, first))


class QualityTests(unittest.TestCase):
    def test_today(self):
        now = int(time.time())
        with db() as con:
            con.executemany("INSERT OR REPLACE INTO latency VALUES (?,0,?,?,?,?,?)", [(now - 5 * i, 20, 18, 25, 2, 0) for i in range(3)])
        j = app.test_client().get("/api/quality?days=0").get_json()
        self.assertIn(len(j["series"]), (23, 24, 25))                                # one per hour of the day (clock changes)
        self.assertEqual((j["days"], j["events"], j["total"]["avg_ms"]), (0, [], 20))
        self.assertEqual(sum(b["q"]["checks"] for b in j["series"] if b["q"]), j["total"]["checks"])
        self.assertTrue(all(b["q"] is None for b in j["series"] if b["future"]))


class HttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(_tmp.name) / "tls"
        cls.cert, cls.key = self_signed(cls.folder, "127.0.0.1", "dash.example, 10.9.8.7")
        cls.server = HttpsServer("127.0.0.1", 0, app, tls_context(cls.cert, cls.key))
        cls.port = cls.server.port
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.trust = ssl.create_default_context(cafile=str(cls.cert))       # checks the certificate and the name for real

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def raw(self, data):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(data)
            return s.makefile("rb").read().decode()

    def test_https_answers(self):
        for host in ("127.0.0.1", "localhost"):
            with urllib.request.urlopen(f"https://{host}:{self.port}/api/auth", timeout=5, context=self.trust) as r:
                self.assertEqual(r.status, 200)

    def test_http_is_sent_to_https(self):
        r = self.raw(b"GET /history?m=2026-12 HTTP/1.1\r\nHost: pi.local:8080\r\n\r\n")
        self.assertIn("307", r.split("\r\n")[0])
        self.assertIn("Location: https://pi.local:8080/history?m=2026-12\r\n", r)

    def test_bad_http_gets_no_redirect(self):
        for data in (b"GET / HTTP/1.1\r\nHost: a/b@c\r\n\r\n", b"GET / HTTP/1.1\r\n\r\n", b"GET http://evil/ HTTP/1.1\r\nHost: pi\r\n\r\n"):
            self.assertIn("400", self.raw(data).split("\r\n")[0])

    def test_stalled_client_blocks_nobody(self):
        with socket.create_connection(("127.0.0.1", self.port)), socket.create_connection(("127.0.0.1", self.port)) as half:
            half.sendall(b"\x16\x03\x01")
            with urllib.request.urlopen(f"https://127.0.0.1:{self.port}/api/auth", timeout=3, context=self.trust) as r:
                self.assertEqual(r.status, 200)

    def test_key_is_private_and_certificate_is_kept(self):
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
        before = self.cert.read_bytes()
        self_signed(self.folder, "127.0.0.1")
        self.assertEqual(self.cert.read_bytes(), before)

class HeatLeaderTests(unittest.TestCase):
    def test_busy_hours(self):
        from gatekeeperz.services.heatmap import busy_hours
        at = lambda **k: [k.get(f"h{h}", 0) for h in range(24)]
        self.assertEqual(busy_hours(at(h20=5, h21=5, h22=5, h9=1)), (20, 22))
        self.assertEqual(busy_hours(at(h23=5, h0=5, h12=1)), (23, 1))                # past midnight
        self.assertIsNone(busy_hours([0] * 24))
        self.assertIsNone(busy_hours([1] * 24))

    def test_ranking_grid_and_one_hour_agree(self):
        from datetime import date, timedelta
        client, macs = app.test_client(), [f"C0:00:00:00:00:0{i}" for i in range(7)]
        yesterday = day_start(date.today() - timedelta(days=1))
        try:
            with db() as con:
                saved = con.execute("SELECT * FROM client_q").fetchall()
                hourly = con.execute("SELECT * FROM client_hourly").fetchall()
                con.execute("DELETE FROM client_q")
                con.execute("DELETE FROM client_hourly")
                for i, m in enumerate(macs):
                    con.execute("INSERT INTO clients (id, mac, name) VALUES (?,?,?)", (9000 + i * 10, m, f"dev{i}"))          # all want the same colour
                    con.execute("INSERT INTO client_q VALUES (?,?,?,?)", (yesterday + 20 * 3600 + 900, m, (7 - i) * 10 ** 7, 10 ** 6))
                con.execute("INSERT INTO client_q VALUES (?,?,?,?)", (yesterday + 9 * 3600, macs[6], 10 ** 6, 5 * 10 ** 8))
            r = client.get("/api/wan/heatmap/devices?days=3&metric=rx").get_json()
            self.assertEqual([d["name"] for d in r["devices"]], ["dev0", "dev1", "dev2", "dev3", "dev4"])
            self.assertEqual(len({d["color"] for d in r["devices"]}), 5)
            self.assertEqual((r["others"]["count"], r["others"]["mb"], r["total_mb"]), (2, 31, 281))
            self.assertAlmostEqual(sum(d["pct"] for d in r["devices"]) + r["others"]["pct"], 100, delta=.5)
            wd = (date.today() - timedelta(days=1)).weekday()
            self.assertEqual((r["grid"][wd][20]["name"], r["grid"][wd][20]["pct"], r["grid"][wd][9]["name"]), ("dev0", 25, "dev6"))
            self.assertEqual(sum(1 for row in r["grid"] for c in row if c), 2)
            up = client.get("/api/wan/heatmap/devices?days=3&metric=tx").get_json()
            self.assertEqual((up["devices"][0]["name"], up["devices"][0]["busy"]), ("dev6", [9, 10]))
            slot = client.get(f"/api/wan/heatmap/devices?days=3&metric=rx&weekday={wd}&hour=20").get_json()
            self.assertEqual((slot["total_mb"], slot["devices"][0]["mb"]), (280, 70))
            one = client.get(f"/api/wan/heatmap/devices?days=3&metric=rx&device={macs[2]}").get_json()
            self.assertEqual([(d["name"], d["pct"]) for d in one["devices"]], [("dev2", 100)])
            for bad in ("weekday=7&hour=1", "weekday=1", "weekday=x&hour=1", "days=x"):
                self.assertEqual(client.get("/api/wan/heatmap/devices?" + bad).status_code, 400, bad)
        finally:
            with db() as con:
                con.execute("DELETE FROM client_q")
                con.execute("DELETE FROM client_hourly")
                con.executemany("INSERT INTO client_q VALUES (?,?,?,?)", saved)
                con.executemany("INSERT INTO client_hourly VALUES (?,?,?,?)", hourly)
                con.execute("DELETE FROM clients WHERE id >= 9000")


if __name__ == "__main__":
    unittest.main()
