"""The "DNS lookups failing" alert: when it starts, repeats and ends, and what is sent to Telegram."""
import http.server
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SETUP = r'''
import os, sys, tempfile, time
tmp = tempfile.TemporaryDirectory()
os.environ.update(MT_DB=tmp.name + "/usage.db", MT_BACKUP_DIR=tmp.name + "/b", MT_HOST="192.168.88.1")
os.environ.pop("MT_NETFLOW_DB", None)
from gatekeeperz.core.schema import init_db, init_nf_db
from gatekeeperz.core.database import db
from gatekeeperz.core.settings import cfg_all, set_setting
from gatekeeperz.notifications import alerts as A, telegram as T
init_db(); init_nf_db()
R, G = "192.168.88.1", "8.8.8.8"
for k, v in dict(tg_token="1:t", tg_chat="1", ping_net="1.1.1.1", dns_servers=f"{R}, {G}").items(): set_setting(k, v)
clock = [1800000000]
A.time = type("T", (), {"time": staticmethod(lambda: clock[0])})
def check(r=0, g=0, loss=0):
    """One minute later: % failed on the router and on Google, and ping loss. Returns what was sent."""
    clock[0] += 60
    with db() as con:
        con.execute("INSERT INTO latency VALUES (?,0,?,?,?,1,?)", (clock[0], *(3 * [None if loss else 20]), loss))
        for res, f in ((R, r), (G, g)):
            ms = None if f >= 100 else 30
            con.execute("INSERT INTO dns_latency (ts,res,kind,avg,mn,mx,fail,rcode) VALUES (?,?,1,?,?,?,?,?)", (clock[0], res, ms, ms, ms, f, "SERVFAIL" if f else None))
    A.dns_lookup_alerts(cfg_all())
    out = []
    while not T.NOTIFY_Q.empty(): out.append(T.NOTIFY_Q.get())
    return out
def quiet(n, **kw):
    for i in range(n): got = check(**kw); assert not got, (i, got)
'''


def run(code, **env):
    r = subprocess.run([sys.executable, "-B", "-c", SETUP + code], cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT), **env}, capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stdout + r.stderr)
    return r.stdout


class LookupAlertTests(unittest.TestCase):
    def test_start_repeat_restart_and_end(self):
        run(r'''
quiet(6); quiet(1, r=100)
(text, photo), = check(r=100)
assert "DNS lookups failing" in text and "Router (192.168.88.1)" in text and "100% of new names" in text and "SERVFAIL" in text, text
assert "8.8.8.8" not in text and photo.startswith(b"\x89PNG"), text
quiet(14, r=100)
assert len(check(r=100)) == 1                                   # 15 minutes later
import importlib; importlib.reload(A); A.time = type("T", (), {"time": staticmethod(lambda: clock[0])})
quiet(1, r=100)                                                 # a restart sends nothing again
(text, _), = check(r=100, g=100) or check(r=100, g=100)         # a second server: told at once, in the same message
assert "Router (" in text and "Google (8.8.8.8)" in text, text
sent = [m for _ in range(8) for m in check()]
assert len(sent) == 2 and all("working again" in m for m in sent), sent
quiet(20)
quiet(1, r=100); assert len(check(r=100)) == 1                  # a new failure is not held back
''')

    def test_level_and_blips(self):
        run(r'''
quiet(6); quiet(1, r=100); quiet(8); quiet(1, r=34); quiet(1, r=34); quiet(8)
set_setting("dnsfail_pct", "60"); quiet(20, r=34)
set_setting("dnsfail_pct", "30"); assert len(check(r=34)) == 1
set_setting("dnsfail_min", "0"); quiet(40, r=34)
''')

    def test_internet_outage_is_not_a_dns_failure(self):
        run("quiet(6); quiet(20, r=100, g=100, loss=100); quiet(20)\n"
            "check(r=100); assert len(check(r=100)) == 1; quiet(30, r=100, g=100, loss=100)")

    def test_many_long_names_fit_under_a_picture(self):
        run(r'''
set_setting("dns_servers", ", ".join(f"{'x' * 60}{i}.example.com" for i in range(8)))
with db() as con:
    for i in range(8):
        for k in range(5): con.execute("INSERT INTO dns_latency (ts,res,kind,fail,rcode) VALUES (?,?,1,100,'TIMEOUT')", (clock[0] - k * 60, f"{'x' * 60}{i}.example.com"))
A.dns_lookup_alerts(cfg_all()); text, photo = T.NOTIFY_Q.get()
assert len(text) <= 1024 and " more" in text and photo, text
''')

    def test_text_is_sent_when_the_chart_fails(self):
        run("def boom(*a): raise ValueError('x')\nA.dns_chart = boom\ncheck(r=100); check(r=100); got = check(r=100) \n"
            "with db() as con: con.execute('DELETE FROM alert_state')\n(text,) = check(r=100)\nassert isinstance(text, str) and 'failing' in text")


class TelegramPhotoTests(unittest.TestCase):
    def test_upload_and_fallback(self):
        seen = []

        class Fake(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append((self.path, self.headers["Content-Type"], self.rfile.read(int(self.headers["Content-Length"]))))
                ok = not (refuse and self.path.endswith("sendPhoto"))
                self.send_response(200 if ok else 400)
                self.end_headers()
                self.wfile.write(b'{"ok":true}' if ok else b'{"ok":false,"description":"no"}')

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        code = ("import threading\nT.time = type('S', (), {'sleep': staticmethod(lambda s: None)})\nT.notify('<b>hi</b> \u00e9', b'\\x89PNG\\r\\n--data')\n"
                "threading.Thread(target=T.notifier, daemon=True).start()\ntime.sleep(1.5)")
        api = f"http://127.0.0.1:{srv.server_port}"
        for refuse in (False, True):
            run(code, MT_TG_API=api)
        self.assertEqual([p.rsplit("/", 1)[1] for p, _, _ in seen], ["sendPhoto", "sendPhoto", "sendPhoto", "sendMessage"])
        from email import message_from_bytes
        form = message_from_bytes(b"Content-Type: " + seen[0][1].encode() + b"\r\n\r\n" + seen[0][2])
        parts = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True) for p in form.get_payload()}
        self.assertEqual(parts["chat_id"], b"1")
        self.assertEqual(parts["caption"].decode(), "<b>hi</b> \u00e9")
        self.assertTrue(parts["photo"].startswith(b"\x89PNG"))

    def test_delivery_without_dns(self):
        got = []

        class Fake(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                got.append(self.path.rsplit("/", 1)[1])
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        run(r'''
import socket, threading
threading.Thread(target=T.notifier, daemon=True).start(); time.sleep(1)          # learns the address, sends nothing
real = socket.getaddrinfo
def broken(host, *a, **k):
    if host == "localhost": raise socket.gaierror(-3, "Temporary failure in name resolution")
    return real(host, *a, **k)
socket.getaddrinfo = broken
T.notify("DNS is down", b"png"); time.sleep(1)
assert T.TgConn().call("1:t", "getUpdates", {}, 5)[0] == 200
T._last_ip.clear(); assert not T.tg_send("x", "1:t", "1")[0]                      # nothing known: a clean error
''', MT_TG_API=f"http://localhost:{srv.server_port}")
        self.assertEqual(got, ["sendPhoto", "getUpdates"])


class SettingsTests(unittest.TestCase):
    def test_options_are_saved_and_checked(self):
        run(r'''
from gatekeeperz.app import create_app
c = create_app().test_client()
assert c.post("/api/login", json={"user": "admin", "password": "first-password"}).status_code == 200
got = c.get("/api/settings").get_json()
assert (got["a_dnsfail"], got["dnsfail_pct"], got["dnsfail_min"]) == (True, 30, 15), got
got = c.post("/api/settings", json={"a_dnsfail": False, "dnsfail_pct": 50, "dnsfail_min": 0}).get_json()
assert (got["a_dnsfail"], got["dnsfail_pct"], got["dnsfail_min"]) == (False, 50, 0), got
for bad in ({"dnsfail_pct": 101}, {"dnsfail_pct": 4}, {"dnsfail_min": 1441}, {"dnsfail_min": -1}):
    assert c.post("/api/settings", json=bad).status_code == 400, bad
''', MT_ADMIN_PASSWORD="first-password", WEB_HTTPS="0")


if __name__ == "__main__":
    unittest.main()
