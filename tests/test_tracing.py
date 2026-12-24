"""Run with:  python -m unittest discover tests      The call recorder and the System map page."""
import ast
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
if "gatekeeperz.config" not in sys.modules:         # else another test file has already set up the temporary database
    _tmp = tempfile.TemporaryDirectory()
    os.environ.pop("MT_NETFLOW_DB", None)            # never a real database, also where these are already set (the container)
    os.environ.update(MT_DB=_tmp.name + "/usage.db", MT_BACKUP_DIR=_tmp.name + "/backups", MT_ADMIN_PASSWORD="first-password",
                      MT_HOST="127.0.0.1", MT_PUBLIC="1", WEB_HTTPS="0")

import gatekeeperz.workers                                               # noqa: E402,F401  (loads every worker module)
from gatekeeperz import tracing                                          # noqa: E402
from gatekeeperz.app import create_app                                   # noqa: E402
from gatekeeperz.monitors import wan as wan_monitor                      # noqa: E402
from gatekeeperz.notifications import alerts, telegram                   # noqa: E402
from gatekeeperz.router import snmp                                      # noqa: E402
from gatekeeperz.router import wan as router_wan                         # noqa: E402
from gatekeeperz.services import code_map, usage                         # noqa: E402

app = create_app()


def newest(source):
    found = [t for t in tracing.live()["traces"] if t["source"] == source]
    return tracing.trace(found[-1]["id"])


def in_worker(fn, name="test_worker"):
    """Run fn as one round of a background worker and return its trace."""
    def loop():
        tracing.cycle()
        fn()
    loop.__name__, loop.__module__ = name, "gatekeeperz.monitors.wan"
    t = threading.Thread(target=tracing.worker(loop))
    t.start()
    t.join()
    return newest(name)


class RecorderTests(unittest.TestCase):
    def setUp(self):
        self.web = app.test_client()
        self.web.post("/api/login", json={"user": "admin", "password": "first-password"})

    def test_same_calls_as_the_python_profiler(self):
        """An independent count of the calls from one module to another during a request."""
        seen, prefix = {}, "gatekeeperz."

        def profile(frame, event, arg):
            if event == "call":
                back = frame.f_back
                while back and back.f_globals.get("__name__") in (tracing.__name__, "contextlib"):
                    back = back.f_back
                a, b = back.f_globals.get("__name__", "") if back else "", frame.f_globals.get("__name__", "")
                if a.startswith(prefix) and b.startswith(prefix) and a != b and tracing.__name__ not in (a, b) and frame.f_code.co_name[0] != "<":
                    k = (a[len(prefix):], b[len(prefix):], frame.f_code.co_name)
                    seen[k] = seen.get(k, 0) + 1
        sys.setprofile(profile)
        try:
            self.web.get("/api/quality?days=7")
        finally:
            sys.setprofile(None)
        got = {}
        for s in newest("GET /api/quality")["spans"]:
            if s["caller"] not in ("app", s["module"]) and not s["note"]:
                k = (s["caller"], s["module"], s["name"])
                got[k] = got.get(k, 0) + s["calls"]
        # left out: connections (generators, which the profiler counts at every resume) and decorators around the page function
        want = {k: n for k, n in seen.items() if k[2] not in ("db", "nf_db", "wrapper") and not k[1].startswith("web.routes.")}
        self.assertEqual({k: n for k, n in got.items() if k[2] not in ("db", "nf_db")}, want)
        self.assertGreater(len(want), 2)
        self.assertEqual(got["services.quality", "core.database", "db"], got["web.routes.monitoring", "services.quality", "quality_stats"])

    def test_failure_points_at_its_origin(self):
        def broken(*a, **k):
            raise snmp.SnmpError("secret-community at 10.0.0.1")
        old, snmp._snmp_request = snmp._snmp_request, broken
        router_wan._wan_index = "2"
        try:
            def once():
                try:
                    wan_monitor.read_counters()
                except RuntimeError:
                    pass
            t = in_worker(once)
        finally:
            snmp._snmp_request, router_wan._wan_index = old, None
        self.assertEqual([(s["caller"], s["module"], s["up"]) for s in t["spans"]], [("monitors.wan", "router.wan", -1), ("router.wan", "router.snmp", 0)])
        self.assertEqual({s["error"]["module"] for s in t["spans"]}, {"router.snmp"})
        self.assertEqual(tracing.live()["modules"]["router.snmp"]["failed"]["type"], "SnmpError")
        self.assertNotIn("secret-community", json.dumps([tracing.live(), t]))

    def test_nothing_private_is_kept(self):
        self.web.post("/api/login", json={"user": "admin", "password": "PRIVATE-1"})
        self.web.get("/api/live?minutes=PRIVATE-2")
        self.web.get("/PRIVATE-3")
        old, telegram.TG_API = telegram.TG_API, "http://127.0.0.1:1"
        try:
            t = in_worker(lambda: telegram.tg_send("PRIVATE-4", "PRIVATE-5", "PRIVATE-6"), "send")
        finally:
            telegram.TG_API = old
        self.assertEqual(t["spans"][0]["error"]["type"], "Not accepted")          # tg_send reports it, it does not raise
        everything = json.dumps([tracing.live()] + [tracing.trace(x["id"]) for x in tracing.live()["traces"]] + [tracing.recent(m) for m in tracing.live()["modules"]])
        self.assertNotIn("PRIVATE", everything)

    def test_bad_request_is_not_a_failure(self):
        self.web.get("/api/live?minutes=x")
        t = newest("GET /api/live")
        self.assertEqual((t["status"], t["error"]), (400, None))

    def test_a_fault_in_the_recorder_stays_there(self):
        old, tracing._stat = tracing._stat, None                                  # every record now fails
        try:
            self.assertEqual(self.web.get("/api/devices/known").status_code, 200)
            self.assertEqual(self.web.get("/api/live?minutes=x").status_code, 400)
        finally:
            tracing._stat = old
        self.assertGreater(tracing.live()["faults"], 0)
        tracing._state["faults"] = 0
        self.assertEqual(self.web.get("/api/devices/known").status_code, 200)

    def test_limits(self):
        def busy():
            for _ in range(400):
                alerts.format_minutes(60)
                alerts.format_duration(60)
        t = in_worker(busy, "folded")
        self.assertEqual((t["calls"], len(t["spans"])), (800, 6))
        for _ in range(30):
            in_worker(lambda: alerts.format_minutes(60), "many")
        self.assertEqual(len([x for x in tracing.live()["traces"] if x["source"] == "many"]), tracing.KEEP["worker"])

        def wide():
            for i in range(200):                                                  # 200 different lines
                tracing._leave(tracing._enter("monitors.wan", "core.formatting", f"f{i}", depth=1))
        t = in_worker(wide, "wide")
        self.assertEqual((t["calls"], len(t["spans"]), t["more"]), (200, tracing.MAX_SPANS, 200 - tracing.MAX_SPANS))
        self.assertEqual(tracing._total_spans, sum(len(x.spans) for x in tracing._traces.values()))

    def test_made_up_methods_share_one_source(self):
        for i in range(50):
            self.web.open(f"/nowhere/{i}", method=f"PRIVATE{i}")
            self.web.open("/api/live", method=f"PRIVATE{i}")
        self.assertEqual([k for k in tracing._by_source if "PRIVATE" in k], [])
        self.assertLessEqual(len(tracing._by_source["(unknown address)"]), tracing.KEEP["request"])

    def test_a_trace_dropped_while_running_is_not_counted(self):
        def slow():
            alerts.format_minutes(60)
            tracing._traces.clear()
            tracing._by_source.clear()
            tracing._total_spans = 0
            alerts.format_duration(60)
            alerts.format_minutes(0)
            in_worker(lambda: alerts.format_minutes(60), "after")
        t = threading.Thread(target=tracing.worker(slow))
        t.start()
        t.join()
        self.assertEqual(tracing._total_spans, sum(len(x.spans) for x in tracing._traces.values()))

    def test_calls_of_a_thread_stay_with_the_work_that_started_it(self):
        def split():
            alerts.format_minutes(60)
            t = threading.Thread(target=tracing.carry(lambda: alerts.format_duration(60)))
            t.start()
            t.join()
        self.assertEqual([s["name"] for s in in_worker(split, "split")["spans"]], ["format_minutes", "format_duration"])

    def test_results_are_unchanged(self):
        self.assertIsNot(usage.db, sys.modules["gatekeeperz.core.database"].db)     # wrapped
        with usage.db() as con:
            self.assertEqual(con.execute("SELECT 1").fetchone(), (1,))
        with self.assertRaises(ZeroDivisionError):
            with usage.db() as con:
                con.execute("INSERT OR REPLACE INTO settings VALUES ('rolled', 'back')")
                raise ZeroDivisionError
        with usage.db() as con:
            self.assertIsNone(con.execute("SELECT 1 FROM settings WHERE key = 'rolled'").fetchone())


class MapTests(unittest.TestCase):
    def setUp(self):
        self.anon, self.admin = app.test_client(), app.test_client()
        self.admin.post("/api/login", json={"user": "admin", "password": "first-password"})

    def test_needs_login(self):
        self.assertEqual(self.anon.get("/map").status_code, 302)
        for path in ("/api/map", "/api/map/live", "/api/map/trace/1", "/api/map/module/app"):
            self.assertEqual(self.anon.get(path).status_code, 401, path)

    def test_every_module_and_connection_is_described(self):
        modules, links, _ = code_map.read_code()
        files = {".".join(p.relative_to(ROOT / "gatekeeperz").with_suffix("").parts) for p in (ROOT / "gatekeeperz").rglob("*.py")
                 if p.name != "__init__.py"} | {"mikrotik_usage"}
        self.assertEqual(set(modules), files)
        self.assertEqual(files - set(code_map.ABOUT), set(), "add these to ABOUT in services/code_map.py")
        self.assertEqual(set(code_map.ABOUT) - files, set(), "these modules are gone: remove them from ABOUT")
        self.assertEqual({b for _, b in links if not b.startswith("web.routes.")} - set(code_map.GIVES), set(), "add these to GIVES")
        self.assertTrue(all(m["group"] in code_map.GROUPS for m in modules.values()))
        for a, b, _, _ in code_map.EXTERNAL_LINKS:
            self.assertTrue({a, b} <= set(modules) | set(code_map.EXTERNAL), (a, b))

    def test_main_arrows_exist_in_the_code(self):
        m = self.admin.get("/api/map").get_json()
        pairs = {(m["modules"][x["from"]]["group"], m["modules"][x["to"]]["group"]) for x in m["links"]}
        pairs.add(("access", "routes"))                                           # passes through app.py, which is drawn under Start-up
        self.assertEqual({(x["from"], x["to"]) for x in m["main"]} - pairs, set())

    def test_every_connection_is_recorded_or_explained(self):
        for x in self.admin.get("/api/map").get_json()["links"]:
            self.assertTrue(x["why"] is None or x["why"], x)

    def test_every_worker_marks_its_rounds(self):
        for fn in gatekeeperz.workers.WORKERS + (gatekeeperz.workers.wifi_poller,):
            tree = ast.parse(Path(sys.modules[fn.__module__].__file__).read_text())
            body = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn.__name__)
            self.assertIn("tracing.cycle()", ast.unparse(body), fn.__name__)

    def test_own_requests_are_left_out(self):
        self.admin.get("/map").close()
        rev = self.admin.get("/api/map/live").get_json()["rev"]
        self.assertEqual(self.admin.get(f"/api/map/live?since={rev}").get_json()["rev"], rev)
        self.assertFalse([t for t in tracing.live()["traces"] if "/map" in t["source"]])


if __name__ == "__main__":
    unittest.main()
