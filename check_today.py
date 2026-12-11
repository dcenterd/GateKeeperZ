#!/usr/bin/env python3
"""Compare today's traffic as each table sees it.  Usage:  python3 check_today.py [/path/to/usage.db] [TimeZone]
Run it on the machine that holds usage.db (e.g. the Pi). It only reads the database."""
import os, sqlite3, sys, time
from datetime import date, datetime

db = sys.argv[1] if len(sys.argv) > 1 else "usage.db"
if len(sys.argv) > 2:
    os.environ["TZ"] = sys.argv[2]; time.tzset()
t0 = int(datetime.combine(date.today(), datetime.min.time()).timestamp())
now = int(time.time())
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
q = lambda sql, *a: con.execute(sql, a).fetchone()
gb = lambda r: f"{((r[0] or 0) + (r[1] or 0)) / 1e9:9.3f} GB"
print("timezone:", time.tzname, "| local midnight:", datetime.fromtimestamp(t0), "| now:", datetime.fromtimestamp(now))
print("WAN (router interface counters)")
print("  samples        (raw, used by the Today tile)  ", gb(q("SELECT SUM(rx), SUM(tx) FROM samples WHERE ts >= ?", t0)))
try:
    print("  samples_q      (15-min, used by the charts)   ", gb(q("SELECT SUM(rx), SUM(tx) FROM samples_q WHERE q >= ?", t0)))
except sqlite3.Error as e:
    print("  samples_q: ", e)
print("  samples_hourly (UTC hours, old charts)        ", gb(q("SELECT SUM(rx), SUM(tx) FROM samples_hourly WHERE h >= ?", t0)))
print("Wi-Fi devices (sum of per-client counters)")
print("  client_samples (raw, used by the Today tile)  ", gb(q("SELECT SUM(rx), SUM(tx) FROM client_samples WHERE ts >= ?", t0)))
try:
    print("  client_q       (15-min, used by the charts)   ", gb(q("SELECT SUM(rx), SUM(tx) FROM client_q WHERE q >= ?", t0)))
except sqlite3.Error as e:
    print("  client_q: ", e)
print("  client_hourly  (UTC hours, old charts)        ", gb(q("SELECT SUM(rx), SUM(tx) FROM client_hourly WHERE h >= ?", t0)))
print("Newest rows:", [datetime.fromtimestamp(x[0]).strftime("%H:%M:%S") if x[0] else None for x in
      (q("SELECT MAX(ts) FROM samples"), q("SELECT MAX(q) FROM samples_q"), q("SELECT MAX(ts) FROM client_samples"), q("SELECT MAX(q) FROM client_q"))],
      "(samples, samples_q, client_samples, client_q)")
