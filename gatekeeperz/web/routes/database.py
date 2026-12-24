"""Database browser and clean-up endpoints."""
import os
import sqlite3
import tempfile
import time
from datetime import date, datetime, timedelta

from flask import Blueprint, after_this_request, jsonify, request, send_file

from gatekeeperz.config import DB_PATH
from gatekeeperz.core.cache import clear_cache
from gatekeeperz.core.database import db, file_size, table_bytes, vacuum
from gatekeeperz.core.timezone import day_start
from gatekeeperz.services.maintenance import DB_TABLES, MONTH_TABLES
from gatekeeperz.services.usage import month_range
from gatekeeperz.web.auth import login_required
from gatekeeperz.web.params import int_arg

bp = Blueprint("database", __name__)


@bp.route("/api/db/tables")
@login_required
def db_tables():
    out = []
    with db() as con:
        for name, (_, tcol) in DB_TABLES.items():
            n, lo, hi = con.execute(f"SELECT COUNT(*), MIN({tcol}), MAX({tcol}) FROM {name}").fetchone()
            out.append({"name": name, "rows": n, "oldest": lo, "newest": hi, "bytes": table_bytes(con, name)})
    return jsonify(tables=out, file_bytes=file_size(DB_PATH), wal_bytes=file_size(DB_PATH + "-wal"),
                   path=DB_PATH)


@bp.route("/api/db/rows")
@login_required
def db_rows():
    table = request.args.get("table", "")
    if table not in DB_TABLES:
        return jsonify(error="unknown table"), 400
    limit = max(1, min(int_arg("limit", 100), 500))
    offset = max(0, int_arg("offset", 0))
    with db() as con:
        total = con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        cur = con.execute(f"SELECT * FROM {table} ORDER BY {DB_TABLES[table][0]} LIMIT ? OFFSET ?",
                          (limit, offset))
        cols = [c[0] for c in cur.description]
        rows = cur.fetchall()
    return jsonify(table=table, columns=cols, rows=rows, total=total, offset=offset, limit=limit)


@bp.route("/api/db/months")
@login_required
def db_months():
    """Row counts (and an estimate of the disk space) per month, for the cleanup list."""
    with db() as con:
        lows = [r[0] for r in (con.execute("SELECT MIN(ts) FROM samples").fetchone(),
                               con.execute("SELECT MIN(h) FROM samples_hourly").fetchone(),
                               con.execute("SELECT MIN(ts) FROM client_samples").fetchone(),
                               con.execute("SELECT MIN(h) FROM client_hourly").fetchone()) if r[0]]
        if not lows:
            return jsonify(months=[])
        first = datetime.fromtimestamp(min(lows)).date().replace(day=1)
        totals = {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in MONTH_TABLES}
        tbytes = {t: table_bytes(con, t) for t in MONTH_TABLES}
        fsize = file_size(DB_PATH)
        all_rows = sum(totals.values()) or 1
        months_out, d = [], date.today().replace(day=1)
        while d >= first:
            nxt = (d.replace(day=28) + timedelta(days=4)).replace(day=1)
            lo, hi = day_start(d), day_start(nxt)
            counts, est = {}, 0.0
            for t in MONTH_TABLES:
                col = DB_TABLES[t][1]
                c = con.execute(f"SELECT COUNT(*) FROM {t} WHERE {col} >= ? AND {col} < ?", (lo, hi)).fetchone()[0]
                counts[t] = c
                if totals[t]:
                    est += (tbytes[t] if tbytes[t] is not None else fsize * totals[t] / all_rows) * c / totals[t]
            months_out.append({"month": d.strftime("%Y-%m"), "rows": counts, "total_rows": sum(counts.values()),
                               "est_bytes": int(est), "current": d == date.today().replace(day=1)})
            d = (d - timedelta(days=1)).replace(day=1)
    return jsonify(months=[m for m in months_out if m["total_rows"] > 0])


@bp.route("/api/db/delete", methods=["POST"])
@login_required
def db_delete():
    """Delete all samples of the given months, then VACUUM to give the disk space back.
    Body: {"months": ["2026-05", ...], "confirm": "DELETE"}   (login required)"""
    if not request.is_json:                       # blocks cross-site form posts
        return jsonify(error="JSON body required"), 415
    body = request.get_json(silent=True) or {}
    if body.get("confirm") != "DELETE":
        return jsonify(error='Type DELETE to confirm'), 400
    ranges = []
    for m in body.get("months") or []:
        r = month_range(str(m))
        if not r:
            return jsonify(error=f"bad month {m!r}"), 400
        ranges.append((m, day_start(r[0]), day_start(r[1])))
    if not ranges:
        return jsonify(error="no months selected"), 400

    before = file_size(DB_PATH) + file_size(DB_PATH + "-wal")
    deleted = {t: 0 for t in MONTH_TABLES}
    with db() as con:
        for _, lo, hi in ranges:
            for t in MONTH_TABLES:
                col = DB_TABLES[t][1]
                deleted[t] += con.execute(f"DELETE FROM {t} WHERE {col} >= ? AND {col} < ?", (lo, hi)).rowcount
        # forget devices that now have no data at all and are not connected
        con.execute("""DELETE FROM clients WHERE mac NOT IN (SELECT DISTINCT mac FROM client_hourly)
                       AND mac NOT IN (SELECT DISTINCT mac FROM client_samples)
                       AND last_seen < ?""", (int(time.time()) - 3600,))
    vacuum_error = None
    try:                                         # VACUUM cannot run inside a transaction
        vacuum()
    except sqlite3.Error as exc:
        vacuum_error = str(exc)
    clear_cache()
    after = file_size(DB_PATH) + file_size(DB_PATH + "-wal")
    print(f"Database cleanup: removed {[m for m, _, _ in ranges]} rows={deleted} "
          f"size {before} -> {after} bytes")
    return jsonify(ok=True, deleted=deleted, bytes_before=before, bytes_after=after, vacuum_error=vacuum_error)


@bp.route("/api/db/backup")
@login_required
def db_backup():
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    src = sqlite3.connect(DB_PATH, timeout=30)
    dst = sqlite3.connect(tmp)
    try:
        src.backup(dst)                         # consistent copy even while the pollers write
    finally:
        dst.close()
        src.close()

    @after_this_request
    def cleanup(resp):
        try:
            os.remove(tmp)
        except OSError:
            pass
        return resp
    return send_file(tmp, as_attachment=True, download_name=f"usage-{datetime.now():%Y%m%d-%H%M}.db")
