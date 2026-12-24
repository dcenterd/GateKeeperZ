"""Scheduled, manual and full backups."""
import io
import json
import os
import re
import sqlite3
import tarfile
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from gatekeeperz import tracing
from gatekeeperz.config import BACKUP_DIR, BASE, DB_PATH, TLS_DIR
from gatekeeperz.core.database import file_size
from gatekeeperz.core.settings import cfg_all

BACKUP_RE = re.compile(r"^usage-((daily|weekly|monthly)-[0-9W]{6,8}|manual-\d{8}-\d{6})\.db$")
FULL_RE = re.compile(r"^full-\d{8}-\d{6}\.tgz$")
FULL_KEEP = 10
_FULL_SKIP_DIRS = {"__pycache__", ".git", "venv", ".venv", "node_modules"}
BACKUP_LOCK = threading.Lock()


def _backup_key(kind, now):
    if kind == "manual":
        return f"{now:%Y%m%d-%H%M%S}"          # "Back up now": its own file every time, never replaced
    if kind == "daily":
        return f"{now:%Y%m%d}"
    if kind == "weekly":
        y, w, _ = now.isocalendar()
        return f"{y}W{w:02d}"
    return f"{now:%Y%m}"


def make_backup(kind, now=None, progress=None):
    """Consistent copy of usage.db into BACKUP_DIR (written to a temp name, then renamed).
    `progress(done, total)` is called while the pages are copied."""
    now = now or datetime.now()
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    final = BACKUP_DIR / f"usage-{kind}-{_backup_key(kind, now)}.db"
    tmp = final.with_suffix(".part")
    with BACKUP_LOCK:
        src = sqlite3.connect(DB_PATH, timeout=30)
        dst = sqlite3.connect(str(tmp))
        try:
            if progress:
                src.backup(dst, pages=200, progress=lambda st, rem, tot: progress(tot - rem, max(tot, 1)))
            else:
                src.backup(dst)
        finally:
            dst.close()
            src.close()
        os.replace(tmp, final)
    if progress:
        progress(1, 1)
    return final


class _ProgressReader:
    """File wrapper that reports how many bytes were read, so the archive step can drive a progress bar."""
    def __init__(self, f, cb):
        self.f, self.cb = f, cb

    def read(self, n=-1):
        data = self.f.read(n)
        self.cb(len(data))
        return data


def _full_files():
    out = []
    dbp = Path(DB_PATH).resolve()
    for root, dirs, files in os.walk(BASE):
        dirs[:] = [d for d in dirs if d not in _FULL_SKIP_DIRS and Path(root, d) not in (BACKUP_DIR, TLS_DIR)]
        for fn in files:
            f = Path(root, fn)
            if fn.startswith(("usage.db", "netflow.db", "ip2asn")) or fn.endswith((".part", ".pyc")) or f.resolve() == dbp:
                continue
            out.append(f)
    return out


def make_full_backup(now=None, progress=None):
    """One .tgz with every program file next to the script, a consistent copy of the database and a readable
    dump of all settings. Written to a temp name, then renamed; only the newest FULL_KEEP are kept.
    `progress(done, total)` is called as the work advances (units are roughly bytes)."""
    now = now or datetime.now()
    progress = progress or (lambda d, t: None)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    final = BACKUP_DIR / f"full-{now:%Y%m%d-%H%M%S}.tgz"
    tmp = final.with_suffix(".part")
    flist = _full_files()
    dbsize = max(1, file_size(DB_PATH))
    total = 2 * dbsize + sum(f.stat().st_size for f in flist if f.exists()) + 1
    done = [0]

    def bump(n):
        done[0] += n
        progress(min(done[0], total - 1), total)
    progress(0, total)
    with BACKUP_LOCK, tempfile.TemporaryDirectory() as td:
        snap = Path(td) / "usage.db"
        src, dst = sqlite3.connect(DB_PATH, timeout=30), sqlite3.connect(str(snap))
        try:
            def on_page(status, remaining, tot):
                done[0] = int(dbsize * (tot - remaining) / max(tot, 1))
                progress(min(done[0], total - 1), total)
            src.backup(dst, pages=200, progress=on_page)
            settings = dict(dst.execute("SELECT key, value FROM settings").fetchall())
        finally:
            dst.close()
            src.close()
        done[0] = dbsize
        progress(done[0], total)

        def add_text(t, name, text):
            data = text.encode()
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime = len(data), int(now.timestamp())
            t.addfile(ti, io.BytesIO(data))
        with tarfile.open(tmp, "w:gz") as t:
            for f in flist:
                try:
                    t.add(f, "files/" + str(f.relative_to(BASE)), recursive=False)
                    bump(f.stat().st_size)
                except FileNotFoundError:
                    pass
            ti = t.gettarinfo(str(snap), "usage.db")
            with open(snap, "rb") as fh:
                t.addfile(ti, _ProgressReader(fh, bump))
            add_text(t, "settings.json", json.dumps(settings, indent=2, sort_keys=True))
            add_text(t, "RESTORE.txt",
                     f"Full backup made {now:%Y-%m-%d %H:%M:%S}.\n"
                     "Unpack with: tar xzf <this file>\n"
                     "files/        program files (copy back next to mikrotik_usage.py)\n"
                     "usage.db      the database (history AND all settings; stop the service, replace usage.db, start it)\n"
                     "settings.json readable copy of the settings table (contains secrets: Telegram token, password hash)\n")
        os.replace(tmp, final)
    progress(total, total)
    for f in sorted(BACKUP_DIR.glob("full-*.tgz"), reverse=True)[FULL_KEEP:]:
        try:
            f.unlink()
        except OSError:
            pass
    return final


JOB = {"running": False, "done": 0, "total": 1, "name": "", "error": ""}
_job_lock = threading.Lock()


def _run_job(make):
    def prog(d, t):
        JOB["done"], JOB["total"] = d, t
    try:
        f = make(progress=prog)
        JOB["name"] = f.name
    except Exception as exc:
        JOB["error"] = str(exc) or exc.__class__.__name__
    finally:
        JOB["running"] = False


def start_backup_job(make):
    """Run make(progress=...) in the background. False when a backup is already running."""
    with _job_lock:
        if JOB["running"]:
            return False
        JOB.update(running=True, done=0, total=1, name="", error="")
    threading.Thread(target=tracing.carry(_run_job), args=(make,), daemon=True).start()
    return True


def prune_backups(kind, keep):
    files = sorted(BACKUP_DIR.glob(f"usage-{kind}-*.db"), reverse=True)    # keys sort chronologically
    for f in files[keep:]:
        try:
            f.unlink()
        except OSError:
            pass


def list_backups():
    out = []
    if BACKUP_DIR.is_dir():
        for f in BACKUP_DIR.iterdir():
            if BACKUP_RE.match(f.name) or FULL_RE.match(f.name):
                st = f.stat()
                out.append({"name": f.name, "kind": f.name.split("-")[1] if f.name.startswith("usage") else "full", "bytes": st.st_size, "mtime": int(st.st_mtime)})
    return sorted(out, key=lambda b: b["mtime"], reverse=True)


def backup_loop():
    """Every minute: once the configured time has passed, create any backup that is due and not made yet
    (one per day / ISO week / month), then drop the oldest beyond the keep counts."""
    while True:
        tracing.cycle()
        time.sleep(60)
        try:
            c = cfg_all()
            now = datetime.now()
            if f"{now:%H:%M}" < c["bk_time"]:
                continue
            for kind in ("daily", "weekly", "monthly"):
                if not c[f"bk_{kind}"]:
                    continue
                if not (BACKUP_DIR / f"usage-{kind}-{_backup_key(kind, now)}.db").exists():
                    print("Backup created:", make_backup(kind, now))
                prune_backups(kind, c[f"bk_keep_{kind}"])
        except Exception as exc:
            print("Backup error:", exc)
