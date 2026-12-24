"""SQLite connections and file helpers."""
import os
import sqlite3
from contextlib import contextmanager

from gatekeeperz.config import DB_PATH, NF_DB_PATH


@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("PRAGMA synchronous=NORMAL")
    try:
        with con:                       # commit / rollback
            yield con
    finally:
        con.close()


@contextmanager
def nf_db():
    """Connection to the separate NetFlow database (site details), so its size and queries never touch usage.db."""
    con = sqlite3.connect(NF_DB_PATH, timeout=10)
    con.execute("PRAGMA synchronous=NORMAL")
    try:
        with con:
            yield con
    finally:
        con.close()


def vacuum():
    con = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    try:
        con.execute("VACUUM")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con.close()


def file_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def table_bytes(con, name):
    try:
        return con.execute("SELECT SUM(pgsize) FROM dbstat WHERE name = ?", (name,)).fetchone()[0] or 0
    except sqlite3.Error:
        return None            # dbstat not compiled in
