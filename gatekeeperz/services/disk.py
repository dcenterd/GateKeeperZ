"""Disk usage."""
import shutil
from pathlib import Path

from gatekeeperz.config import BACKUP_DIR, DB_PATH, DISK_PATH
from gatekeeperz.core.database import file_size


def _tree_bytes(path):
    n = 0
    try:
        for f in Path(path).glob("*"):
            if f.is_file():
                n += f.stat().st_size
    except OSError:
        pass
    return n


def disk_status():
    try:
        u = shutil.disk_usage(DISK_PATH)
    except OSError:
        return None
    return {"path": DISK_PATH, "pct": round(u.used * 100 / u.total, 1), "total_gb": u.total / 1e9,
            "used_gb": u.used / 1e9, "free_gb": u.free / 1e9,
            "db_mb": (file_size(DB_PATH) + file_size(DB_PATH + "-wal")) / 1e6,
            "backup_mb": _tree_bytes(BACKUP_DIR) / 1e6}
