"""Display time zone and local day boundaries."""
import os
import time
from datetime import datetime
from pathlib import Path

from gatekeeperz.core.settings import get_setting

_BOOT_TZ = None


def boot_tz_name():
    """IANA name of the timezone the process started with (TZ env, else /etc/localtime, else /etc/timezone)."""
    global _BOOT_TZ
    if _BOOT_TZ is None:
        from zoneinfo import ZoneInfo
        cands = [os.environ.get("TZ", "").lstrip(":")]
        try:
            cands.append(os.path.realpath("/etc/localtime").split("zoneinfo/")[-1])
        except Exception:
            pass
        try:
            cands.append(Path("/etc/timezone").read_text().strip())
        except Exception:
            pass
        _BOOT_TZ = "UTC"
        for c in cands:
            try:
                if c:
                    ZoneInfo(c)
                    _BOOT_TZ = c
                    break
            except Exception:
                continue
    return _BOOT_TZ


def apply_display_tz():
    """Make the whole process (day boundaries, hourly buckets, "Today", reports, alerts) follow the
    Display time zone chosen in Settings. "server" and "browser" use the server's own zone."""
    boot = boot_tz_name()                       # must be read before TZ is overwritten
    choice = get_setting("display_tz", "server") or "server"
    tz = boot if choice in ("server", "browser") else choice
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(tz)
    except Exception:
        tz = boot
    os.environ["TZ"] = tz
    time.tzset()


def day_start(d):
    """Unix time of local midnight at the start of date d."""
    return int(datetime.combine(d, datetime.min.time()).timestamp())
