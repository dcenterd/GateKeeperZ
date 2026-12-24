"""Offline IP owner list (iptoasn.com, public domain): names bare IPs with no online lookups.

The list (about 11 MB) is downloaded on the schedule chosen in Settings while NetFlow is on. A separate low-priority
process turns it into a compact binary file (sorted arrays) that loads in well under a second, so a slow board never
stalls the web pages while the text list is parsed.
"""
import bisect
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from array import array
from functools import lru_cache

from gatekeeperz import tracing
from gatekeeperz.config import ASN_BIN, ASN_PATH, ASN_URL
from gatekeeperz.core.cache import clear_cache
from gatekeeperz.core.settings import get_setting
from gatekeeperz.netflow import owner_builder
from gatekeeperz.netflow.owner_builder import MAGIC

ASN_SCHEDULES = {"manual": None, "daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400}


def asn_schedule():
    """How often the list is downloaded: manual (only with the Settings button), daily, weekly (default) or monthly."""
    v = get_setting("asn_schedule", "weekly") or "weekly"
    return v if v in ASN_SCHEDULES else "weekly"


OWNER_LIST = {"v4": None, "v6": None, "names": {}, "rows": 0, "updated": 0, "err": "", "tried": 0, "state": "idle", "got": 0, "total": 0}
_asn_lock = threading.Lock()                 # one refresh at a time (weekly loop or the Settings button)


def _asn_read(path):
    with open(path, "rb") as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise ValueError("not an owner-list file")
        n4, n6 = struct.unpack("<II", f.read(8))
        def arr(code, n):
            a = array(code)
            a.fromfile(f, n)
            return a
        v4 = (arr("I", n4), arr("I", n4), arr("I", n4), f.read(2 * n4).decode("ascii", "replace"))
        v6 = (arr("Q", n6), arr("Q", n6), arr("I", n6), f.read(2 * n6).decode("ascii", "replace"))
        names = {int(k): v for k, v in json.loads(f.read().decode()).items()}
    return {"v4": v4, "v6": v6, "names": names, "rows": n4 + n6}


def _asn_run_build(src, dst):
    """Build the binary file in a separate, low-priority process so the web app keeps answering."""
    r = subprocess.run([sys.executable, owner_builder.__file__, str(src), str(dst)],
                       capture_output=True, text=True, timeout=1800, preexec_fn=lambda: os.nice(15))
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else f"exit {r.returncode}")


def _asn_use(path):
    OWNER_LIST.update(_asn_read(path), updated=int(ASN_PATH.stat().st_mtime if ASN_PATH.exists() else path.stat().st_mtime), err="")
    asn_lookup.cache_clear()
    clear_cache()


def refresh_owner_list(force=False):
    """Load the list, building the binary file from the saved text list when needed, and download a new text list when
    it is missing or older than a week (at most one download try per 6 h). force = download now (Settings button)."""
    if not _asn_lock.acquire(blocking=False):
        return
    try:
        _refresh_locked(force)
    finally:
        OWNER_LIST["state"] = "idle"
        _asn_lock.release()


def _refresh_locked(force):
    now = time.time()
    have = ASN_PATH.exists()
    if have and (not ASN_BIN.exists() or ASN_BIN.stat().st_mtime < ASN_PATH.stat().st_mtime):
        OWNER_LIST["state"] = "building"
        try:
            _asn_run_build(ASN_PATH, ASN_BIN)
            OWNER_LIST["v4"] = None
        except Exception as exc:
            OWNER_LIST["err"] = f"could not read the saved list ({exc})"
            have = False
    if ASN_BIN.exists() and OWNER_LIST["v4"] is None:
        try:
            _asn_use(ASN_BIN)
        except Exception as exc:
            OWNER_LIST["err"] = f"could not read the saved list ({exc})"
            have = False
    age = ASN_SCHEDULES[asn_schedule()]
    auto = age is not None and get_setting("nf_on", "0") == "1"        # downloads on a schedule only while NetFlow is on
    stale = not have or (age is not None and now - ASN_PATH.stat().st_mtime > age)
    if not force and (not auto or not stale or now - OWNER_LIST["tried"] < 6 * 3600):
        return
    OWNER_LIST["tried"] = now
    OWNER_LIST["state"] = "downloading"
    tmp = ASN_PATH.with_name(ASN_PATH.name + ".part")
    try:
        req = urllib.request.Request(ASN_URL, headers={"User-Agent": "traffic-checker"})
        with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
            OWNER_LIST["got"], OWNER_LIST["total"] = 0, int(r.headers.get("Content-Length") or 0)
            while True:                                              # in pieces, so Settings can show how far it is
                chunk = r.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                OWNER_LIST["got"] += len(chunk)
        OWNER_LIST["state"] = "building"
        _asn_run_build(tmp, ASN_BIN)                                 # also checks the download before it replaces the old one
        os.replace(tmp, ASN_PATH)
        _asn_use(ASN_BIN)
        print(f"IP owner list updated: {OWNER_LIST['rows']} ranges")
    except Exception as exc:
        OWNER_LIST["err"] = f"download failed ({exc})"
        print("IP owner list:", OWNER_LIST["err"])
        tmp.unlink(missing_ok=True)


@lru_cache(maxsize=65536)                     # the same remote IPs come back in every list: answer them from memory
def asn_lookup(ip):
    """{"asn", "name", "org", "country", "range"} for a public IP from the offline list, or None."""
    try:
        if ":" in ip:
            tab, key = OWNER_LIST["v6"], int.from_bytes(socket.inet_pton(socket.AF_INET6, ip)[:8], "big")
        else:
            tab, key = OWNER_LIST["v4"], int.from_bytes(socket.inet_pton(socket.AF_INET, ip), "big")
    except (OSError, ValueError, TypeError):
        return None
    if not tab:
        return None
    starts, ends, asns, ccs = tab
    i = bisect.bisect_right(starts, key) - 1
    if i < 0 or key > ends[i]:
        return None                                    # private, reserved and unrouted addresses are not in the list
    full = OWNER_LIST["names"].get(asns[i], "")
    short, _, org = full.partition(" - ")
    if not org:                                         # "AKAMAI-ASN1 Akamai International B.V.": drop the leading handle
        m = re.match(r"[A-Z0-9_.-]+ (.*[a-z].*)$", full)
        org = m.group(1) if m else ""
    cc = ccs[2 * i:2 * i + 2].strip()
    if tab is OWNER_LIST["v4"]:
        rng = f"{ipaddress.IPv4Address(starts[i])} - {ipaddress.IPv4Address(ends[i])}"
    else:
        rng = f"{ipaddress.IPv6Address(starts[i] << 64)} - {ipaddress.IPv6Address((ends[i] << 64) | (2 ** 64 - 1))}"
    return {"asn": asns[i], "name": short.strip(), "org": (org or short).strip(), "country": cc, "range": rng}


def asn_owner(ip):
    """Short owner name for labels ("Google LLC"), "" if the IP is not in the list."""
    r = asn_lookup(ip)
    return r["org"] if r else ""


def asn_loop():
    time.sleep(5)
    while True:
        tracing.cycle()
        try:
            refresh_owner_list()                                   # loads the saved list; downloads only on the chosen schedule
        except Exception as exc:
            print("IP owner list error:", exc)
        time.sleep(300)                               # cheap: only checks the file dates
