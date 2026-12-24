"""Which RouterOS version the router runs, and whether MikroTik offers a newer one. It only looks: nothing is ever installed."""
import re
import time
import urllib.request

from gatekeeperz import tracing
from gatekeeperz.config import REST_PASS, ROS_URL
from gatekeeperz.core.settings import cfg_all
from gatekeeperz.router.oids import OID_MT_VERSION
from gatekeeperz.router.rest import rest_get
from gatekeeperz.router.snmp import snmp_get

VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:(beta|rc)(\d+))?")
CHECK_SECONDS, RETRY_SECONDS = 86400, 3600
ROS = {"installed": None, "latest": None, "channel": None, "checked": 0, "error": ""}
_tried = 0


def parse_version(text):
    """"7.25.3 (stable)" -> a value that sorts in release order (beta < rc < final), or None."""
    m = VERSION_RE.search(text or "")
    if not m:
        return None
    a, b, c, stage, n = m.groups()
    return int(a), int(b), int(c or 0), {"beta": 0, "rc": 1, None: 2}[stage], int(n or 0)


def _version(text):
    m = VERSION_RE.search(text or "")
    return m.group(0) if m else None


def installed_version():
    """Over SNMP, or over REST when the router does not give it there and a login is set. None = not available."""
    try:
        if v := _version(snmp_get(OID_MT_VERSION).get(OID_MT_VERSION)):
            return v
    except RuntimeError:
        pass
    if REST_PASS:
        try:
            return _version(rest_get("system/resource").get("version"))
        except (OSError, ValueError, AttributeError):
            pass
    return None


def latest_version(channel):
    req = urllib.request.Request(f"{ROS_URL}/NEWESTa7.{channel}", headers={"User-Agent": "traffic-checker"})
    with urllib.request.urlopen(req, timeout=15) as r:
        text = r.read(200).decode("ascii", "replace")
    if not VERSION_RE.match(text):
        raise ValueError("unexpected answer")
    return _version(text)


def check_routeros():
    """Read the installed version; ask MikroTik once a day (again after an hour if that failed)."""
    global _tried
    if v := installed_version():
        ROS["installed"] = v                         # an outage does not make it unknown again
    channel, now = cfg_all()["ros_channel"], time.time()
    if channel == "off":
        ROS.update(latest=None, channel=channel, error="")
        return
    if channel == ROS["channel"] and now - _tried < (RETRY_SECONDS if ROS["error"] else CHECK_SECONDS):
        return
    _tried = now
    if channel != ROS["channel"]:
        ROS.update(latest=None, channel=channel)
    try:
        ROS.update(latest=latest_version(channel), checked=int(now), error="")
    except Exception as exc:
        ROS["error"] = "MikroTik's update site could not be read"
        print("RouterOS update check:", exc)


def routeros_state():
    """What is known, with update = True when a newer version is offered. Only RouterOS 7 is compared."""
    have, new = parse_version(ROS["installed"]), parse_version(ROS["latest"])
    return {**ROS, "comparable": not have or have[0] == 7, "update": bool(have and new and have[0] == 7 and new > have)}


def routeros_loop():
    time.sleep(45)
    while True:
        tracing.cycle()
        try:
            check_routeros()
        except Exception as exc:
            print("RouterOS check error:", exc)
        time.sleep(600)
