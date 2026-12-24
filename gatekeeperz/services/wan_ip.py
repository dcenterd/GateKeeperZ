"""Public and internal NAT address lookups with history."""
import json
import re
import time
import urllib.request

from gatekeeperz.core.settings import cfg_all, get_setting, set_setting
from gatekeeperz.netflow.owners import asn_lookup

_wanip_try = 0
_RE_IPNUM = re.compile(r'<div class="ip">\s*([0-9a-fA-F:.]{3,45})\s*</div>')


def _fetch_ip(url, parse):
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(req, timeout=8) as r:
        body = r.read(200000).decode("utf-8", "replace")
    return parse(body)


def fetch_public_ip():
    """The NATed (public) address as seen from the internet, from ifconfig.me."""
    def parse(b):
        ip = b.strip()
        if not re.fullmatch(r"[0-9a-fA-F:.]{3,45}", ip):
            raise ValueError("unexpected reply")
        return ip
    return _fetch_ip("https://ifconfig.me/ip", parse)


def fetch_internal_ip():
    """The address as seen from inside the national network, from ipnumberia.com."""
    def parse(b):
        m = _RE_IPNUM.search(b)
        if not m:
            raise ValueError("address not found on page")
        return m.group(1)
    return _fetch_ip("https://ipnumberia.com/", parse)


def _ip_country(ip):
    """Two-letter country code of a public IP from the offline owner list (nothing is asked online). "" if unknown."""
    off = asn_lookup(ip)
    return off["country"].upper() if off else ""


def _log_ip(key, ip, now):
    log = json.loads(get_setting(key, "[]") or "[]")
    changed = not log or log[0]["ip"] != ip
    if changed:
        log = [{"ip": ip, "ts": now}] + log
    keep = cfg_all()["wanip_keep"]
    changed = changed or len(log) > keep
    log = log[:keep]
    for e in log:                                   # fill in the country of any entry that lacks one (new or older)
        if not e.get("cc"):                          # from the offline owner list; tried again until it is loaded
            cc = _ip_country(e["ip"])
            if cc:
                e["cc"] = cc
                changed = True
    if changed:
        set_setting(key, json.dumps(log))


def refresh_wan_ips():
    """Look both addresses up again, at most once every `rf_wanip` seconds."""
    global _wanip_try
    now = int(time.time())
    if now - _wanip_try < max(60, cfg_all()["rf_wanip"]):
        return
    _wanip_try = now
    for key, fn in (("wan_ip_log", fetch_public_ip), ("wan_ip_int_log", fetch_internal_ip)):
        try:
            _log_ip(key, fn(), now)
        except Exception as exc:
            print(f"IP lookup failed ({key}):", exc)
