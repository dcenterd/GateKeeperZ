"""Password hashing and the IP access list."""
import hashlib
import hmac
import ipaddress
import re
import secrets

from gatekeeperz.core.settings import get_setting


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
    return f"{salt}${h}"


def check_pw(pw, stored):
    try:
        salt, h = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(hash_pw(pw, salt).split("$")[1], h)

_acl_cache = (None, [])


def parse_acl(text):
    """'192.168.1.0/24, 10.0.0.5, 192.168.2.10-192.168.2.50' -> list of networks. Raises ValueError on bad entries."""
    nets = []
    for item in re.split(r"[,\s;]+", text or ""):
        if not item:
            continue
        if "-" in item:
            a, b = (ipaddress.ip_address(x) for x in item.split("-", 1))
            nets.extend(ipaddress.summarize_address_range(a, b))
        else:
            nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def ip_allowed(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback or any(addr.version == n.version and addr in n for n in nets)


def acl_nets():
    global _acl_cache
    try:
        text = get_setting("allowed_ips", "") or ""
    except Exception:
        return []
    if _acl_cache[0] != text:
        try:
            _acl_cache = (text, parse_acl(text))
        except ValueError:
            _acl_cache = (text, [])
    return _acl_cache[1]
