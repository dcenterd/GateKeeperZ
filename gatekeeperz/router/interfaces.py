"""Reads the interface list and states."""
import re

from gatekeeperz.core.formatting import to_int
from gatekeeperz.router.oids import OID_IF_ADMIN, OID_IF_ALIAS, OID_IF_OPER, OID_IF_TYPE, OID_IFNAME
from gatekeeperz.router.snmp import snmp_walk

IF_TYPES = {6: "ethernet", 23: "ppp", 24: "loopback", 53: "virtual", 131: "tunnel", 135: "vlan", 136: "vlan",
            161: "lag", 209: "bridge", 71: "wifi"}
TUNNEL_RE = re.compile(r"pptp|l2tp|sstp|ovpn|openvpn|wireguard|wg|gre|eoip|ipip|ipsec|vpn|zerotier|pppoe", re.I)


def is_tunnel(name, typ):
    return typ in (23, 131) or bool(TUNNEL_RE.search(name))


def read_interfaces():
    out = {}
    for col, key in ((OID_IFNAME, "name"), (OID_IF_TYPE, "type"), (OID_IF_ADMIN, "admin"),
                     (OID_IF_OPER, "oper"), (OID_IF_ALIAS, "comment")):
        try:
            rows = snmp_walk(col)
        except RuntimeError:
            if key == "comment":
                continue
            raise
        for oid, val in rows:
            out.setdefault(oid.rsplit(".", 1)[1], {})[key] = val
    res = []
    for idx, r in out.items():
        name = r.get("name")
        if not name:
            continue
        typ = to_int(r.get("type"), 0)
        res.append({"idx": idx, "name": name, "type": IF_TYPES.get(typ, f"type {typ}"), "tunnel": is_tunnel(name, typ),
                    "admin_up": to_int(r.get("admin"), 1) == 1, "up": to_int(r.get("oper"), 2) == 1,
                    "comment": r.get("comment", "")})
    return sorted(res, key=lambda i: (not i["tunnel"], i["name"].lower()))
