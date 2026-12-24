"""Reads the WAN interface counters."""
from gatekeeperz.config import IFACE
from gatekeeperz.router.oids import OID_IF_HCIN, OID_IF_HCOUT, OID_IFNAME, OID_IP_IFINDEX
from gatekeeperz.router.snmp import snmp_get, snmp_walk

_wan_index = None


def wan_if_index():
    """ifIndex of the WAN interface, looked up by name once and cached."""
    global _wan_index
    if _wan_index is None:
        for oid, name in snmp_walk(OID_IFNAME):
            if name == IFACE:
                _wan_index = oid.rsplit(".", 1)[1]
                break
        else:
            raise RuntimeError(f"Interface {IFACE!r} not found on router")
    return _wan_index


def wan_ips():
    """IPv4 address(es) configured on the WAN interface (the NATed / public side), via SNMP."""
    idx = str(wan_if_index())
    pre = OID_IP_IFINDEX + "."
    return [oid[len(pre):] for oid, val in snmp_walk(OID_IP_IFINDEX) if oid.startswith(pre) and val.strip() == idx]


def read_counters():
    global _wan_index
    idx = wan_if_index()
    o_in, o_out = f"{OID_IF_HCIN}.{idx}", f"{OID_IF_HCOUT}.{idx}"
    try:
        vals = snmp_get(o_in, o_out)
        return int(vals[o_in]), int(vals[o_out])
    except (KeyError, ValueError):
        _wan_index = None            # interface list changed? look it up again next time
        raise RuntimeError("Could not read interface counters")
