"""Reads CPU, memory, temperature and uptime."""
from gatekeeperz.core.formatting import to_int
from gatekeeperz.router.oids import (
    OID_HR_CPU, OID_HR_STORAGE, OID_MT_BOARD_TEMP, OID_MT_CPU_TEMP, OID_SYS_DESCR, OID_SYS_UPTIME)
from gatekeeperz.router.snmp import snmp_get, snmp_walk


def read_health():
    h = {"cpu": None, "mem_pct": None, "mem_total": None, "mem_used": None, "temp": None, "uptime": None, "descr": ""}
    try:
        v = snmp_get(OID_SYS_UPTIME, OID_SYS_DESCR, OID_MT_CPU_TEMP, OID_MT_BOARD_TEMP)
    except RuntimeError:
        v = {}
    t = to_int(v.get(OID_SYS_UPTIME), None)
    h["uptime"] = t // 100 if t is not None else None
    h["descr"] = v.get(OID_SYS_DESCR, "").strip('"')
    for k in (OID_MT_CPU_TEMP, OID_MT_BOARD_TEMP):
        x = to_int(v.get(k), None)
        if x and x > 0:
            h["temp"] = x / 10
            break
    try:
        loads = [to_int(val, None) for _, val in snmp_walk(OID_HR_CPU)]
        loads = [x for x in loads if x is not None]
        if loads:
            h["cpu"] = round(sum(loads) / len(loads))
    except RuntimeError:
        pass
    try:
        tbl = {}
        for oid, val in snmp_walk(OID_HR_STORAGE):
            col, _, idx = oid[len(OID_HR_STORAGE) + 1:].partition(".")
            tbl.setdefault(idx, {})[col] = val
        for c in tbl.values():
            if "main memory" in c.get("3", "").lower():
                size, used, unit = to_int(c.get("5")), to_int(c.get("6")), to_int(c.get("4"), 1)
                if size:
                    h["mem_pct"] = round(used * 100 / size, 1)
                    h["mem_total"] = size * unit
                    h["mem_used"] = used * unit
                break
    except RuntimeError:
        pass
    return h
