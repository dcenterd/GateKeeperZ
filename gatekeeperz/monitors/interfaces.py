"""Interface / tunnel poller, up / down events and downtime."""
import time

from gatekeeperz import tracing
from gatekeeperz.config import IF_POLL, IFACE
from gatekeeperz.core.database import db
from gatekeeperz.core.formatting import to_int
from gatekeeperz.core.settings import get_setting, set_setting
from gatekeeperz.router.interfaces import read_interfaces
from gatekeeperz.router.oids import OID_IF_HCIN, OID_IF_HCOUT, OID_IF_PKTS_IN, OID_IF_PKTS_OUT
from gatekeeperz.router.snmp import snmp_get, snmp_walk

IFACES = {"ts": 0, "list": [], "error": None}
_if_pending = {}
_if_counters = {}      # name -> (ts, rx counter, tx counter)
_port_counters = {}    # the same for the wired ports, which are counted whether they are monitored or not
PORT_GAP = 900         # after a longer pause the bytes in between can't be placed in time, so they are left out


def wired_ports(lst=None):
    """The router's Ethernet ports, without the WAN port."""
    return [i for i in (lst if lst is not None else IFACES["list"]) if i["type"] == "ethernet" and not i["tunnel"] and i["name"] != IFACE]


def count_ports(con, ports, hc_in, hc_out, now):
    """Add each port's traffic since the last reading to its 15-minute total, seen from the device: router out = download."""
    for i in ports:
        cur = (hc_in.get(i["idx"]), hc_out.get(i["idx"]))
        if None in cur:
            continue
        prev = _port_counters.get(i["name"])
        _port_counters[i["name"]] = (now, *cur)
        if not prev or now - prev[0] > PORT_GAP or cur[0] < prev[1] or cur[1] < prev[2] or cur == prev[1:]:
            continue
        con.execute("INSERT INTO port_q VALUES (?,?,?,?) ON CONFLICT(q, name) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx",
                    (now - now % 900, i["name"], cur[1] - prev[2], cur[0] - prev[1]))


# Bytes added to every packet by the tunnel, on an Ethernet WAN port. PPTP: Ethernet 14, IP 20, GRE and PPP about 16.
VPN_HEADER = (("pptp", 50), ("l2tp", 54), ("wireguard", 74), ("wg", 74))
_vpn_counters = {}     # name -> (ts, packets in, packets out)


def vpn_tunnels(lst):
    """[(interface, header bytes)] of the router's own tunnels; sessions of people dialling in (<pptp-bob>) are left out."""
    return [(i, next(b for k, b in VPN_HEADER if k in i["name"].lower())) for i in lst
            if i["tunnel"] and not i["name"].startswith("<") and any(k in i["name"].lower() for k, _ in VPN_HEADER)]


def count_vpn(con, tunnels, packets, wan, now):
    """Add the headers of the packets since the last reading to the 15-minute total. packets = {name: (in, out)}, wan = the
    WAN port's (in, out) byte counters. Returns the tunnels' share of all WAN bytes so far as (in, out), or None."""
    add, ever = [0, 0], [0, 0]
    for i, header in tunnels:
        cur = packets.get(i["name"])
        if not cur or None in cur:
            continue
        ever = [e + c * header for e, c in zip(ever, cur)]
        prev = _vpn_counters.get(i["name"])
        _vpn_counters[i["name"]] = (now, *cur)
        if prev and now - prev[0] <= PORT_GAP and cur[0] >= prev[1] and cur[1] >= prev[2]:
            add = [a + (c - p) * header for a, c, p in zip(add, cur, prev[1:])]
    if any(add):
        con.execute("INSERT INTO vpn_q VALUES (?,?,?) ON CONFLICT(q) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx", (now - now % 900, *add))
    if None in wan or min(wan) < 1e9 or not any(ever):
        return None                                             # too little traffic since the counters started for a fair average
    share = tuple(e / w for e, w in zip(ever, wan))
    return share if max(share) < .4 else None                   # more is impossible in practice: one of the counters was reset


def watched_names(lst=None):
    """Explicit list from Settings, or (until one is saved) every static tunnel / PPP interface.
    Dynamic server-side sessions such as <pptp-bob> come and go all day, so they are only watched if ticked."""
    raw = get_setting("if_watch")
    if raw is not None:
        return {n for n in raw.split(",") if n}
    return {i["name"] for i in (lst if lst is not None else IFACES["list"])
            if i["tunnel"] and not i["name"].startswith("<")}


def _last_if_state(con, name):
    r = con.execute("SELECT up FROM if_events WHERE name = ? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
    return None if r is None else bool(r[0])


def if_poller():
    """Every MT_IF_POLL s (10 by default) read all interfaces; record up/down changes for the watched ones (needs 2 equal readings in
    a row, and an interface that disappears -- e.g. a PPTP client that disconnected -- counts as down)."""
    last_err = None
    while True:
        tracing.cycle()
        started = time.time()
        try:
            lst = read_interfaces()
            IFACES.update(ts=int(started), list=lst, error=None)
            last_err = None
            present = {i["name"]: i for i in lst}
            now = int(started)
            watch, ports = watched_names(lst), wired_ports(lst)
            hc_in = hc_out = {}
            if ports or watch & set(present):
                try:
                    hc_in = {o.rsplit(".", 1)[1]: to_int(v, None) for o, v in snmp_walk(OID_IF_HCIN)}
                    hc_out = {o.rsplit(".", 1)[1]: to_int(v, None) for o, v in snmp_walk(OID_IF_HCOUT)}
                except RuntimeError:
                    pass
            tunnels, packets = vpn_tunnels(lst), {}
            if tunnels:
                try:
                    got = snmp_get(*(f"{o}.{i['idx']}" for i, _ in tunnels for o in (OID_IF_PKTS_IN, OID_IF_PKTS_OUT)))
                    packets = {i["name"]: tuple(to_int(got.get(f"{o}.{i['idx']}"), None) for o in (OID_IF_PKTS_IN, OID_IF_PKTS_OUT)) for i, _ in tunnels}
                except RuntimeError:
                    pass
            wan_idx = present.get(IFACE, {}).get("idx")
            with db() as con:
                count_ports(con, ports, hc_in, hc_out, now)
                vpn_share = count_vpn(con, tunnels, packets, (hc_in.get(wan_idx), hc_out.get(wan_idx)), now)
                for name in watch:
                    i = present.get(name)
                    cur = (hc_in.get(i["idx"]), hc_out.get(i["idx"])) if i else (None, None)
                    prev_c = _if_counters.get(name)
                    if i and cur[0] is not None and cur[1] is not None:
                        _if_counters[name] = (now, *cur)
                        # (counters reset when a tunnel reconnects: skip that one interval)
                        if prev_c and cur[0] >= prev_c[1] and cur[1] >= prev_c[2] and now > prev_c[0]:
                            con.execute("INSERT OR REPLACE INTO if_samples VALUES (?,?,?,?,?,?)",
                                        (now, name, cur[0] - prev_c[1], cur[1] - prev_c[2], now - prev_c[0], int(i["up"])))
                    else:
                        _if_counters.pop(name, None)
                        con.execute("INSERT OR REPLACE INTO if_samples VALUES (?,?,0,0,?,0)", (now, name, IF_POLL))
                for name in watch:
                    i = present.get(name)
                    if i is not None and not i["admin_up"]:
                        continue                                # disabled on purpose: not an outage
                    up = bool(i and i["up"])
                    prev = _last_if_state(con, name)
                    if prev is None and up:
                        continue                                # first sight and healthy: nothing to record
                    if prev == up:
                        _if_pending.pop(name, None)
                        continue
                    pend = _if_pending.get(name)
                    if (pend is None or pend[0] != up) and prev is not None:
                        _if_pending[name] = (up, now)           # wait for a second matching reading
                        continue
                    ev_ts = pend[1] if pend and pend[0] == up else now      # the change began at the first reading
                    _if_pending.pop(name, None)
                    con.execute("INSERT INTO if_events (ts, name, up) VALUES (?,?,?)", (ev_ts, name, int(up)))
            if vpn_share and get_setting("vpn_share") is None:      # kept once: stands in for the days before the counting began
                set_setting("vpn_share", "{:.5f},{:.5f}".format(*vpn_share))
        except Exception as exc:
            IFACES["error"] = str(exc)
            if str(exc) != last_err:
                print("Interface poll error:", exc)
                last_err = str(exc)
        time.sleep(max(1, IF_POLL - (time.time() - started)))


def if_downtime(con, name, lo, hi):
    """(seconds down, number of outages) for one interface between unix times lo and hi."""
    total = inc = 0
    cur = None
    for ts, up in con.execute("SELECT ts, up FROM if_events WHERE name = ? AND ts < ? ORDER BY id", (name, hi)):
        if not up:
            cur = ts if cur is None else cur
        elif cur is not None:
            a, b = max(cur, lo), min(ts, hi)
            if b > a:
                total, inc = total + b - a, inc + 1
            cur = None
    if cur is not None and hi > max(cur, lo):
        total, inc = total + hi - max(cur, lo), inc + 1
    return int(total), inc
