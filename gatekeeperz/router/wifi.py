"""Reads the connected Wi-Fi clients over SNMP, or REST as a fallback."""
from gatekeeperz.config import COL_RX, COL_STRENGTH, COL_TX, COL_UPTIME, WIFI_OID, WIFI_PATH, WIFI_SOURCE, WIFI_SWAP
from gatekeeperz.core.formatting import format_uptime, to_int
from gatekeeperz.router.oids import OID_ARP_MAC
from gatekeeperz.router.rest import rest_get
from gatekeeperz.router.snmp import snmp_walk


def read_arp():
    """{MAC: IP} from the router's ARP table."""
    arp = {}
    for oid, val in snmp_walk(OID_ARP_MAC, hex_out=True):
        parts = oid[len(OID_ARP_MAC) + 1:].split(".")          # ifIndex, a, b, c, d
        hexmac = val.replace(" ", "").upper()
        if len(parts) == 5 and len(hexmac) == 12:
            mac = ":".join(hexmac[i:i + 2] for i in range(0, 12, 2))
            arp.setdefault(mac, ".".join(parts[1:]))
    return arp


def fill_missing_ip_and_name(clients):
    """Fill missing IP / hostname from the DHCP lease list and ARP table (matched by MAC)."""
    need = [m for m, c in clients.items() if not c["ip"] or not c["name"]]
    if not need:
        return
    leases, arp = {}, {}
    try:
        for r in rest_get("ip/dhcp-server/lease"):
            mac = str(r.get("mac-address", "")).upper()
            if mac:
                leases[mac] = (r.get("active-address") or r.get("address") or "", r.get("host-name") or "")
    except Exception as exc:
        _warn_once("dhcp", f"Could not read the DHCP lease list ({exc})")
    try:
        for r in rest_get("ip/arp"):
            mac = str(r.get("mac-address", "")).upper()
            if (mac and r.get("address") and r.get("invalid") != "true"
                    and r.get("status") not in ("failed", "incomplete")):
                arp.setdefault(mac, r["address"])
    except Exception as exc:
        _warn_once("arp-rest", f"Could not read the ARP table ({exc})")
    for mac in need:
        c = clients[mac]
        lease_ip, lease_name = leases.get(mac, ("", ""))
        c["ip"] = c["ip"] or lease_ip or arp.get(mac, "")
        c["name"] = c["name"] or lease_name


def read_wifi_clients_rest():
    clients = {}
    for row in rest_get(WIFI_PATH):
        mac = str(row.get("mac-address", "")).upper()
        if not mac:
            continue
        if "tx-bytes" in row and "rx-bytes" in row:
            tx, rx = to_int(row["tx-bytes"]), to_int(row["rx-bytes"])
        else:
            parts = str(row.get("bytes", "0,0")).replace(" ", "").split(",")
            tx = to_int(parts[0])
            rx = to_int(parts[1]) if len(parts) > 1 else 0
        dl, ul = (rx, tx) if WIFI_SWAP else (tx, rx)
        clients[mac] = {
            "name": row.get("dhcp-hostname") or "",
            "ip": row.get("dhcp-address") or row.get("last-ip") or "",
            "signal": to_int(row.get("signal"), None),
            "uptime": row.get("uptime") or "",
            "dl": dl,
            "ul": ul,
        }
    fill_missing_ip_and_name(clients)
    return clients


def _warn_once(key, msg):
    if key not in _warned:
        _warned.add(key)
        print(msg)


def read_wifi_clients_snmp():
    """Returns {MAC: {name, ip, signal, uptime, dl, ul}} for every connected Wi-Fi client.

    The router reports its own point of view: tx = router -> client = the client's download.
    """
    prefix = WIFI_OID + "."
    cols = {}                                    # mac -> {column: value}
    for oid, val in snmp_walk(WIFI_OID):
        if not oid.startswith(prefix):
            continue
        parts = oid[len(prefix):].split(".")     # column, 6 MAC octets, ifIndex(, ...)
        if len(parts) < 8:
            continue
        try:
            mac = ":".join(f"{int(o):02X}" for o in parts[1:7])
        except ValueError:
            continue
        cols.setdefault(mac, {})[to_int(parts[0], -1)] = val

    if not cols and WIFI_SOURCE == "snmp":
        _warn_once("empty", f"Wi-Fi table {WIFI_OID} returned no clients over SNMP "
                            f"(try MT_WIFI_OID=1.3.6.1.4.1.14988.1.1.1.9.1, or MT_WIFI_SOURCE=auto)")
    clients = {}
    for mac, c in cols.items():
        tx, rx = to_int(c.get(COL_TX)), to_int(c.get(COL_RX))
        dl, ul = (rx, tx) if WIFI_SWAP else (tx, rx)
        clients[mac] = {
            "name": "",
            "ip": "",
            "signal": to_int(c.get(COL_STRENGTH), None),
            "uptime": format_uptime(c[COL_UPTIME]) if COL_UPTIME in c else "",
            "dl": dl,
            "ul": ul,
        }
    if clients:
        try:
            arp = read_arp()
            for mac, c in clients.items():
                c["ip"] = arp.get(mac, "")
        except Exception as exc:                 # IP lookup is optional
            if "arp" not in _warned:
                _warned.add("arp")
                print(f"Could not read the ARP table ({exc}); IP lookup skipped")
    return clients


_warned = set()


def read_wifi_clients():
    if WIFI_SOURCE == "rest":
        return read_wifi_clients_rest()
    clients = read_wifi_clients_snmp()
    if clients or WIFI_SOURCE == "snmp":
        return clients
    _warn_once("fallback", "SNMP Wi-Fi table is empty; using the REST API for Wi-Fi clients")
    return read_wifi_clients_rest()
