"""NetFlow collector (v5 / v9 / IPFIX).

The router exports flow records to this host. Each flow is matched to a Wi-Fi device by its IP address and added
to hourly totals per (device, remote IP, protocol, service port).
"""
import ipaddress
import socket
import sqlite3
import struct
import threading
import time

from gatekeeperz import tracing
from gatekeeperz.config import NF_PORT
from gatekeeperz.core.database import db, nf_db
from gatekeeperz.core.settings import get_setting

COLLECTOR = {"on": False, "listening": False, "pkts": 0, "flows": 0, "bytes": 0, "last": 0, "exporters": {},
       "versions": set(), "err": "", "notpl": 0, "dns": "", "dns_ts": 0}
_nf_buf = {}               # (hour, mac, remote ip, proto, port) -> [download bytes, upload bytes]
_nf_lock = threading.Lock()
_nf_tpl = {}               # (exporter ip, observation domain, template id) -> [(field id, length)]
_nf_ips = {"ts": 0, "map": {}}
_NF_WANT = {1, 4, 7, 8, 11, 12, 23, 27, 28, 85}      # bytes, protocol, ports, addresses (v4 + v6)


def _nf_ipmap():
    """{IP: MAC} of the known Wi-Fi devices, refreshed every 30 seconds."""
    if time.time() - _nf_ips["ts"] > 30:
        try:
            with db() as con:
                m = {ip: mac for mac, ip in con.execute("SELECT mac, ip FROM clients WHERE ip IS NOT NULL AND ip != ''")}
            _nf_ips.update(ts=time.time(), map=m)
        except sqlite3.Error:
            pass
    return _nf_ips["map"]


def _nf_account(src, dst, sport, dport, proto, nbytes, now):
    m = _nf_ipmap()
    ms, md = m.get(src), m.get(dst)
    if ms and not md:
        mac, remote, rport, up = ms, dst, dport, True
    elif md and not ms:
        mac, remote, rport, up = md, src, sport, False
    else:
        return                                              # LAN-to-LAN, the router itself, or an unknown device
    try:
        ra = ipaddress.ip_address(remote)
    except ValueError:
        return
    if not ra.is_global or ra.is_multicast:                 # only real internet destinations count as "sites"
        return
    port = rport if proto in (6, 17) and rport < 10000 else 0
    key = ((now - now % 3600), mac, remote, proto, port)
    with _nf_lock:
        e = _nf_buf.setdefault(key, [0, 0])
        e[1 if up else 0] += nbytes
    COLLECTOR["bytes"] += nbytes


def _nf_record(rec, mult, now):
    src, dst = rec.get(8) or rec.get(27), rec.get(12) or rec.get(28)
    b = rec.get(1) or rec.get(85) or rec.get(23)
    if not src or not dst or not b:
        return
    try:
        s, d = str(ipaddress.ip_address(bytes(src))), str(ipaddress.ip_address(bytes(dst)))
    except ValueError:
        return
    COLLECTOR["flows"] += 1
    _nf_account(s, d, int.from_bytes(rec.get(7, b""), "big"), int.from_bytes(rec.get(11, b""), "big"),
                rec[4][0] if rec.get(4) else 0, int.from_bytes(b, "big") * mult, now)


def _nf_templates(body, ipfix):
    out, i = {}, 0
    while i + 4 <= len(body):
        tid, cnt = struct.unpack_from("!HH", body, i)
        i += 4
        fields = []
        for _ in range(cnt):
            if i + 4 > len(body):
                return out
            ft, fl = struct.unpack_from("!HH", body, i)
            i += 4
            if ipfix and ft & 0x8000:                       # enterprise-specific field: keep its length, ignore its meaning
                i += 4
                ft = -1
            fields.append((ft, fl))
        if tid >= 256:
            out[tid] = fields
    return out


def _nf_data(body, fields):
    fixed = all(fl != 0xFFFF for _, fl in fields)
    size = sum(fl for _, fl in fields)
    i = 0
    while len(body) - i >= 4 and (not fixed or len(body) - i >= size):
        rec, j = {}, i
        for ft, fl in fields:
            if fl == 0xFFFF:                                # IPFIX variable-length field
                if j >= len(body):
                    return
                fl, j = body[j], j + 1
                if fl == 255:
                    if j + 2 > len(body):
                        return
                    fl, j = struct.unpack_from("!H", body, j)[0], j + 2
            if j + fl > len(body):
                return
            if ft in _NF_WANT:
                rec[ft] = body[j:j + fl]
            j += fl
        if j == i:
            return
        yield rec
        i = j


def _nf_packet(data, exporter):
    now = int(time.time())
    ver = struct.unpack_from("!H", data, 0)[0]
    COLLECTOR["versions"].add(ver)
    if ver == 5:
        count, = struct.unpack_from("!H", data, 2)
        interval = struct.unpack_from("!H", data, 22)[0] & 0x3FFF
        mult = max(1, interval)                             # sampled export: scale the counters back up
        for k in range(min(count, (len(data) - 24) // 48)):
            (src, dst, _nh, _in, _out, _pk, octets, _f, _l, sport, dport, _p, _fl, proto,
             *_rest) = struct.unpack_from("!4s4s4sHHIIIIHHBBBBHHBBH", data, 24 + 48 * k)
            COLLECTOR["flows"] += 1
            _nf_account(str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst)), sport, dport, proto, octets * mult, now)
        return
    if ver == 9:
        domain, i, end, tset = struct.unpack_from("!I", data, 16)[0], 20, len(data), 0
    elif ver == 10:
        domain, i, end, tset = struct.unpack_from("!I", data, 12)[0], 16, min(len(data), struct.unpack_from("!H", data, 2)[0]), 2
    else:
        return
    while i + 4 <= end:
        sid, slen = struct.unpack_from("!HH", data, i)
        if slen < 4:
            break
        body, i = data[i + 4:i + slen], i + slen
        if sid == tset:
            for tid, fields in _nf_templates(body, ver == 10).items():
                _nf_tpl[(exporter, domain, tid)] = fields
        elif sid >= 256:
            fields = _nf_tpl.get((exporter, domain, sid))
            if fields is None:
                COLLECTOR["notpl"] += 1                           # data arrived before its template; the router resends templates
                continue
            for rec in _nf_data(body, fields):
                _nf_record(rec, 1, now)


def _nf_flush():
    with _nf_lock:
        items = list(_nf_buf.items())
        _nf_buf.clear()
    if not items:
        return
    with nf_db() as con:
        con.executemany(
            "INSERT INTO nf_hourly (h, mac, ip, proto, port, rx, tx) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(h, mac, ip, proto, port) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx",
            [(h, mac, ip, proto, port, rx, tx) for (h, mac, ip, proto, port), (rx, tx) in items])


def netflow_listener():
    """Listens on UDP while 'NetFlow' is switched on in Settings; stops listening when it is switched off."""
    sock, last_check, last_flush = None, 0, time.time()
    while True:
        now = time.time()
        if now - last_check > 3:
            last_check = now
            tracing.cycle()                                 # one trace per check, not one per packet
            try:
                COLLECTOR["on"] = get_setting("nf_on", "0") == "1"
            except sqlite3.Error:
                COLLECTOR["on"] = False
        if COLLECTOR["on"] and sock is None:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("0.0.0.0", NF_PORT))
                sock.settimeout(2)
                COLLECTOR.update(listening=True, err="")
            except OSError as exc:
                sock = None
                COLLECTOR.update(listening=False, err=f"Cannot listen on UDP port {NF_PORT}: {exc}")
                time.sleep(10)
                continue
        if not COLLECTOR["on"]:
            if sock:
                sock.close()
                sock = None
                COLLECTOR["listening"] = False
            time.sleep(3)
            continue
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            data = None
        except OSError:
            sock.close()
            sock = None
            COLLECTOR["listening"] = False
            continue
        if data and len(data) >= 16:
            COLLECTOR["pkts"] += 1
            COLLECTOR["last"] = int(time.time())
            COLLECTOR["exporters"][addr[0]] = COLLECTOR["last"]
            try:
                _nf_packet(data, addr[0])
            except Exception as exc:                        # a malformed packet must never stop the collector
                COLLECTOR["err"] = f"Bad flow packet from {addr[0]}: {exc}"
        if time.time() - last_flush > 30:
            last_flush = time.time()
            try:
                _nf_flush()
            except sqlite3.Error as exc:
                COLLECTOR["err"] = f"Could not save flows: {exc}"


def nf_purge():
    keep = int(get_setting("nf_keep_days", 14) or 14)
    with nf_db() as con:
        con.execute("DELETE FROM nf_hourly WHERE h < ?", (int(time.time()) - keep * 86400,))
        con.execute("DELETE FROM nf_names WHERE ts < ?", (int(time.time()) - 60 * 86400,))
        con.execute("DELETE FROM nf_owner WHERE ts < ?", (int(time.time()) - 90 * 86400,))
        con.execute("PRAGMA incremental_vacuum").fetchall()         # give the freed space back to the disk (frees a page per row read)
