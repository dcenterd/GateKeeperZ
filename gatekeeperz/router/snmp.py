"""SNMP client (pure Python, v1 / v2c). Talks to the router directly over UDP."""
import socket
import threading
import time

from gatekeeperz.config import COMMUNITY, HOST, SNMP_PORT, SNMP_VERSION

# Talks to the router directly over UDP; the net-snmp command-line tools are no longer needed.
SNMP_TIMEOUT, SNMP_RETRIES, SNMP_BULK = 3, 1, 25


def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_int(n, tag=0x02):
    return _tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def _ber_oid(oid):
    p = [int(x) for x in oid.strip(".").split(".")]
    out = bytearray([40 * p[0] + p[1]])
    for n in p[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _ber_read(buf, pos):
    """One TLV at `pos` -> (tag, start of value, end of value)."""
    tag, n = buf[pos], buf[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    if pos + n > len(buf):
        raise ValueError("truncated SNMP packet")
    return tag, pos, pos + n


def _ber_items(buf, start, end):
    """The TLVs inside a constructed value -> [(tag, value start, value end)]."""
    out = []
    while start < end:
        t, s, e = _ber_read(buf, start)
        out.append((t, s, e))
        start = e
    return out


def _oid_str(b):
    first = b[0]
    p, n = [min(first // 40, 2), first - 40 * min(first // 40, 2)], 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(n)
            n = 0
    return ".".join(map(str, p))


def _snmp_value(tag, raw, hex_out=False):
    """Value -> the text net-snmp's `-Oq -Ot` used to print, so the callers did not have to change."""
    if tag == 0x02:
        return str(int.from_bytes(raw, "big", signed=True))
    if tag in (0x41, 0x42, 0x43, 0x46, 0x47):              # Counter32, Gauge32, TimeTicks, Counter64, UInteger32
        return str(int.from_bytes(raw, "big"))
    if tag == 0x04:
        if not hex_out:
            try:
                s = raw.decode("utf-8")
                if all(ch.isprintable() or ch in "\t\r\n" for ch in s.rstrip("\x00")):
                    return s.rstrip("\x00")
            except UnicodeDecodeError:
                pass
        return " ".join(f"{x:02X}" for x in raw)
    if tag == 0x06:
        return _oid_str(raw)
    if tag == 0x40:
        return ".".join(str(x) for x in raw)
    return ""


class SnmpError(RuntimeError):
    pass


_snmp_ids = iter(range(1, 1 << 31))
_snmp_id_lock = threading.Lock()


def _next_id():
    with _snmp_id_lock:
        return next(_snmp_ids)


def _pdu(tag, req_id, oids, a=0, b=0):
    vbs = b"".join(_tlv(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
    return _tlv(tag, _ber_int(req_id) + _ber_int(a) + _ber_int(b) + _tlv(0x30, vbs))


def _parse_pdu(pdu, hex_out):
    """PDU bytes -> (request id, error status, error index, [(oid, value tag, value text)])."""
    _, s, e = _ber_read(pdu, 0)
    rid, est, eix, vbl = _ber_items(pdu, s, e)
    out = []
    for _, vs, ve in _ber_items(pdu, vbl[1], vbl[2]):
        (_, os_, oe), (vt, xs, xe) = _ber_items(pdu, vs, ve)
        out.append((_oid_str(pdu[os_:oe]), vt, _snmp_value(vt, pdu[xs:xe], hex_out)))
    num = lambda t: int.from_bytes(pdu[t[1]:t[2]], "big", signed=True)
    return num(rid), num(est), num(eix), out


def _snmp_request(pdu_fn, hex_out=False):
    """Send one request, wait for its response (retrying on timeout) -> (error status, error index, varbinds)."""
    rid = _next_id()
    ver = 0 if SNMP_VERSION == "1" else 1
    pkt = _tlv(0x30, _ber_int(ver) + _tlv(0x04, COMMUNITY.encode()) + pdu_fn(rid))
    addr = (HOST, int(SNMP_PORT))
    with socket.socket(socket.AF_INET6 if ":" in HOST else socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(SNMP_RETRIES + 1):
            s.sendto(pkt, addr)
            deadline = time.monotonic() + SNMP_TIMEOUT
            while (left := deadline - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    data, _ = s.recvfrom(65535)
                except socket.timeout:
                    break
                try:
                    _, ms, me = _ber_read(data, 0)
                    items = _ber_items(data, ms, me)             # version, community, PDU
                    r, est, eix, vbs = _parse_pdu(data[items[1][2]:items[2][2]], hex_out)
                except (ValueError, IndexError):
                    continue                                    # not a valid SNMP reply: ignore it
                if r == rid:
                    return est, eix, vbs
    raise SnmpError(f"Timeout: no response from {HOST}:{SNMP_PORT}")


def snmp_get(*oids, hex_out=False):
    """{oid: value text} for the OIDs the router has (missing ones are left out)."""
    want = list(oids)
    while want:
        est, eix, vbs = _snmp_request(lambda rid: _pdu(0xA0, rid, want), hex_out)
        if est == 2 and SNMP_VERSION == "1" and 0 < eix <= len(want):    # v1 noSuchName: drop that OID, ask again
            want.pop(eix - 1)
            continue
        if est:
            raise SnmpError(f"SNMP error status {est}")
        return {o: v for o, t, v in vbs if t not in (0x80, 0x81, 0x82)}
    return {}


def snmp_walk(oid, hex_out=False):
    """[(oid, value text)] for everything under `oid` (GETBULK on v2c, GETNEXT on v1)."""
    base = oid.strip(".")
    prefix, rows, cur, reps = base + ".", [], base, SNMP_BULK
    key = lambda o: tuple(int(x) for x in o.split("."))
    while True:
        if SNMP_VERSION == "1":
            est, _, vbs = _snmp_request(lambda rid: _pdu(0xA1, rid, [cur]), hex_out)
            if est == 2:                         # noSuchName = end of the MIB
                return rows
        else:
            est, _, vbs = _snmp_request(lambda rid: _pdu(0xA5, rid, [cur], 0, reps), hex_out)
            if est == 1 and reps > 1:            # tooBig: ask for fewer rows at a time
                reps = max(1, reps // 2)
                continue
        if est:
            raise SnmpError(f"SNMP error status {est}")
        if not vbs:
            return rows
        for o, t, v in vbs:
            if t == 0x82 or not o.startswith(prefix) or key(o) <= key(cur):
                return rows
            rows.append((o, v))
            cur = o
