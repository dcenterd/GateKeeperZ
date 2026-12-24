"""Turns the downloaded IP owner list (gzipped text) into the compact binary file that owners.py loads.

Runs as its own low-priority process:  python owner_builder.py SRC DST
It uses only the standard library, so starting it costs very little memory on a small board.
"""
import gzip
import json
import os
import socket
import struct
import sys
from array import array
from pathlib import Path

MAGIC = b"ASNB1\n"


def build(src, dst):
    """Text list (gz) -> binary file."""
    v4s, v4e, v4a, v4c = array("I"), array("I"), array("I"), bytearray()
    v6s, v6e, v6a, v6c = array("Q"), array("Q"), array("I"), bytearray()
    names = {}
    pton, i4, i6 = socket.inet_pton, socket.AF_INET, socket.AF_INET6
    with gzip.open(src, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 5 or p[2] == "0":                       # AS 0 = not routed
                continue
            try:
                asn = int(p[2])
                cc = p[3].encode("ascii", "replace")[:2] if len(p[3]) == 2 else b"  "
                if ":" in p[0]:                                  # IPv6: keep the top 64 bits (owner ranges are never finer)
                    v6s.append(int.from_bytes(pton(i6, p[0])[:8], "big")); v6e.append(int.from_bytes(pton(i6, p[1])[:8], "big"))
                    v6a.append(asn); v6c += cc
                else:
                    v4s.append(int.from_bytes(pton(i4, p[0]), "big")); v4e.append(int.from_bytes(pton(i4, p[1]), "big"))
                    v4a.append(asn); v4c += cc
            except (OSError, ValueError, OverflowError):
                continue
            if asn not in names:
                names[asn] = p[4]
    if len(v4s) < 100000:
        raise ValueError(f"only {len(v4s)} IPv4 ranges, the file looks incomplete")
    tmp = Path(str(dst) + ".part")
    with open(tmp, "wb") as f:
        f.write(MAGIC + struct.pack("<II", len(v4s), len(v6s)))
        for a in (v4s, v4e, v4a):
            a.tofile(f)
        f.write(v4c)
        for a in (v6s, v6e, v6a):
            a.tofile(f)
        f.write(v6c)
        f.write(json.dumps(names, separators=(",", ":")).encode())
    os.replace(tmp, dst)


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2])
