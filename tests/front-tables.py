#!/usr/bin/env python3
"""Makes tests/front.bin, the edge tables cfm-conf.sh asks about a request's first steps (run it by hand; the file is committed).

Its lists never end and are believed until 2100, so the test only has to put in when it was written:
203.0.113.10 banned; locked.example.com under lockdown; the user agent badbot blocked, slowbot throttled; 10.0.0.0/8 left alone.
With a second argument, `panel`, it makes tests/panel.bin, panel-conf.sh's: the same, and an armed deny of 203.0.113.65.
"""
import hashlib
import struct
import sys

SIZE = 512
ip = lambda a: struct.unpack(">I", bytes(int(x) for x in a.split(".")))[0]
names = [b"locked.example.com", b"badbot", b"slowbot"]
at, off = [], 0
for n in names:
    at.append((off, len(n)))
    off += len(n)
lists = {  # list: (mode, records)
    0: (2, [struct.pack("<II", ip("203.0.113.10"), 0)]),
    1: (2, [struct.pack("<IIB3x", ip("203.0.113.65"), 0, 32)] if sys.argv[2:] == ["panel"] else []),
    2: (2, []),
    3: (2, [struct.pack("<III", *at[0], 0)]),
    4: (2, []),
    5: (2, [struct.pack("<IIIB3x", *at[1], 0, 2), struct.pack("<IIIB3x", *at[2], 0, 1)]),
    6: (2, [struct.pack("<IIB3x", ip("10.0.0.0"), 0, 8)]),
    7: (2, []),
}
head = bytearray(SIZE)
head[:8] = b"CFMTAB01"
body = b""
for n, (mode, recs) in lists.items():
    e = 72 + n * 32 if n < 6 else 272 + (n - 6) * 32
    head[e:e + 32] = struct.pack("<BB6xQI12x", 1, mode, 4102444800, len(recs))
    if n == 1:  # countries, ASNs, IPv4 networks, IPv6 networks
        struct.pack_into("<IIII", head, e + 16, 0, 0, len(recs), 0)
    body += b"".join(recs)
strings = b"".join(names)
struct.pack_into("<I", head, 264, len(strings))
struct.pack_into("<I", head, 8, SIZE)
all_ = head + body + strings
struct.pack_into("<QQq", all_, 16, len(all_), 9, 1700000000)
all_[40:72] = hashlib.sha256(all_).digest()
open(sys.argv[1], "wb").write(all_)
