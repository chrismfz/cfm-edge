#!/usr/bin/env python3
"""What a request costs the edge, now and before a change (tools/flow-bench.sh starts the edges).

flow-speed.py files FIXTURE DIR              the daemon's files: lists with a banned client, and a cache policy
flow-speed.py run PID PLAIN TLS [PID PLAIN TLS]

The edges take turns in random order, in short batches, so a slow moment of the machine hits both; the figure is
the first quartile, which leaves the rest of the noise out. The CPU is the worker's own, the time the client's.
"""
import hashlib
import http.client
import os
import random
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse

random.seed(7)
HOST = "www.example.gr"
BANNED = "203.0.113.10"  # in CFM's fixture, for good


def files(fixture, to):
    b = bytearray(open(fixture, "rb").read())
    b[32:40] = struct.pack("<q", int(time.time()))
    b[40:72] = bytes(32)
    b[40:72] = hashlib.sha256(b).digest()
    open(to + "/edge-tables.bin", "wb").write(b)
    rows = "h cached.example.gr 3 1 - 0\nh pages.example.gr 4 1 300 0\nend 2\n"
    about = f"1 {int(time.time())}"
    sum_ = hashlib.sha256(f"{about}\n{rows}".encode()).hexdigest()
    open(to + "/site-cache.policy", "w").write(f"CFMCACHE1 {about} {sum_}\n{rows}")


H = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Encoding": "gzip, deflate, br", "Accept-Language": "el-GR,el;q=0.9", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document", "Cookie": "a=b; wp_woocommerce_session=1234567890abcdef", "CF-Connecting-IP": "203.0.113.23",
}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
BARE = {"Accept-Language": None, "Sec-Fetch-Site": None, "Sec-Fetch-Mode": None, "Sec-Fetch-Dest": None}  # a browser that no browser is: rule 612
NEW = {"User-Agent": H["User-Agent"] + " unsolved"}  # the daemon has this one solve a challenge first
CSS = "/wp-content/themes/shop/style.css?ver=6.9"
# name: TLS, method, path (%d: another each time), host, more headers, body, status
CASES = {
    "static file": (False, "GET", CSS, HOST, {}, None, 200),
    "static file, TLS": (True, "GET", CSS, HOST, {}, None, 200),
    "static file, from the cache": (True, "GET", CSS, "cached.example.gr", {}, None, 200),
    "static file, a banned client": (False, "GET", CSS, HOST, {"CF-Connecting-IP": BANNED}, None, 403),
    "POST to a static file's name": (False, "POST", CSS, HOST, FORM, b"a=1&b=2", 200),
    "page, a crawler of the bypass list": (True, "GET", "/shop/shoes/", HOST, {"CF-Connecting-IP": "66.249.64.7"}, None, 200),
    "/.well-known/ file": (False, "GET", "/.well-known/acme-challenge/Xy_9-AbC", HOST, {}, None, 200),
    "page, the daemon asked": (True, "GET", "/shop/?n=%d", HOST, {}, None, 200),
    "page, the daemon's answer kept": (True, "GET", "/shop/shoes/", HOST, {}, None, 200),
    "page, no TLS, the daemon's answer kept": (False, "GET", "/shop/shoes/", HOST, {}, None, 200),
    "page, a banned client": (True, "GET", "/shop/shoes/", HOST, {"CF-Connecting-IP": BANNED}, None, 403),
    "page, refused by the daemon": (True, "GET", "/shop/?n=%d", "refused.example.gr", {}, None, 403),
    "cached page, a copy": (True, "GET", "/shop/shoes/", "pages.example.gr", {"Cookie": "a=b"}, None, 200),
    "cached page, a copy of one with an ad's cookie": (True, "GET", "/ad/shoes/", "pages.example.gr", {"Cookie": "a=b"}, None, 200),
    "cached page, fetched and stored": (True, "GET", "/shop/?n=%d", "pages.example.gr", {"Cookie": "a=b"}, None, 200),
    "cached page, fetched and stored without an ad's cookie": (True, "GET", "/ad/?n=%d", "pages.example.gr", {"Cookie": "a=b"}, None, 200),
    "cached page, fetched and not to be stored": (True, "GET", "/own/?n=%d", "pages.example.gr", {"Cookie": "a=b"}, None, 200),
    "cached page, a client with a session": (True, "GET", "/shop/shoes/", "pages.example.gr", {}, None, 200),
    # (each a client of its own, whom the daemon has not heard of lately; then one client again and again)
    "a hit that is logged": (True, "GET", "/shop/?n=%d", HOST, {**BARE, "CF-Connecting-IP": "198.18.%d.%d"}, None, 200),
    "a hit that is logged, the same client": (True, "GET", "/shop/shoes/", HOST, BARE, None, 200),
    "a hit that is refused": (True, "GET", "/shop/?n=%d&q=1%%20union%%20select%%201,2", HOST, {"CF-Connecting-IP": "198.18.%d.%d"}, None, 403),
    "a hit that is refused, the same client": (True, "GET", "/shop/?q=1%20union%20select%201,2", HOST, {}, None, 403),
    "form, 2 KB": (True, "POST", "/contact-us/", HOST, FORM, b"content=" + b"lorem+ipsum+dolor+" * 113, 200),
    # (each login another client's: a second one of a client counts against it)
    "login": (True, "POST", "/wp-login.php", HOST, {**FORM, "CF-Connecting-IP": "198.18.%d.%d"}, b"log=admin&pwd=secret&wp-submit=Log+In&testcookie=1", 200),
    "a script's JSON, 300 bytes": (True, "POST", "/wp-json/wc/store/v1/cart", HOST, {"Content-Type": "application/json"}, b'{"requests":[' + b'{"id":17,"quantity":1,"note":"lorem ipsum"},' * 6 + b'{}]}', 200),
    "upload, 1 MB": (True, "POST", "/wp-admin/async-upload.php", HOST, {"Content-Type": "multipart/form-data; boundary=XX"},
                     b'--XX\r\nContent-Disposition: form-data; name="async-upload"; filename="a.jpg"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff\xe0'
                     + bytes(range(128, 256)) * 8192 + b"\r\n--XX--\r\n", 200),
    "a hit in a form that is refused": (True, "POST", "/contact-us/?n=%d", HOST, {**FORM, "CF-Connecting-IP": "198.18.%d.%d"}, b"q=1' union select 1,2,3-- -", 403),
    "challenged form, 2 KB": (True, "POST", "/contact-form/?n=%d", HOST, {**FORM, **NEW}, b"content=" + b"lorem+ipsum+dolor+" * 113, 303),
    "challenged form, 300 KB": (True, "POST", "/contact-form/?n=%d", HOST, {**FORM, **NEW}, b"content=" + b"lorem+ipsum+dolor+" * 17000, 303),
    "challenged form, 2 KB, and back": (True, "POST", "/contact-form/?n=%d", HOST, {**FORM, **NEW}, b"content=" + b"lorem+ipsum+dolor+" * 113, 303),
}


class Edge:
    def __init__(self, pid, plain, tls):
        master = open(pid).read().strip()
        self.worker = subprocess.run(["pgrep", "-P", master, "-f", "worker process"], capture_output=True, text=True, check=True).stdout.split()[0]
        ctx = ssl._create_unverified_context()
        src = ("127.0.0.77", 0)
        self.con = {False: http.client.HTTPConnection("127.0.0.1", int(plain), timeout=20, source_address=src),
                    True: http.client.HTTPSConnection("127.0.0.1", int(tls), timeout=20, source_address=src, context=ctx)}
        self.n = 0

    def cpu(self):
        return int(open(f"/proc/{self.worker}/schedstat").read().split()[0])

    def batch(self, case, n, back=False):
        """µs of CPU, and µs until the answer, a request"""
        tls, method, path, host, more, body, status = case
        c, headers, took = self.con[tls], {k: v for k, v in {**H, "Host": host, **more}.items() if v is not None}, []
        client = headers["CF-Connecting-IP"]
        before = self.cpu()
        for _ in range(n):
            self.n += 1
            if "%d" in client:
                headers["CF-Connecting-IP"] = client % (self.n >> 8 & 255, self.n & 255)
            t = time.perf_counter()
            c.request(method, path % self.n if "%d" in path else path, body, headers)
            r = c.getresponse()
            r.read()
            if back:
                to = urllib.parse.unquote(r.headers["Location"].split("next=", 1)[1])
                c.request("GET", to, headers={**H, "Host": host})
                b = c.getresponse()
                b.read()
                if b.status != 200:
                    sys.exit(f"flow-speed: back with {to}: {b.status}")
            took.append(time.perf_counter() - t)
            if r.status != status:
                sys.exit(f"flow-speed: {method} {host}{path}: {r.status}, not {status}")
        time.sleep(0.002)  # what the worker does after the last answer is its too
        return (self.cpu() - before) / n / 1e3, sorted(took)[n // 2] * 1e6


def run(args):
    names = ("now", "before")[: len(args) // 3]
    edges = {n: Edge(*args[3 * i: 3 * i + 3]) for i, n in enumerate(names)}
    only = [o for o in os.environ.get("ONLY", "").split(";") if o]
    two = len(names) == 2
    head = [f"CPU, {n}" for n in names] + ["change"] * two + [f"answer, {n}" for n in names]
    print("\n| Request | " + " | ".join(head) + " |\n|---|" + "---:|" * len(head))
    for name, case in CASES.items():
        if only and not any(o in name for o in only):
            continue
        for e in edges.values():
            e.batch(case, 400, name.endswith("and back"))
        got = {n: [] for n in names}
        for _ in range(24):
            for n in random.sample(names, len(names)):
                got[n].append(edges[n].batch(case, 60, name.endswith("and back")))
        first = {n: [sorted(x[i] for x in g)[len(g) // 4] for i in (0, 1)] for n, g in got.items()}
        row = [f"{first[n][0]:.0f} µs" for n in names]
        if two:
            row.append(f"{100 * (first['now'][0] / first['before'][0] - 1):+.0f} %")
        print(f"| {name} | " + " | ".join(row + [f"{first[n][1]:.0f} µs" for n in names]) + " |", flush=True)


if sys.argv[1:2] == ["files"]:
    files(*sys.argv[2:4])
elif sys.argv[1:2] == ["run"]:
    run(sys.argv[2:])
else:
    sys.exit(__doc__)
