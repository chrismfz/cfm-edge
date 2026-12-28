#!/usr/bin/env python3
"""Does CFM's WAF say the same with every rule at `native` as with the Lua alone?

Run by tools/waf-bench.sh, which starts the four edges:
waf-verdict.py FIXTURES LUA LUA-LOG NATIVE NATIVE-LOG (ports; "log": every rule only logs,
so no hit ends the check and all of them are compared). The requests are the ones CFM's own
tests recorded (scripts/tests/fixtures/waf_native_*.tsv), then random mixes of what the rules
look for, sent with their bodies (SEED, SECS). A recorded body is told, and handed to the engine as a POST
that is put back after a challenge.
Compared: the rule, the reason, the time and the action of every hit. Not of the rules that
only the engine has (CFM's NATIVE_ALONE), which are off here.
Fails on a difference, and when nothing was compared.
"""
import base64
import collections
import http.client
import json
import os
import random
import re
import socket
import sys
import time

UA = [b"", b"-", b"Mozilla/5.0 (X11) Chrome/120.0.0.0 Safari/537.36", b"Mozilla/4.0", b"curl/8.1",
      b"python-requests/2", b"Go-http-client/1.1", b"sqlmap/1.2", b"Nikto", b"wget", b"okhttp/4",
      b"libwww-perl/6", b"Java/1.8", b"masscan/1", b"WordPress/6.4; https://a.gr", b"zgrab/0.x"]
BROWSER = b"Mozilla/5.0 (X11) AppleWebKit/537.36 Chrome/143.0.0.0 Safari/537.36"
PATHS = [b"/", b"/.env", b"/wp-login.php", b"/wp-json/a", b"/api/x", b"/a.php", b"/x/a.PHTML", b"/a/session",
         b"/a/../b", b"/a/%2e%2e/b", b"/a/%252e%252e/b", b"/a/..", b"/a%2f..%2fb", b"/" + b"x" * 799,
         b"/" + b"x" * 800 + b"/y", b"//a//" + b"%41" * 400, b"/a.php/x", b"/.git/config", b"/c99.php",
         b"/xmlrpc.php", b"/feed/"]
WORDS = [b"..", b"../", b"..%2f", b"%2e%2e/", b"%252e%252e%252f", b"%00", b"/etc/passwd", b"file:///etc/passwd",
         b"wp-config.php", b"<script", b"%3Cscript", b"onload", b"onerror=", b"javascript:", b"O:8:%22",
         b"cmd=", b"exec=", b"system=", b"command=", b"eval=1", b"id", b"cat", b"open", b";wget", b";curl%20",
         b"%3Bbash", b"|wget", b"%7Ccurl", b"|bash", b"`id`", b"`", b"%60", b"q=", b"s=", b"search=", b"debug=1",
         b"trace=true", b"XDEBUG_SESSION_START=x", b"${jndi:", b"$%7Bjndi", b"base64,", b"data:", b"eval(",
         b"system(", b"exec%28", b"$_GET[1]", b"%24_POST", b"<?php", b"<?=", b"$a=1", b"$a(1)", b"include",
         b"return%20", b"chr(1).chr(2).chr(3)", b"base64_decode(", b"interact.sh", b"{{7*7}}", b"${7*7}",
         b"win.ini", b"c:\\windows\\win.ini", b"fbclid=1", b"gclid=", b"union+select+1,2", b"&&", b"||", b"&", b"&",
         b"&", b"=", b"=", b"a", b"b", b"1", b"+", b"%20", b"%2B", b"%26", b"%3D", b"%", b"%2", b"%zz", b"\xce\xb1",
         b"%CE%B1", b"/", b".", b",", b"\"", b"'", b"(", b")", b"x" * 600, b"y" * 2040, b"z" * 8180]
TYPES = [b"text/plain", b"application/x-www-form-urlencoded", b"multipart/form-data; boundary=a", b"application/json",
         b"text/xml", b"text/html; charset=utf-7", b"multipart/form-data", b"application/json;charset=iso-8859-7"]
HEADERS = [(b"Content-Type", TYPES)] * 4 + [
    (b"Accept", [b"*/*", b"text/html", b""]), (b"Accept-Language", [b"el"]), (b"Referer", [b"", b"https://a.gr/"]),
    (b"Range", [b"bytes=0-1", b"bytes=" + b"0-," * 200, b"x"]), (b"Proxy", [b"", b"http://x"]),
    (b"Authorization", [b"Basic QQ==", b"Bearer " + b"a" * 9000]), (b"X-Forwarded-For", [b"1.2.3.4", b"1' or '1"]),
    (b"Cookie", [b"a=() { :;}", b"c=d", b"k=" + b"z" * 17000]), (b"X-Odd", [b"() { :; }; echo"]),
    (b"X-Long", [b"a" * 8000, b"b" * 15900]), (b"Sec-Fetch-Mode", [b"navigate"]), (b"Host", [b"a.gr", b"1.2.3.4"])]


def esc(u):
    return b"".join(bytes([c]) if 0x21 <= c <= 0x7e and c not in b"#" else b"%%%02X" % c for c in u)


def wire(method, url, headers, body=None):
    if not url.startswith(b"/"):
        url = b"/" + url
    head = b"".join(k + b": " + v + b"\r\n" for k, v in headers)
    if not any(k.lower() == b"host" for k, _ in headers):
        head = b"Host: example.gr\r\n" + head
    if body is not None:
        head += b"Content-Length: %d\r\n" % len(body)
    return method + b" " + url + b" HTTP/1.1\r\n" + head + b"\r\n" + (body or b"")


def unsendable(headers):
    """nginx refuses it before any rule sees it."""
    return sum(k.lower() == b"host" for k, _ in headers) > 1 or any(
        c in x for h in headers for x in h for c in b"\r\n\0") or any(
        not k or b" " in k or b":" in k for k, _ in headers)


def pieces(value):
    out = []
    while value:
        n, rest = value.split(b":", 1)
        out.append(rest[:int(n)])
        value = rest[int(n):]
    return out


class Edges:
    def __init__(self, ports):
        self.ports = ports
        self.control = [http.client.HTTPConnection("127.0.0.1", p, timeout=60) for p in ports]
        self.said = None
        self.count, self.rules, self.differ = collections.Counter(), collections.Counter(), []

    def say(self, about):
        """What the next request's client and body are, where the wire cannot say it."""
        if about == self.said:
            return
        self.said = about
        b = json.dumps({k: base64.b64encode(v).decode() if isinstance(v, bytes) else v for k, v in about.items()})
        for c in self.control:
            c.request("POST", "/__set", b)
            if c.getresponse().read() != b"ok\n":
                sys.exit("waf-verdict: an edge did not take the body")

    def state(self, i):
        self.control[i].request("GET", "/__state")
        return [int(x) for x in self.control[i].getresponse().read().split()]

    @staticmethod
    def ask(port, raw):
        got = b""
        with socket.create_connection(("127.0.0.1", port), timeout=20) as s:
            try:
                s.sendall(raw)
                s.shutdown(socket.SHUT_WR)
                while chunk := s.recv(65536):
                    got += chunk
            except ConnectionResetError:  # a refused request's answer may be cut short
                pass
        return got

    @staticmethod
    def stored(body):
        """The multipart body without the parts that PHP does not store: a file with an empty
        name, and all from a part on whose header has no name. The engine reads an upload as
        PHP stores it, the Lua's rules on uploaded files these too: the one difference that is
        meant. None: there is no such part."""
        delimiter = re.match(rb"--[^\r\n]*", body)
        if not delimiter:
            return None
        parts, out = body.split(delimiter[0]), []
        for p in parts[1:]:
            # PHP reads a header line to its NUL
            head = re.sub(rb"\0[^\r\n]*", b"", re.split(rb"\r?\n\r?\n", p, maxsplit=1)[0])
            if p[:2] != b"--" and not re.search(rb"[; ]name=", head):
                break
            if not re.search(rb"filename=(\"\"|'')", head):
                out.append(p)
        return None if len(out) == len(parts) - 1 else delimiter[0] + delimiter[0].join(out)

    def compare(self, what, raw, about, again=False):
        self.say(about)
        got = [self.ask(p, raw) for p in self.ports]
        if not all(g.startswith(b"HTTP/1.1 200") for g in got):
            self.count[what, "refused by nginx"] += 1
            if len({g[9:12] for g in got}) != 1:
                self.differ.append((what, raw[:200], got))
            return
        # The chunk's length and the time go; of two bad headers, which one 308 and 321 name
        # follows the Lua's walk of a table, and is not the same twice.
        said = [re.sub(rb"(PROXY_HDR_SQLI|SHELLSHOCK_HDR):[a-z0-9_-]+", rb"\1",
                       re.sub(rb"^[0-9a-f]+\r\n[0-9.]+ ", b"", g.split(b"\r\n\r\n", 1)[1])) for g in got]
        self.count[what, "compared"] += 1
        differ = [(what, raw[:200], (about.get("body") or b"")[:400], said[lua][:400], said[native][:400])
                  for lua, native in ((0, 2), (1, 3)) if said[lua] != said[native]]
        lua, native = (x.split(b"\n")[0].split(b"|")[5:] for x in (said[1], said[3]))
        only = [h.split(b"=")[0] for h in lua if h not in native]
        if (only and not again and set(only) <= {b"402", b"403", b"412", b"415", b"426"}
                and [h for h in lua if h in native] == native
                and (body := self.stored(about.get("body") or b""))):
            # excused only if both sides agree on what PHP does store
            n = len(self.differ)
            self.compare(what, raw, {**about, "body": body}, True)
            self.count[what, "compared"] -= 1
            if len(self.differ) == n:
                self.count[what, "a file PHP does not store, the Lua alone"] += 1
                return
        self.differ += differ
        self.rules.update(h.split(b"=")[0] for h in said[1].split(b"|")[5:])


def recorded(e, fixtures):
    for name, lead in (("requests", 2), ("body", 1), ("clients", 6)):
        with open(f"{fixtures}/waf_native_{name}.tsv", encoding="ascii") as f:
            lines = [x for x in f if x.strip() and x[0] != "#"]
        for line in lines:
            p = pieces(bytes.fromhex(line.split("\t")[0]))
            first, p = p[:lead], p[lead:]
            headers = [(p[i], p[i + 1]) for i in range(4, len(p), 2)]
            if unsendable(headers):
                e.count[name, "cannot be sent"] += 1
                continue
            url = esc(p[2] or p[1])
            if p[3] and b"?" not in url:
                url += b"?" + esc(p[3])
            about = {"body": first[-1]}
            if lead > 1 and first[0] in (b"later", b"unread", b"unmeasured"):
                about[first[0].decode()] = True
            if lead == 6:
                about.update({k: v for k, v in (("ip", first[1]), ("peer", first[2]), ("line", first[4])) if v})
                if first[3] == b"1":
                    about["proxy"] = first[1].lower()
            raw = wire(p[0] or b"GET", url, headers)
            e.compare(name, raw, about)
            if "later" in about:
                e.compare("burn-in", raw, {"body": first[-1], "burnin": True})


def mixed(e, seed, secs):
    r = random.Random(seed)
    start = time.time()
    end = start + secs
    while time.time() < end:
        headers = []
        if r.random() < .97:
            headers.append((b"User-Agent", r.choice(UA) if r.random() < .1 else BROWSER))
        for _ in range(r.choice([0, 0, 0, 1, 2])):
            k, v = r.choice(HEADERS)
            headers.append((k, r.choice(v)))
        if unsendable(headers):
            continue
        n = r.choice([0, 1, 1, 1, 2, 3])
        url = r.choice(PATHS) + (b"?" + b"".join(r.choice(WORDS) for _ in range(n)) if n else b"")
        method, body = r.choice([b"GET", b"GET", b"POST", b"POST", b"PUT"]), None
        if method != b"GET":
            body = b"".join(r.choice(WORDS) for _ in range(r.choice([1, 1, 2, 3, 5])))
            if r.random() < .3:
                body = b'{"a":"' + body + b'"}'
            if r.random() < .3:
                body = b'--a\r\nContent-Disposition: form-data; name="f"; filename="a.%s"\r\n\r\n' % r.choice(
                    [b"jpg", b"php", b"zip"]) + body + b"\r\n--a--\r\n"
        # Another client every 10 s: the rules that count do so on each side by itself, and a
        # window that ends between the two asks is no difference between them.
        client = b"194.36.27.%d" % (10 + int(time.time() - start) // 10 % 200)
        e.compare("random", wire(method, esc(url), headers, body), {"ip": client, "peer": client})


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    e = Edges([int(p) for p in sys.argv[2:]])
    for i in 2, 3:
        native, rules = e.state(i)[:2]
        if not native or native < rules:
            sys.exit(f"waf-verdict: this CFM's Lua keeps {rules - native} of {rules} rules off `native`: "
                     "nothing to compare")
    recorded(e, sys.argv[1])
    seed, secs = int(os.environ.get("SEED") or 1), float(os.environ.get("SECS") or 30)
    mixed(e, seed, secs)
    for (what, how), n in e.count.items():
        print(f"{what:10} {how}: {n}")
    compared = sum(n for (_, how), n in e.count.items() if how == "compared")
    _, rules, asked, spared, errors, decided, replayed = e.state(3)
    print(f"{compared} requests compared (seed {seed}), {rules} rules at native, {len(e.rules)} of them hit; "
          f"the engine was asked {asked} times, spared the Lua {spared}, decided a hit {decided}; "
          f"{replayed} bodies replayed; {errors} errors")
    for d in e.differ[:8]:
        print("DIFFERS", *d, sep="\n   ")
    print(f"different: {len(e.differ)}")
    if e.differ or errors or not compared or not spared or not e.rules:
        sys.exit(1)


main()
