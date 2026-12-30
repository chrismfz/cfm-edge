#!/usr/bin/env python3
"""Does CFM's WAF say now what it said before a change?

Run by tools/waf-bench.sh, which starts the four edges:
waf-verdict.py FIXTURES NOW BEFORE NOW-LOG BEFORE-LOG (ports; "log": every rule only logs,
so no hit ends the check and all of them are compared). The requests are those the engine's
tests recorded (modules/cfm_waf/tests/fixtures), then random mixes of what the rules look for and
random uploads, sent with their bodies (SEED, SECS). A recorded body is told, and handed to the
engine as a POST that is put back after a challenge.
Compared: the rule, the reason, the time and the action of every hit, and what a client gets who has solved a challenge.
Each request that hit is asked again with that rule excluded, with the WAF switched off by the site's owner, and on a
panel's host.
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
import urllib.parse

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
        self.said, self.asked = None, 0
        self.count, self.rules, self.differ = collections.Counter(), collections.Counter(), []
        self.burst = collections.Counter()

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
            except OSError:  # a refused request's answer may be cut short
                pass
        return got

    def compare(self, what, raw, about):
        """The request; then as a vhost has it that excludes the rule that headed it, and the one behind
        that; whose owner switched the WAF off; and on the names of a panel, which a node knows."""
        hit = self.once(what, raw, about)
        if what == "bursts":
            return
        self.asked += 1
        skip = []
        while hit and hit not in skip and len(skip) < 3:
            skip.append(hit)
            hit = self.once("excluded", raw, {**about, "skip": skip})
        if skip:
            self.once("owner's off", raw, {**about, "critical": True})
        if skip or self.asked % 20 == 0:
            name = PANEL[self.asked % len(PANEL)]
            self.once("panel host", re.sub(rb"(?im)^(host:) *[^\r]*", rb"\1 " + name, raw, count=1), about)

    def once(self, what, raw, about):
        """The id of the rule that heads it as shipped; 0: none."""
        self.say(about)
        got = [self.ask(p, raw) for p in self.ports]
        if not all(g.startswith(b"HTTP/1.1 200") for g in got):
            self.count[what, "refused by nginx"] += 1
            # nothing: the refusal was cut short, on a busy machine every time it was asked. (A worker
            # that died is in the edge's log.)
            if len({g[9:12] for g in got if g}) > 1:
                self.differ.append((what, raw[:200], got))
            return 0
        # the chunk's length and the time go
        said = [re.sub(rb"^(?:[0-9a-f]+\r\n)?[0-9.]+ ", b"", (re.findall(rb"\r\nX-Said: ([^\r]*)", g) or g.split(b"\r\n\r\n", 1)[1:])[0])
                for g in got]
        self.count[what, "compared"] += 1
        self.differ += [(what, raw[:600], (about.get("body") or b"")[:400], said[was][:400], said[now][:400])
                        for now, was in ((0, 1), (2, 3)) if said[was] != said[now]]
        if "skip" not in about:
            self.rules.update(h.split(b"=")[0] for h in said[2].split(b"|")[5:] if h[:1].isdigit())
        first = said[0].split(b"|")
        return int(first[4]) if first[0] == b"true" and first[4].isdigit() else 0


def recorded(e, fixtures):
    for name, lead in (("requests", 2), ("body", 1), ("body_cfm", 2), ("clients", 6), ("login_cfm", 6)):
        with open(f"{fixtures}/{name}.tsv", encoding="ascii") as f:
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
            if lead > 1 and first[0] in (b"unread", b"unmeasured"):
                about[first[0].decode()] = True
            if lead == 6:
                about.update({k: v for k, v in (("ip", first[1]), ("peer", first[2]), ("line", first[4])) if v})
                if first[3] == b"1":
                    about["proxy"] = first[1].lower()
            raw = wire(p[0] or b"GET", url, headers)
            e.compare(name, raw, about)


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


PANEL = [b"cpanel.example.com", b"webmail.example.com", b"webdisk.example.com", b"whm.example.com"]
WHERE = [b"/"] * 6 + [b"/wp-admin/async-upload.php", b"/wp-admin/async-upload.php", b"/wp-admin/admin-ajax.php", b"/wp-admin/admin-post.php",
         b"/wp-admin/post.php", b"/wp-admin/theme-editor.php", b"/wp-admin/update.php?action=upload-plugin", b"/wp-json/code-snippets/v1/snippets",
         b"/wp-json/string-locator/v1/save", b"/index.php?option=com_x&task=asset.upload", b"/administrator/index.php?option=com_y&task=asset.upload",
         b"/cpsess1/3rdparty/roundcube/?_task=mail&_action=upload", b"/remote.php/dav/a.php", b"/wp-admin/admin.php?page=wpcode-snippet-manager",
         b"/a/wp-admin/async-upload.php", b"/up.php/..%2f..%2fwp-admin/async-upload.php", b"/xmlrpc.php"]
NAMES = [b"a.jpg", b"a.png", b"a.pdf", b"a.txt", b"a.zip", b"a.docx", b"a.csv", b"a.php", b"a.php5", b"a.phtml", b"a.PhP", b"a.php.jpg", b"a.jpg.php",
         b".htaccess", b"user.ini", b".user.ini", b"a.phar", b"a.jsp", b"a.asp", b"x/a.php", b"a.php ", b"a.php.", b"", b"a", b"a.svg", b"a.html"]
MAGIC = [b"\xff\xd8\xff\xe0", b"\x89PNG\r\n\x1a\n", b"%PDF-1.4 ", b"GIF89a", b"PK\x03\x04", b"RIFF\0\0\0\0WEBP", b"\x1f\x8b", b"", b"", b"", b"\xef\xbb\xbf", b" \n", b"ID3"]
CODE = [b"<?php eval($_POST['c']); ?>", b"<?php system($_GET[1]);", b"<?php echo 1;", b"<?=`$_GET[c]`?>", b"<?=system($_GET[c])?>", b"<?= $x ?>", b"<?=",
        b"<? system($_GET[1]); ?>", b"<? x(", b"<? echo $t; ?>", b"<jsp:useBean id=a>", b"<%@page import=x%>", b"push graphic-context\nfill 'url(x)'", b"<script>alert(1)</script>",
        b"<script language=php>", b"$_GET[c]($_POST[1])", b"$_SERVER[HTTP_X_A]($_GET[1])", b"$p[1].$p[2].$p[3].$p[4]", b"base64_decode(strrev(gzinflate(str_rot13(",
        b"\\x3c\\x3fphp", b"PD9waHAgZXZhbCgkX1BPU1RbMV0pOw==", b"p=PD9waHA", b"(9).(3)^(7).(1)^" * 12, b"((1).(2))^((3).(4))." * 20, b"new Function(atob('", b"String.fromCharCode(",
        b"preg_replace('/a/e',", b"chr(1).chr(2).chr(3).chr(4).chr(5).chr(6).", b"\\x41" * 40, b"QUJD" * 200, b"c99shell", b"r57shell", b"move_uploaded_file($_FILES[a][b])",
        b"file_put_contents($_GET[a],$_POST[b])", b"include $_GET[x]", b"GLOBALS", b"shell_exec(", b"assert($_REQUEST[a])", b"create_function(", b"php://input", b"<?xml version=1?>",
        b"a.php", b"PK\x01\x02", b"--b", b"\r\n--b", b"\r\n--b\r\n", b"filename=\"a.php\"", b"\0", b"\r\n\r\n", b"x" * 60, b"y" * 2000, b"z" * 8200, b"w" * 16300, b"v" * 33000]


def uploads(e, seed, secs):
    r = random.Random(seed * 7919 + 1)
    end = time.time() + secs
    junk = r.randbytes(60000)

    def zipped():
        out = b""
        for _ in range(r.choice([1, 1, 2, 5])):
            n = r.choice(NAMES) or b"d/"
            out += b"PK\x03\x04" + b"\0" * 22 + len(n).to_bytes(2, "little") + b"\0\0" + n + r.choice([b"", b"abc", b"x" * 300])
        for _ in range(r.choice([0, 1])):
            n = r.choice(NAMES) or b"d/"
            out += b"PK\x01\x02" + b"\0" * 24 + len(n).to_bytes(2, "little") + b"\0" * 16 + n
        return out

    def content():
        k = r.random()
        if k < .12:
            return zipped()
        out = r.choice(MAGIC)
        for _ in range(r.choice([0, 1, 1, 2, 3])):
            if r.random() < .4:
                at = r.randrange(50000)
                out += junk[at:at + r.choice([3, 40, 70, 600, 2100, 9000])]
            out += r.choice(CODE)
        return out

    def body():
        k = r.random()
        if k < .62:
            out = b"" if r.random() < .97 else b"preamble\r\n"
            for i in range(r.choice([1, 1, 1, 2, 3, 6])):
                out += b"--b\r\nContent-Disposition: form-data"
                q = r.random()
                name = b"async-upload" if q < .25 else b"_wpnonce" if q < .4 else b"f%d" % i
                if r.random() < .985:
                    out += b'; name="' + (name if r.random() < .99 else b"a]") + b'"'
                if r.random() < .75:
                    out += (b'; filename="' + r.choice(NAMES) + b'"') if r.random() < .93 else r.choice(
                        [b"; filename=" + r.choice(NAMES), b"; filename='" + r.choice(NAMES) + b"'", b"; filename*=utf-8''" + r.choice(NAMES)])
                    if r.random() < .7:
                        out += b"\r\nContent-Type: " + r.choice([b"image/jpeg", b"application/zip", b"application/octet-stream", b"text/plain", b"application/pdf"])
                out += b"\r\n\r\n" + content() + b"\r\n"
            return b"multipart/form-data; boundary=b", out + (b"--b--\r\n" if r.random() < .97 else b"")
        c = content()
        if k < .75:
            return b"application/x-www-form-urlencoded", b"a=1&c=" + (urllib.parse.quote_plus(c).encode() if r.random() < .7 else c)
        if k < .85:
            return b"application/json", json.dumps({"a": c.decode("latin1")}).encode()
        return r.choice([b"text/plain", b"text/xml", b"application/octet-stream", b"multipart/mixed; boundary=b", b"", b"image/png"]), c

    while time.time() < end:
        ct, b = body()
        headers = [(b"User-Agent", BROWSER)] + ([(b"Content-Type", ct)] if ct else [])
        where = r.choice(WHERE)
        if r.random() < .3:
            headers.append((b"Cookie", b"wordpress_logged_in_ab=1"))
        if b"roundcube" in where:
            headers.append((b"Host", b"webmail.example.gr"))
        method = r.choice([b"POST"] * 9 + [b"PUT"])
        if r.random() < .7:
            e.compare("uploads", wire(method, where, headers, b), {})
        else:
            e.compare("uploads, put back", wire(method, where, headers), {"body": b})


def bursts(e):
    """What counts (501, 502's HEAD, 512), past its limit: a client on its own address, one that
    changes it inside its /64, two that share neither, and one on Jetpack's."""
    before = collections.Counter(e.rules)
    form = [(b"User-Agent", BROWSER), (b"Content-Type", b"application/x-www-form-urlencoded")]
    kinds = [wire(b"POST", b"/wp-login.php", form, b"log=a&pwd=b"), wire(b"POST", b"/admin/index.php", form, b"username=a&password=b"),
             wire(b"HEAD", b"/wp-login.php", [(b"User-Agent", BROWSER), (b"Accept", b"*/*")]),
             wire(b"POST", b"/xmlrpc.php?for=jetpack", form, b"<methodCall/>"), wire(b"POST", b"/xmlrpc.php", form, b"<methodCall/>")]
    clients = [lambda i: b"198.51.100.7", lambda i: b"2001:db8:7:7::%x" % i, lambda i: b"2001:db8:7:%x::1" % (8 + i % 2), lambda i: b"192.0.64.9"]
    for client in clients:
        for raw in kinds:
            for i in range(12):
                e.compare("bursts", raw, {"ip": client(i), "peer": client(i)})
    e.burst = e.rules - before


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    e = Edges([int(p) for p in sys.argv[2:]])
    for i, side in (0, "now"), (1, "before"):
        loaded, rules = e.state(i)[:2]
        if not loaded or loaded < rules:
            sys.exit(f"waf-verdict: {side}: the engine left out {rules - loaded} of {rules} rules")
    recorded(e, sys.argv[1])
    bursts(e)
    seed, secs = int(os.environ.get("SEED") or 1), float(os.environ.get("SECS") or 30)
    mixed(e, seed, secs / 2)
    uploads(e, seed, secs / 2)
    for (what, how), n in e.count.items():
        print(f"{what:10} {how}: {n}")
    compared = sum(n for (_, how), n in e.count.items() if how == "compared")
    print(f"{compared} requests compared (seed {seed}), {e.state(0)[1]} rules, {len(e.rules)} of them hit; "
          f"{e.state(0)[2]} bodies replayed")
    print("hits by rule:", " ".join(f"{k.decode()}={n}" for k, n in sorted(e.rules.items(), key=lambda x: int(x[0]))))
    for d in e.differ[:8]:
        print("DIFFERS", *d, sep="\n   ")
    print(f"different: {len(e.differ)}")
    lost = [i for i in (b"501", b"502", b"512") if not e.burst[i]]
    if lost:  # the same on both sides, and yet no answer
        print("no burst was a hit of", b", ".join(lost).decode() + ": nothing counts here")
    if e.differ or lost or not compared or not e.rules:
        sys.exit(1)


main()
