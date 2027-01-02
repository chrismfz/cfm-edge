#!/usr/bin/env python3
"""Send the same set of requests with a body to cfm-echo.php and record what
the page received and what came back.

  scenarios.py <base-url> <secret|@file> <out.json> [--only name[,name...]]

One connection at a time, at most about 2 requests a second. Python 3.9+,
standard library only; curl for HTTP/2 and HTTP/3. compare.py reads two of
these files. The secret is never written to the output.

Exit: 0 every scenario reached the page and arrived as sent; 1 something
arrived different from what was sent; 2 some scenario did not reach the page
(or was not run); 3 stopped early or could not start.
"""
import argparse
import base64
import fnmatch
import gzip
import hashlib
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, quote_plus, unquote, urlsplit

USER_AGENT = "cfm-body-kit/1.0 (test of our own site)"
GAP = 0.5            # seconds between the starts of two requests
TIMEOUT = 60
KB, MB = 1024, 1024 * 1024
STOP_AFTER_MISSES = 3  # answers in a row that are not the page's: stop knocking

WORDS = ("garden river window paper morning table green letter music bridge summer "
         "coffee market yellow station kitchen mountain travel silver orange").split()
GREEK = ("καλημέρα θάλασσα βιβλίο παράθυρο δρόμος ουρανός καφές μουσική γέφυρα "
         "τραπέζι αγορά βουνό ταξίδι πορτοκάλι").split()


# ---------------------------------------------------------------- contents
def text(seed, size, words=WORDS):
    """Plain words, always the same for a seed, exactly `size` bytes."""
    rnd, out, n = random.Random("t%s" % seed), [], 0
    while n <= size:
        w = rnd.choice(words)
        out.append(w)
        n += len(w.encode()) + 1
    raw = " ".join(out).encode()[:size]
    while True:                       # never cut a Greek letter in two
        try:
            s = raw.decode()
            return s + "." * (size - len(raw))
        except UnicodeDecodeError:
            raw = raw[:-1]


# '<', '%', '`', '$', '#' never appear in the binary files: in some megabytes
# chance alone writes "<?", "%!" and the like, which an upload check may take
# for code. All other 251 byte values do, NUL, CR, LF and '-' included.
_SCRUB = bytes(ord("a") if b in b"<%`$#" else b for b in range(256))


def blob(seed, size, magic=b""):
    body = random.Random("b%s" % seed).randbytes(size).translate(_SCRUB)
    return (magic + body)[:size]


JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"


def form(fields):
    return "&".join(quote_plus(k) + "=" + quote_plus(v) for k, v in fields).encode()


def multipart(fields, files):
    """files: (field, file name, type, bytes). Returns (content type, body)."""
    b = "----cfmkitboundaryQ7xW"
    out = []
    for name, value in fields:
        out.append(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'
                    % (b, name, value)).encode())
    for field, fname, ctype, data in files:
        out.append(('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\n'
                    'Content-Type: %s\r\n\r\n' % (b, field, fname, ctype)).encode())
        out.append(data)
        out.append(b"\r\n")
    out.append(("--%s--\r\n" % b).encode())
    return "multipart/form-data; boundary=" + b, b"".join(out)


def sha(b):
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------- scenarios
class Req:
    """One request. `mode`: length | chunked | slow | expect | nolength."""

    def __init__(self, method="POST", ctype=None, body=b"", mode="length", args="",
                 headers=(), fields=None, files=None, status=200, redirect=False):
        self.method, self.ctype, self.body, self.mode = method, ctype, body, mode
        self.args, self.headers, self.status = args, list(headers), status
        self.fields, self.files = fields, files  # what PHP must have parsed
        self.redirect = redirect


def form_req(fields, **kw):
    return Req(ctype="application/x-www-form-urlencoded", body=form(fields), fields=fields, **kw)


def multi_req(fields, files, **kw):
    ctype, body = multipart(fields, files)
    return Req(ctype=ctype, body=body, fields=fields, files=files, **kw)


def raw_req(size, seed, **kw):
    return Req(ctype="application/octet-stream", body=blob(seed, size), **kw)


def big_form(size, seed):
    """Six text fields that add up to about `size` bytes on the wire."""
    return [("field%d" % i, text("%s-%d" % (seed, i), size // 6)) for i in range(6)]


SMALL = [("name", "Maria"), ("message", "Good morning, a small form."), ("empty", ""),
         ("list[]", "one"), ("list[]", "two"), ("a b", "x & y = z + 1")]
GREEKF = [("όνομα", "Μαρία Παπαδοπούλου"), ("μήνυμα", "Καλημέρα σας,\r\nμια δοκιμή: ΆΈΉΊΌΎΏ ϊΐ € ✓ 😀")]


def photo(seed, size):
    return blob(seed, size, JPEG)


def scenarios():
    """(name, transport, repeat cap, builder). A builder returns a list of Req
    sent one after the other on ONE connection; most have a single one."""
    F = [("title", "photo"), ("σχόλιο", "με ελληνικά")]
    L = []

    def add(name, build, transport="h1", cap=9):
        L.append((name, transport, cap, build))

    add("get", lambda: [Req("GET")])
    add("form-small", lambda: [form_req(SMALL)])
    add("form-greek", lambda: [form_req(GREEKF)])
    add("form-empty", lambda: [form_req([])])
    add("form-200k", lambda: [form_req(big_form(200 * KB, 1))])
    add("form-700k", lambda: [form_req(big_form(700 * KB, 2))])
    add("form-3m", lambda: [form_req(big_form(3 * MB, 3))], cap=2)
    add("multi-fields", lambda: [multi_req(SMALL[:3] + GREEKF, [])])
    add("multi-1k", lambda: [multi_req(F, [("photo", "small.jpg", "image/jpeg", photo(4, KB))])])
    add("multi-300k", lambda: [multi_req(F, [("photo", "medium.jpg", "image/jpeg", photo(5, 300 * KB))])])
    add("multi-5m", lambda: [multi_req(F, [("photo", "large.jpg", "image/jpeg", photo(6, 5 * MB))])], cap=2)
    add("multi-several", lambda: [multi_req(F, [
        ("photos[]", "one.jpg", "image/jpeg", photo(7, 40 * KB)),
        ("photos[]", "two.jpg", "image/jpeg", photo(8, 90 * KB)),
        ("note", "note.txt", "text/plain", text(9, 700).encode())])])
    add("multi-greek-name", lambda: [multi_req(F, [
        ("photo", "φωτογραφία από το νησί.jpg", "image/jpeg", photo(10, 20 * KB))])])
    add("multi-empty-file", lambda: [multi_req(F, [("note", "empty.txt", "text/plain", b"")])])
    add("json", lambda: [Req(ctype="application/json", body=json.dumps(
        {"name": "Μαρία", "items": [1, 2, 3], "note": "small"}, ensure_ascii=False).encode())])
    add("xml", lambda: [Req(ctype="application/xml", body=(
        '<?xml version="1.0" encoding="UTF-8"?>\n<order><name>Μαρία</name><items>3</items></order>\n').encode())])
    add("text", lambda: [Req(ctype="text/plain; charset=utf-8", body=text(11, 3000, GREEK).encode())])
    add("no-content-type", lambda: [Req(body=text(12, 2000).encode())])
    add("put", lambda: [Req("PUT", "text/plain", text(13, 5000).encode())])
    # PHP does not parse a PUT: the sha256 covers the multipart's own bytes.
    add("put-multipart", lambda: [_unparsed(multi_req(F, [
        ("photo", "raw.jpg", "image/jpeg", photo(14, 60 * KB))], method="PUT"))])
    add("patch", lambda: [Req("PATCH", "application/json", b'{"title":"new title"}')])
    add("delete", lambda: [Req("DELETE", mode="nolength")])
    add("delete-body", lambda: [Req("DELETE", "application/json", b'{"id":15}')])
    add("post-zero-length", lambda: [Req()])
    add("post-no-length", lambda: [Req(mode="nolength")])
    add("chunked-form", lambda: [form_req(SMALL, mode="chunked")])
    add("chunked-600k", lambda: [raw_req(600 * KB, 16, mode="chunked")])
    add("chunked-multi", lambda: [multi_req(F, [("photo", "chunked.jpg", "image/jpeg", photo(17, 50 * KB))],
                                            mode="chunked")])
    add("slow", lambda: [multi_req(F, [("photo", "slow.jpg", "image/jpeg", photo(18, 60 * KB))], mode="slow")], cap=2)
    add("expect-100", lambda: [form_req(SMALL, mode="expect")])
    add("expect-100-2m", lambda: [raw_req(2 * MB, 19, mode="expect")], cap=2)
    add("head", lambda: [Req("HEAD")])
    add("options", lambda: [Req("OPTIONS")])
    add("gzip-answer", lambda: [form_req(SMALL, headers=[("Accept-Encoding", "gzip")])])
    add("keepalive", lambda: [
        form_req(SMALL), form_req(big_form(40 * KB, 20)), Req("GET"),
        multi_req(F, [("photo", "ka.jpg", "image/jpeg", photo(21, 30 * KB))]),
        Req(ctype="application/json", body=b'{"last":true}')], cap=2)
    for label, size in (("32k", 32 * KB), ("128k", 128 * KB), ("512k", 512 * KB), ("1m", MB)):
        for tag, d in (("under", -1), ("exact", 0), ("over", 1)):
            add("size-%s-%s" % (label, tag),
                lambda size=size, d=d, label=label: [raw_req(size + d, label)], cap=2)
    add("abort-then-normal", lambda: [form_req(SMALL)], transport="h1-abort", cap=2)
    add("answer-302", lambda: [form_req(SMALL, args="r=1", status=302, redirect=True)])
    add("answer-404", lambda: [form_req(SMALL, args="s=404", status=404)], cap=2)
    add("answer-500", lambda: [form_req(SMALL, args="s=500", status=500)], cap=2)
    add("answer-after-3s", lambda: [form_req(SMALL, args="w=3")], cap=2)
    add("cookies", lambda: [form_req(SMALL, args="c=1", headers=[("Cookie", "kit_a=1; kit_b=2")])])
    for v in ("h2", "h3"):
        add(v + "-form-small", lambda: [form_req(SMALL)], v)
        add(v + "-form-700k", lambda: [form_req(big_form(700 * KB, 2))], v, 2)
        add(v + "-multi-300k", lambda: [multi_req(F, [("photo", "medium.jpg", "image/jpeg", photo(5, 300 * KB))])], v)
        add(v + "-size-1m-exact", lambda: [raw_req(MB, "1m")], v, 2)
        add(v + "-no-length", lambda: [raw_req(70 * KB, 22, mode="nolength")], v, 2)
        add(v + "-answer-302", lambda: [form_req(SMALL, args="r=1", status=302, redirect=True)], v, 2)
        add(v + "-abort-then-normal", lambda: [form_req(SMALL)], v + "-abort", 2)
    # Not for h3: curl 8.14 often hung there on a second request, against a plain nginx too.
    add("h2-keepalive", lambda: [form_req(SMALL), Req("GET"), Req("PUT", "text/plain", b"third")], "h2", 2)
    add("h2-multi-5m", lambda: [multi_req(F, [("photo", "large.jpg", "image/jpeg", photo(6, 5 * MB))])], "h2", 2)
    return L


def _unparsed(req):
    req.fields = req.files = None
    return req


# ------------------------------------------------------------ normalising
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
HEX = re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{16,}\b", re.I)
EPOCH = re.compile(r"\b1[5-9]\d{8}(?:\d{3})?(?:\.\d+)?\b")
DATE = re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? \d\d[ -]\w{3}[ -]\d{2,4} \d\d:\d\d:\d\d GMT")
ALWAYS_NEW = {"date", "age", "etag", "server-timing", "cf-ray", "x-runtime", "x-response-time",
              "x-generation-time", "traceparent", "tracestate"}
NEW_BY_NAME = re.compile(r"(request|trace|correlation|transaction|span)[-_]?id|token|nonce|signature")


class Normaliser:
    def __init__(self, secret):
        self.secret = secret

    def hide(self, s):
        return s.replace(self.secret, "<secret>").replace(quote(self.secret), "<secret>")

    def value(self, name, value):
        name, value = name.lower(), self.hide(value)
        if name == "x-cfm-echo":
            return value
        if name == "set-cookie":
            first, _, rest = value.partition(";")
            value = first.split("=", 1)[0] + "=<value>" + (";" + rest if rest else "")
        elif name in ALWAYS_NEW or NEW_BY_NAME.search(name):
            return "<changes>"
        elif name == "keep-alive":
            value = re.sub(r"max=\d+", "max=<n>", value)
        value = re.sub(r"'nonce-[^']+'", "'nonce-<changes>'", value)
        value = DATE.sub(lambda m: m.group(0) if re.search(r"19[78]\d", m.group(0)) else "<date>", value)
        return EPOCH.sub("<time>", HEX.sub("<hex>", UUID.sub("<uuid>", value)))

    def echo(self, e):
        e = json.loads(self.hide(json.dumps(e, ensure_ascii=False)))
        hdrs = e.get("headers")
        if isinstance(hdrs, dict):
            e["headers"] = {k: self.value(k, v) if isinstance(v, str) else v for k, v in hdrs.items()}
        return e


# -------------------------------------------------------------- transport
class Target:
    def __init__(self, a, secret):
        u = urlsplit(a.base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            sys.exit("base-url must be http(s)://host[:port][/path]")
        self.tls, self.host = u.scheme == "https", u.hostname
        self.port = u.port or (443 if self.tls else 80)
        self.path = a.page or u.path if a.page or u.path.endswith(".php") else u.path.rstrip("/") + "/cfm-echo.php"
        self.authority = u.netloc.rsplit("@", 1)[-1]
        self.secret, self.connect_ip = secret, a.connect_ip
        self.insecure, self.issuer, self.peer = a.insecure, None, None
        self.ca = os.environ.get("SSL_CERT_FILE") or os.environ.get("CURL_CA_BUNDLE")
        self.proxy = None
        if a.proxy != "none":
            env = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
            p = a.proxy or (env if self.tls and self.host not in ("127.0.0.1", "localhost", "::1") else None)
            if p:
                self.proxy = urlsplit(p if "//" in p else "http://" + p)

    def uri(self, name, args):
        return "%s?k=%s&n=%s%s" % (self.path, quote(self.secret), name, "&" + args if args else "")

    def connect(self):
        if self.proxy:
            s = socket.create_connection((self.proxy.hostname, self.proxy.port or 8080), TIMEOUT)
            dest = "%s:%d" % (self.connect_ip or self.host, self.port)
            auth = ""
            if self.proxy.username:
                cred = "%s:%s" % (unquote(self.proxy.username), unquote(self.proxy.password or ""))
                auth = "Proxy-Authorization: Basic %s\r\n" % base64.b64encode(cred.encode()).decode()
            s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (dest, dest, auth)).encode())
            head = b""
            while b"\r\n\r\n" not in head:
                got = s.recv(1)
                if not got:
                    break
                head += got
            if b" 200" not in head.split(b"\r\n")[0]:
                raise OSError("proxy refused: " + head.split(b"\r\n")[0].decode("latin-1"))
        else:
            s = socket.create_connection((self.connect_ip or self.host, self.port), TIMEOUT)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.peer = self.peer or s.getpeername()[0]
        if self.tls:
            ctx = ssl.create_default_context(cafile=self.ca)
            ctx.set_alpn_protocols(["http/1.1"])
            if self.insecure:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=self.host)
            cert = s.getpeercert() or {}
            self.issuer = self.issuer or " / ".join(v for r in cert.get("issuer", ()) for _, v in r)
        return s


class H1:
    """A plain HTTP/1.1 client that sends the bytes it is told to, as told."""

    def __init__(self, target):
        self.t, self.sock, self.buf = target, None, b""
        self.connections = 0

    def open(self):
        self.close()
        self.sock, self.buf = self.t.connect(), b""
        self.connections += 1

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def head(self, name, req):
        h = [("Host", self.t.authority), ("User-Agent", USER_AGENT), ("Accept", "*/*"),
             ("Accept-Language", "el,en;q=0.8")]
        h += req.headers
        if not any(k.lower() == "accept-encoding" for k, _ in req.headers):
            h.append(("Accept-Encoding", "identity"))
        if req.ctype:
            h.append(("Content-Type", req.ctype))
        if req.mode == "chunked":
            h.append(("Transfer-Encoding", "chunked"))
        elif req.mode != "nolength" and req.method not in ("GET", "HEAD", "OPTIONS"):
            h.append(("Content-Length", str(len(req.body))))
        if req.mode == "expect":
            h.append(("Expect", "100-continue"))
        line = "%s %s HTTP/1.1\r\n" % (req.method, self.t.uri(name, req.args))
        return (line + "".join("%s: %s\r\n" % kv for kv in h) + "\r\n").encode()

    def _fill(self):
        got = self.sock.recv(65536)
        if not got:
            raise OSError("connection closed before the answer was complete")
        self.buf += got

    def _line(self):
        while b"\r\n" not in self.buf:
            self._fill()
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode("latin-1")

    def _take(self, n):
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _headers(self):
        status = self._line()
        m = re.match(r"HTTP/(\d\.\d) (\d{3})", status)
        if not m:
            raise OSError("not an HTTP answer: %r" % status[:80])
        hdrs = []
        while True:
            line = self._line()
            if not line:
                return m.group(1), int(m.group(2)), hdrs
            k, _, v = line.partition(":")
            hdrs.append((k.strip(), v.strip()))

    def abort(self, name):
        """Half a request, then the connection is dropped."""
        self.open()
        req = raw_req(600 * KB, 23)
        data = self.head(name + "-half", req) + req.body
        try:
            self.sock.sendall(data[:len(data) // 2])
            time.sleep(0.3)
        finally:
            self.close()

    def send(self, name, req):
        if not self.sock:
            self.open()
        interim, early = [], None
        try:
            head = self.head(name, req)
            if req.mode == "chunked":
                self.sock.sendall(head)
                pos, sizes, i = 0, (1, 10, 1000, 8192, 20000), 0
                while pos < len(req.body):
                    piece = req.body[pos:pos + sizes[i % len(sizes)]]
                    self.sock.sendall(b"%x\r\n" % len(piece) + piece + b"\r\n")
                    pos, i = pos + len(piece), i + 1
                self.sock.sendall(b"0\r\n\r\n")
            elif req.mode == "slow":
                self.sock.sendall(head)
                step = len(req.body) // 6 + 1
                for pos in range(0, len(req.body), step):
                    time.sleep(0.4)
                    self.sock.sendall(req.body[pos:pos + step])
            elif req.mode == "expect":
                self.sock.sendall(head)
                self.sock.settimeout(3)
                try:
                    early = self._headers()
                    if early[1] == 100:
                        interim.append(100)
                        early = None
                except socket.timeout:
                    interim.append("none within 3 s")
                self.sock.settimeout(TIMEOUT)
                if early is None:
                    self.sock.sendall(req.body)
            else:
                self.sock.sendall(head + req.body)
        except (BrokenPipeError, ConnectionResetError):
            interim.append("server closed while we were sending")
        while True:
            version, status, hdrs = early or self._headers()
            early = None
            if status >= 200:
                break
            interim.append(status)
        low = {k.lower(): v for k, v in hdrs}
        if req.method == "HEAD" or status in (204, 304):
            body = b""
        elif "chunked" in low.get("transfer-encoding", "").lower():
            body = b""
            while True:
                n = int(self._line().split(";")[0], 16)
                if n == 0:
                    while self._line():
                        pass
                    break
                body += self._take(n)
                self._take(2)
        elif "content-length" in low:
            body = self._take(int(low["content-length"]))
        else:
            body = self.buf
            while True:
                got = self.sock.recv(65536)
                if not got:
                    break
                body += got
            self.buf = b""
            low["connection"] = "close"
        if low.get("connection", "").lower() == "close":
            self.close()
        return {"http": version, "status": status, "interim": interim, "hdrs": hdrs, "body": body}


def curl_features():
    path = shutil.which("curl")
    if not path:
        return None, ""
    out = subprocess.run([path, "-q", "-V"], capture_output=True, text=True).stdout
    return path, out


class Curl:
    def __init__(self, target, version, tmp):
        self.t, self.version, self.tmp = target, version, tmp
        self.path = shutil.which("curl")

    @staticmethod
    def _q(s):
        return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')

    def _block(self, i, name, req, extra=()):
        t, q, c = self.t, self._q, []
        scheme = "https" if t.tls else "http"
        c.append("url = " + q("%s://%s%s" % (scheme, t.authority, t.uri(name, req.args))))
        if self.version == "h3":
            c.append("http3-only")
        else:
            c.append("http2")
        if t.connect_ip:
            c.append("connect-to = " + q("::%s:%d" % (t.connect_ip, t.port)))
        c.append("proxy = " + q(t.proxy.geturl()) if t.proxy else 'noproxy = "*"')
        if t.insecure:
            c.append("insecure")
        elif t.ca:
            c.append("cacert = " + q(t.ca))
        c += ["silent", "show-error", "suppress-connect-headers", "max-time = %d" % TIMEOUT,
              "dump-header = " + q("%s/h%d" % (self.tmp, i)), "output = " + q("%s/b%d" % (self.tmp, i)),
              "write-out = " + q("%{http_version} %{num_connects} %{time_total}\\n"),
              "user-agent = " + q(USER_AGENT), "header = " + q("Accept-Language: el,en;q=0.8"),
              "header = " + q("Expect:")]
        c += ["header = " + q("%s: %s" % kv) for kv in req.headers]
        if req.method == "HEAD":
            c.append("head")
        elif req.method != "GET":
            c.append("request = " + q(req.method))
            c.append("header = " + q("Content-Type: " + req.ctype if req.ctype else "Content-Type:"))
            if req.mode == "nolength":
                c.append('upload-file = "-"')
            else:
                path = "%s/d%d" % (self.tmp, i)
                with open(path, "wb") as f:
                    f.write(req.body)
                c.append("data-binary = " + q("@" + path))
        return c + list(extra)

    def run(self, name, reqs, extra=()):
        for f in os.listdir(self.tmp):
            os.unlink(os.path.join(self.tmp, f))
        cfg = "\nnext\n".join("\n".join(self._block(i, name, r, extra)) for i, r in enumerate(reqs))
        cfgfile = self.tmp + "/cfg"       # the secret stays off the process list
        with open(os.open(cfgfile, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(cfg + "\n")
        stdin = reqs[0].body if reqs[0].mode == "nolength" else b""
        p = subprocess.run([self.path, "-q", "-K", cfgfile], input=stdin, capture_output=True)
        return p, p.stdout.decode().splitlines()

    def abort(self, name):
        return self.run(name + "-half", [raw_req(600 * KB, 23)], ("limit-rate = 200k", "max-time = 1"))[0].returncode

    def send(self, name, reqs):
        p, lines = self.run(name, reqs)
        out = []
        for i, _ in enumerate(reqs):
            try:
                raw = open("%s/h%d" % (self.tmp, i), "rb").read().decode("latin-1")
                version, connects, took = lines[i].split()
            except (OSError, IndexError, ValueError):
                raise OSError("curl (exit %d): %s" % (p.returncode, self.t and p.stderr.decode().strip()[:200]))
            blocks = [b for b in raw.split("\r\n\r\n") if b.strip()]
            if not blocks:
                raise OSError("curl (exit %d): %s" % (p.returncode, p.stderr.decode().strip()[:200]))
            interim = [int(b.split()[1]) for b in blocks[:-1]]
            rows = blocks[-1].split("\r\n")
            hdrs = [(k.strip(), v.strip()) for k, _, v in (r.partition(":") for r in rows[1:])]
            path = "%s/b%d" % (self.tmp, i)
            body = open(path, "rb").read() if os.path.exists(path) else b""
            out.append(({"http": version, "status": int(rows[0].split()[1]), "interim": interim,
                         "hdrs": hdrs, "body": body}, float(took), int(connects)))
        if p.returncode:
            raise OSError("curl (exit %d): %s" % (p.returncode, p.stderr.decode().strip()[:200]))
        return out


# ---------------------------------------------------------------- results
def php_bytes(s):
    m = re.match(r"\s*(\d+)\s*([kmg]?)", str(s or ""), re.I)
    return int(m.group(1)) * {"": 1, "k": KB, "m": MB, "g": 1024 * MB}[m.group(2).lower()] if m else 0


def arrived(req, echo):
    """(problems, notes): what PHP received against what we sent."""
    bad, notes = [], []
    lim = echo.get("limits") or {}
    post_max, file_max = php_bytes(lim.get("post_max_size")), php_bytes(lim.get("upload_max_filesize"))
    if echo.get("method") != req.method:
        bad.append("method sent %s, arrived %s" % (req.method, echo.get("method")))
    parsed = req.fields is not None
    if parsed and post_max and len(req.body) > post_max:
        notes.append("larger than the site's post_max_size (%s): PHP drops it" % lim.get("post_max_size"))
        return bad, notes
    if not (parsed and (req.ctype or "").startswith("multipart/")):
        if (echo.get("input_bytes"), echo.get("input_sha256")) != (len(req.body), sha(req.body)):
            bad.append("body sent %d bytes, arrived %s bytes%s" % (
                len(req.body), echo.get("input_bytes"),
                " (content differs)" if echo.get("input_bytes") == len(req.body) else ""))

    def same(shown, sent):
        raw = sent.encode()
        if isinstance(shown, dict):
            return shown.get("sha256") == sha(raw) and shown.get("bytes") == len(raw)
        return shown == sent

    if parsed:
        sent, seen = [], {}
        for k, v in req.fields:          # PHP's own naming: list[] and "a b"
            if k.endswith("[]"):
                i = seen.get(k, 0)
                seen[k], k = i + 1, "%s[%d]" % (k[:-2], i)
            sent.append((k.replace(" ", "_").replace(".", "_"), v))
        got = echo.get("post") or []
        if len(got) != len(sent):
            bad.append("fields sent %d, arrived %d" % (len(sent), len(got)))
        for (k, v), g in zip(sent, got):
            if g[0] != k or not same(g[1], v):
                bad.append("field %s arrived different" % k)
    sent_files, got = req.files or [], echo.get("files") or []
    if len(got) != len(sent_files):
        bad.append("files sent %d, arrived %d" % (len(sent_files), len(got)))
    for (_, fname, ctype, data), g in zip(sent_files, got):
        if g.get("error") == 1 and file_max and len(data) > file_max:
            notes.append("file larger than the site's upload_max_filesize (%s): PHP refuses it"
                         % lim.get("upload_max_filesize"))
        elif (g.get("name"), g.get("size"), g.get("sha256"), g.get("type")) != (fname, len(data), sha(data), ctype):
            bad.append("file %s arrived different (error %s)" % (fname, g.get("error")))
    return bad, notes


def record(req, res, took, norm):
    body, hdrs = res["body"], res["hdrs"]
    raw_len = len(body)
    low = {k.lower(): v for k, v in hdrs}
    decoded = body
    if low.get("content-encoding", "").lower() == "gzip":
        try:
            decoded = gzip.decompress(body)
        except (OSError, EOFError) as e:
            decoded = b"broken gzip: " + str(e).encode()
    echo = None
    try:
        j = json.loads(decoded)
        if isinstance(j, dict) and j.get("cfm_echo") == 1:
            echo = norm.echo(j)
    except ValueError:
        pass
    marker = low.get("x-cfm-echo", "")
    reached = echo is not None or (req.method == "HEAD" and marker.startswith("input="))
    out_h = []
    for k, v in hdrs:
        n = k.lower()
        if n == "content-length" and req.method != "HEAD":
            v = "<length of the body>" if v == str(raw_len) else v + " (body has %d)" % raw_len
        elif n == "content-length":
            v = "<number>"
        else:
            v = norm.value(k, v)
        out_h.append([n, v])
    bad, notes = arrived(req, echo) if echo is not None else ([], [])
    if req.method == "HEAD" and reached and not marker.startswith("input=0 "):
        bad.append("HEAD: a body arrived")
    if reached and res["status"] != req.status:
        bad.append("the page answered %d, we got %d" % (req.status, res["status"]))
    rec = {"reached": reached, "http": res["http"], "status": res["status"], "interim": res["interim"],
           "headers": sorted(out_h), "echo": echo, "arrived_wrong": bad, "notes": notes,
           "body_sha256": sha(decoded), "time": round(took, 4)}
    if echo is not None:
        # The same answer from two runs: what changes by itself is taken out.
        rec["body_sha256_normalised"] = sha(json.dumps(echo, sort_keys=True, ensure_ascii=False).encode())
    elif req.method != "HEAD":
        rec["body_start"] = norm.hide(decoded[:300].decode("utf-8", "replace"))
    return rec


def failed(err, norm):
    return {"reached": False, "status": None, "error": " ".join(norm.hide(str(err)).split())[:300], "http": None, "interim": [],
            "headers": [], "echo": None, "arrived_wrong": [], "notes": [], "body_sha256": None, "time": None}


class Pace:
    def __init__(self, gap):
        self.gap, self.next = gap, 0.0

    def wait(self, n=1):
        now = time.monotonic()
        if now < self.next:
            time.sleep(self.next - now)
        self.next = time.monotonic() + self.gap * n


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("base_url", help="https://site.example, or the page's full address when it was renamed")
    ap.add_argument("secret", help="the secret, or @file that holds it")
    ap.add_argument("out")
    ap.add_argument("--only", default="", help="names, comma separated; * works (size-*)")
    ap.add_argument("--repeat", type=int, default=3, help="runs per scenario (default 3; heavy ones 2)")
    ap.add_argument("--gap", type=float, default=GAP, help="seconds between requests (default %s)" % GAP)
    ap.add_argument("--page", help="the page's path when it is another one, e.g. /kit/ for /kit/index.php")
    ap.add_argument("--connect-ip", help="connect to this address instead of the DNS one (a node, or the origin)")
    ap.add_argument("--proxy", help="http://host:port to CONNECT through, or 'none' (default: HTTPS_PROXY)")
    ap.add_argument("--insecure", action="store_true", help="accept any certificate (a self-signed test site)")
    ap.add_argument("--list", action="store_true", help="print the scenario names (give any url, secret and out)")
    a = ap.parse_args()
    todo = scenarios()
    if a.only:
        pats = [p.strip() for p in a.only.split(",") if p.strip()]
        unknown = [p for p in pats if not any(fnmatch.fnmatchcase(s[0], p) for s in todo)]
        if unknown:
            ap.error("no such scenario: " + ", ".join(unknown))
        todo = [s for s in todo if any(fnmatch.fnmatchcase(s[0], p) for p in pats)]
    if a.list:
        print("\n".join(s[0] for s in todo))
        return 0
    secret = a.secret
    if secret.startswith("@"):
        with open(secret[1:]) as f:
            secret = f.read().strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", secret):
        ap.error("the secret must be 32 to 128 letters, digits, - or _")

    t, norm, pace = Target(a, secret), Normaliser(secret), Pace(a.gap)
    curl, feats = curl_features()
    skip = {}
    for name, transport, _, _ in todo:
        if transport.startswith("h2"):
            if not (curl and "HTTP2" in feats):
                skip[name] = "this curl has no HTTP/2"
            elif not t.tls:
                skip[name] = "HTTP/2 needs https"
        elif transport.startswith("h3"):
            if not (curl and "HTTP3" in feats):
                skip[name] = "this curl has no HTTP/3"
            elif not t.tls or t.proxy:
                skip[name] = "HTTP/3 needs https and no proxy in between"
    results, misses, stopped, last_miss = {}, 0, None, None
    started = time.time()
    if t.proxy:
        print("note: through the proxy %s:%s. If it opens TLS itself, the site sees ITS requests, not ours."
              % (t.proxy.hostname, t.proxy.port), file=sys.stderr)

    def keep(name, rec):
        nonlocal misses, stopped, last_miss
        results.setdefault(name, []).append(rec)
        # The steps of one connection fail together: they count as one miss.
        if rec["reached"]:
            misses, last_miss = 0, None
        elif name.split("/")[0] != last_miss:
            misses, last_miss = misses + 1, name.split("/")[0]
        if rec["status"] == 429:
            stopped = "429: the site asks us to slow down"
        elif misses >= STOP_AFTER_MISSES:
            stopped = "%d answers in a row did not come from the page" % misses

    def one(name, transport, build, tmp):
        reqs = build()
        names = [name] if len(reqs) == 1 else ["%s/%d-%s" % (name, i + 1, r.method.lower()) for i, r in enumerate(reqs)]
        if transport.startswith("h1"):
            c = H1(t)
            try:
                if transport == "h1-abort":
                    pace.wait()
                    c.abort(name)
                for label, r in zip(names, reqs):
                    pace.wait()
                    before = c.connections
                    t0 = time.perf_counter()
                    try:
                        res = c.send(name, r)
                    except OSError as e:
                        keep(label, failed(e, norm))
                        c.close()
                    else:
                        rec = record(r, res, time.perf_counter() - t0, norm)
                        if len(reqs) > 1:
                            rec["connection"] = "new" if c.connections > before else "reused"
                        keep(label, rec)
                    if stopped:
                        return
            finally:
                c.close()
            return
        c = Curl(t, transport[:2], tmp)
        if transport.endswith("-abort"):
            pace.wait()
            code = c.abort(name)
            if code != 28:
                print("note: %s: the half request ended otherwise than planned (curl exit %d)" % (name, code),
                      file=sys.stderr)
        pace.wait(len(reqs))
        try:
            answers = c.send(name, reqs)
        except OSError as e:
            for label in names:
                keep(label, failed(e, norm))
            return
        for label, r, (res, took, connects) in zip(names, reqs, answers):
            rec = record(r, res, took, norm)
            if len(reqs) > 1:
                rec["connection"] = "new" if connects else "reused"
            if res["http"].split(".")[0] != transport[1]:
                rec["arrived_wrong"].append("asked for HTTP/%s, got HTTP/%s" % (transport[1], res["http"]))
            keep(label, rec)

    tmp = tempfile.mkdtemp(prefix="cfmkit-")
    try:
        # One GET first: if the page is not there, nothing else is sent.
        pace.wait()
        c = H1(t)
        try:
            first = record(Req("GET"), c.send("get", Req("GET")), 0, norm)
        except (OSError, ValueError) as e:
            first = failed(e, norm)
        c.close()
        if not first["reached"]:
            print("The page did not answer: status %s %s\n%s" % (
                first["status"], first.get("error", ""), first.get("body_start", "")[:300]), file=sys.stderr)
            print("Nothing else was sent. Check the address, the secret, the sha256 in the page, and whether "
                  "the site challenges this client.", file=sys.stderr)
            return 3
        lim = first["echo"].get("limits", {})
        for rnd in range(a.repeat):
            for name, transport, cap, build in todo:
                if name in skip or rnd >= cap or stopped:
                    continue
                try:
                    one(name, transport, build, tmp)
                except (OSError, ValueError) as e:     # e.g. the abort could not connect
                    keep(name, failed(e, norm))
            print("round %d of %d done, %d s" % (rnd + 1, a.repeat, time.time() - started), file=sys.stderr)
            if stopped:
                break
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    meta = {"kit": 1, "host": t.host, "page": t.path, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
            "seconds": round(time.time() - started), "repeat": a.repeat, "only": a.only,
            "connected_to": t.peer, "connect_ip": t.connect_ip, "through_proxy": bool(t.proxy),
            "certificate_issuer": t.issuer, "curl": feats.split("\n")[0][:60], "php_limits": lim, "stopped": stopped}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "not_run": skip, "results": results}, f, ensure_ascii=False, indent=1)

    bad = {n: sorted({b for r in rs for b in r["arrived_wrong"]}) for n, rs in results.items()}
    miss = [n for n, rs in results.items() if not all(r["reached"] for r in rs)]
    for n, b in bad.items():
        for x in b:
            print("ARRIVED WRONG  %s: %s" % (n, x))
    for n in miss:
        r = next(r for r in results[n] if not r["reached"])
        print("NOT THE PAGE   %s: status %s %s" % (n, r["status"], r.get("error") or re.sub(r"\s+", " ", r.get("body_start", ""))[:100]))
    for why in sorted(set(skip.values())):
        print("NOT RUN        %s: %s" % (why, ", ".join(n for n in skip if skip[n] == why)))
    for n in sorted({n for n, rs in results.items() if rs[0]["notes"]}):
        print("note           %s: %s" % (n, results[n][0]["notes"][0]))
    nbad = sum(1 for b in bad.values() if b)
    print("%d steps, %d requests, %d s: %d as sent, %d arrived wrong, %d not the page, %d not run" % (
        len(results), sum(map(len, results.values())), meta["seconds"],
        len([n for n in results if not bad[n] and n not in miss]), nbad, len(miss), len(skip)))
    if stopped:
        print("STOPPED EARLY: " + stopped)
        return 3
    return 1 if nbad else 2 if miss or skip else 0


if __name__ == "__main__":
    sys.exit(main())
