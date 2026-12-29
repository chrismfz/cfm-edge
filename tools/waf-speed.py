#!/usr/bin/env python3
"""What CFM's WAF check costs a request: Lua alone, shadow, native (BENCHMARKS.md).

Run by tools/waf-bench.sh, which starts the three edges: waf-speed.py PORT PORT PORT.
The time is the CPU of one waf.check() as the worker measures it. The edges take turns in
random order, in short batches, so a slow moment of the machine hits all three; the figure
is the first quartile, which leaves the rest of the noise out.

A request's path and fields matter as much as its size: one that some rule hits is another
case (both sides run at native), so the table says which rules each one hits.
"""
import base64
import http.client
import json
import os
import random
import statistics
import sys
import urllib.parse

http.client._MAXHEADERS = 2000
random.seed(7)

H = {
    "Host": "www.example.gr",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/143.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "el-GR,el;q=0.9",
    "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
    "Referer": "https://www.example.gr/shop/",
    "Cookie": "a=b; wp_woocommerce_session=1234567890abcdef",
}
FORM = {**H, "Content-Type": "application/x-www-form-urlencoded"}
JSON = {**H, "Content-Type": "application/json"}
XML = {**H, "Content-Type": "text/xml"}
MULTI = {**H, "Content-Type": "multipart/form-data; boundary=b1"}


def multipart(parts):
    out = b""
    for i, (extra, content) in enumerate(parts):
        out += b'--b1\r\nContent-Disposition: form-data; name="f%d"%s\r\n\r\n%s\r\n' % (i, extra, content)
    return out + b"--b1--\r\n"


JPEG = b'; filename="a.jpg"\r\nContent-Type: image/jpeg'
SHELL = b"<?php if (isset($_POST['c'])) { echo shell_exec($_POST['c']); } ?>\n"
ARTICLE = ('<!-- wp:paragraph --><p class="has-text">Lorem ipsum dolor sit amet, <strong>consectetur</strong> '
           '<a href="https://www.example.gr/a?b=1&amp;c=2">adipiscing</a> elit, 100% &euro;5.</p><!-- /wp:paragraph -->\n')


def photo_bytes(n):
    return b"\xff\xd8\xff\xe0" + random.randbytes(n)


def photo(n):
    return multipart([(JPEG, photo_bytes(n))])


def b64(n):
    return base64.b64encode(random.randbytes(n)).decode()


TOKEN = base64.b64encode((b'{"a":"lorem ipsum > dolor"} ' * 5)[:120]).decode().replace("=", "")
QUERY = "s=" + "&".join(f"filter_{i}=value{i}" for i in range(12))
CASES = {
    "GET": ("/shop/product-category/shoes/", None, H),
    "GET, short query": ("/?p=123&preview=true", None, H),
    "GET, Greek search": ("/?s=%CF%80%CE%B1%CF%80%CE%BF%CF%8D%CF%84%CF%83%CE%B9%CE%B1+%CE%B4%CE%B5%CF%81%CE%BC"
                          "%CE%AC&post_type=product", None, H),
    "GET, 190-byte query": ("/shop/?" + QUERY[:189], None, H),
    "GET, a long token": ("/x?token=" + TOKEN, None, H),
    "GET, 8 KB query": ("/x?" + "a%27=1&" * 1150, None, H),
    "GET, 980 headers": ("/", None, {**H, **{f"X-H{i}": "v" * 20 for i in range(980)}}),
    "GET, a bot of no name": ("/", None, {"Host": H["Host"]}),
    "POST, a bot of no name": ("/contact-us/", ("content=" + "lorem+ipsum+dolor+" * 200).encode()[:2048],
                               {"Host": H["Host"], "Content-Type": FORM["Content-Type"]}),
    "GET, a file of secrets": ("/.env", None, H),
    "login, 100 bytes": ("/wp-login.php",
                         b"log=user&pwd=secretpass&rememberme=forever&wp-submit=Log+In&testcookie=1", FORM),
    "XML-RPC call, small": ("/xmlrpc.php",
                            b'<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName>'
                            b"<params><param><value>a</value></param></params></methodCall>", XML),
    "JSON, 7 bytes": ("/api/x", b'{"a":1}', {**H, "Content-Type": "application/json; charset=utf-8"}),
    "Magento cart JSON": ("/rest/V1/guest-carts/abc/items",
                          json.dumps({"cartItem": {"sku": "a", "qty": 1, "quote_id": "x"}}).encode(), JSON),
    "form, 2 KB": ("/contact-us/", ("content=" + "lorem+ipsum+dolor+" * 200).encode()[:2048], FORM),
    "form, 36 KB": ("/contact-us/", ("content=" + "lorem+ipsum+dolor+" * 2100).encode()[:36864], FORM),
    "form, 1000 fields": ("/contact-us/", "&".join(f"f{i}=v{i}" for i in range(1000)).encode(), FORM),
    "form, 32 KB base64": ("/contact-us/",
                           "&".join(f"f{i}={b64(33)}" for i in range(650)).encode()[:32768], FORM),
    "JSON, 38 KB": ("/wp-json/x", json.dumps({"blocks": [
        {"id": i, "text": "Lorem ipsum dolor sit amet, consectetur"} for i in range(600)]}).encode()[:38000], JSON),
    "Magento REST, 32 KB": ("/rest/V1/products", json.dumps({"product": [
        {"sku": i, "name": "lorem ipsum"} for i in range(900)]}).encode()[:32768], JSON),
    "upload, 9 parts": ("/contact-us/",
                        multipart([(b"", b"abc")] * 8 + [(b'; filename="a.pdf"', b"%PDF-1.4 x" * 200)]), MULTI),
    "multipart, 300 parts": ("/contact-us/", multipart([(b"", b"v")] * 300), MULTI),
    "photo, 20 KB": ("/wp-admin/async-upload.php", photo(20000), MULTI),
    "photo, 200 KB": ("/wp-admin/async-upload.php", photo(200000), MULTI),
    "photo, 3 MB": ("/wp-admin/async-upload.php", photo(3000000), MULTI),
    "5 photos, 20 KB each": ("/contact-us/", multipart([(JPEG, photo_bytes(20000)) for _ in range(5)]), MULTI),
    "post with HTML, 30 KB": ("/wp-json/wp/v2/posts/1", json.dumps({"content": ARTICLE * 60}).encode()[:30000], JSON),
    "a PHP file uploaded": ("/contact-us/", multipart([(JPEG, SHELL)]), MULTI),
    "PHP in a form": ("/contact-us/", b"a=1&code=" + urllib.parse.quote_plus(SHELL).encode(), FORM),
}
NAMES = ("lua", "shadow", "native")


def main():
    ports = [int(p) for p in sys.argv[1:]]
    if len(ports) != 3:
        sys.exit(__doc__)
    con = {n: http.client.HTTPConnection("127.0.0.1", p, timeout=60) for n, p in zip(NAMES, ports)}

    def ask(name, case):
        url, body, headers = case
        con[name].request("GET" if body is None else "POST", url, body, headers)
        r = con[name].getresponse()
        text = r.read().decode()
        if r.status != 200:
            sys.exit(f"waf-speed: {name} answered {r.status} to {url[:60]}")
        took, said = text.split(" ", 1)
        return float(took), said.strip()

    def state(name):
        con[name].request("GET", "/__state")
        return [int(x) for x in con[name].getresponse().read().split()]

    native, rules = state("native")[:2]
    names = list(NAMES)
    if not native or native < rules:
        print(f"no native column: this CFM's Lua keeps {rules - native} of {rules} rules off `native`")
        names.remove("native")
    else:
        print(f"{rules} rules with a native twin; all of them at `native` in the last column")

    only = [o for o in os.environ.get("ONLY", "").split(";") if o]
    cases = {k: v for k, v in CASES.items() if not only or any(o in k for o in only)}
    if not cases:
        sys.exit(f"waf-speed: ONLY names none of: {'; '.join(CASES)}")
    print("\n| Request | " + " | ".join(names) + " |" + (" native against Lua |" if "native" in names else "")
          + " Hit by |\n|---|" + "---:|" * (len(names) + ("native" in names)) + "---|")
    for label, case in cases.items():
        times = {n: [] for n in names}
        for n in names:  # LuaJIT compiles what it has seen often: past that first
            warm = statistics.median(ask(n, case)[0] for _ in range(100))
        tiny, small = warm < 150, warm < 400
        for n in names if tiny else ():
            for _ in range(800):
                ask(n, case)
        said = {n: ask(n, case)[1] for n in names}
        if len(set(said.values())) != 1:
            sys.exit(f"waf-speed: {label}: not the same verdict: {said}")
        for _ in range(30 if tiny else 14):
            for n in random.sample(names, len(names)):
                times[n] += [ask(n, case)[0] for _ in range(60 if tiny else 25 if small else 8)]
        first = {n: sorted(t)[len(t) // 4] for n, t in times.items()}
        row = [f"{first[n]:.0f} µs" if first[n] < 1000 else f"{first[n] / 1000:.2f} ms" for n in names]
        if "native" in names:
            row.append(f"{100 * (first['native'] / first['lua'] - 1):+.0f} %")
        hits = [h.split("=")[0] for h in said["lua"].split("|")[5:]]
        print(f"| {label} | " + " | ".join(row) + f" | {' '.join(hits) or '-'} |", flush=True)


main()
