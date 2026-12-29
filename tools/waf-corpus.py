#!/usr/bin/env python3
"""What does CFM's WAF catch of labelled attacks, and what does it hold up that is none?

Run by tools/waf-bench.sh, which starts the edges:
waf-corpus.py NOW NOW-LOG [BEFORE BEFORE-LOG] CORPUS... (ports; "log": every rule only logs, so no
hit ends the check and all of them are seen).
A corpus is a directory of raw HTTP/1.x requests, one a file: `.black` an attack, `.white` benign
(BlazeHTTP's layout; tools/waf-corpora.sh gets it, and GoTestWAF's cases in it). Each one is sent
as it is, but for its Host (waf-corpus.example: BlazeHTTP's attacks name an IP address and its
benign requests a name, so rule 602 would tell the two apart by that) and its Content-Length (its
body's). Each comes from a client of its own, so no rule that counts can hit.

"Caught" is a block or a challenge. What nginx itself refuses never reaches the WAF: it has a line
of its own and is in no rate. With BEFORE, the requests whose answer changed are named.
OUT=DIR: every request and its answer, DIR/<corpus>.tsv.
Fails when a corpus is empty, or a request got no answer.
"""
import collections
import concurrent.futures
import http.client
import os
import re
import socket
import sys

HOST = b"waf-corpus.example"
CAUGHT = ("block", "challenge", "challenge_v2", "challenge_click")


def request(raw):
    """The sample as it goes on the wire; None when it is no HTTP/1.x request."""
    raw = raw.lstrip(b"\r\n")
    end = re.search(rb"\r?\n\r?\n", raw)
    head, body = (raw[:end.start()], raw[end.end():]) if end else (raw.rstrip(b"\r\n"), b"")
    first, *lines = re.split(rb"\r?\n", head)
    if not re.fullmatch(rb"[^ ]+ .+ HTTP/1\.[01]", first, re.S):
        return None
    first = re.sub(rb"^([^ ]+ https?://)[^/?# ]*", rb"\1" + HOST, first, flags=re.I)
    keep = [x for x in lines if not re.match(rb"(host|content-length|transfer-encoding)[ \t]*:", x, re.I)]
    if body or any(re.match(rb"content-length[ \t]*:", x, re.I) for x in lines):
        keep.append(b"Content-Length: %d" % len(body))
    return b"\r\n".join([first, b"Host: " + HOST, *keep, b"", body])


def ask(port, n, raw):
    """(status, action, rule, every rule that hit)"""
    got = b""
    with socket.socket() as s:
        s.settimeout(30)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((f"127.18.{n // 250}.{n % 250 + 1}", 0))  # the edge makes it a client on 198.18.0.0/16
        s.connect(("127.0.0.1", port))
        try:
            s.sendall(raw)
            s.shutdown(socket.SHUT_WR)
            while chunk := s.recv(65536):
                got += chunk
        except OSError:  # a refused request's answer may be cut short
            pass
    got = re.sub(rb"^(HTTP/1\.1 1\d\d [^\r]*\r\n\r\n)+", b"", got)
    status = got[9:12].decode("latin1")
    if status != "200":
        return status, "", "", ()
    said = re.search(rb"\r\nX-Said: ([^\r]*)", got).group(1).decode("latin1").split("|")
    hit, action, rule = said[0].split(" ", 1)[1], said[3], said[4]
    rules = sorted({int(m.group(1)) for m in (re.match(r"(\d+)=", x) for x in said[5:]) if m})
    return status, (action if hit == "true" else ""), (rule if hit == "true" else ""), tuple(rules)


def outcome(answer):
    status, action, *_ = answer
    return "refused" if status != "200" else action or "clean"


def share(n, of):
    return f"{n:6} {100 * n / of:6.2f}%" if of else f"{n:6}       -"


def table(rows, head):
    print("  " + head)
    for name, got in rows:
        saw = [x for x in got if x != "refused"]
        block, caught = saw.count("block"), sum(x in CAUGHT for x in saw)
        print(f"  {name[:34]:34} {len(saw):6} {share(block, len(saw))} {share(caught, len(saw))} "
              f"{share(len(saw) - saw.count('clean'), len(saw))}" + (f"   refused {len(got) - len(saw)}" if len(got) > len(saw) else ""))


def run(path, ports, out):
    name = os.path.basename(path.rstrip("/"))
    files = sorted(os.path.relpath(os.path.join(d, f), path) for d, _, fs in os.walk(path) for f in fs
                   if f.endswith((".black", ".white")))
    if not files:
        sys.exit(f"waf-corpus: no .black or .white in {path}")
    if len(files) > 60000:
        sys.exit(f"waf-corpus: {len(files)} requests in {path}: more than there are addresses for (ask)")
    about = {}  # GoTestWAF's: how each attack is written, and where it is put
    if os.path.exists(os.path.join(path, "manifest.tsv")):
        with open(os.path.join(path, "manifest.tsv"), encoding="utf-8", errors="replace") as f:
            for line in f.read().split("\n")[1:]:
                x = line.split("\t")
                if len(x) > 6:
                    about[x[0]] = {"what": re.sub(r"^\d+KB ", "behind padding: ", x[4]), "where": x[5], "written as": x[6]}

    def one(n):
        with open(os.path.join(path, files[n]), "rb") as f:
            raw = request(f.read())
        return raw and [ask(p, n, raw) for p in ports]

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        got = list(pool.map(one, range(len(files))))
    said = {f: g for f, g in zip(files, got) if g}
    silent = [f for f, g in said.items() if not all(a[0] for a in g)]

    print(f"\n== {name}: {len(files)} requests, {len(files) - len(said)} of them no HTTP/1.x")
    black = {f: g for f, g in said.items() if f.endswith(".black")}
    white = {f: g for f, g in said.items() if f.endswith(".white")}
    cols = f"{'':34} {'seen':>6} {'block':>14} {'+ challenge':>14} {'+ only logged':>14}"
    sides = [("now", 0)] + ([("before", 2)] if len(ports) > 2 else [])
    table([(f"{what}, {side}" if len(sides) > 1 else what, [outcome(g[i]) for g in group.values()])
           for what, group in (("attacks", black), ("benign", white)) for side, i in sides], cols)
    for key in ("what", "where", "written as") if about else ():
        by = collections.defaultdict(list)
        for f, g in black.items():
            by[about.get(f, {}).get(key, "?")].append(outcome(g[0]))
        print(f"\n  attacks, by {key}")
        table(sorted(by.items(), key=lambda x: -len(x[1])), cols)

    # What each rule says alone (every rule only logs), and what it decided as shipped.
    hits, decided = collections.Counter(), collections.Counter()
    for f, g in said.items():
        kind = f[-5:]
        for r in g[1][3]:
            hits[r, kind] += 1
        if g[0][1]:
            decided[int(g[0][2]), kind] += 1
    print(f"\n  {'rule':>7} {'attacks':>8} {'benign':>7}   decided: {'attacks':>7} {'benign':>7}")
    for r in sorted({r for r, _ in hits} | {r for r, _ in decided},
                    key=lambda r: (-hits[r, "black"] - decided[r, "black"], -hits[r, "white"], r)):
        print(f"  {r:7} {hits[r, 'black']:8} {hits[r, 'white']:7}            {decided[r, 'black']:7} {decided[r, 'white']:7}")

    if out:
        with open(os.path.join(out, name + ".tsv"), "w", encoding="utf-8") as f:
            print("request\tanswer\trule\tevery rule" + ("\tbefore\trule\tevery rule" if len(ports) > 2 else ""), file=f)
            for x, g in said.items():
                print(x, *(y for i in range(0, len(g), 2) for y in (outcome(g[i]), g[i][2], ",".join(map(str, g[i + 1][3])))),
                      sep="\t", file=f)
    if len(ports) > 2:
        changed = [(f, g) for f, g in said.items() if g[0] != g[2] or g[1] != g[3]]
        for f, g in changed[:40]:
            print(f"  CHANGED {f}: {outcome(g[2])} {g[2][2]} {list(g[3][3])} -> {outcome(g[0])} {g[0][2]} {list(g[1][3])}")
        print(f"  changed: {len(changed)}")
    for f in silent[:5]:
        print(f"  NO ANSWER {f}")
    return not silent


def main():
    # flushed line by line: the edges' script writes to the same place
    sys.stdout.reconfigure(line_buffering=True)
    ports = [int(x) for x in sys.argv[1:] if x.isdigit()]
    corpora = sys.argv[1 + len(ports):]
    if len(ports) not in (2, 4) or not corpora:
        sys.exit(__doc__)
    for p in ports:
        c = http.client.HTTPConnection("127.0.0.1", p, timeout=30)
        c.request("GET", "/__state")
        loaded, rules = [int(x) for x in c.getresponse().read().split()[:2]]
        if loaded < rules:
            sys.exit(f"waf-corpus: the engine on {p} left out {rules - loaded} of {rules} rules")
    ok = [run(c, ports, os.environ.get("OUT")) for c in corpora]
    sys.exit(0 if all(ok) else 1)


main()
