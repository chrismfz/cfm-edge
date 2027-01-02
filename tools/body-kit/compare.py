#!/usr/bin/env python3
"""compare.py <before.json> <after.json> [--client-ip-may-change]

Prints every difference, one line each, by scenario, then "same: N of N".
A scenario that did not reach the page, in either file, is never "same".
Times are only a table of medians.

Exit: 0 all the same; 1 differences; 2 no difference, but something was not
compared; 3 the files cannot be compared.
"""
import argparse
import json
import statistics
import sys
from collections import Counter

ABSENT = "(absent)"


def show(v):
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    s = s.replace("\r", "\\r").replace("\n", "\\n")
    return s if len(s) <= 110 else s[:90] + "...[%d chars]" % len(s)


def numbered(pairs):
    """(name, value) pairs as a dict; a repeated name gets #2, #3."""
    seen, out = Counter(), {}
    for name, value in pairs:
        name = name if isinstance(name, str) else json.dumps(name)
        seen[name] += 1
        out[name if seen[name] == 1 else "%s#%d" % (name, seen[name])] = value
    return out


def client_out(e):
    """Replace the visitor's address by <client>, so that only a LOST one shows."""
    ip = e.get("remote_addr")
    if not ip or ip.startswith("127.") or ip == "::1":
        return e
    return json.loads(json.dumps(e).replace(ip, "<client>"))


def facts(r, any_ip):
    """A run as flat {what: value}; a file is one value, so a lost one is one line."""
    f = {"reached the page": r["reached"], "status": r["status"], "HTTP version": r["http"],
         "interim answers": r["interim"], "connection": r.get("connection", "-"),
         "error": r.get("error", "-"), "arrived wrong": r["arrived_wrong"]}
    for k, v in numbered(r["headers"]).items():
        f["answer header " + k] = v
    e = r["echo"]
    if e is None:
        f["answer body sha256"] = r["body_sha256"]
        return f
    if any_ip:
        e = client_out(e)
    for k, v in e.items():
        if k == "headers":
            f.update({"PHP got header " + n: x for n, x in v.items()})
        elif k in ("get", "post"):
            f.update({"PHP got $_%s[%s]" % (k.upper(), n): x for n, x in numbered(v).items()})
        elif k == "files":
            f.update({"PHP got file %s" % n: x for n, x in numbered((x.get("field"), x) for x in v).items()})
        else:
            f["PHP got " + k] = v
    return f


def spread(runs, key):
    return Counter(json.dumps(r.get(key, ABSENT), sort_keys=True, ensure_ascii=False) for r in runs)


def describe(c):
    if len(c) == 1:
        return show(json.loads(next(iter(c))))
    return " | ".join("%dx %s" % (n, show(json.loads(v))) for v, n in c.most_common())


def file_change(a, b):
    """Two versions of one file: only the parts that differ."""
    if len(a) == 1 and len(b) == 1:
        x, y = json.loads(next(iter(a))), json.loads(next(iter(b)))
        if isinstance(x, dict) and isinstance(y, dict):
            return ", ".join("%s %s -> %s" % (k, show(x.get(k, ABSENT)), show(y.get(k, ABSENT)))
                             for k in sorted(set(x) | set(y)) if x.get(k) != y.get(k))
    return None


def median(runs):
    t = [r["time"] for r in runs if r["time"] is not None]
    return statistics.median(t) * 1000 if t else None


def main():
    ap = argparse.ArgumentParser(description="Differences between two scenarios.py files.")
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--client-ip-may-change", action="store_true",
                    help="the two runs came from different addresses: compare only that the real one arrived")
    a = ap.parse_args()
    try:
        files = [json.load(open(p, encoding="utf-8")) for p in (a.before, a.after)]
        B, A = files[0]["results"], files[1]["results"]
    except (OSError, ValueError, KeyError) as e:
        print("cannot read: %s" % e, file=sys.stderr)
        return 3
    if not B or not A:
        print("one of the files has no results", file=sys.stderr)
        return 3
    for k in ("host", "through_proxy", "certificate_issuer", "php_limits", "repeat", "only"):
        x, y = files[0]["meta"].get(k), files[1]["meta"].get(k)
        if x != y:
            print("note: the two runs were not made the same way: %s: %s -> %s" % (k, show(x), show(y)))
    for which, f in zip(("before", "after"), files):
        if f["meta"].get("stopped"):
            print("note: the %s run stopped early: %s" % (which, f["meta"]["stopped"]))

    names = list(B) + [n for n in A if n not in B]
    same, lines, not_compared = 0, 0, []
    for n in names:
        if n not in B or n not in A:
            print("%s: only in the %s file" % (n, "before" if n in B else "after"))
            lines += 1
            continue
        fb = [facts(r, a.client_ip_may_change) for r in B[n]]
        fa = [facts(r, a.client_ip_may_change) for r in A[n]]
        keys = list(dict.fromkeys(k for r in fb + fa for k in r))
        out = []
        for k in keys:
            x, y = spread(fb, k), spread(fa, k)
            # The two files may hold a different number of runs: compare the values.
            if set(x) != set(y):
                part = file_change(x, y) if k.startswith("PHP got file ") else None
                out.append("%s: %s" % (k, part or "%s -> %s" % (describe(x), describe(y))))
        reached = all(r["reached"] for r in B[n] + A[n])
        rb, ra = ([r for r in rs if r["reached"]] for rs in (B[n], A[n]))
        if len(rb) * len(A[n]) != len(ra) * len(B[n]) and not (rb and ra):
            # The page answered on one side only: one line says it all.
            def what(rs, ok):
                miss = [r for r in rs if not r["reached"]]
                return "%d of %d runs reached the page%s" % (len(ok), len(rs), "" if not miss else " (else status %s %s)" % (
                    miss[0]["status"], show(" ".join((miss[0].get("error") or miss[0].get("body_start", "")).split()))))
            out = ["%s -> %s" % (what(B[n], rb), what(A[n], ra))]
        for o in out:
            print("%s: %s" % (n, o))
        lines += len(out)
        if out:
            continue
        if reached:
            same += 1
        else:
            s = sorted({str(r["status"]) for r in B[n] + A[n]})
            not_compared.append("%s: the page was not reached before or after (status %s)" % (n, ", ".join(s)))
    skipped = {**files[0].get("not_run", {}), **files[1].get("not_run", {})}
    for why in sorted(set(skipped.values())):
        left = [n for n in skipped if skipped[n] == why and n not in names]
        if left:
            not_compared.append("not run, %s: %s" % (why, ", ".join(left)))
    for x in not_compared:
        print("NOT COMPARED " + x)

    print("\nsame: %d of %d%s" % (same, len(names), "" if not skipped else " (%d more not run)" % len(
        [n for n in skipped if n not in names])))
    print("differences: %d" % lines)
    print("\nmedian time, ms %20s %10s %8s" % ("before", "after", "after/before"))
    for n in names:
        x, y = median(B.get(n, [])), median(A.get(n, []))
        if x is not None and y is not None:
            print("%-24s %11.0f %10.0f %8.2f" % (n, x, y, y / x if x else 0))
    return 1 if lines else 2 if not_compared else 0


if __name__ == "__main__":
    sys.exit(main())
