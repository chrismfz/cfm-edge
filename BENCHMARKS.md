# Benchmarks: the edge's Lua and its native replacements

The numbers of the move from Lua to Rust, in one place, each with its date and how it was
measured. The design documents (`NATIVE-WAF.md`, `NATIVE-WAF-REQUEST.md`, `NATIVE-GEO.md`,
`NATIVE-FP.md`, `NATIVE-CERTS.md`) keep the measurements behind their own decisions; what is
worth comparing over time, or telling somebody, is written here too.

**Adding a measurement:** a new dated section, never an edit of an old one. Say which
versions ran, where, what the number is of, and what it does not show. Public repo: no
customer site, no address, no recipe for a gap.

## 2026-12-27: the whole WAF, Lua against native

**What:** the CPU time of one `waf.check()`, CFM's whole WAF check of a request. 145 rules
have a native twin, 119 on a request and 26 on its body.

**Where:** a Debian 13 container on a shared build machine, cfm-edge 1.31.11 (engine 15), one
worker, thread CPU clock, one core for the client. The configurations take turns; the figure
is the first quartile, to leave out the machine's noise.

- **Lua alone:** `native_source = "lua"`.
- **Shadow:** what every node runs today. Both sides run, the Lua decides.
- **Native:** all 145 rules at `native`. It needs the change in CFM that lets a request rule
  be set there, which is not released on this date. No node runs this.

| Request | Lua alone | Shadow | Native | Native against Lua |
|---|---:|---:|---:|---:|
| GET | 63 µs | 76 µs | 26 µs | −59 % |
| GET, short query (`?p=123&preview=true`) | 80 µs | 100 µs | 27 µs | −66 % |
| GET, Greek search | 148 µs | 170 µs | 29 µs | −80 % |
| GET, 190-byte query | 187 µs | 211 µs | 32 µs | −83 % |
| GET, a long token | 235 µs | 283 µs | 36 µs | −85 % |
| POST, 7 bytes of JSON | 127 µs | 207 µs | 56 µs | −56 % |
| Magento cart, small JSON | 244 µs | 354 µs | 83 µs | −66 % |
| form, 2 KB | 1.89 ms | 2.08 ms | 0.17 ms | −91 % |
| upload, 9 parts | 2.26 ms | 2.44 ms | 0.16 ms | −93 % |
| form, 1000 fields | 5.87 ms | 6.30 ms | 0.39 ms | −93 % |
| multipart, 300 parts | 9.99 ms | 10.52 ms | 0.54 ms | −95 % |
| photo, 200 KB | 10.8 ms | 11.3 ms | 0.48 ms | −96 % |
| JSON, 38 KB | 14.4 ms | 15.0 ms | 0.58 ms | −96 % |
| form, 36 KB | 14.9 ms | 15.8 ms | 0.88 ms | −94 % |
| form, 32 KB of base64 | 16.5 ms | 18.0 ms | 1.37 ms | −92 % |
| Magento REST, 32 KB of JSON | 18.1 ms | 18.8 ms | 0.63 ms | −97 % |
| **login, 100 bytes** | 243 µs | 333 µs | 306 µs | **+26 %** |
| **XML-RPC call, small** | 189 µs | 281 µs | 206 µs | **+9 %** |

**What it does not show**

- The gain is on a **clean** request, one that no rule hits. On a hit both sides run and the
  Lua decides, so it costs more than the Lua alone. A login and an XML-RPC call are always
  hits: rules 501 and 512 count them. They get cheaper once the Lua itself is removed.
- It is the WAF's own CPU, not a page's time: a page is mostly the origin.
- Nor is it a saving on a node yet. All of the edge's Lua cost about 1.1 core over the whole
  fleet when that was measured (CFM's `docs/ROADMAP.md` §9f). The native code is for
  security, stability and independence from the Lua stack; the time comes with it.
- Runs differ by some percent. Four copies of one check gave 227 to 245 µs on the
  190-byte query.

**How many real requests are clean** (each edge's current error log, read that
evening; the number of rules asked grew in it from release to release):

| Node | Asked | Clean |
|---|---:|---:|
| earth | 1,201,248 | 95.5 % |
| virgo | 561,891 | 95.0 % |

**The same verdict:** 15,130 requests, recorded and random, sent to the Lua alone and to all
rules at `native`, at the shipped modes and with every rule only logging. Every hit's rule,
reason, time and action was compared: 0 differ. 3,007 of the requests were clean.

## 2026-12-27: the fleet in shadow, 145 rules

All 8 nodes, read in the first minutes after the deploy of 18:29 Athens (cfm-edge
1.31.11-20261227.162013, engine 15).

- About 119,000 requests and 293,000 body comparisons: 0 disagreements between the Lua and the
  engine, 0 errors, 0 crashes.
- CPU of a node's edge workers together, in % of one core. Different hours of the day and
  different traffic: read it as "nothing broke", not as the engine's cost.

| | virgo | earth | titan | rigel | mars | orion | speedhost |
|---|---:|---:|---:|---:|---:|---:|---:|
| 14:21, 115 rules | 10.1 | 12.3 | 10.6 | 5.8 | 12.4 | 15.8 | 1.1 |
| after the deploy, 145 rules | 10.9 | 14.6 | 10.4 | 6.5 | 12.9 | 14.4 | 1.0 |

## Earlier readings

| Date | What | Result |
|---|---|---|
| 2026-12-25 | body rules only, 15 in shadow (container): GET / login / 2 KB form | 41 → 41 / 142 → 159 / 1301 → 1358 µs |
| 2026-12-26 | the fleet's first day with 26, then 49 rules | 20.5 M body comparisons, 8.9 M requests, 0 disagreements |
| 2026-12-27 | 89 request rules, Lua / native side alone (container): GET | 45–53 / 13–16 µs |
| 2026-12-27 | the same, 190-byte query | 146–148 / 26–28 µs |
| 2026-12-27 | the same, 2 KB form | 908–923 / 86 µs |

## What we learnt about measuring

- **A hot loop lies.** The engine alone in a tight loop looked 3 to 5 times faster than
  inside a real edge, where its code and data are cold. Only runs in cfm-edge count.
- **Reaching a rule costs more than running it.** 1 to 2 µs each, whether it could match or
  not. Deciding first which rules can match at all is what made the engine fast on a GET.
- **Look at what a test request trips.** Our 2 KB form went to `/x.php`, a webshell's name
  for rule 410. It was a hit, both sides ran, and native looked only 22 % faster. The same
  form on an ordinary path: 91 %.
- **Measure the hostile case, not only the ordinary one.** A pattern that is fine on a page
  can take seconds on 32 KB written for it; each rule has a budget and a timing test.
