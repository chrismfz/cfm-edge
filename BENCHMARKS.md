# Benchmarks: the edge's Lua and its native replacements

The numbers of the move from Lua to Rust, in one place, each with its date and how it was
measured. The design documents (`NATIVE-WAF.md`, `NATIVE-WAF-REQUEST.md`, `NATIVE-GEO.md`,
`NATIVE-FP.md`, `NATIVE-CERTS.md`) keep the measurements behind their own decisions; what is
worth comparing over time, or telling somebody, is written here too.

**Adding a measurement:** a new dated section, never an edit of an old one. Say which
versions ran, where, what the number is of, and what it does not show. Public repo: no
customer site, no address, no recipe for a gap.

**Doing it again:** `make package deb bench-waf BASE_DIR=` (docker, CFM's checkout next to this one
or `CFM_DIR=`, and another one as it was before the change), on a machine with nothing else to do.
It takes several minutes: first that the WAF says what it said (`tools/waf-verdict.py`), then what
a check costs, now and before (`tools/waf-speed.py`, which also holds the requests). Compare the
columns of one run; the microseconds are of the machine it ran on. The sections up to 2026-12-29
have the Lua in a column: no rule has one any more, so the tools do not compare with it either.

## 2026-12-27: the whole WAF, Lua against native

**What:** the CPU time of one `waf.check()`, CFM's whole WAF check of a request. 145 rules
have a native twin, 119 on a request and 26 on its body.

**Where:** a Debian 13 container on a shared build machine, cfm-edge 1.31.11 (engine 15), one
worker, thread CPU clock, one core for the client (Xeon at 2.1 GHz). The configurations take
turns; the figure is the first quartile, to leave out the machine's noise.

- **Lua alone:** `native_source = "lua"`.
- **Shadow:** what every node runs today. Both sides run, the Lua decides.
- **Native:** all 145 rules at `native`. It needs the change in CFM that lets a request rule
  be set there, which is not released on this date. No node runs this.

| Request | Lua alone | Shadow | Native | Native against Lua | Hit by |
|---|---:|---:|---:|---:|---|
| GET | 70 µs | 86 µs | 26 µs | −62 % | - |
| GET, short query | 91 µs | 133 µs | 31 µs | −66 % | - |
| GET, Greek search | 165 µs | 210 µs | 30 µs | −82 % | - |
| GET, 190-byte query | 234 µs | 261 µs | 35 µs | −85 % | - |
| GET, a long token | 239 µs | 293 µs | 36 µs | −85 % | - |
| GET, 8 KB query | 10.22 ms | 10.60 ms | 625 µs | −94 % | - |
| GET, 980 headers | 193 µs | 269 µs | 266 µs | +38 % | 609 |
| login, 100 bytes | 271 µs | 330 µs | 272 µs | +1 % | 501 |
| XML-RPC call, small | 175 µs | 228 µs | 164 µs | −6 % | 512 |
| JSON, 7 bytes | 127 µs | 170 µs | 54 µs | −57 % | - |
| Magento cart JSON | 214 µs | 280 µs | 62 µs | −71 % | - |
| form, 2 KB | 1.90 ms | 2.04 ms | 154 µs | −92 % | - |
| form, 36 KB | 15.01 ms | 15.95 ms | 858 µs | −94 % | - |
| form, 1000 fields | 6.12 ms | 6.45 ms | 377 µs | −94 % | - |
| form, 32 KB base64 | 17.23 ms | 18.73 ms | 1.41 ms | −92 % | - |
| JSON, 38 KB | 14.52 ms | 15.11 ms | 567 µs | −96 % | - |
| Magento REST, 32 KB | 17.50 ms | 18.37 ms | 571 µs | −97 % | - |
| upload, 9 parts | 2.33 ms | 2.49 ms | 168 µs | −93 % | - |
| multipart, 300 parts | 10.71 ms | 11.26 ms | 576 µs | −95 % | - |
| photo, 200 KB | 10.55 ms | 11.12 ms | 551 µs | −95 % | - |

**What it does not show**

- The gain is on a **clean** request, one that no rule hits. On a hit both sides run and the
  Lua decides, so there is none. A login and an XML-RPC call are always hits: rules 501 and
  512 count them. They get cheaper once the Lua itself is removed.
- These hits are also where runs differ most: a login at native was 1, 23 and 26 % slower than
  the Lua alone in three runs, an XML-RPC call from 6 % faster to 9 % slower. Of the other
  rows the times moved with the machine and the percentage by six points at most.
- It is the WAF's own CPU, not a page's time: a page is mostly the origin.
- Nor is it a saving on a node yet. All of the edge's Lua cost about 1.1 core over the whole
  fleet when that was measured (CFM's `docs/ROADMAP.md` §9f). The native code is for
  security, stability and independence from the Lua stack; the time comes with it.

**How many real requests are clean** (each edge's current error log, read that
evening; the number of rules asked grew in it from release to release):

| Node | Asked | Clean |
|---|---:|---:|
| earth | 1,201,248 | 95.5 % |
| virgo | 561,891 | 95.0 % |

**The same verdict:** 14,276 requests, 4,763 recorded and 9,513 random, sent to the Lua alone and
to all rules at `native`, at the shipped modes and with every rule only logging. Every hit's
rule, reason, time and action was compared: 0 differ, with 123 of the 145 rules hit at least
once. 3,150 requests spared the Lua. The recorded ones compare the rules on a request; the
random ones, sent with their bodies, the rules on a body too.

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

## 2026-12-27, evening: the fleet in shadow, 145 rules

The same 8 nodes and versions, from 18:31 to 21:51 Athens.

- About 3.71 million body comparisons and 1.82 million requests: 0 disagreements, 0 errors,
  0 crashes.
- **Clean:** the share of requests where the engine finds nothing at all. Once a rule is at
  native, these are the ones that spare its Lua.
- **WAF on a large body:** the mean time of the whole check on a body past the 32 KB window,
  Lua and engine together, that day before the deploy and after it, with how many were timed.
  Few on most nodes: only earth and mars have enough to read.
- CPU as above, the mean since the workers started, evening against afternoon traffic: again
  "nothing broke", not a cost.

| | requests | clean | WAF on a large body, ms | CPU at 14:21 | CPU at 21:51 |
|---|---:|---:|---:|---:|---:|
| virgo | 123,010 | 82.5 % | 58.8 (154) → 48.7 (33) | 10.1 | 11.9 |
| earth | 281,586 | 90.0 % | 20.3 (1,735) → 21.7 (403) | 12.3 | 15.1 |
| titan | 336,702 | 81.7 % | 11.2 (62) → 11.4 (15) | 10.6 | 12.1 |
| rigel | 278,602 | 87.7 % | 9.6 (401) → 9.2 (94) | 5.8 | 7.6 |
| mars | 273,600 | 82.0 % | 19.4 (1,240) → 21.2 (497) | 12.4 | 14.0 |
| orion | 337,434 | 86.0 % | 16.9 (359) → 18.2 (13) | 15.8 | 15.1 |
| qualityweb | 144,496 | 98.9 % | 29.3 (2) → 17.8 (2) | | 17.3 |
| speedhost | 41,890 | 83.3 % | 7.5 (4) → 8.9 (21) | 1.1 | 1.4 |

## 2026-12-27: the WAF with 133 rules

CFM removes twelve rules that only logged, and the engine the checks of five of them. The
same `make bench-waf` on the same machine, before (145 rules, above) and after:

| Request | lua | native | native against Lua |
|---|---:|---:|---:|
| GET, 190-byte query | 234 → 195 µs | 35 → 34 µs | −85 → −83 % |
| form, 2 KB | 1.90 → 1.61 ms | 154 → 134 µs | −92 → −92 % |
| form, 36 KB | 15.01 → 14.58 ms | 858 → 839 µs | −94 → −94 % |
| JSON, 38 KB | 14.52 → 14.28 ms | 567 → 567 µs | −96 → −96 % |
| upload, 9 parts | 2.33 → 2.04 ms | 168 → 159 µs | −93 → −92 % |
| photo, 200 KB | 10.55 → 10.21 ms | 551 → 521 µs | −95 → −95 % |

- Fewer rules make both sides a little cheaper on a body; the gap stays. The small requests
  moved both ways with the machine (a plain GET took 64 µs in the Lua and 27 µs native).
- **The same verdict:** 15,433 requests with all 133 rules at `native`: 0 differ, 0 errors.

## 2026-12-28: the engine decides the hits too

Until now a request that some rule of a request hit had every Lua check run beside the
engine, which was dearer than the Lua alone. With CFM's change the engine's hit is the
rule's, and its Lua runs only where the engine has no answer, and on 1 request with a hit in
16. `make bench-waf` before and after, the same day and machine, 133 rules, engine 16:

| Request | Hit by | lua | native, before | native, after | against Lua |
|---|---|---:|---:|---:|---:|
| GET, a file of secrets | 104 | 59 µs | 83 µs | 36 µs | +48 → −39 % |
| GET, 980 headers | 609 | 142 µs | 323 µs | 92 µs | +54 → −35 % |
| login, 100 bytes | 501 | 228 µs | 278 µs | 96 µs | +22 → −58 % |
| XML-RPC call, small | 512 | 177 µs | 194 µs | 67 µs | +13 → −62 % |
| POST, a bot of no name | 201 | 1.45 ms | 1.40 ms | 153 µs | −10 → −89 % |
| GET | - | 66 µs | 33 µs | 26 µs | −55 → −61 % |
| form, 36 KB | - | 13.51 ms | 940 µs | 957 µs | −93 → −93 % |

- No request of the table costs more than with the Lua alone any more. One request in seven
  on the fleet has a hit (the table above: 82 to 99 % are clean), most of them 201's.
- What no rule hits costs what it did; the machine was some 10 % slower in the first run (the
  Lua's own column moved from 74 to 66 µs on a GET), so read each run's percentages.
- **The same verdict:** 35,452 requests, 24,817 of them with a hit that the engine decided,
  and 9,490 bodies handed to it as a POST put back after a challenge: 0 differ, 0 errors. Apart
  from 12, meant: a file part that PHP does not store (an empty name, or behind a header that
  stops PHP's reader), which only the Lua reads as a file.

## 2026-12-28: plain words in the whole body (rules 427, 428)

108 needles on the raw bytes, 76 on form fields, beside 426's two. The search runs as the body
comes in, not in the WAF's check, so it is timed alone: `cfm_waf_body_v1` on a body in one
piece, the best of 25, twice each, one core at 2.6 GHz. Without and with the two rules:

| Body | 133 rules | 135 rules |
|---|---:|---:|
| a login, 23 bytes | 12 µs | 14 µs |
| a form, 4 KB | 85 µs | 107 µs |
| JSON, 1 MB | 8.4 ms | 10.5 ms |
| JSON, 1 MB of what nearly matches | 8.3 ms | 13.6 ms |
| a form, 1 MB of 175,000 fields | 27.1 ms | 39.6 ms |
| a form, 1 MB of `%CE%B1` | 16.6 ms | 26.2 ms |
| a text field, a text file or a photo, 1 MB of multipart | 10.6 to 11.0 ms | 10.7 to 11.8 ms |

- `waf.check()` itself costs what it did (the same requests as above, within the noise).
- One figure is left out: a 1 MB form of one field read 15.0 ms without and 9.8 ms with them,
  which can only be the machine.

## 2026-12-28: a rule on what the others could not say (engine 18, rule 614)

The whole check at native, in a container's edge (as "The method" says), the engine and rules
before and after, two runs of each in turn, on one core at 2.1 GHz. Rule 614 only does something
when a rule had no answer, so nothing should move, and nothing did beyond the noise.

| Request | engine 17, 137 rules | engine 18, 138 rules |
|---|---:|---:|
| GET, short query | 24, 25 µs | 25, 25 µs |
| GET, 190-byte query | 29, 30 µs | 30, 31 µs |
| login, 100 bytes | 80, 91 µs | 64, 66 µs |
| JSON, 7 bytes | 47, 47 µs | 48, 50 µs |
| form, 2 KB | 107, 146 µs | 113, 135 µs |
| upload, 9 parts | 119, 155 µs | 142, 176 µs |

## 2026-12-28: base64 opened in the whole body (engine 17, rules 441 to 443)

The scanner and the search alone, a body in 16 KB pieces, the best of 7 (300 for the two small
ones), one core at 2.6 GHz. Without and with the three rules (504 needles in 42 legs, once and
twice in base64); a request in flight held 3 to 7 KB and holds 9 to 22.

| Body | 135 rules | 138 rules |
|---|---:|---:|
| a login, 23 bytes | 9 µs | 12 µs |
| a form, 4 KB | 75 µs | 114 µs |
| a form, 1 MB of words | 11.3 ms | 21.1 ms |
| a form, 1 MB of base64 | 13.4 ms | 38.7 ms |
| JSON, 1 MB of words | 5.9 ms | 19.5 ms |
| JSON, 1 MB of base64 | 6.6 ms | 31.5 ms |
| a photo, 1 MB | 7.2 ms | 13.2 ms |
| a text file, 1 MB | 9.1 ms | 17.1 ms |

- **The first form took 40 ms a MB on everything,** a photo too. What made it 3 to 8 times
  cheaper: whole groups of four at a time, short values never decoded, the small pieces of a
  form decoded together, and no reading of a photo as if all of it were base64.

## 2026-12-28: bans, denies and lockdowns, Lua against native

**What:** one question to the list, answered by CFM's Lua (its shared dict or its worker's table)
and by `cfm_tables` (NATIVE-TABLES.md, T1), through LuaJIT's FFI. 4,560 bans, 60 of them IPv6
/64s; 5 client denies.

**Where:** cfm-edge 1.31.11, one worker on a shared machine (Xeon at 2.6 GHz), thread CPU clock,
the best of five loops. The Lua's figures are of the build before, without the comparison.

| Question | Lua | Native |
|---|---|---|
| Is this client banned? (no) | 295 ns | 71 ns |
| The same, an IPv6 client | not measured | 0.14 µs |
| Does a client deny match? (no) | 755 to 795 ns | 120 ns |
| Was this clearance taken back? (no) | 123 ns | 38 ns |
| Is the vhost in lockdown? (none is) | 27 ns | 16 ns |

While the two are compared, a question costs 0.35 to 0.6 µs more than the Lua's alone.

**What it does not show:** a gain anybody would notice. All of it together is about a thousandth of
one core for the fleet; the reason for the move is an edge without Lua.

## 2026-12-29: the first six rules without their Lua

**What:** the CPU time of one `waf.check()` with every rule at `native`, before and after CFM took
out the Lua of rules 104, 336, 410, 413, 602 and 612. As in "2026-12-27", in one run: three
edges with one cfm-edge (1.31.11, engine 18), one with CFM's Lua before the change and two with it after.

| Request | Before | After | After, again |
|---|---:|---:|---:|
| GET, short query | 24 µs | 23 µs | 24 µs |
| GET, 190-byte query | 29 µs | 28 µs | 28 µs |
| GET, a bot of no name | 25 µs | 24 µs | 25 µs |
| GET, a file of secrets (104) | 29 µs | 30 µs | 30 µs |
| JSON, 7 bytes | 46 µs | 47 µs | 47 µs |
| XML-RPC call, small | 50 µs | 51 µs | 52 µs |
| POST, a bot of no name | 132 µs | 135 µs | 132 µs |

**No change**, as expected: at `native` that Lua ran on one clean request in 64. A first version
cost 2 µs on every GET, for one function call on the path of each request, and was changed for
it. The gain comes when the last rule's Lua goes, and with it the texts it prepares.

From here on the column "lua" of `make bench-waf` is no longer the Lua alone: these six rules
are the engine's there too.

## 2026-12-29: 32 more rules without their Lua

**What:** as the section "the first six rules without their Lua" above, for the other rules on a
request's path, headers and query (CFM's `edge-native/0010-waf-query-header-rules`): one
cfm-edge (1.31.11, engine 18), every rule at `native`, one edge with CFM's Lua before the change and two
with it after. Two runs; the second did not repeat every row.

| Request | Before | After | After, again | Second run |
|---|---:|---:|---:|---|
| GET | 26 µs | 23 µs | 24 µs | |
| GET, short query | 29 µs | 26 µs | 25 µs | 25 → 22, 23 µs |
| GET, 190-byte query | 30 µs | 28 µs | 28 µs | 30 → 28, 27 µs |
| GET, 8 KB query | 476 µs | 468 µs | 463 µs | |
| GET, a bot of no name | 27 µs | 25 µs | 24 µs | 26 → 24, 24 µs |
| GET, 980 headers | 118 µs | 122 µs | 125 µs | 113 → 108, 108 µs |
| JSON, 7 bytes | 50 µs | 50 µs | 49 µs | |
| XML-RPC call, small | 60 µs | 59 µs | 60 µs | |
| login, 100 bytes | | | | 75 → 76, 73 µs |
| upload, 9 parts | | | | 120 → 117, 121 µs |

**2 to 3 µs less on a GET**, about a tenth. Not the detectors, which ran on one clean request in 64:
`check()` no longer reads each of these rules' mode when the engine has said that nothing hit, makes
three functions less a request, and a smaller table. **Nothing that can be told apart on a POST.**

## 2026-12-29: 28 more rules without their Lua, those that read a body

**What:** as the two sections above, for the rules on a request's query and the start of its body
(CFM's `edge-native/0011-waf-query-body-rules`): one cfm-edge (1.31.11, engine 18), every rule at
`native`, one edge with CFM's Lua before the change and two with it after. A second run repeated
some rows.

| Request | Before | After | After, again | Second run |
|---|---:|---:|---:|---|
| GET, short query | 23 µs | 21 µs | 19 µs | 24 → 22, 20 µs |
| GET, 190-byte query | 27 µs | 26 µs | 24 µs | 26 → 25, 25 µs |
| GET, 8 KB query | 489 µs | 486 µs | 481 µs | |
| GET, a bot of no name | 22 µs | 22 µs | 21 µs | |
| GET, 980 headers | 103 µs | 96 µs | 100 µs | 114 → 104, 105 µs |
| JSON, 7 bytes | 46 µs | 45 µs | 44 µs | 47 → 46, 46 µs |
| Magento cart JSON | 52 µs | 52 µs | 50 µs | |
| XML-RPC call, small | 51 µs | 49 µs | 48 µs | 58 → 52, 54 µs |
| login, 100 bytes | 68 µs | 62 µs | 61 µs | 93 → 77, 87 µs |
| form, 2 KB | 103 µs | 99 µs | 99 µs | 133 → 131, 147 µs |
| form, 36 KB | 678 µs | 678 µs | 677 µs | 745 → 749, 714 µs |
| form, 1000 fields | 336 µs | 334 µs | 330 µs | |
| form, 32 KB base64 | 1.32 ms | 1.32 ms | 1.30 ms | |
| JSON, 38 KB | 526 µs | 514 µs | 517 µs | |
| Magento REST, 32 KB | 537 µs | 526 µs | 525 µs | |
| upload, 9 parts | 167 µs | 168 µs | 158 µs | 144 → 133, 144 µs |
| multipart, 300 parts | 502 µs | 493 µs | 486 µs | |
| photo, 200 KB | 510 µs | 521 µs | 523 µs | |

**1 to 4 µs less on a GET and on a small POST; on the large ones nothing that can be told apart.**
What a large body costs in `check()` now is the rules on uploads and whole bodies and the CVEs' text.
**The verdicts:** 127,500 requests (CFM's recorded ones and random mixes with bodies, four seeds; and
25,000 more with another `body_scan_budget`), these rules by the Lua on one side and by the engine on the
other: the same, but for one request with a lookup in each of two headers, of which 328 may name either.

## 2026-12-29: 63 more rules without their Lua, those on a body and the CVE rules

**What:** as the sections above, for the rules on a body's bytes and on `cfm_body`'s facts together with
10001 to 10045 (CFM's `edge-native/0012-waf-body-rules` and `0013-waf-cve-rules`): one cfm-edge (1.31.11,
engine 18), every rule at `native`, one edge with CFM's Lua before the change and two with it after; twice.
Of a clean body the Lua ran for one in 64; of a hit always, beside the engine. In brackets: the rule
that hits. New rows: photos of three sizes, five at once, a post with HTML, and hits.

| Request | Before | After | After, again | Second run |
|---|---:|---:|---:|---|
| GET | 21 µs | 19 µs | 18 µs | 16 µs → 15 µs, 16 µs |
| GET, short query | 22 µs | 20 µs | 19 µs | 21 µs → 19 µs, 20 µs |
| GET, Greek search | 19 µs | 17 µs | 16 µs | 18 µs → 16 µs, 17 µs |
| GET, 190-byte query | 22 µs | 20 µs | 19 µs | 26 µs → 24 µs, 25 µs |
| GET, a long token | 25 µs | 23 µs | 22 µs | 27 µs → 25 µs, 27 µs |
| GET, 8 KB query | 409 µs | 384 µs | 370 µs | 425 µs → 409 µs, 384 µs |
| GET, 980 headers (609) | 90 µs | 83 µs | 82 µs | 86 µs → 81 µs, 82 µs |
| GET, a bot of no name | 19 µs | 17 µs | 16 µs | 21 µs → 19 µs, 21 µs |
| POST, a bot of no name (201) | 90 µs | 73 µs | 72 µs | 96 µs → 72 µs, 73 µs |
| GET, a file of secrets (104) | 24 µs | 21 µs | 20 µs | 25 µs → 22 µs, 24 µs |
| login, 100 bytes (501) | 50 µs | 34 µs | 33 µs | 50 µs → 32 µs, 34 µs |
| XML-RPC call, small (512) | 41 µs | 34 µs | 33 µs | 41 µs → 32 µs, 33 µs |
| JSON, 7 bytes | 46 µs | 29 µs | 27 µs | 45 µs → 26 µs, 28 µs |
| Magento cart JSON | 51 µs | 33 µs | 31 µs | 44 µs → 26 µs, 28 µs |
| form, 2 KB | 86 µs | 68 µs | 65 µs | 83 µs → 66 µs, 68 µs |
| form, 36 KB | 589 µs | 657 µs | 594 µs | 709 µs → 660 µs, 666 µs |
| form, 1000 fields | 267 µs | 223 µs | 236 µs | 309 µs → 261 µs, 272 µs |
| form, 32 KB base64 | 1.11 ms | 1.03 ms | 1.23 ms | 1.09 ms → 1.08 ms, 1.22 ms |
| JSON, 38 KB | 463 µs | 413 µs | 422 µs | 528 µs → 455 µs, 481 µs |
| Magento REST, 32 KB | 533 µs | 487 µs | 499 µs | 530 µs → 485 µs, 469 µs |
| upload, 9 parts | 99 µs | 68 µs | 76 µs | 89 µs → 64 µs, 66 µs |
| multipart, 300 parts | 398 µs | 349 µs | 323 µs | 474 µs → 422 µs, 431 µs |
| photo, 20 KB | 304 µs | 291 µs | 264 µs | 354 µs → 347 µs, 323 µs |
| photo, 200 KB | 430 µs | 364 µs | 360 µs | 472 µs → 399 µs, 387 µs |
| photo, 3 MB | 507 µs | 470 µs | 481 µs | 516 µs → 518 µs, 522 µs |
| 5 photos, 20 KB each | 395 µs | 374 µs | 363 µs | 432 µs → 408 µs, 376 µs |
| post with HTML, 30 KB | 184 µs | 162 µs | 151 µs | 210 µs → 180 µs, 180 µs |
| a PHP file uploaded (402) | 48 µs | 41 µs | 38 µs | 47 µs → 38 µs, 40 µs |
| PHP in a form (404) | 72 µs | 34 µs | 32 µs | 82 µs → 38 µs, 40 µs |

**A small POST costs 10 to 20 µs less, a hit up to half; a GET 1 to 3 µs less or the same.** On large bodies the
runs differ by more than the change does: the form of 32 KB base64 reads 1.03 and 1.23 ms on two edges
with the same Lua. It is `check()` alone: what the engine takes to read the body while it passes is in
neither column, and did not change.

**The verdicts:** about 200,000 requests on the two groups together, and 340,000 on them apart before they were
joined (CFM's recorded ones, changed copies of them, uploads and code put together at random; sent whole,
chunked, and handed over as a POST put back after a challenge), these rules by the old Lua on one side: no
difference but in the uploads that `NATIVE-WAF.md`, "How it ended", lists, in a body with its own delimiter in a
file (420 blocks it), and of several files that hit, which one is named. The comparison found one mistake in
the change itself, which no test of CFM's had seen (where the held blocks begin); it is fixed and tested there.

## 2026-12-29: the last three rules without their Lua (501, 502, 512)

**What:** as above, with CFM as it was that day in one column (the engine decided, the Lua of the rules that count
stood behind it and was compared on one request in 64) and without any rule's Lua in the other. The same cfm-edge
(engine 18) ran both. The machine was slower that hour than in the sections above: compare the columns only.

| Request | without | before | change | Hit by |
|---|---:|---:|---:|---|
| GET | 17 µs | 17 µs | +1 % | - |
| GET, 190-byte query | 24 µs | 24 µs | +1 % | - |
| GET, 980 headers | 93 µs | 100 µs | -7 % | 609 |
| login, 100 bytes | 80 µs | 80 µs | +1 % | 501 |
| XML-RPC call, small | 62 µs | 77 µs | -19 % | 512 |
| form, 2 KB | 146 µs | 144 µs | +2 % | - |
| JSON, 38 KB | 498 µs | 522 µs | -5 % | - |
| multipart, 300 parts | 514 µs | 474 µs | +8 % | - |
| photo, 200 KB | 458 µs | 461 µs | -1 % | - |
| a PHP file uploaded | 112 µs | 125 µs | -11 % | 402 |
| PHP in a form | 41 µs | 45 µs | -10 % | 404 |

**Nothing that can be told from the noise** (28 requests, -19 % to +8 %): since the engine decides, the Lua behind it
cost only the sampled requests, and the first quartile leaves those out. What went is code, 1,300 lines of it.

**The verdicts:** 9,398 to 16,217 requests a run on a running edge, bursts of logins from IPv4 and IPv6 clients among them, and
480,000 random ones in an independent review: no difference.

## 2026-12-29: 34,697 labelled requests, the engine against the last Lua that had every rule

**What:** BlazeHTTP's 658 attacks and 33,219 benign requests and GoTestWAF's 679 and 141, each as a request of its
own. On one side a running cfm-edge (engine 18) with CFM as it was that day, where no rule has a Lua. On the other
CFM's Lua of the evening before, the last that had them, by the runner of that time (LuaJIT, no nginx). The rules and their modes were the same.

| | requests | the engine | the Lua |
|---|---:|---:|---:|
| BlazeHTTP, attacks caught (block or challenge) | 657 | 221 (33.6 %) | 221 |
| of them blocked | | 126 (19.2 %) | 126 |
| BlazeHTTP, benign held up | 33,219 | 203 (0.61 %) | 204 |
| GoTestWAF, attacks caught | 678 | 156 (23.0 %) | 156 |
| of them blocked | | 30 (4.4 %) | 30 |
| GoTestWAF, benign held up | 141 | 1 | 1 |

(One attack of each is refused by nginx itself.)

**One decision differs:** a benign POST in protobuf, whose body the edge does not read and the runner did. Five more
requests got a hit that only logs, of rules the Lua never had or the runner did not run.

**What it does not show:** how good the rules are. That is the first column, and cfm's `docs/waf.md` ("Labelled
corpora") reads it. The move changed nothing in it, which was the point. `make waf-corpus` runs it again.

## 2026-12-29: a long body asked about twice (`body_scan_wide`)

**What:** as above, one `waf.check()` in microseconds, CFM before and with `body_scan_wide`: a body longer than the rules
read is asked about once more with the 32 KB the edge holds, for the log only, while that is a burn-in. The same
cfm-edge (engine 18) ran both.

| Request | with | before | change |
|---|---:|---:|---:|
| login, 100 bytes | 55 µs | 54 µs | +1 % |
| form, 2 KB | 84 µs | 82 µs | +3 % |
| JSON, 38 KB | 504 µs | 506 µs | 0 % |
| form, 36 KB | 1.29 ms | 0.72 ms | +80 % |
| form, 32 KB base64 | 2.53 ms | 1.27 ms | +99 % |
| multipart, 300 parts | 880 µs | 520 µs | +69 % |
| photo, 200 KB | 898 µs | 504 µs | +78 % |

**The verdicts:** 31,354 requests on a running edge: but for the new hits, which only log, no difference.

**It is paid where the body is long:** a form over 8 KB, multipart and XML over 16, text over 2. JSON was read to 32 KB
already. Of 731,000 forms of a day on four nodes 1.7 % were over 8 KB. Reading 32 KB in one question instead, which is what comes after the
burn-in, cost a form nothing that could be told from the noise and a photo 0.1 to 0.2 ms.

## 2026-12-29: six rules' shapes in 32 KB of a body (rule 444)

**What:** as above, one `waf.check()`, CFM with and without its rule 444: what 431, 434 and 436 to 439 look for in the
first 2 KB of a POST body, looked for in its first 32 KB, for the log only. The same cfm-edge (engine 18) ran both.

| Request | with | without | change |
|---|---:|---:|---:|
| JSON, 38 KB | 522 µs | 523 µs | 0 % |
| form, 36 KB | 1.29 ms | 1.30 ms | -1 % |
| post with HTML, 30 KB | 205 µs | 182 µs | +12 % |
| photo, 20 KB | 642 to 673 µs | 572 to 578 µs | +12 to 16 % |
| photo, 200 KB | 954 to 975 µs | 808 to 832 µs | +17 to 18 % |
| 5 photos, 20 KB each | 882 µs | 736 µs | +20 % |

**A GET, a login, a small form:** no difference. The first run had them 1 to 2 µs slower with the rule; with the two sides
swapped they were alike, so that was the run. A small change is measured both ways round.

**Written against it:** the worst 32 KB found for its ten shapes cost 0.5 ms more (the engine alone, linear in the
body's length), and of the budget a request has, 3.1 of 4.2 million steps with every rule together.

**The verdicts:** 38,960 requests on a running edge and 34,697 labelled ones: but for its own hits, no difference.

## 2026-12-29: template injection in a query and a body (rules 445 and 446)

**What:** as above, one `waf.check()`. Now: CFM with its rules 445, 446, 605's look at the path and 444's at a form's
decoded text, on the engine that keeps the decoded text of a body's first 32 KB. Before: CFM and the engine as
they were released that day.

| Request | now | before | change |
|---|---:|---:|---:|
| GET | 19 µs | 18 µs | +2 % |
| GET, short query | 20 µs | 20 µs | +0 % |
| GET, 8 KB query | 490 µs | 469 µs | +4 % |
| login, 100 bytes | 45 µs | 43 µs | +5 % |
| JSON, 7 bytes | 31 µs | 31 µs | +2 % |
| form, 2 KB | 108 µs | 97 µs | +11 % |
| form, 36 KB | 1.31 ms | 1.35 ms | -3 % |
| form, 1000 fields | 416 µs | 356 µs | +17 % |
| form, 32 KB base64 | 2.51 ms | 2.56 ms | -2 % |
| JSON, 38 KB | 635 µs | 586 µs | +8 % |
| Magento REST, 32 KB | 602 µs | 574 µs | +5 % |
| photo, 20 KB | 806 µs | 699 µs | +15 % |
| photo, 3 MB | 1.10 ms | 1.03 ms | +7 % |
| post with HTML, 30 KB | 326 µs | 254 µs | +29 % |

- A request without a body pays nothing: rule 445 does not run on an ordinary one.
- A large body pays up to 0.11 ms, most of it rule 446's look at what 444 does not decode: JSON, and a multipart form.
  With the sides swapped the difference is the same. The smaller rows differ by the machine's noise from run to run.
- The first version cost 0.2 to 0.6 ms on a large form. What helped: one leg for each opening character instead of a
  long word list, a form read through the text already decoded, and that text kept between rules.
- **The answers:** 31,732 generated requests before and after, no difference but the new hits. Of the labelled corpora
  (above), 7 of 7 CRLF requests are said now (before 0), 9 of 24 of template injection (before 4, by rule 335) and 9 of 24
  server-side includes (before 0). The benign requests held up are the same 203 of 33,219 and 1 of 141.

## 2026-12-30, night: what a request costs a node, before the flow moves

**What:** the CPU of all of nginx's workers over 45 s, divided by the requests of the same 45 s: TLS, compression, the WAF, the Lua, everything. And
how long a GET is in the flow (`cfm.lua`) before it goes to the site. The start for `NATIVE-FLOW.md`: `tools/edge-cost.sh`.

**Where:** the 8 nodes, once, between 20:30 and 21:30 (Athens), cfm-edge 1.31.11-20261230.172809, cfm 2026.12.30-1.183052.

| Node | Requests/s | CPU a request | Of a core | Static | GETs of the flow under 1 ms | The others, on average |
|---|---:|---:|---:|---:|---:|---:|
| orion | 77 | 1.63 ms | 12.5 % | 50 % | 42 % | 1.1 ms |
| titan | 75 | 1.27 ms | 9.5 % | 51 % | 55 % | 1.0 ms |
| rigel | 153 | 0.87 ms | 13.3 % | 77 % | 36 % | 1.2 ms |
| mars | 52 | 2.65 ms | 13.9 % | 30 % | 39 % | 1.2 ms |
| earth | 38 | 2.93 ms | 11.2 % | 33 % | 28 % | 1.3 ms |
| qualityweb | 47 | 4.10 ms | 19.2 % | 43 % | 45 % | 2.0 ms |
| virgo | 18 | 5.40 ms | 9.7 % | 26 % | 36 % | 2.1 ms |
| speedhost | 11 | 1.01 ms | 1.1 % | 56 % | 80 % | 1.0 ms |

Together 21,199 requests, 1.9 ms each, 0.9 of a core. LuaJIT was 7.6 % of the workers' CPU on titan (`perf`, 1,311 samples in 45 s, the same evening).

**What it does not show:** 45 s are one moment, and what a request costs follows what is asked for (a node with few static files pays more). A change of
a tenth of a millisecond drowns in that. It is there to catch a large mistake; whether the native side is slower is asked in a container, both sides in one run.

## 2026-12-30, night: a static file without Lua

**What:** the whole edge with CFM's real configuration, with `cfm_flow static` (`NATIVE-FLOW.md`, step 1) and as it was before, when a few lines of Lua
decided there. The CPU of a request in nginx's worker.

**Where:** `make bench-flow BASE_DIR=`, a Debian 13 container on a build machine with 4 cores (Xeon at 2.6 GHz), one cfm-edge (1.31.11, engine 22) for both
sides. The site and the daemon answer at once.

| Request | Now | Before | |
|---|---:|---:|---:|
| static file | 214 µs | 238 µs | −10 % |
| static file, TLS | 1239 µs | 1271 µs | −2 % |
| static file, from the cache | 98 µs | 141 µs | −30 % |
| static file, a banned client | 62 µs | 80 µs | −22 % |
| POST to a static file's name | 537 µs | 556 µs | −3 % |
| page, the daemon asked | 1615 µs | 1610 µs | 0 % |
| page, the daemon's answer kept | 1508 µs | 1493 µs | +1 % |
| page, a banned client | 148 µs | 173 µs | −15 % |
| page, refused by the daemon | 505 µs | 519 µs | −3 % |
| form, 2 KB | 1836 µs | 1843 µs | 0 % |

**20 to 40 µs less for a static file.** Two runs before it said the same of the first and the third row (−10 and −11 %, −24 and −21 %). Pages did not change, so what they
show is the noise: up to 3 % in most rows, up to 15 % either way in "page, a banned client".

**What it does not show:** what a node saves. With TLS to the site, as most are asked, most of the time is that handshake; and the header filter's Lua still runs for
every request.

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

## 2026-12-30: each verdict on a hit, asked of the engine too

**What:** CFM decides on the WAF's hits in Lua (`check()`), and from now on asks the engine's own judge about the same hits and
compares (`cfm_waf_judge_v1`, engine 20; `NATIVE-WAF-DECIDE.md`, step 3). What the comparison costs, and whether the two agree.

**Where:** `make bench-waf`, a Debian 13 container on a build machine with 4 cores (Xeon at 2.6 GHz), the same cfm-edge
(engine 20) on both sides; before is CFM's main of that day, which does not compare.

| Request | Compared | Before | | Hit by |
|---|---:|---:|---:|---|
| GET | 22 µs | 23 µs | −3 % | - |
| GET, 8 KB query | 536 µs | 536 µs | 0 % | - |
| form, 36 KB | 1.61 ms | 1.61 ms | 0 % | - |
| photo, 200 KB | 1.27 ms | 1.28 ms | −1 % | - |
| GET, a file of secrets | 36 µs | 26 µs | +10 µs | 104 |
| XML-RPC call, small | 67 µs | 55 µs | +12 µs | 512 |
| login, 100 bytes | 71 µs | 56 µs | +15 µs | 501 |
| POST, a bot of no name | 129 µs | 113 µs | +16 µs | 201 |
| a PHP file uploaded | 122 µs | 101 µs | +21 µs | 402 |
| GET, 980 headers | 102 µs | 81 µs | +21 µs | 609 |
| PHP in a form | 95 µs | 68 µs | +27 µs | 404 |

A request without a hit pays nothing: it is not judged. One with a hit pays 8 to 27 µs, for as long as both decide; it is gone
with the Lua's own decision.

**Whether they agree:** 21,248 verdicts in the comparison before that (27,478 requests, 135 of the 142 rules hit), 21,600 in the
timing itself, 608 on BlazeHTTP's and GoTestWAF's labelled requests (`make waf-corpus`, 34,697 of them): no difference. The counts are of
whole batches of 32.

**What it does not show:** what of CFM's settings the nodes use, for each edge here has those that ship, no excludes and no panel's host. That is
what the comparison on the nodes is for.

## 2026-12-30, evening: the engine decides, against the Lua

**What:** the whole check with CFM's `WAF_JUDGE = native`, one call into the engine for the rules and the verdict (`cfm_waf_decide_v1`, engine 21;
`NATIVE-WAF-DECIDE.md`, step 4), against the Lua deciding on the engine's hits (`WAF_JUDGE = lua`, what every node did until this day).

**Where:** `NOW_JUDGE=native BASE_JUDGE=lua make bench-waf`, a Debian 13 container on a build machine with 4 cores (Xeon at 2.6 GHz), the same
cfm-edge and the same CFM on both sides. The machine was not as quiet as in the section above: compare the columns, not the sections.

| Request | The engine | The Lua | | Hit by |
|---|---:|---:|---:|---|
| GET | 21 µs | 24 µs | −12 % | - |
| GET, 190-byte query | 26 µs | 30 µs | −14 % | - |
| GET, 8 KB query | 479 µs | 588 µs | −19 % | - |
| GET, a file of secrets | 28 µs | 33 µs | −13 % | 104 |
| login, 100 bytes | 81 µs | 87 µs | −8 % | 501 |
| XML-RPC call, small | 86 µs | 90 µs | −5 % | 512 |
| form, 2 KB | 127 µs | 126 µs | +1 % | - |
| form, 36 KB | 1.79 ms | 1.79 ms | 0 % | - |
| photo, 200 KB | 1.38 ms | 1.39 ms | −1 % | - |
| a PHP file uploaded | 105 µs | 105 µs | 0 % | 402 |
| PHP in a form | 84 µs | 81 µs | +4 % | 404 |

A body's time is its rules', which were native already.

**Whether they agree:** 36,040 requests, no difference: every hit, the headline, and what a client gets who has solved a challenge. Each request
that hit was asked again with that rule excluded, with the WAF switched off by the site's owner, and on a panel's host. The engine had a verdict on each.

## 2026-12-30, night: without the Lua behind it

**What:** the whole check of a CFM whose Lua has no verdict of its own (`NATIVE-WAF-DECIDE.md`, step 5: `cfm_waf.lua` of about 530 lines), against the CFM
before it, where the engine decided too but the Lua was still there (`WAF_JUDGE = native`).

**Where:** `BASE_JUDGE=native make bench-waf`, a Debian 13 container on a build machine with 4 cores (Xeon at 2.6 GHz), the same cfm-edge (engine 22) on
both sides.

| Request | Without the Lua | With it | | Hit by |
|---|---:|---:|---:|---|
| GET | 17 µs | 21 µs | −22 % | - |
| GET, 190-byte query | 21 µs | 26 µs | −18 % | - |
| GET, 8 KB query | 433 µs | 441 µs | −2 % | - |
| GET, a file of secrets | 21 µs | 26 µs | −22 % | 104 |
| login, 100 bytes | 55 µs | 56 µs | −3 % | 501 |
| XML-RPC call, small | 55 µs | 56 µs | −3 % | 512 |
| form, 2 KB | 118 µs | 120 µs | −2 % | - |
| form, 1000 fields | 462 µs | 440 µs | +5 % | - |
| form, 36 KB | 1.60 ms | 1.66 ms | −4 % | - |
| photo, 200 KB | 1.30 ms | 1.29 ms | +1 % | - |
| a PHP file uploaded | 71 µs | 73 µs | −3 % | 402 |
| PHP in a form | 59 µs | 60 µs | −2 % | 404 |

About 4 µs a request go, which is much for a page view and nothing for a body. The other 17 requests lie between −22 % and +1 %; the form of 1,000 fields
runs the same rules on both sides, so its +5 % is taken for the measurement's own spread, and was not looked into further.

**Whether they agree:** 31,799 requests against the Lua's own verdict (`BASE_JUDGE=lua`), 134 of the 142 rules hit: no difference. BlazeHTTP's and
GoTestWAF's labelled requests (34,697): no answer changed.

## 2026-12-31: a request's first steps, by cfm-edge itself (`cfm_flow front`, NATIVE-FLOW.md step 2)

`make bench-flow`, 4 cores, one worker; "before" is CFM's main of the day on the same cfm-edge. CPU a request, first quartile of 24 batches of 60:

| Request | Lua | cfm-edge (`on`) | change | `compare`, against its own run's Lua |
|---|---:|---:|---:|---:|
| page, a banned client | 111 µs | 72 µs | -35 % | +19 % |
| `/.well-known/` file | 122 µs | 88 µs | -28 % | +2 % |
| page, a crawler of the bypass list, TLS | 1,172 µs | 1,110 µs | -5 % | +2 % |
| page, refused by the daemon | 464 µs | 439 µs | -5 % | +3 % |
| page, the daemon's answer kept, TLS | 1,401 µs | 1,365 µs | -3 % | +1 % |
| page, the daemon asked, TLS | 1,475 µs | 1,481 µs | 0 % | 0 % |
| form, 2 KB, TLS | 1,628 µs | 1,650 µs | +1 % (noise) | - |
| static file | 141 µs | 139 µs | -2 % (its way did not change) | - |

Nothing costs more with `on`, beyond the noise. `compare` runs both sides, and a refused client shows it most.

## 2026-12-31: what is excluded from the WAF, without the Lua

**What:** the whole edge with a CFM whose Lua no longer keeps and matches the list of WAF excludes (`NATIVE-WAF-EXCLUDES.md`, step X2), against the CFM before it, which did and compared cfm-edge's
answer with its own (X1). Nine excludes, the most that a node has.

**Where:** `make bench-flow BASE_DIR=`, twice, a Debian 13 container on a build machine with 4 cores (Xeon at 2.6 GHz), one cfm-edge (engine 22) for both sides.

| Request | Change, first run | second run |
|---|---:|---:|
| page, the daemon asked | −1 % | −2 % |
| page, the daemon's answer kept | −1 % | 0 % |
| page, refused by the daemon | −5 % | +4 % |
| form, 2 KB | −3 % | −1 % |
| static file, which asks nothing about excludes | 0 % | −1 % |

**No difference that this can show.** A page is 1.3 to 1.7 ms here, and what went is a few µs of it (4.5 µs for the Lua's match with nine entries, measured alone, against under 0.2 µs). Rows that the change cannot
touch moved by up to 6 %, so that is the noise. It is not slower, and that was the question.

A list written again, as the daemon does every minute, is compared instead of read: 4 ms instead of 11 for 0.9 MB, in the crate's own test. A node's list has some hundred bytes.

## 2026-12-31: engine 23, five rules more

`make bench-waf` on a cloud machine with 4 CPUs (Xeon 2.1 GHz), one worker: engine 23 both times, with CFM's 147 rules (105, 448, 10046, 10047 and 10048 are new, all `logonly`) and
with the 142 before them. The CPU of the whole check:

| Request | 147 rules | 142 rules |
|---|---:|---:|
| GET | 15 µs | 14 µs |
| GET, 8 KB query | 492 µs | 359 µs |
| login, 100 bytes | 42 µs | 38 µs |
| form, 2 KB | 93 µs | 91 µs |
| form, 1000 fields | 620 µs | 406 µs |
| form, 36 KB | 1.60 ms | 1.48 ms |
| JSON, 38 KB | 601 µs | 589 µs |
| photo, 20 KB | 853 µs | 707 µs |

What costs is a query or a body longer than its texts are read: there the rules on arguments cannot be left out unasked. Made to cost the most, they add up to 4 ms to a request
(`args::BUDGET`), and as much again where rule 448 asks twice; a first version without that budget added 11 to 24. Not shown: engine 22 against 23 with the same rules.

## 2026-12-31: asking the daemon, by cfm-edge itself (`cfm_ask`, NATIVE-FLOW.md step 3)

`make bench-flow`, 4 cores, one worker; "before" is CFM's main of the day on the same cfm-edge, whose Lua asks. CPU a request, first quartile of 24
batches of 60. Two or three runs each where a range is given:

| Request | cfm-edge asks (`on`) | `compare` | with step 2 `on` too |
|---|---:|---:|---:|
| page, the daemon asked, TLS (1,550 µs) | 0 % | +4 % | -2 % |
| page, the daemon's answer kept, TLS (1,430 to 1,520 µs) | +1 to +3 % | -3 % | 0 % |
| page, refused by the daemon (480 to 550 µs) | -4 % | -1 % | -13 % |
| form, 2 KB, TLS (1,670 to 1,790 µs) | 0 to +5 % | - | - |

No gain, and no loss beyond the noise, whose size the form shows: +5, +2 and 0 % in three runs of the same. The time until the answer did not change either. What
a kept answer costs was then cut a little (the parts of the question that are not in its key are no longer read for it), after these runs.

## 2026-12-31: a POST through a challenge, kept by cfm-edge itself (`cfm_post`, NATIVE-FLOW.md step 4)

`make bench-flow`, 4 cores, one worker; "before" is CFM's main of the day on the same cfm-edge, whose Lua keeps it. CPU a request, first quartile of 24
batches of 60. Two runs, and one of `compare`, which does both:

| Request | cfm-edge keeps it (`on`) | `compare` |
|---|---:|---:|
| challenged form, 2 KB, TLS (670 to 720 µs) | -4 and +3 % | +6 % |
| challenged form, 300 KB, TLS (10 ms) | -10 and -10 % | - |
| challenged form, 2 KB, and back, TLS (2,330 to 2,400 µs for both requests) | -1 and +2 % | +3 % |

A small form costs the same. A large one is no longer written as base64 inside JSON. The first version looked through all of its memory for every form and was 6 %
slower for the small one; it stops now when it has the room.

## 2026-12-31: engine 24, what a rule does on one site

`make bench-waf` (seed 1): 38,177 requests on a site without a mode of its own, engine 23 against 24, no verdict differs. The whole check, by request: 26 of 29 within
±4 % and three off by 5 to 7 % both ways (a small XML-RPC call -7 %, a PHP file uploaded +5 %, five photos +7 %). A first run, with other tests on the machine, had +7
to +11 % on six small POSTs that this one has between -7 and +5 %: noise.

A site with a mode asks the judge twice, first as if it had none. That costs only a request that hits a rule: the judge alone, with 159 hits on one request, which no
request has, took 2.3 ms instead of 11 µs.

## 2026-12-31, evening: three rules more on engine 23

`make bench-waf` on a cloud machine with 4 CPUs, one worker, the same cfm-edge both times: CFM's 150 rules (340, 341 and 10049 are new) and the 147 before
them. The CPU of the whole check:

| Request | 150 rules | 147 rules |
|---|---:|---:|
| GET | 16 µs | 15 µs |
| GET, 8 KB query | 569 µs | 548 µs |
| form, 2 KB | 149 µs | 127 µs |
| form, 1000 fields | 922 µs | 636 µs |
| form, 36 KB | 2.06 ms | 1.62 ms |
| JSON, 38 KB | 1.13 ms | 590 µs |
| post with HTML, 30 KB | 508 µs | 352 µs |

The microsecond on a page view is other rules that are asked more often: the lists of words share 128 groups, of which the texts' lists fill nearly all
(`tests/heads.rs`, `what_runs_on_a_visitors_request`). The next rules on texts want more groups first.

## 2026-12-31, night: rules 449, 450 and 451 (engine 24)

`make bench-waf` on a cloud machine with 4 CPUs and nothing else running, one worker, the same cfm-edge both times: CFM's 153 rules and the 150 before them. No verdict differs.

| Request | 153 rules | 150 rules |
|---|---:|---:|
| GET | 21 µs | 21 µs |
| GET, 8 KB query | 655 µs | 651 µs |
| form, 2 KB | 138 µs | 138 µs |
| form, 1000 fields | 1.22 ms | 1.13 ms |
| form, 36 KB | 2.48 ms | 2.47 ms |
| JSON, 38 KB | 1.26 ms | 1.34 ms |
| upload, 9 parts | 143 µs | 147 µs |
| photo, 3 MB | 1.55 to 1.60 ms | 1.55 to 1.60 ms |

The photo of 3 MB had +26 and +28 % in two runs of all requests, and +1, -1 and +1 % in three of the photos alone, where CFM's main against itself has +1 %: noise.

**Cookies are what 449 costs,** and those requests have few. The engine alone (`RuleSet::ask`, a GET), the 147 rules of before 340, 341 and 10049, with these three and without:

| Cookies | with 449 | without |
|---|---:|---:|
| 144 bytes | 6.1 µs | 5.2 µs |
| 425 bytes, a shop's visitor | 9.5 µs | 7.6 µs |
| 2.8 KB | 34 µs | 23 µs |

Its first draft took each cookie apart and decoded it: 8.5, 17 and 79 µs. It looks for the words as base64 writes them instead, once through the header as it was sent.
## 2026-12-31, evening: the nodes, with steps 2 and 3 on, 4 compared, and 5.2

**What:** `tools/edge-cost.sh` (40 s) at the hour of the baseline of 2026-12-30, and from the access logs how long a GET is in the flow before it goes to the site (`luams`), 37 minutes
before (19:20 to 19:57) and after (20:05 to 20:42) the deploy of 20:02 that brought steps 4 and 5.2. cfm-edge 1.31.11-20261231.174943, cfm 2026.12.31-1.174808. 5.1 runs for no request yet.

| Node | CPU a request, 30 Dec | 31 Dec | static, then / now | In the flow, before the deploy | after | p95 | p99 |
|---|---:|---:|---:|---:|---:|---:|---:|
| orion | 1.63 ms | 1.48 ms | 50 / 49 % | 0.60 ms | 0.61 ms | 1 | 2 |
| titan | 1.27 ms | 1.22 ms | 51 / 43 % | 0.44 ms | 0.44 ms | 1 | 1 |
| rigel | 0.87 ms | 1.02 ms | 77 / 47 % | 0.38 ms | 0.37 ms | 1 | 1 |
| mars | 2.65 ms | 2.47 ms | 30 / 33 % | 0.70 ms | 0.68 ms | 2 | 2 |
| earth | 2.93 ms | 3.06 ms | 33 / 30 % | 0.76 ms | 0.76 ms | 2 | 2 |
| qualityweb | 4.10 ms | 4.24 ms | 43 / 28 % | 1.06 ms | 1.11 ms | 2 | 4 |
| virgo | 5.40 ms | 6.05 ms | 26 / 27 % | 1.17 ms | 1.10 ms | 2 | 3 |
| speedhost | 1.01 ms | 0.87 ms | 56 / 60 % | 0.20 ms | 0.23 ms | 1 | 1 |

p95 and p99 are after the deploy, in whole milliseconds; before it they were the same but for virgo's p99 (4). Of 240,261 GETs after it. Where the log still had the evening of the 30th
uncut, the same hour was 0.75 ms (orion), 0.55 (titan), 1.59 (qualityweb), 1.41 (virgo) and 0.33 (speedhost): with steps 2 and 3 on, a GET is through sooner on all five.

**What it does not show:** a gain in CPU. Four nodes are lower and four higher, by as much as one 40 s run differs from another, on New Year's Eve, with fewer static files on some. It shows
no large mistake. The containers' runs above say what each step costs.

## 2026-12-31, evening: the connections to the site's own web server (`cfm_origin`, NATIVE-FLOW.md step 6)

**The step alone.** One worker, a site on the same machine that answers at once, no TLS on either side, one visitor's connection; the CPU of the worker, 8,000 requests a row in 40 shuffled rounds. "443" is only the port: a connection
for each request, without its TLS.

| | Lua balancer | `cfm_origin` | connections for 200 requests, both |
|---|---:|---:|---:|
| port 80, a `keepalive` pool | 42.6 µs | 40.9 µs | 1 or 2 |
| port 443, no pool | 66.3 µs | 64.9 µs | 200 |

So 1.5 µs a request. **In the whole edge it does not show** (`make bench-flow`, a page without TLS, four runs, one with the sides swapped): +2 %, -1 %, +5 %, -11 % around 250 to 310 µs, which is the noise of the run. It was done to be rid of the
Lua, not for speed.

**How long a connection is worth keeping**, from the access logs of two nodes: the share of port-80 requests that find one, by how long it is kept.

| | 1 s | 2 s | 3 s | 4 s | 5 s |
|---|---:|---:|---:|---:|---:|
| virgo | 22 % | 32 % | 38 % | 42 % | 46 % |
| orion | 42 % | 57 % | 65 % | 72 % | 76 % |

A new connection to port 80 takes 0.09 ms in the mean (titan), and port 80 is 2 to 10 % of what goes to the sites. So keeping them is worth nothing that anyone would notice, and CFM keeps none since that day, on port 80 neither: the sites of an address belong to different people.

## 2026-12-31: uploads on the nodes, the Lua's WAF and the engine's

The WAF's time for an uploaded file as each node logs it, the median: with the Lua's rules, and with the engine's since 2026-12-28.

| | virgo | qualityweb | earth | orion, mars | titan, rigel | speedhost |
|---|---:|---:|---:|---:|---:|---:|
| Lua | 34 to 48 ms | 18 to 20 ms | 14 to 29 ms | 13 to 16 ms | 7 to 9 ms | 6 to 13 ms |
| engine | 2.0 to 2.7 ms | 1.9 to 2.2 ms | 1.2 ms | 0.9 to 1.1 ms | 0.6 to 0.8 ms | 0.6 to 0.7 ms |

## 2026-12-31, late: 256 groups for the texts' lists of words

What decides which rules are asked at all (`modules/cfm_waf/src/gate.rs`) had 128 groups for the words that rules look for in the texts, and CFM's lists filled nearly all of them: a list
that finds no room of its own is looked for less exactly, and rules ran that had nothing in the request. The texts have 256 now. On 44 ordinary page views (`tests/heads.rs`,
`what_runs_on_a_visitors_request`) such runs went from 144 to 44.

`make bench-waf` on a cloud machine with 4 CPUs and nothing else running, one worker, the same 156 rules of CFM both times, cfm-edge with this change against the one before. No verdict differs.

| Request | 256 groups | 128 groups |
|---|---:|---:|
| GET | 17 µs | 17 µs |
| GET, 190-byte query | 18 µs | 20 µs |
| GET, a long token | 20 µs | 24 µs |
| form, 2 KB | 107 µs | 125 µs |
| form, 36 KB | 2.02 ms | 2.28 ms |
| form, 1000 fields | 1.13 ms | 1.14 ms |
| JSON, 38 KB | 942 µs | 1.16 ms |
| post with HTML, 30 KB | 368 µs | 574 µs |
| Magento REST, 32 KB | 1.07 ms | 1.01 ms |
| upload, 9 parts | 146 µs | 126 µs |
| 5 photos, 20 KB each | 1.24 ms | 1.13 ms |
| photo, 3 MB | 1.33 ms | 1.44 ms |

A longer look at each text costs the multipart requests something (up to 20 µs on the small one, a tenth on five photos; +9 and +8 % in a second run), and no list there is told apart
better for it.

## 2027-01-01: a page of the Site Cache by cfm-edge from the first step to the last

**What:** `ONLY=page MIDDLE=on make bench-flow`, the first with the second dose of step 5.4 (`NATIVE-FLOW.md`), the other CFM's main with `cfm.lua`, both on the same cfm-edge. CPU of the worker, and the
time until the answer.

| Request | Now | Before | Two runs | Answer |
|---|---:|---:|---:|---:|
| cached page, a copy | 103 µs | 202 µs | -49 %, -54 % | 158 µs, was 242 µs |
| cached page, a client with a session (from the site) | 1010 µs | 1184 µs | -15 %, -15 % | 2138 µs, was 2343 µs |

Where `cfm.lua` has the request (`MIDDLE` not set) it costs what it did: -4 % and +1 %. **Half the cost of a page that is a copy was the Lua on its way.** The header filter's Lua, which still runs for
both, is in all of these.

## 2026-12-31, night: a GET from the first step to the last, by cfm-edge itself (NATIVE-FLOW.md step 5.4)

**What:** `ONLY=page MIDDLE=on make bench-flow`: the first has its GETs by cfm-edge to their end, the other by `cfm.lua` with steps 2 and 3 on, as on the nodes. Two runs; CPU of the worker, and the
time to the answer in the first run.

| Request | cfm-edge | `cfm.lua` | change | second run | answer |
|---|---:|---:|---:|---:|---:|
| page, the daemon asked | 1297 µs | 1479 µs | -12 % | -16 % | -6 % |
| page, the daemon's answer kept | 1223 µs | 1393 µs | -12 % | -14 % | -9 % |
| page, refused by the daemon | 249 µs | 441 µs | -43 % | -47 % | -27 % |
| page, a crawler of the bypass list (the same on both sides) | 1158 µs | 1139 µs | +2 % | -1 % | -1 % |

**What it does not show:** a node. A page is TLS, compression and nginx's proxy as well, so what is saved is the same 170 to 230 µs whatever the site does.

## 2026-12-31, night: CFM's rules read 32 KB of every body

A form was read to 8 KB, multipart and XML to 16, everything else to 2, and what stood behind was asked about in a second question, for the log only ("a long body asked about
twice"). With `body_scan_budget` at 32 KB for every type there is one question. `make bench-waf` on a cloud machine with 4 CPUs and nothing else running, one worker, the
same cfm-edge (256 groups) and the same 156 rules both times. Not on a node when this was written.

| Request | 32 KB, once | as before |
|---|---:|---:|
| GET | 16 µs | 17 µs |
| form, 2 KB | 90 µs | 91 µs |
| form, 36 KB | 764 µs | 2.08 ms |
| form, 1000 fields | 347 µs | 1.14 ms |
| form, 32 KB base64 | 2.35 ms | 4.56 ms |
| JSON, 38 KB | 868 µs | 938 µs |
| multipart, 300 parts | 556 µs | 962 µs |
| photo, 200 KB | 904 µs | 1.22 ms |
| photo, 3 MB | 1.02 ms | 1.31 ms |

**The verdicts:** of 80,037 requests on a running edge (seeds 1 and 7) 98 differ, all of long bodies: what was logged acts, more rules are named, or another block stands first. Six lose a line in the log, on a
site that excluded the rule. Of the labelled corpora four differ, all attacks behind 8 or 16 KB of padding, refused or challenged now.

**What it does not show:** how often a page, a script or SQL that somebody saves through a form is refused now where it was only logged. Those requests are not among these; the
log of the nodes tells it.

## 2027-01-01, night: rule 454 and every field alone (engine 25)

`make bench-waf` on a cloud machine with 4 CPUs and nothing else running, one worker: engine 25 with CFM's 157 rules, and engine 24 with the 156 before them, both reading 32 KB of every body.
27 of 29 requests are within ±5 %, a page view the same (16 µs). A post of 30 KB of HTML, which has comments in it, costs 446 µs instead of 329; a form of 36 KB 684 instead of 749 µs, in one run.

Of the labelled corpora, 10 attacks that nothing said a word about are logged now, and no request that is none.

## 2027-01-01, later: what the edge does now (`cfm_stats`)

`make bench-flow` with CFM before and after its `cfm_stats;`, and the cfm-edge before it (main at `3f9d3ad`) against the one with it (`patches/nginx/0010`, `stub_status`'s counters). 24 rounds of 60
requests each, the first quarter of the CPU's times:

| Request | before | now |
|---|---:|---:|
| static file | 108 µs | 109 µs |
| static file, TLS (a connection each) | 946 µs | 936 µs |
| static file, from the cache | 76 µs | 71 µs |
| page, a banned client | 63 µs | 62 µs |
| page, the daemon asked | 1219 µs | 1210 µs |
| page, refused by the daemon | 243 µs | 265 µs |
| form, 2 KB | 1458 µs | 1430 µs |

No cost that can be told from the noise. The one line that is slower was measured three times more: 270 and 263, 294 and 269, 282 and 280 µs. Nobody asked for the status while this ran; who does costs one
answer of a few KB, and for 30 s each worker's list once a second.

## 2027-01-01, later still: a hit of the WAF by cfm-edge from the first step to the last (NATIVE-FLOW.md step 5.5)

**What:** `ONLY='a hit;page, the daemon' MIDDLE=all MIDDLE_BEFORE=on make bench-flow`: the first has hits by cfm-edge, the other is a CFM from before this with `on`, as on the nodes; both on the same cfm-edge, over TLS. Three runs; CPU of the worker, and the
time until the answer, of the second. "The same client": the daemon had heard of it, so nothing is told.

| Request | Now | Before | Three runs | Answer |
|---|---:|---:|---:|---:|
| a hit that is logged | 1078 µs | 1272 µs | -17, -15, -15 % | 2277 µs, was 2506 µs |
| a hit that is logged, the same client | 1084 µs | 1249 µs | -14, -13, -15 % | 2315 µs, was 2511 µs |
| a hit that is refused | 127 µs | 300 µs | -60, -58, -40 % | 175 µs, was 424 µs |
| a hit that is refused, the same client | 112 µs | 260 µs | -50, -57, -61 % | 160 µs, was 358 µs |
| page without a hit | 1077 µs | 1096 µs | +3, -2, +4 % | 2344 µs, was 2370 µs |

**While hits are compared (`on`) each costs more**: 20 to 80 µs of CPU (+3 and +2 % where it is logged, +27 and +6 % where it is refused, two runs), for both sides are made. The whole fleet had about 12 such hits a second. A page
without one costs what it did. Not measured: a hit that is challenged (the stand-ins have no challenge page).

## 2027-01-01, later still: requests with a body by cfm-edge from the first step to the last (NATIVE-FLOW.md step 5.6)

**What:** `ONLY='form, 2 KB;login;JSON;upload;form that' MIDDLE=whole MIDDLE_BEFORE=on make bench-flow`: the first has them by cfm-edge, the other is a CFM from before this with `on`, as on the nodes; both on the same cfm-edge, over TLS.
Two runs; CPU of the worker, and the time until the answer, of the first. New rows: a login (each another client's), a script's JSON, a photo of 1 MB, a form that the WAF refuses.

| Request | Now | Before | Two runs | Answer |
|---|---:|---:|---:|---:|
| form, 2 KB | 1349 µs | 1604 µs | -16, -14 % | 2683 µs, was 2936 µs |
| login | 1236 µs | 1402 µs | -12, -12 % | 2551 µs, was 2695 µs |
| a script's JSON, 300 bytes | 1290 µs | 1496 µs | -14, -15 % | 2740 µs, was 2892 µs |
| upload, 1 MB | 9721 µs | 11038 µs | -12, -12 % | 11076 µs, was 12154 µs |
| a hit in a form that is refused | 211 µs | 486 µs | -57, -43 % | 252 µs, was 643 µs |
| challenged form, 2 KB | 379 µs | 615 µs | -38, -35 % | 584 µs, was 861 µs |
| challenged form, 2 KB, and back | 1766 µs | 2274 µs | -22, -19 % | 3448 µs, was 4025 µs |

**While they are compared (`on`)** they cost what they did, within the noise of one run: 0 % (a form), -1 % (a login), +3 % (JSON), +1 % (1 MB), +6 % (one that is refused, whose hit is compared too). A page without a body: -1 and +1 %. Not measured: an upload
whose visitor waits for ClamAV (the stand-ins have none; there the wait is ClamAV's own).

**Against the release before** (its own package, `on`; three runs, after the places that are held and the form that is kept anew): a form -12, -11, -12 %, a login -14, -13, -13 %, JSON -14, -13, -13 %, 1 MB -7, -8, -6 %, refused -40 to -45 %, a challenged form and back -17 to -20 %. A GET without a body, `on` in
both, each side first as often as the other, six runs: the daemon asked +1.0 % (± 0.8), its answer kept -1.2 % (± 0.9), a crawler +0.6 % (± 0.5), from the page cache -0.5 % (± 1.6): the same.

**What the looks and the places after the reviews cost** (`MIDDLE_BEFORE=whole`, the build before them against the one with them, six pairs, each side first as often as the other): a form +0.8 % (± 0.9), a login -0.1 % (± 0.7), 1 MB -3.6 % (± 0.2), a challenged form and back +1.1 % (± 0.6). That an upload saves 7 % in one
run above and 12 to 17 % in others is not the code's doing, as this pair shows; what of the machine it is was not looked into.

## 2027-01-02: cPanel's ports, compared and by cfm-edge itself (`cfm_flow panel`, NATIVE-PANEL.md P2)

**What:** CFM's real panel listeners (`tests/panel-conf.sh`'s edge, with its stand-ins for cPanel and the daemon) on one cfm-edge, by `$cfm_panel_mode`: `off` (`cfm_panel.lua` alone, as before), `compare` (what every node gets) and `on` (no Lua).
6,000 requests of a browser on one plain connection to 12086, five times after one that does not count; CPU of the edge's workers, the middle one of the five. One run on 4 cores, no other load.

| Request | The Lua alone | Compared | cfm-edge itself |
|---|---:|---:|---:|
| a login page at the front door, sent to the challenge (the daemon is asked) | 245 µs | 310 µs | 101 µs |
| a page that is neither the front door nor a session's (the WAF looks at it) | 233 µs | 226 µs | 121 µs |
| a page inside a session | 173 µs | 191 µs | 110 µs |
| cPanel's API | 150 µs | 186 µs | 103 µs |

Comparing costs 0 to 65 µs a request (the rows' own spread is 15 to 55 µs). These ports have some thousands of requests a day on a node, so it is not seen there. All 144,000 of `compare` ended the same. Not measured: TLS, a solved challenge, a body.

## 2027-01-02: what follows for an answer of a page that may be stored, by cfm-edge (NATIVE-FLOW.md, "Step 6")

**What:** `ONLY='cached page;page, a crawler' MIDDLE=on MIDDLE_BEFORE=on ANSWERS=on ANSWERS_BEFORE=off make bench-flow`, one CFM and one cfm-edge for both sides, over TLS: the first has the answer's cookies, its lifetime and whether it may be
stored by cfm-edge, the other by `cfm_cache.lua`. The requests themselves are cfm-edge's to their end on both. Four pairs, each side first as often as the other; CPU of the worker. New rows: a page that is fetched and stored (another address each time),
with an ad's cookie, one whose site sets a session, and a copy with an ad's cookie taken out.

| Request | cfm-edge | `cfm_cache.lua` | change | while compared (three pairs) |
|---|---:|---:|---:|---:|
| cached page, a copy | 109 µs | 114 µs | -5.2 % (± 0.9) | -1.9 % (± 1.8) |
| cached page, a copy of one with an ad's cookie | 108 µs | 110 µs | -2.3 % (± 1.3) | +1.6 % (± 2.7) |
| cached page, fetched and stored | 1133 µs | 1143 µs | -0.9 % (± 0.2) | +0.1 % (± 0.4) |
| cached page, fetched and stored without an ad's cookie | 1149 µs | 1176 µs | -2.3 % (± 0.3) | +1.0 % (± 0.6) |
| cached page, fetched and not to be stored | 1052 µs | 1062 µs | -1.0 % (± 0.2) | +1.0 % (± 0.7) |
| cached page, a client with a session (from the site) | 956 µs | 958 µs | -0.1 % (± 0.2) | 0.0 % (± 0.7) |
| page, a crawler of the bypass list (no page cache) | 884 µs | 882 µs | +0.2 % (± 0.4) | not measured |

No kind of request costs more than by the Lua. **There is little to win here while the Lua's filter still runs** to see that it has nothing to do: that goes with the Lua. Another program was using the machine in some of the runs.
Against CFM's main of the day, whose `cfm.lua` had the requests on both sides, single runs lay between -13 and +4 %, which was their noise.

## 2027-01-02: rule 303 reads 32 KB of a body

`make bench-waf`, the same cfm-edge and CFM's rules before and after 303's rev 2, which looks for the shapes of an attack in all that is held of a body. A form is decoded once more for it, any other body is
read as it was sent, and JSON, which was read to 32 KB before, not at all (its row was 1 % the other way in the run before). With the same rules on both sides the two differ by 1 % at the most, but for the shortest requests (up to 14 %).

| Request | before | now |
|---|---:|---:|
| GET | 17 µs | 17 µs |
| login, 100 bytes | 46 µs | 47 µs |
| form, 36 KB | 2.04 ms | 2.23 ms |
| form, 1000 fields | 1.20 ms | 1.25 ms |
| JSON, 38 KB | 843 µs | 914 µs |
| multipart, 300 parts | 1.10 ms | 1.16 ms |
| photo, 200 KB | 1.25 ms | 1.38 ms |
| photo, 3 MB | 1.31 ms | 1.46 ms |

A tenth of a millisecond for an upload. Decoding every body a second time was 15 to 18 % for a photo. The second question on a longer body costs more than this, and goes once the other rules read 32 KB ("CFM's rules read 32 KB of every body", above).
