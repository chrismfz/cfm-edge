# The native WAF engine, phase 3: the rest of the rules (plan)

**Status: plan, 2026-12-25. No code yet; to be reviewed before any.** The
engine, the rules file and how a rule moves are in `NATIVE-WAF.md`; this file
adds only what the remaining rules need.

Operator, 2026-12-25: every rule moves, the CVE rules and the counters too,
so that nothing is left in a Lua that is on its way out. Speed is not the
reason, but the edge must not get slower by it.

## Where we are

CFM has 142 rules. 26 read a body and run in the engine, in shadow since
2026-12-25. **116 are Lua only.** What they did on the 8 nodes from 2026-12-19
to 2026-12-25 (headline hits, `cfm.waf.log`):

| Hits in the week | Rules | What it means for the move |
|---|---|---|
| 1000 and more | 18 | shadow proves them in a day or two |
| 20 to 999 | 30 | shadow proves them in a week |
| 1 to 19 | 31 | shadow helps, the fixtures carry the proof |
| none | 37 | **shadow proves only that they stay silent**; see "Evidence" |

What `waf.check()` costs on a GET today (LuaJIT, this repo's container; not a
node):

| Request | Median | Where it goes |
|---|---|---|
| GET, no query | 31 µs | 89 functions, none above 2.6 µs |
| GET, an ordinary shop query with ad parameters (190 bytes) | 134 µs | 91 functions; the first eight take half |

So a native GET pass has something to win only on requests with a query, and
**in shadow it can only add**: the Lua still runs all of it.

## What is missing: nine things

1. **An entry for a request without a body.** `$cfm_waf_hits` is computed in
   the body filter, at the body's last buffer.
2. **Targets:** `uri`, `raw_uri`, `method`, `query`, `cookie`, every header, and
   the four scan texts the Lua rules share.
3. **The fields as PHP registers them** (`args_get`, `args_post`, `cookie` by
   name). The hard part: a difference from PHP is a way around the WAF.
4. **The structure of a multipart body** (part headers, where PHP stops), for
   the CVE rules about PHP's own parser.
5. **What happened to the body:** read, cut, not read, held back for a second
   pass, without a length. 13 rules decide on that.
6. **About 60 named checks:** a Rust function for each detector with logic of
   its own.
7. **Several rule ids from one detector** (10011 / 10042, 10027 / 10028, 10034 /
   10035, 10039 / 10040 / 10041, 10031 / 10033, 410 / 413, 604 / 613, 311 to 317).
8. **Counters** (501, 512, one check of 502).
9. **What only the host knows:** trusted proxies, Jetpack's networks, the
   client key, cPanel's own config, whether the location streams the body.

Not needed: a JSON or XML parser. The Lua has none: its rules look for keys and
markers in the text, and the engine does the same. A real JSON reader stays
the later engine `NATIVE-WAF.md` describes, for new rules.

## 1. The entry: one call from the Lua

`cfm_waf_request_v1(r, in, out)`, an exported C function, called once at the
start of `waf.check()`, not a second nginx variable:

- **The Lua gives what its twins read**: `uri`, `args`, `raw_uri`, `method`,
  `host`, `cookie`, the body as it got it, and flags. Both sides then read the
  same bytes, also after the Lua changed the request (`cfm_nc` stripped from the
  query, a resumed POST). A variable would have to guess at that.
- **The headers come from nginx's own list**, through `r`: copying a Lua table
  costs more than the scan. A list longer than `max_header_lines` is "not
  reported".
- **`flags`** say what the body is (missing point 5) and what the host knows
  (point 9). Those answers stay the Lua's, which already has them.
- **The answer** is 0 when every loaded request rule ran and none hit: no
  string is made, and that is nearly every request. Else a line of the
  `$cfm_waf_hits` form, for the same reader: `nr=` for a rule without its input.
- **It is called again** where `waf.check()` runs again (the burn-in pass), and
  from the panel ports with "body not read".
- **It solves the resumed POST too.** A body the Lua put back never passed the
  body filter, so today every rule on it is the Lua's. The same call, given that
  body, runs the body rules on it. Stage 4 of the first 26 needs exactly this
  (`NATIVE-WAF.md`, "Rules without a twin").

An older cfm-edge has no such symbol: the Lua sees that once per worker, and its
twins decide, as today.

**The Lua side does not change.** `native_says_clean` and `native_decide` stay as
they are, one question per rule at its own place, so the excludes, the order and
the early end at a block keep working. Asked for 116 rules this costs 1.5 µs a
request (measured), so nothing cleverer is needed.

### A fault must not cost a GET

The crates are built with `panic = "abort"`. Today a bug in a check can kill a
worker on a crafted POST; from here on, on any request. So, in the first PR:

- the module is built to unwind, and this one call catches a panic: the answer
  is "not reported", the Lua decides, and the log gets a `[crit]` line (which
  fails every test). Every other exported function keeps aborting;
- the PR measures what that does to the binary and checks its hardening. If it
  cannot be had cleanly, we stay with abort, and the fuzzer and the ASan build
  carry it alone.

The match budget holds here as for a body, and what it cuts off is `nr=`.

## 2. The scan texts

Most general rules do not read the request but one of four texts, made once:

| Name | The Lua's | Made of |
|---|---|---|
| `scan_query` | `get_scan_ua` | path `?` query, 8 KB each, `%xx` twice, lowercase |
| `scan_args` | `get_norm_args`, `_wide` | the query alone, 2 KB or 8 KB |
| `scan_all` | `get_norm_ab` | query `&` body, each to its own budget, JSON escapes undone |
| `scan_body` | `get_norm_body` | the body alone, the same way |

and, for SQLi, each of the first and third without SQL comments.

They become targets with these names, made only if a loaded rule reads them.
They decode twice, which PHP never does. That stays while a rule has a twin: we
first move a rule as it is, and only then ask whether it should read
otherwise. **A move never changes a rule.**

## 3. The fields PHP sees

The Lua reader (`php_request_fields`) is checked against a real PHP: 414 recorded
requests in CI, and a random run by hand. The native reader:

- takes multipart from `cfm_body`'s scanner, which follows PHP's `rfc1867.c` and
  has its own PHP oracle, and queries and forms from the reader rule 404 uses;
- **registers at least every field PHP does, with PHP's value.** It may report
  more (every value of a repeated name, a part behind a `MAX_FILE_SIZE` cut), as
  the Lua does on purpose;
- passes the same 414 requests, a random run against a real PHP, and a random
  run against the Lua, before any rule reads it;
- where it and the Lua differ and PHP agrees with neither, the wider reading
  wins.

It is a PR of its own, reviewed on its own, with no rule in it.

## 4. Counters

Matching and counting are two things. The engine says that a request counts (a
login POST with a password field); a second call counts it:
`cfm_rate_v1(rule, key, window)` returns the count in the window.

- **The store** is a table in the module's shared memory, of fixed size, written
  with atomic operations and no lock, as the geo table is. The key is a keyed
  hash of rule and client, so nobody can choose keys that collide. When a
  bucket is full, the entry whose window ends first goes, and the module counts
  that.
- **The window** opens at the first hit and does not move, as today. The
  threshold stays the Lua's to compare: operators do change it.
- **The client key** is the Lua's (`cfm_selfip.count_key`: an IPv6 client is its
  /64, a guarded one its address).
- **It survives a reload, and starts empty after a hot upgrade or a restart.**
  So does the Lua's dictionary today. The windows are 20 to 60 seconds.
- **The switch differs from other rules.** At "native" a clean answer spares the
  Lua twin; a counter that is spared no longer counts. So for these three the
  Lua goes on counting until its code goes. It costs a dictionary write on a
  login POST, and going back is then instant.
- No count in the burn-in pass or under `critical_only`, as today.

`rate` in the rules file (reserved since engine 2) names the window and the key.

## 5. The order

Each step is a cfm-edge release that raises the engine's number, then a CFM
PR that puts its rules in shadow. A step starts when the one before has run on
the nodes for a day without a crash or an unexplained difference.

| Step | Rules | New in the engine |
|---|---|---|
| **A. URL and headers** (engine 7) | 102 103 104 201 202 308 321 336 410 411 413 602 603 604 607 608 609 610 612 613 10012 10023 10032 | the entry, plain targets, header checks |
| **B. Query** (engine 8) | 101 302 306 310 311 312 313 314 315 316 317 320 332 335 611 801 | `scan_query`, `scan_args` |
| **C. Query and body** (engine 9) | 301 303 304 305 307 309 318 319 322 323 324 325 326 327 328 329 330 331 333 334 601 605 606 701 702 | `scan_all`, `scan_body`, the SQL texts, the SQLi and XSS checks |
| **D. PHP fields** (engine 10) | 440 503 530 10004 10005 10006 10007 10008 10009 10010 10011 10013 10017 10018 10019 10020 10025 10026 10029 10030 10034 10035 10036 10037 10042 10043 | the reader (a PR of its own first), cookies by name |
| **E. PHP's multipart, uploads, Magento** (engine 11) | 10001 10002 10003 10014 10016 10021 10022 10024 10027 10028 10031 10033 10038 10039 10040 10041 10044 | the structure of a body, the "cut / not read" flags |
| **F. Counters and the rest** (engine 12) | 337 418 419 420 501 502 510 511 512 | the counter, the body facts read in the engine |

- **Step A goes first with six rules:** 104, 336, 410, 413, 602 and 612. They are
  simple, and they had 416,000 hits in the week: if the entry is wrong anywhere,
  they show it within hours. The other 17 follow in the same engine.
- **Step C holds the riskiest rules** (301, 303, 305, 309, 319 block and ban). They
  were tuned for months against false positives; each keeps its Lua fixtures word
  for word.
- **611 is off and 337 reads no request bytes.** Both move for completeness.
- 418 to 420 already decide on the engine's facts; what moves is the few lines
  that read them.

## 6. Evidence, when a rule has no hits

Five kinds, and a rule needs all that apply:

1. every case of its Lua tests, run on both sides;
2. random requests built from its own markers, both sides compared, at least a
   million per step (`make test-rust` does this for the body rules);
3. a week in shadow without an unexplained difference;
4. real hits on both sides, where there are any;
5. for a rule without: a hit made by hand against our own test site on a canary,
   where that cannot ban us (an armed rule is tried in the container only).

Rules of the last kind turn native last, together, and their Lua goes last.

## 7. Speed

The gate for every step, measured with the same harness before its PR opens:

- the engine's own time on a GET: at most 5 µs without a query and 15 µs with
  one, with all rules so far loaded;
- `waf.check()` in shadow: no more than that slower than before the step;
- after the deploy, the WAF's time per request on two nodes, before and after.

A step over its limit does not ship until it is under it. The gain comes late:
a scan text costs the Lua the same until the **last** rule that reads it is
native, so we turn rules native by scan text and not one here, one there.

## 8. What this does not do

- **Decide.** Modes, excludes, order, bans and alerts stay where they are
  (phase 4).
- **Look further.** The texts stop at 8 KB of query and 32 KB of body, as now. A
  marker that should be searched in the whole body gets `"scope": "whole"` in a
  change of its own.
- **Remove Lua.** That is stage 4, per rule, with its record in CFM's
  `edge-native/`.

## Open questions

1. **Catching a panic** (section 1): recommended. Decided by what the first PR
   measures.
2. **The size of the counter table:** proposed 16,384 entries (512 KB). First
   count how many clients the fleet has in one window.
3. **Whether step D waits for step C.** They do not need each other; the CVE rules
   could go before SQLi and XSS. Proposed: keep the order, since C has the hits
   that prove the shared code.
