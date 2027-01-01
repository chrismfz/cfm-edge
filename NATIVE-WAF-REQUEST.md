# The native WAF engine, phase 3: the rest of the rules (plan)

**Status: plan, 2026-12-25, reviewed once by a fresh reader against the code
(what that changed is in the text). Done: "As built" at the end says what each engine brought, and since
2026-12-29 no rule has a Lua any more (`NATIVE-WAF.md`, "How it ended").** The engine, the rules file and
how a rule moves are in `NATIVE-WAF.md`; this file adds only what the
remaining rules need.

Operator, 2026-12-25: every rule moves, the CVE rules and the counters too,
so that nothing is left in a Lua that is on its way out. Speed is not the
reason, but the edge must not get slower by it.

## Where we are

CFM has 142 rules. 26 read a body and run in the engine, in shadow. **116 are
Lua only.** What they did on the 8 nodes from 2026-12-19 to 2026-12-25 (headline
hits, `cfm.waf.log`):

| Hits in the week | Rules | What it means for the move |
|---|---|---|
| 1000 and more | 18 | shadow proves them in a day or two |
| 20 to 999 | 30 | shadow proves them in a week |
| 1 to 19 | 31 | shadow helps, the fixtures carry the proof |
| none | 37 | **shadow proves only that they stay silent**; see "Evidence" |

What `waf.check()` costs on a GET today (LuaJIT in a container, not a node):

| Request | Median | Where it goes |
|---|---|---|
| GET, no query | 31 µs | 89 functions, none above 2.6 µs |
| GET, an ordinary shop query with ad parameters (190 bytes) | 134 µs | 91 functions; the first eight take half |

So a native pass can win something on requests with a query, and **in shadow it
can only add**: the Lua still runs all of it.

## What is missing

1. **An entry for a request without a body.** `$cfm_waf_hits` is computed in
   the body filter, at the body's last buffer.
2. **Another way for the Lua to ask.** Today's was made for 26 rules on a POST.
3. **Targets:** `uri`, `raw_uri`, `method`, `query`, `cookie`, the headers as the
   twins read them, and the texts the Lua rules share.
4. **The fields as PHP registers them.** The hard part: a difference from PHP is
   a way around the WAF.
5. **The structure of a multipart body** (part headers, where PHP stops), for
   the CVE rules about PHP's own parser.
6. **What happened to the body:** read, cut, not read, held back for a second
   pass, without a length.
7. **About 60 named checks:** a Rust function for each detector with logic of
   its own. Among them the small readers the Lua wrote by hand: keys in a JSON
   text, names in an XML text, the method names of an XML-RPC call (CDATA,
   comments and entities included). They are ported as they are and fuzzed. A real
   JSON reader stays the later engine of `NATIVE-WAF.md`.
8. **Richer answers:** a score (201), a second value (410 / 413 "known", 10018 /
   10020 "logged in", 511 "a real pingback"), evidence (10034, 10036), and
   detectors that feed several rules: 311 to 317, 329 / 333, 410 / 413,
   510 / 511, 10011 / 10042, 10018 / 10020, 10027 / 10028,
   10039 / 10040 / 10041.
9. **Counters** (501, 512, one check of 502).
10. **What only the host knows:** trusted proxies, Jetpack's networks, the
    client key, cPanel's own config, whether the location streams the body.

## 1. The entry: one call from the Lua

`cfm_waf_request_v1(r, in, out)`, an exported C function, called once at the
start of `waf.check()`, not a second nginx variable:

- **The Lua gives what its twins read**: `uri`, `args`, `raw_uri`, `method`,
  `host`, `cookie`, the body as it got it, `max_header_lines`, and flags. Both
  sides then read the same bytes, also after the Lua changed the request
  (`cfm_nc` stripped from the query, a resumed POST). An input that is **absent**
  is not an empty one: the panel ports give no `raw_uri`.
- **The flags say what the body is** (point 6), from the first step on.
- **What the host knows stays a Lua gate** (point 10), asked only when the engine
  has a hit, never worked out for every GET.
- **It is called** from the panel ports too, with "body not read".
- **It solves the resumed POST too.** A body the Lua put back never passed the
  body filter, so today every rule on it is the Lua's. The same call, given that
  body, runs the body rules on it. Stage 4 of the first 26 needs exactly this
  (`NATIVE-WAF.md`, "Rules without a twin").

An older cfm-edge has no such symbol: the Lua sees that once per worker, and its
twins decide, as today.

**Memory.** The request pointer comes from lua-resty-core's `get_request`; without
one, the answer is "not reported". The Lua strings stay referenced from `ctx`
for the length of the call (a pointer in a C struct keeps nothing alive). The
answer lies in a buffer of the worker, valid until the next call, and the Lua
copies it at once.

### Headers

They come from nginx's own list, but **read as the twins read them**:

- every value trimmed, except Content-Length and Transfer-Encoding, as
  `waf_request_headers` does;
- a repeated header is what each rule makes of it today, and the check says
  which: the first non-empty line (most), every line (10025), skipped (308), a
  finding in itself (608, 613), joined with `, ` (Content-Type);
- more lines than `max_header_lines`: not reported.
- 308, 321 and 328 walk the headers in no fixed order, so when two match, the
  Lua names either. There only the kind of hit is compared.

### How the Lua asks

`native_says_clean` and `native_decide` do not fit, and the first draft of this plan
was wrong to keep them. Asked rule by rule, 116 clean rules cost 10 to 18 µs a
request (measured). Their line refuses a tag with `:` or a lowercase letter, which
ten of these rules have; one such tag makes the whole line unreadable. And
detectors that return `false` would count as a disagreement on every request.
So the request rules get a path of their own:

- **One answer, one settlement.** The call returns a number: 0 = every loaded
  rule was asked and none hit. A twin that hits leaves its tag; at the end of
  `check()` both sides are compared **once**. Nothing on either side, nearly
  every request, is one counter. About 3 µs for 116 rules, measured on a mock-up.
- **A hit is a record, not a line:** rule, kind, number (score), flags (the second
  value), offset, and up to 128 bytes of evidence. Client bytes never stand in a
  tag. Each rule has a small translator from the record to the tag the Lua
  gives today.
- **A rule may be asked in two forms** (10028 is); each has its own kind.
- **"Which twins ran" is noted**, so a rule that was excluded, or came after a
  block that ended the check, is never a disagreement.
- **At "native"** a clean answer spares all twins at native together, but on 1
  request in 64, where all run and are compared. A hit always runs its twin.
- **One summary line per worker** each five minutes, not one per rule: with GETs
  every rule would write one in every window.

The 26 body rules keep their path.

### Limits an operator may change

These rules also read `uri_scan_len` and `body_scan_budget` (a table), and the
scores and windows. Today one changed limit sends every rule back to shadow.
Here a limit sends back **the rules that read it**, and the table is compared
key by key. A score or a threshold is only compared with, so the Lua keeps doing
that on the number in the record.

### A fault must not cost a GET

The crates are built with `panic = "abort"`. Today a bug in a check can kill a
worker on a crafted POST; from here on, on any request. So, in the first PR:

- the module is built to unwind, and **each rule** is run so that a panic makes
  only that rule "not reported", and its Lua decides. Tried with a small library
  linked as ours is (`-static-libgcc`, no `libgcc_s` needed); to be shown on EL8
  with the pinned toolchain;
- a rule that faulted three times is dropped in that worker. The log line is
  `[crit]`, which fails every test, and limited, because a sender can repeat it;
- the pattern cache is thrown away after a fault: it outlives the request;
- it does not catch a stack overflow, a loop or failed memory. The match budget,
  the fuzzer and the ASan build stay for those.

If it cannot be had cleanly, we stay with abort.

**While a rule has its twin, "not reported" is safe.** Once the twin is gone, a
request that spends the budget, breaks a rule or has too many headers would pass
unread, and the sender can choose that. What such a request gets is decided
before the first of these rules loses its Lua (open question 1).

## 2. The texts

Most general rules read not the request but a text made from it once:

| Name | The Lua's | Made of | Read by |
|---|---|---|---|
| `scan_query` | `get_scan_ua` | path `?` query, 8 KB each, `%xx` twice, lowercase | most of step B |
| `scan_query_nodata` | `get_scan_ua_nodata` | the same, the path cut at a `data:` URI | 302 |
| `scan_args` | `get_norm_args`, `_wide` | the query, 2 KB or 8 KB | 306, 310 to 317, 335, 801 |
| `scan_all` | `get_norm_ab` | query `&` body, each to its own budget, JSON escapes undone | most of step C |
| `scan_body` | `get_norm_body` | the body alone, the same way | 330 |
| `scan_marks` | `get_scan_ua`, `get_body_lc` | `scan_query`, and the first 2 KB of the body, lowercase, not decoded | 322 to 325, 327 |
| `sql_query`, `sql_post`, each also `_ws` | `get_sqli_ua`, `_ab` | `scan_query` and `scan_all` without SQL comments, two forms each; the query is stripped by other rules than the body | 301, 309, 319, 334 |
| `sql_fields` (engine 25) | none | the path and each field alone, with and without SQL comments; empty where there is none | 454 |

320 also reads the query with `+` as a space, 332 each parameter by itself,
605 and 606 the raw bytes, 702 a longer query. Those are their checks' own.

A text is made only if a loaded rule reads it. They decode twice, which PHP never
does. That stays while a rule has a twin: we first move a rule as it is, and
only then ask whether it should read otherwise. **A move never changes a rule.**

## 3. The fields PHP sees

The Lua reader (`php_request_fields`, gone since engine 19) was checked against a real PHP: 414 recorded
requests in CI, and a random run by hand. The native reader:

- **reads the buffer the call was given**, also when `cfm_body` is off: the twin
  sees 32 KB, the streaming scanner the whole body, and mixing them would make
  every large upload a disagreement. Multipart has a reader of its own
  (`cfm_waf/src/fields.rs`), not `cfm_body`'s scanner code as first planned: the
  scanner reads a stream, looks at every byte of the content and, behind a
  `MAX_FILE_SIZE` cut, follows one PHP, where the Lua gives several reads one
  behind the other. A rule can only be compared with its twin on the same fields
  in the same order. The two follow the same `rfc1867.c`, and a test compares them;
- gives the fields by name **and the plain list of pairs in order**, which 329,
  333, 10011, 10029, 10030, 10038 and 10043 walk;
- **registers at least every field a PHP with its default limits does, with PHP's
  value** (but for a part behind a cut file with more than 16 header lines, which is
  10021's; the Lua leaves out the same). It may report
  more (every value of a repeated name, a part behind a `MAX_FILE_SIZE` cut), as
  the Lua does on purpose;
- passes the same 414 requests, a random run against a real PHP, and a random
  run against the Lua, before any rule reads it;
- where it and the Lua differ and PHP agrees with neither, the wider reading
  wins.

It is a PR of its own, reviewed on its own, with no rule in it.

## 4. Counters

Matching and counting are two things. The engine says that a request counts (a
login POST with a password field) and for which kind of login page; a second call
counts it: `cfm_waf_rate_v1(rule, kind, client, window)` returns the count.

- **The key** is rule, kind (501 counts each kind of login page apart: the hit's tag) and the
  Lua's client key (`cfm_selfip.count_key`: an IPv6 client is its /64, a guarded
  one its address).
- **The window and the threshold come from the Lua with each call**: operators
  change them. The window opens at the first hit and does not move, and a
  threshold of 1 needs two hits, all as today.
- **The store:** one 64-bit word per entry (26 bits of the key's hash, 26 of the end of
  the window in steps of 64 ms, 12 of the count), changed by compare-and-swap. So there is no lock, and no
  half-written entry when a worker dies. 65,536 entries are 512 KB. The hash has a
  secret of its own, so nobody can choose keys that collide.
- **When a bucket is full** an expired entry goes first, then the one with the
  **lowest count**. Taking the oldest would let a flood from many /64s push out
  the counter that is about to reach its threshold. A test floods it, and the
  module counts what was pushed out.
- **It survives a reload, and starts empty after a hot upgrade or a restart**, as
  the Lua's dictionary does today. The windows are 20 to 60 seconds.
- **What counts stays as today:** nothing under `critical_only`; a vhost that excludes the rule still counts; 512 does not when
  511 has already banned; the panel ports share the counter.
- **The switch differs from other rules.** A counter whose twin is spared no
  longer counts. So for these three the Lua goes on counting until its code goes:
  a dictionary write on a login POST, and going back is instant.

## 5. The order

CFM removed rules 503, 610 and 611 on 2026-12-27 (`docs/waf.md` there, "Rules removed"),
and their code left the engine; the table and the notes on each step name them as built.

Each step is a cfm-edge release that raises the engine's number, then a CFM
PR that puts its rules in shadow. A step starts when the one before has run on
the nodes for a day without a crash or an unexplained difference.

| Step | Rules | New in the engine |
|---|---|---|
| **A. URL and headers** (engines 7 and 8) | 102 103 104 201 202 308 321 336 410 411 413 602 603 604 607 608 609 610 612 613 10012 10023 10032 | the entry with its body flags, the Lua's new way to ask, plain targets, headers |
| **B. Query** (engine 9) | 101 302 306 310 312 313 314 315 316 317 320 332 335 801 | the query texts |
| **C. Query and body** (engine 10) | 301 303 304 305 307 309 318 319 322 323 324 325 326 327 328 330 331 334 601 605 606 611 701 702 | the body texts, the SQL texts, the SQLi and XSS checks |
| **D. PHP fields** (engine 11) | 329 333 440 503 530 10004 10005 10006 10007 10008 10009 10010 10011 10013 10017 10018 10019 10020 10025 10026 10029 10030 10034 10036 10037 10042 10043 | the reader (a PR of its own first), cookies by name |
| **E. PHP's multipart, uploads, Magento** (engine 12) | 10001 10002 10003 10014 10016 10021 10022 10024 10027 10028 10031 10033 10038 10039 10040 10041 10044 | the structure of a body |
| **Between E and F** (engine 13) | 338 339 10045 | base64 inside base64 and a reader of the JSON that YOOtheme's customizer sends, for three rules CFM got on 2026-12-27 |
| **F. Counters and the rest** (engine 14) | 337 418 419 420 501 502 510 511 512, and 531 (CFM's since) | the counter, the body facts read in the engine |

- **Step A goes first with six rules:** 104, 336, 410, 413, 602 and 612. They are
  simple, and they had 416,000 hits in the week: if the entry is wrong anywhere,
  they show it within hours. The other 17 are engine 8: engine 7 went to the nodes
  without them.
- **311 has nothing to move:** it is the id the Lua gives a tag of 312's function that
  no rule has, and that function has no such tag.
- **Step C holds the riskiest rules** (301, 303, 305, 309, 319 block). They were
  tuned for months against false positives; each keeps its Lua fixtures word for
  word.
- **10011 and 10042 answer apart:** 10042 must stand when 10011's marker is not
  one that blocks.
- **337 reads no request bytes.** It moves for completeness, as 611 did, which was off.
- 418 to 420 already decide on the engine's facts; what moves is the few lines
  that read them.

## 6. Evidence, when a rule has no hits

Five kinds, and a rule needs all that apply:

1. every case of its Lua tests, run on both sides;
2. random requests built from its own markers, both sides compared. **Counted per
   rule and per tag**, not per step: at least 1,000 that both sides hit and 1,000
   near misses, or a million requests prove mostly that both say nothing;
3. a week in shadow without an unexplained difference;
4. real hits on both sides, where there are any;
5. for a rule without: a hit made by hand against our own test site on a canary,
   where that cannot ban us (an armed rule is tried in the container only).

Rules of the last kind turn native last, together, and their Lua goes last.

## 7. Speed

The gate for every step, measured with the same harness before its PR opens,
with all rules so far loaded:

| Request | `waf.check()` in shadow may grow by |
|---|---|
| GET, no query | 8 µs |
| GET, 190-byte query | 18 µs |
| form 2 KB and 36 KB, JSON 38 KB, photo 200 KB | 5 % |
| hostile: 8 KB query, 1,000 headers, 1,000 fields | 10 %, and the match budget is not spent on it |

These are limits for the whole phase, not for each step. After the deploy, the
WAF's time per request on two nodes, before and after (`cfm_body_facts` already
times requests without a body). A step over its limit does not ship until it is
under it.

The gain comes late: a text costs the Lua the same until the **last** rule that
reads it is native, so we turn rules native text by text and not one here, one
there.

## 8. What this does not do

- **Decide.** Modes, excludes, order, bans and alerts stay where they are
  (phase 4).
- **Look further.** The texts stop at 8 KB of query and 32 KB of body, as now. A
  marker that should be searched in the whole body gets `"scope": "whole"` in a
  change of its own.
- **Remove Lua.** That is stage 4, per rule, with its record in CFM's
  `edge-native/`.

## Open questions

1. **What a request gets that a rule without a twin could not read** (budget,
   fault, too many headers). Not needed for steps A to F, needed before the first
   Lua goes. Proposed: a challenge for a page view, a refusal for a POST, first
   logged only.
2. **Catching a panic** (section 1): recommended. Decided by what the first PR
   shows on EL8.
3. **Whether step D waits for step C.** They do not need each other; the CVE rules
   could go before SQLi and XSS. Proposed: keep the order, since C has the hits
   that prove the shared code.

## As built: engine 7, the entry and the first six rules

`cfm_waf/src/request.rs`, `ngx_cfm/src/waf_request.rs`. What the plan left open
or said otherwise:

- **A rule says `"phase": "request"`** and stands in the same file and array.
  Such a rule reads only `uri`, `raw_uri`, `query`, `host`, `cookie` and `header`;
  a body's rule reads none of the first five. An engine 6 leaves it out by its
  `engine_min`, and everything else in the file runs.
- **The call has no body fields yet** (they came with engine 10). Both structs start with their size, so they
  come with step C, behind the others, and an older caller stays understood. The
  same goes for a hit's number and flags: there, and 0.
- **A value the caller does not give matches nothing**, a negated operator
  included. An empty one is a value.
- **The lists stay in the rules file.** An operator may give its strings by tag
  (`{"GIT": ["/.git/"], …}`), and the first string in the file's order that is there
  names the hit, as the Lua's tables do. So 104 is 12 legs of data, not a Rust function; only 602 and the browser version
  of 612 are checks.
- **The value a hit carries** is what the operators saw, after the transforms, at
  most 128 bytes: 410 and 413 give the file's name so.
- **Left to the Lua's translator** for 104: the host that is cPanel's web disk
  (point 10). The path `/remote.php/` and cPanel's own `/cpsessN/` are in the rule.
- **The budget is 4 MB of matching** a request, as a body's (8 since engine 8, 10 since engine 9, 18 since engine 10, below). CFM's edge takes
  header lines of 64 KB: a path, a User-Agent, an Accept and a Host of 64 KB each,
  beside 990 other headers or four lines of white space, are answered by all six in under 1 ms, whatever they
  are made of (`tests/request.rs`). What the transforms leave of a value is made
  once a request, however many conditions ask for it.
- **The headers are the Lua's**, over HTTP/3 too: there `ngx.req.get_headers` makes
  up a Host line from what nginx took the site from, and so does the module.
- **A fault:** `catch_unwind` around the walk over the rules, not one each, so a
  request without one pays once; after a fault the walk goes on behind that
  rule. What the rules share (the Content-Type) is read before the walk, in a catch
  of its own: a fault there blames no rule. A test-only check, `test_fault`, panics on the value `fault`, and loads in
  no body rule, so the test runs on the binary that ships.

## As built: engine 8, the other 17 rules of step A

`cfm_waf/src/heads.rs`; compared with the Lua in `tests/heads.rs`.

- **Data where it can be, a check where the Lua computes.** 202, 321, 411, 603, 607,
  613 and 10012 are data alone, as are the names of 201 that decide by themselves,
  and most of 610. For this there are the target `method`, the operator `lines` (a
  header stands there, or stands there twice, whatever its value) and
  `when.header_present`.
- **A check may read the whole request** (the target `request`): 201's score, 308,
  608, 609 and 10032 walk every line, or weigh one against another. Its price is what
  it reads.
- **The lists stay in the rules file** for the checks too: `"lists": {"machine":
  ["/api", …]}`. Each check says which it reads, and a rule that gives it another, or
  one too few, is not loaded.
- **A hit has its number**: 102's and 10032's length, 201's score, 609's bytes, 610's
  ranges. The threshold of 201 is the operator's (`bad_ua_min_score`), so the engine
  tells every score and the Lua compares. No number in 201: a name that decides by itself (the
  Lua's 99).
- **A client's bytes stay out of the tag.** What the Lua writes into one (604's charset,
  308's header) is the hit's value.
- **103 reads 8 KB of the path**, `uri_scan_len` as CFM ships it. At another one the
  Lua does not ask it.
- **What a rule cannot do without is looked at first** (`gate.rs`). In a real edge the
  engine is cold: between two requests the Lua and nginx fill the CPU's caches, and
  only to reach a rule cost 1 to 2 µs, whether it had anything to match or not. The
  17 rules added 15 µs to a GET, twice the limit of section 7, though a benchmark in
  a loop had said 2.6. So one small table holds what each rule needs: a method, a
  header that is there or is not, or is there twice, one of its strings in the value
  it reads. For the strings each value is walked once for all rules, three bytes of
  each string. A rule is asked only when the request has all it needs. It says only
  that a rule **cannot** match, so no answer changes: `tests/gate.rs` asks random
  rules with it and without, and so do the comparisons with the Lua and the fuzzer.
- **What it costs**, in the real edge, `waf.check()` with all 23 rules in shadow
  against none (2026-12-26, medians of two runs):

  | Request | grows by |
  |---|---|
  | GET, no query | 3 to 7 µs |
  | GET, 190-byte query | 5 to 7 µs |
  | login form, 100 bytes | 3 to 9 µs (2 to 5 %) |
  | form 2 KB, 36 KB, JSON 38 KB, photo 200 KB | 1.4 % at most |
  | 8 KB query, 1,000 fields | 1 % at most |
  | 980 headers | 52 to 56 µs (130 to 186): **over the 10 % of section 7** |

  The last is mostly the reading: 980 headers of one byte, with no rule run, take
  about 20 µs. In shadow the Lua does the same work beside it. A request that costs an
  attacker as much and the WAF more is an 8 KB query (6.5 ms).
- **The longest request** CFM's edge takes (eight lines of 64 KB, or 1,000 headers),
  whatever it is made of, is answered by all 23 rules with a fifth of the budget left
  (`the_budget`). For that a header is looked up, trimmed and paid for once a request,
  and the budget is 8 M units: at 4 M, 260 KB of padding in the headers silenced the
  last rules of the file.

## As built: engine 9, the 14 rules of step B

`cfm_waf/src/texts.rs` and `cfm_waf/src/query.rs`; compared with the Lua in
`tests/query.rs`.

- **A text is a target** (`scan_query`, `scan_query_nodata`, `scan_query_plus`,
  `scan_args`, `scan_args_wide`), made once a request and only when a rule reads it. It
  takes no transforms: what it is made of is the Lua's.
- **`gate.rs` looks at the texts too**, so a rule on the query is asked only when one of
  its strings may stand there. What a query without a `%` says is looked for in the
  request line as it was sent, and no text is made. With 37 rules' strings in its table
  it let five of them run on a plain GET that has nothing of theirs, so it looks for four
  bytes of each string now, not three, in 128 groups, not 64, shared out by what common
  requests are mistaken for; and it takes from a regular expression the strings every
  match opens or ends with. On a plain GET hardly any rule is asked now, nor 104, which
  had run on every request since engine 7. (A second shared look, one automaton for all strings on a text, was built
  and measured: behind the gate it gains nothing, and a hostile query pays for it.)
- **Data where it can be:** 101, 302, 306, 320 and most of 335. The rest are checks: 310
  (a parameter's name and value), 312 to 317 (one function in the Lua: each of the six
  rules asks for its own answer of it), 332, 801, and 335's file paths and host names.
- **`uri_scan_len` 8192 and `max_scan_len` 2048**, as CFM ships them. At another one the
  Lua does not compare these rules.
- **The budget is 10 M units** (8 before): the longest request, whatever it is made of,
  leaves a third of it with all 37 rules (`the_budget`).
- **What it costs**, as for engine 8, with all 37 rules in shadow against none
  (2026-12-26; the quieter of several runs, the machine's own noise is 3 to 5 µs):

  | Request | grows by |
  |---|---|
  | GET, no query | 5 to 7 µs (the 23 rules alone, on engine 8: 5 to 6) |
  | GET, 190-byte query | 6 to 10 µs (6) |
  | 8 KB query, encoded or made of the rules' words | about 2 %, 4 to 5 % for one of SQL |
  | 980 headers | 80 to 100 µs, about 60 % (52 to 56 on engine 8): over its limit, as before |
  | form 2 KB, 36 KB, JSON 38 KB, photo 200 KB | 1 % at most |

  An 8 KB query of 1,150 parameters with a quote in each took 13 % more at first: 332
  searched for two dozen names in each. It looks for all of them in one walk now.

## As built: engine 10, the 24 rules of step C

`cfm_waf/src/body.rs`, `cfm_waf/src/shell.rs` and the body's texts in
`cfm_waf/src/texts.rs`; compared with CFM's whole `waf.check()`, these rules alone, in
`tests/body.rs`.

- **The call gives the body** behind the other fields: the bytes the Lua holds (32 KB at
  most) and `body_budget`, how many of them CFM's shared text reads of that Content-Type
  (`util.body_budget`). The Lua works the number out, so an operator's own limit for it is
  the engine's too. An older caller's struct ends in front of them: it has no body.
- **Nine texts more** (section 2). `scan_post` and the two `sql_post` are empty but for a
  POST with a body, as the Lua's rules on them do not run otherwise. A text that would be
  the same bytes as another is that one.
- **Data where it can be:** 303, 305, 309, 319, 322 to 325, 327, most of 301 and 334. The
  rest are checks, one for each of the Lua's functions, or for each of the texts such a
  function reads.
- **What stays in the Lua's translator:** 330 for someone logged in or on a CMS's admin
  pages, 701's `ftp://` under `/wp-admin/`. 307 gives its hit the number 1 where the entity
  is from elsewhere, which its block needs. 328 looks through the headers in the order they
  were sent, the Lua in none: of two that hit either may name the other, so what is compared
  is that both hit on a header, and that both say a kind that may challenge or both one
  that never does.
- **`gate.rs` has two tables of strings now**, one for a request's own values and one for
  the texts, each with its own 128 groups: in one table the strings of 24 rules more let six
  rules run on a plain GET. A pattern that no string starts (`union` and then `select`)
  has its strings looked for in front of it. 601 waits for a raw control character. A
  visitor's page runs one rule at most, mostly none.
- **The budget is 18 M units** (10 before): the dearest request found, 512 KB of headers
  and 32 KB of body of the rules' own words, takes 13 M of it with all 61 rules
  (`the_budget`), 7 to 15 ms. Nothing a browser sends comes near.
- **Evidence:** 3 million made requests, each asked of the engine and of the whole
  `waf.check()`: no difference at the end. Each of the 197 answers the 24 rules can give
  (a rule, its tag, of a header or not) came more than 1,000 times, and each rule had
  more than 4,000 near misses. 2,300 of them are recorded (`tests/fixtures/body.tsv`, also
  in CFM, whose own test runs its Lua and translators on them). The independent review
  asked about 367,000 more, built around odd bytes and the ends of each window, and found one
  difference: 331 and an escaped quote on the last byte of a command's 4 KB. It is fixed,
  in the made requests now, and four cases by hand.
- **What it costs**, as before, with all 61 rules in shadow against none (2026-12-26). The
  machine was slower than the day's earlier runs: the 37 rules of steps A and B, 5 to 7 µs
  on a plain GET then, are 9 to 11 in this one, so what step C adds is told apart:

  | Request | all 61 rules | of it step C |
  |---|---|---|
  | GET, no query | 11 to 12 µs: **over the 8 of section 7 on this run** | 1 to 2 µs |
  | GET, 190-byte query | 16 to 24 µs (18 allowed) | 5 µs |
  | login form, 100 bytes | 23 to 26 µs (10 %) | 7 to 9 µs |
  | form 2 KB, 36 KB; JSON 38 KB; photo 200 KB | 4.5 %, 2.2 %; 3.1 %; 2.4 % | |
  | 8 KB query | 0 to 3 %, 9 % for one of SQL | |
  | 32 KB of JSON made of the rules' words, nine kinds | 1 to 6 %, 10 % for one of SQL | |
  | 980 headers | 70 to 78 µs, about 50 %: over its limit, as before | |

  At 100 requests a second the whole phase is about 0.2 % of a core. In shadow the Lua
  does the same work beside it. Of the engine's own time a plain GET takes about 4 µs, the
  rest is the call. 304's base64 decoder went letter by letter at first and took a third
  of the time of a plain 2 KB form.

## As built: engine 11, the 28 rules of step D

The reader (section 3) is `cfm_waf/src/fields.rs`. The rules are in `objects.rs` (329, 333),
`origin.rs` (503, 530), `plugins.rs` (440, 10004 to 10010, 10013, 10025, 10026), `batch.rs`
(10011, 10042) and `posted.rs` (the rest); compared with CFM's whole `waf.check()`, these
rules alone, in `tests/requests.rs`.

- **A check for each rule, on the target `request`.** What such a rule asks is about a
  request as a whole (this screen, this field, no login), and the Lua's own order of
  looking decides which tag it names. Only 10006's User-Agent is data. The words that are
  lists stay in the rules file: 530's crawlers, 10036's functions, 10043's fields.
- **`req.rs` is a request read once for all of them**: the fields that several rules look
  at by name, the path in lowercase, how PHP reads the body. A check pays for what it reads
  as it goes (`Req::pay`); where the budget does not pay, it reads nothing and the rule is
  not reported.
- **The call says what became of a body it does not give** (`body_flags`): 1, the caller
  asks about it in a second pass (a CFM from before 2026-12-29 can); 2, it was not read. 10042, 10034
  and 10043 turn on it. And how much of one the caller reads (`body_read`), which is
  where a body was cut. An older caller's struct ends in front of them.
- **What stays in the Lua's translator:** 10011 gives its hit the number 1 where the Lua
  looks for that mark only once 10042 has said no; 530 gives it where the browser is inside
  an app, which the Lua never blocks. 503's tag is the Lua's with `_` for its `:`, and the
  screen it came from is the value. 329 and 333, 10018 and 10020 are pairs
  with one detector in the Lua; here each rule asks for its own half.
- **`gate.rs` knows "one of these"** (`Need::Any`): most of the 28 need a word of theirs in
  the query or the body, or a request too long to say. None of them ran on any of the 44
  visitors' requests of `tests/heads.rs`, with or without a body.
- **The budget is 20 M units** (18 before): the dearest request found takes 15.7 M with all
  89 rules. It only knows what a check says it reads, so a test (`long_lines`) times every
  rule on 64 KB lines made of one word repeated: the slowest took about 30 ms on a busy
  machine, 260 KB of one plugin's cookies.
- **Evidence:** 2.2 million made requests, each asked of the engine and of the whole
  `waf.check()`. They and the independent review found what was wrong, all fixed: a quote
  that closes a value opened a key for 10011 and one that closes a key opened none, 10035
  took JSON that is no object for one that was read, and 329's base64 and the attributes
  10025 and 10026 look for were read again for each letter of them. No difference at the
  end, and every answer the 28 rules can give came more than 1,000 times. 1,444 of the
  requests are recorded (`tests/fixtures/requests.tsv`, also in CFM, whose own test runs
  its Lua, its comparison and its translators on them).

## As built: engine 12, the 17 rules of step E

`upload.rs` (10001 to 10003, 10014, 10016, 10021, 10022, 10024, 10031, 10033, 10044) and
`magento.rs` (10027, 10028, 10038 to 10041), on the target `request` as step D's, and compared
with CFM's whole `waf.check()` in the same test.

- **One read of a multipart body for all of them.** The reader of section 3 also says where
  it stopped at a part it could not read and how much was left (10033), how many lines and
  brackets a part costs PHP (10021), and the files of the body. Magento's names (a name
  without its `_`, in any case, in JSON, XML, a form or the query) are read once too, for
  10027, 10028, 10038 and 10041.
- **`body_flags` 4:** the request says no length of a body, and the caller read none (there
  may be none). 10022 turns on it. An engine before 12 ignores it.
- **A rule with two answers for one request** (10028: a body it could not read, and a file's
  data outside a cart) says the first; the Lua records both, in this order.
- **10033's number is what was left of the body**; `GARBLED_STOP_TRUNC` is the Lua's
  `GARBLED_STOP:rest=trunc`. The translator writes it as the Lua does.
- **`gate.rs` knows "a multipart body"** (`Need::Multipart`). Only 10031 looks at every body
  that is not empty: FastCGI records can stand in any.
- **Evidence:** 1.8 million made requests, each asked of the engine and of the whole
  `waf.check()`. They found one difference: the rules on uploads look into the parts of a
  body whose type names multipart and is not one PHP reads (`multipart/form-data%`), and the
  engine did not. Fixed, and none since. Every answer the 17 rules can give came more than
  1,000 times.
- **Not alike, on purpose:** with a boundary of 5118 bytes or more, which PHP refuses, the
  Lua's reader of parts keeps a buffer of 5120 bytes and this one's grows as PHP's does. So
  10021, 10024 and 10039 can differ there; 10033 says `BOUNDARY_TOO_LARGE` on both sides.
- **Speed** (2026-12-27, `waf.check()` in the edge's own worker, in shadow; what the 17 rules
  add beside what all the rules on a request do):

  | Request | the 17 rules | all of them |
  |---|---|---|
  | GET, no query | 0 to 1 µs | 11 to 17 µs |
  | GET, 190-byte query | about 0 | 23 to 28 µs |
  | login form, 100 bytes | none measured | 33 to 35 µs |
  | small upload | 14 µs (0.6 %) | 105 µs (4.7 %) |
  | upload of a 200 KB photo | none measured | 0.3 ms (3 %) |
  | 300 parts | 71 µs (0.8 %) | 0.5 ms (5.6 %) |
  | 32 KB of JSON to Magento's REST | 0.16 ms (1 %) | 0.4 ms (2.8 %) |
  | 32 KB of XML to its SOAP | 0.05 ms (0.3 %) | 0.2 ms (1 %) |

  A plain GET and an ordinary query stay over section 7 in shadow, as at step D; these rules
  do not add to it.

## As built: engine 13, rules 338, 339 and 10045

CFM's Lua got them on 2026-12-27 (`docs/waf.md`), after the plan. They are twins like the others.

- **338** (`nested.rs`, the check `b64_nested` on the target `request`): each field as PHP
  registers it, and each string of a JSON body, of 40 bytes or more that is base64. Its
  decoded text is read for base64 `<?php` where a value may start, and with 331's reader of
  commands (`shell.rs`).
- **339** (`query_shell_redirect` on `scan_args_wide`): `2>&1` or `2>/dev/null` in the query.
- **10045** (`customizer.rs`, the check `yootheme_customizer` on the target `request`): the
  Lua's own small JSON reader, step for step, since the text may be cut and a decoder says
  nothing of such a one. Of a key only the four names that count are kept. A list is followed
  600 deep and a string of JSON 16, as there.
- **`gate.rs` knows a long field of the query** (`Need::Pair`): 338 is asked where one has
  40 bytes, an escape counted as one, or the body has. An ordinary GET does not ask it; one
  with a long click id (`fbclid`) does.
- **Evidence:** 640,000 made requests for 338 and 180,000 for 339, each against the Lua (338
  against the whole `waf.check()`), and as many again from the reviewer's own generator. No
  difference, and every tag came more than 700 times in 60,000. The review found one before
  that: the gate counted the escapes of a field's name too, so a name made of `%` hid its
  value. It measures the value alone now. For 10045: 700,000 made requests, a fifth of them
  hits of its four tags, against the whole `waf.check()`: no difference, nor in 1.4 million
  of the reviewer's own. The dearest JSON of 24 KB (`dear_json`) costs all 109 rules 2.8 ms.
  `the_budget` has such a field too: the review found that a string inside a string was
  charged as dear as the text around it, so that one request could take 88 % of the budget
  (no rule went unread). Such a byte costs a sixth of that now, and the test's dearest
  request leaves two fifths.
- **Speed** (2026-12-27, on a machine about twice as slow as the day before's): the three rules
  add nothing that can be told from the machine's noise, on any of the requests measured
  before nor on fourteen more made for them (a JSON body or a form full of base64, a query of
  long values, `2>` 800 times, customizers of 32 KB). All 109 in shadow stay under section
  7's 10 % on the hostile ones, but for one: 8 KB of SQL in the query, which the Lua is done
  with early, 0.25 ms on 1.9 (13 %). A plain GET is as after engine 12, one with a field
  that ends in `p=` 0.2 to 0.3 us more.

## As built: engine 14, the 10 rules of step F

With these every rule CFM has is in the engine but 311, which has nothing to move. They are
twins like the others, in shadow first.

- **What the caller says beside the request** (four fields at the end of the struct; a caller
  whose struct ends in front of them says none of it, and no rule that needs one hits): the
  client's address and the connection's, whether the first is a proxy the edge trusts, and
  `$cfm_body_facts` as it read it.
- **337** (`client.rs`, `proxy_no_client`): the tag is NOCLIENT, WORKER or CF_CLIENT, and 1 as
  the number says that a `CF-Worker` header is there (the Lua's `:CFW`).
- **418, 419, 420** (`facts.rs`): the line of `cfm_body`, read in the engine as the Lua reads
  it. They take the line the caller has, not the module's own, so both sides judge the same
  text.
- **501, 502, 510, 511, 512** (`login.rs`): the page a password is sent to, a request to
  `wp-login.php` no browser makes, and the methods of an XML-RPC call as WordPress reads them
  (entities, CDATA, comments). **501, 512 and a HEAD of 502 (number 0) say that a request
  counts, not that it is too many.** 502's other hits (number 1) stand alone. 510 to 512 say
  with 2 in the number that the request calls itself Jetpack: whose address that is only the
  host knows, so the caller drops such a hit when it is Jetpack's own.
- **531** (`origin.rs`, `wishlist_crawl`): 530's reader on a wishlist's link. 1 as the number
  is a browser inside an app. The Lua asks it only when 530 did not count.
- **The counter** (`rate.rs`, `cfm_waf_rate_v1` in `ngx_cfm/src/waf_rate.rs`) is section 4's.
  The rule, the kind, the client and the window come with each call; -1, -2 and -3 are "not
  counted", never 0. Its memory comes with `cfm_waf_rules` (576 KB, one for all workers); only
  a machine that has not that much left refuses the configuration for it. `cfm_native_status_v1` says how many counts were given up
  with their window open (`"waf":{"rate_lost":N}`).
- **What stays in the Lua:** the modes, the windows and thresholds, the client's key,
  Jetpack's addresses, the cap on a visitor who comes without a proxy, `critical_only`, the
  burn-in, and that 512 does not count what 511 refused.
- **Evidence:** 960,000 made requests, each asked of the engine and of the Lua's own functions:
  no difference; 684 of them are recorded and run in CFM too, through the whole `waf.check()`.
  The reviewer's own generator (828,000 more) found one, a password's key of a JSON body
  that begins with the quote another one ends with; that reads right now. The Lua's
  decisions before and after its functions say more than they did: the same on 500,000.
- **The two counts do not stay equal, and need not.** Their windows end up to 64 ms apart,
  and a client that never pauses keeps them so. How often each side is at the threshold is
  what compares them: in a simulation of 200,000 requests at each of five rates the two
  differed by 5 at most, of 33,000 to 199,000. An entry is read as open for its own window
  only: the clock in it goes round every 49 days, and an old count could be found again.
- **Speed** (2026-12-27): on 40 kinds of request the ten rules add nothing that can be told
  from the noise of the machine, but for a small XML-RPC call: up to 0.04 ms, once for the
  call and its count. All 119 in shadow add 10 to 15 us to a plain GET, as before.

## As built: engine 15, rule 701 narrowed

CFM took three things of ordinary content out of 701 (its docs/waf.md, FP case 15): a
JavaScript stack frame, a post's link to a file on its author's own PC, a phone number
behind `tel://`. A rule that changes in the Lua changes here the same way
before the engine decides.

- **One check for all of 701** (`ssrf.rs`, `ssrf_address` on `scan_all`; the schemes and their
  tags are a list in the rules file). It was four legs of data and `dword_address`; what is let
  go has to be taken out before the rest is read again, which legs cannot say. No path under
  `/wp-admin/` lets an `ftp://` hide a number behind a `file://`, as there.
- **Rev 1 still loads** and `dword_address` stays, for a CFM older than the edge. An older
  engine leaves rev 2 out (`engine_min` 15).
- **Its gate** is what the rule's was: a scheme of the list, or `://` and a digit from 0 to 4.

