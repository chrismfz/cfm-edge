# Native country and ASN at the edge

**Status, 2026-12-26: done, G0 to G5 are live on all 8 nodes.** G0 is merged. G1 is live on all 8 nodes and passed its
gate (`internal/edgegeo` in CFM, `cfm edge geo`): the daemon makes the table.
G2 is live: `ngx_cfm` loads the table, has the variables
(`cfm_geo_table`, off by default) and says what it does
(`cfm_native_status_v1`; both in `modules/ngx_cfm/README.md`), and CFM compares
it with the Lua and the daemon (`cfm edge geo on`, on all 8 nodes since
2026-12-24 23:10 Athens time; the readings are below). G3, the table decides
(`cfm edge geo native on`), is on at all 8 since 2026-12-25 13:31 (titan and
virgo 13:22). G4 is live on all 8 since the same evening: the cold start here,
and in CFM the armed client Deny matched at the edge (`EDGE_CLIENT_DENY =
enforce`, the default), the WAF excludes for some countries or ASNs, and the
panel ports. Its readings are below. G5: `cfm edge geo alone on`, the edge without
the Lua's lookup, is on at all 8 since 21:21 the same evening ("G5, first step"
below), and all of it is the default since 2026-12-26 (`cfm edge geo default`).
CFM without `cfm_geo.lua` is on all 8 since 2026-12-26 13:43, and this package
without `lua-resty-maxminddb` and libmaxminddb since 14:08 the same day
(cfm-edge 1.31.11-20261226.115912). It is CFM's `docs/ROADMAP.md` §9f "mechanism jobs" item 5, first part (country and ASN);
the challenge tiers of the client policies can follow. The proxied-client filter
was measured on 2026-12-25 and stays in the daemon (CFM's
`docs/proxied-ipfilter.md`).

**In one line:** the CFM daemon writes one small file with the country and the
ASN of every address range, `ngx_cfm` loads it once per node into shared
memory, and every request can read `$cfm_geo_cc` and `$cfm_asn` from the first
step of the access phase.

## Before G3

- **The country** came from `configs/lua/cfm_geo.lua` in CFM: `resty.maxminddb`
  (FFI on libmaxminddb) on `/var/lib/cfm/maxmind/GeoLite2-City.mmdb`. The
  answer was cached per address for 90 s in the shared dict `cfm_geocache`. An
  address without a record was not cached, and the Lua reported it as it reported
  a failed lookup.
- **The ASN did not exist at the edge.** The daemon resolved it when the edge
  asked for a decision.
- **It came late.** `cfm.lua` asked for the country in two places: Step 2b (a
  client with a clearance cookie) and Step 3 (the decision). The WAF, its
  excludes, the bypasses and the panel listeners had neither.
- **The files are CFM's.** The daemon's updater writes both databases under the
  same names, whether they come from MaxMind (with the operator's key) or from
  IPLocate (free). The edge needs no key and never will.

### Measured, 2026-12-24

Memory, on titan (6 workers):

| | |
|---|---|
| City / ASN file | 50.3 MB / 9.1 MB |
| how a worker holds it | `mmap` of the same file: one copy in the kernel's page cache, shared by all workers and the daemon |
| per worker | 21-24 MB resident, all of it shared; no private copy |

So there are not six copies. All 8 nodes have MaxMind's files, 1 to 3 days
old, and on all 8 every worker maps the current one.

Speed, on titan, one thread, 30,000 real IPv4 clients of its log:

| | per lookup |
|---|---|
| today (country only, the whole City record decoded into Lua tables) | 10-13 µs, 5.4 KB of Lua garbage |
| both mmdb trees walked, records not decoded (LuaJIT) | 0.46-0.56 µs |
| one flat table, country and ASN together (LuaJIT) | 0.06-0.09 µs |

The flat table gave the same country and the same ASN as the databases for all
30,000.

Again with G1's own file, CFM's `cfm_geo.lua` against a prototype of the lookup
in C (not the module: G2 measures that), one thread, 200,000 random addresses a
row:

| | the Lua, country only | the table, country and ASN |
|---|---|---|
| IPv4 | 15.4 µs | 0.06 µs |
| IPv4, 2,000 clients that repeat | 9.3 µs | 0.06 µs |
| IPv6 | 10.4 µs | 0.12 µs |
| Lua garbage per lookup | 3.6-4.3 KB | 0 |

The country was the same for all 600,000. Reading the file took 5.4 ms, its
SHA-256 and the checks not included.

**CPU is not the reason to do this.** titan serves 76 requests/s, and the 90 s
cache would miss at most 14.4 times a second (19 %): about 0.2 ms of CPU a
second.

### What is wrong with it

1. No ASN, so no edge rule, exclude or policy can use one.
2. No country before Step 2b, so the WAF cannot use one either.
3. A worker opens the database once and never again. A new one is read only
   when a reload replaces the worker. Reloads are frequent today, so it does
   not show; nothing guarantees it.
4. The cache holds one entry per address. In a flood from a rotating pool every
   address is new: every one is a lookup, and the entries push each other out.
5. Two readers of two formats (Go and Lua) that must agree, and libmaxminddb as
   a system dependency of the package.

## The design

### Who does what

| | |
|---|---|
| the daemon | reads the databases (as today), builds one table, writes `edge-geo.bin` when a database changes |
| `ngx_cfm` | loads the file into shared memory, answers lookups, exposes the variables |
| the Lua | reads the variables; where they are absent, today's path |

**Why the daemon builds it, and not the edge from the mmdb.** The ROADMAP's
first text was the `maxminddb` crate in the edge. Compared:

| | mmdb read in the edge | table built by the daemon |
|---|---|---|
| who reads MaxMind's and IPLocate's formats | the daemon and the edge | the daemon only |
| daemon and edge disagree on a client | possible (different generation, different reader) | only around an update (the daemon keeps an address' answer for 24 h); the versions in the file say which side is older |
| new crate in the edge | yes | no |
| a database overwritten in place, not renamed | the worker dies (SIGBUS on the mapping) | nothing: the edge reads a copy, checked before use |
| memory | the page cache the daemon uses anyway | about 12 MB per half, two halves, estimated from the counts below |
| something of our own per range later (hosting, a feed, a policy) | no | yes |
| works with the daemon stopped | yes | yes: the file stays |

Speed does not decide between them; both are far below what a request costs.

### The file

`/var/lib/cfm/edge-geo.bin`, root, 0644, temporary file and rename. A flat
blob, no pointers, as `cfm_certs`' blob:

- header: magic, format version, the builder's revision (a fixed builder makes
  the table again; a loader ignores it), length, counts, and for each database whether
  it is present, its type and its build time; the prefixes that stand for IPv4
  (below), each with the fields it stands for; a SHA-256 over everything else;
- IPv4: sorted range starts (u32) and one value index each (u32);
- IPv6: the same with the top 64 bits;
- pairs: country (2 letters), ASN (u32), flags (reserved, 0).

The byte layout and the lookup are written at the top of CFM's
`internal/edgegeo/table.go`, and `Decode` there is the list of what a loader
must check.

Counted on titan's databases of 2026-12-24, neighbours with the same answer
merged: 684,943 IPv4 ranges, 440,886 IPv6 ranges, 115,963 distinct
(country, ASN) pairs. The daemon's build on titan gave the same counts.

**IPv4 inside IPv6.** Both databases point three prefixes at their IPv4 part:
`::ffff:0:0/96`, `2002::/16` (6to4, IPv4 in bits 16-47) and `2001::/32`
(Teredo, bits 32-63, which is the Teredo server's address and not the
client's). That is a choice of whoever writes the file, not part of the format,
and IPLocate's may differ. So the builder finds the prefixes in each database
and writes them in the header, and the lookup unwraps exactly those, and
`::/96`. `::ffff:0:0/96` is not listed: an address there is IPv4 before
any database is opened. The goal is the daemon's answer, not a better one.

The two databases may have different prefixes: a node can have MaxMind's file
for one and IPLocate's for the other, because they are downloaded and fail
separately. The plan was to stop the build with an error, which would have left
such a node with no table. Instead each prefix says which field it is for
(country, ASN or both), and the other field comes from the IPv6 list.

**Below a /64.** The table has one answer for a /64. MaxMind's databases of
December 2026 divide none, IPv4 apart; its City file of July 2018 had 551 such
records, and IPLocate's country file of 2026-12-24 divides at most 8,377 /64s
(its ASN file none). A refusal at the first one could leave a node on an old
table because of one record. So the builder gives such a /64 the answer of its largest part,
counts the /64s (`cfm edge geo` says how many), and refuses a database where
they are more than one in twenty of the IPv6 ranges; the operator can accept
one, and the table keeps the count, so that the next is not refused for the
same. IPLocate's file is at 1.7 % at most. (The first version counted records
instead, with no override: the same file was at 3.6 %.)

**What the builder refuses to write** (the last good file stays, and the error
is in the log and in the status):
- a database that does not open or has an unknown type. The next directory's copy
  is not used in its place: on titan that one is of September 2025;
- one older than the last table's (from the other source: by over 60 days): the
  current file is gone and an old copy took its place. The operator can accept
  it, as a shrink;
- a fall under two thirds of the last table's countries, ASNs, ranges, or
  addresses that have a value: a database that lost its content still gives a
  well-formed table, and one that lost only the records of a few large
  countries keeps almost all its ranges. The operator can
  accept a real shrink (`cfm edge geo build --accept-shrink`). Ranges and IPv6
  coverage are not compared when a database changed from MaxMind's to IPLocate's
  or back;
- under 100 countries or 10,000 ASNs, for a database the last table did not
  have;
- a table that does not answer a sample of addresses as the databases do.

### The three answers

Per field: an address can have a country and no ASN, or the reverse.

| | in the edge | on the wire to the daemon |
|---|---|---|
| a value | `GR`, `6799` | `country=GR`, `asn=6799` |
| looked up, no record | `--`, `0` | `country=` (empty), `asn=0` |
| not reported | empty; nil in the Lua on an older cfm-edge | `country=` (empty), no `asn` |

- **`--` never leaves the edge.** The daemon has one unknown, the empty
  country, and `country_not_in` leaves an empty one alone on purpose. A `--`
  there would match every such rule, skip the daemon's own lookup and stand in
  for the country in a client Deny.
- `asn=` is new: an older daemon ignores it, and without it the daemon looks
  the ASN up as today.
- **No condition matches an unknown, the `not` forms included** (the rule
  `NATIVE-WAF.md` has for `client.country`).
- **A database that is absent is "not reported" for its field**, never "no
  record" for the whole internet: the two files are downloaded separately and
  fail separately.
- "Not reported" also covers: no table yet, no free reader slot, a load that
  failed.
- nginx refuses a configuration that names an unknown variable. So a
  `log_format` or a `map` that uses these goes in the guarded drop-in, never in
  the main configuration.

### The load

As `cfm_certs` does it: one worker claims the load, writes the idle half,
checks it, then one word makes it current. Readers take no lock. A table that
fails keeps the old one and logs an error. A reload keeps the zone.

- **Who wrote it:** root's, not writable by others, a regular file and not a
  link, in a directory that passes the same test (`cfm_certs`' `open_dir` and
  `read_at`). The SHA-256 is inside the file, so it shows damage and not a
  writer.
- **What it says:** length and SHA-256, counts above 0, each family starting at
  0 and strictly ascending, every index in range, every country two letters or
  none.
- **Size:** `max=` per half. A larger table is refused with an error of its own
  in the status, because after G5 it would mean no country at all.
- **A new zone starts empty** (a restart, a hot upgrade, another `max=`). So
  each new worker, before it takes a connection, loads it or waits for the one
  that does, for about 1 s at most (`cold_start`, after the certificate
  store's own); a file that is missing or refused holds nobody up. After that the timer goes on, and the Lua and the daemon
  answer meanwhile.

The claim, the reader slots (`Readers`), the file checks and SHA-256 move to
code both stores share; they are not copied. The new crate (`modules/cfm_geo`)
is `#![forbid(unsafe_code)]` with no dependency, and gets `make fuzz-geo`.

The loading worker serves requests too, so it loads in slices of about 4 ms, a
timer tick each (back to back in a cold start). The claim is held over the ticks: a worker that is told to
quit, or whose configuration a reload that kept the zone replaced, lets go at its next tick, and
the master frees a dead one's. In the lab a table of 8.3 MB (793,000 ranges)
took 13 to 15 ms of work in 4 slices, 17 ms in all.

### The lookup

- On first use in a request, from the client's address after the real-IP
  step, so a visitor behind Cloudflare is the visitor, not Cloudflare.
- No cache per address: the lookup is cheaper than the cache's own.
- Country and ASN come from one lookup. Read as two variables around a swap
  they could come from two tables, so a policy reads both at once.
- A request that reads neither variable pays nothing. Without the directive
  there is no zone and no timer.

## Who will use it

| consumer | today | with the table |
|---|---|---|
| Decision (traffic rules, access control, arming) | the edge sends the country, the daemon finds the ASN | the edge sends both |
| Country / ASN / IP policies (Challenge, Challenge + click, Deny) | the daemon, per new address | the Deny: matched at the edge (live). The two challenge tiers: still the daemon; they need their own review |
| WAF excludes (a rule itself: never, below) | neither | built in CFM: the operator's exclude of named rules for some countries or ASNs, matched at the edge (`docs/waf.md` there, "For some clients only") |
| Challenge excludes | the daemon | the daemon decides; the edge can later |
| Panel ports | neither at the edge | the same variables, on the login pages (live) |
| Logs, evidence, ASN reputation | the daemon | one source for both |

Rules:
- **An ASN or a country never arms anything alone** (P10,
  `challenge-arming.md` §6.6). It is a population. A Deny on one is the
  operator's, with an expiry.
- Country is weak evidence for a hosting address or a VPN; geolocation is wrong
  for some addresses, and both sides get the same wrong answer.
- **[decided]** (operator, 2026-12-24; built so in CFM, G4): a
  country or an ASN never switches the whole WAF off. An exclude that uses one
  also names a rule and a host or a path, and never the `WAF_CVE` /
  `WAF_WEBSHELL` families.

## Phases

Each is its own PR, with the author's review and an independent one. Nothing
moves on a node without the operator.

| | What | Goes on when |
|---|---|---|
| **G0** | CFM clean-up, useful without the rest (below): merged 2026-12-24 | - |
| **G1** | The daemon writes the file; nothing reads it. Live on the fleet and measured 2026-12-24: the gate passed | the comparison below passes on **the real files of MaxMind and of IPLocate**; build time, CPU and size read on a canary |
| **G2** | `ngx_cfm` loads it (`cfm_geo_table`, off by default). Shadow: the Lua compares the country at every lookup it does today, the daemon compares the ASN the edge sends | the gate below, 48 h on a canary, then 48 h on the fleet. The operator shortened it (2026-12-24): all 8 nodes at once, read after 2, 4, 6 and 12 h |
| **G3** | Native first, the Lua behind it where the variable is empty; the decision carries country and ASN | one quiet week |
| **G4** | The cold start above, then consumers, one PR each: policies at the edge (the Deny is built), WAF excludes (built), the panel ports (built). Where the variable is empty, the daemon is asked as today | each its own reading |
| **G5** | First a switch that does not load the Lua (`cfm edge geo alone on`), then the Lua is deleted (below) | every node runs a cfm-edge that has it, and two changes of database passed with the switch on |

**G1's comparison** walks every network of both databases, not a sample: its
first and last address and the ones next to them, IPv4, IPv6 and each IPv4
prefix, against the daemon's reader. It also asks at every start of a range of
the table: a wrong range inside one network touches none of that network's
edges. Between those addresses neither side changes its answer, so no difference
there means none anywhere. What differs inside a divided /64 is counted apart,
and only where the table has the value of that /64's largest part.

**G2's gate.** "No disagreement" alone would pass with nothing loaded. It needs:
- a minimum of comparisons, IPv4 and IPv6 apart, next to the count of "not
  reported" and the table's generation;
- first a small change in `cfm_geo.lua`, so it tells "no record" from a failed
  lookup;
- the database's identity on both sides (the Lua notes the file it opened, with
  time and inode), so that different versions are counted apart;
- the ASN compared with the daemon's direct read (`LookupASNFast`), not with
  its 24 h cache.

**G3's switch.** `cfm edge geo native on` adds one line to the drop-in,
`map 1 $cfm_geo_native { default on; }`; this repository's code does not change.
CFM's Lua reads it (`cfm_native.lua`):
- the country of a request is `$cfm_geo_cc`, `--` as the empty one. Where the
  variable is empty the Lua looks up as before, and that is counted, with the
  time of the last;
- the decision request says `asnd=1` next to the ASN, and the daemon uses it at
  every ASN check of that request (policies, segments, challenge access,
  challenge excludes) in place of its own lookup. Without an ASN there is no
  `asnd`, and it looks up as today. The clearance path's policy question
  carries it too;
- one country in 16 per worker is still looked up in the Lua, and every ASN in
  the daemon, and compared as in G2;
- the daemon's readers with no edge request behind them (the challenge page's
  exemptions, the detectors) keep their own lookup.

In the lab, with the Lua and the daemon left without a database and a Deny
armed for one country and one ASN: in shadow the covered clients pass, with the
switch on they get the 403, IPv4 and IPv6; restarted without a table, the Lua
and the daemon answer.

**G5's switch** (until CFM's G5 release, which has no such switch: it says so and
changes nothing). `cfm edge geo alone on` adds one more line to the drop-in, over
G3's: `map 1 $cfm_geo_alone { default on; }`. Again only CFM's Lua reads it. A
worker then never loads `cfm_geo.lua` or libmaxminddb, and where the table has
no answer the daemon is what is left:
- the country is no longer compared, there is nothing to compare it with; the
  daemon still compares every ASN, which comes from the same table;
- while there is no table, a WAF exclude by country does not match (the rule
  runs), and a Deny on a country is the daemon's alone: not enforced while it is
  down, and by degrees for a large burst of cleared clients;
- not for a node with `[webdetector] ENRICH = 0`, whose daemon looks up no
  country. None of the 8 has it;
- CFM refuses it without `native on`, and for a table with no country database.

`edge_health` (`native-geo`) counts the countries left to the daemon.

**G5 then removed, in two releases, both live on 2026-12-26:**
1. **CFM:** `cfm_geo.lua`; `cfm_geocache` with its uses in `cfm_purge.lua` and
   `cfm_stats.lua`; the comparison in `cfm_native.lua`; the switch itself (a
   drop-in with its line stays valid, nothing reads it); the file's places in the
   installer's `CFM_LUA_MANIFEST` and in `edge_health`; CFM's own dependency on
   libmaxminddb. The record is CFM's `edge-native/0003-country-lookup`.
2. **cfm-edge, once every node runs that CFM:** `lua-resty-maxminddb` with its
   patch and smoke check, and libmaxminddb. An older CFM on it: under the
   default nothing changes, its Lua never loads the library. With `off`, `native
   off` or no drop-in (with `alone off`, only where the table has no answer) its
   Lua finds no library: the daemon gives the country for the decisions, but a WAF
   exclude by country does not match, a Deny on a country is the daemon's alone,
   and with `ENRICH = 0` nobody knows it. Nothing but one WARN per worker says so.

**At every stage**, CFM's rule for a piece that moves: the `NATIVE:` note at the
Lua, the stage in the doc that defines the reading, the row in
`edge-native/README.md`; at G5 the record in `edge-native/`.

Rollback: G2 and G3 are one drop-in and a reload: `cfm edge geo native off` goes
back to shadow (the daemon answers), `off` to none. The Lua's lookup comes back
only through CFM's `edge-native/0003-country-lookup`. An older cfm-edge needs
libmaxminddb again, which an autoremove may have taken: go back with `dnf
downgrade` or `apt install ./<file>`, which fetch it, not a bare `rpm` / `dpkg`.

### G0: found while measuring

- **Readers look in `/etc/cfm` before `/var/lib/cfm/maxmind`:**
  `internal/logingeo` (mailbox hijack and account takeover checks), the
  firewall backend's reader, which the alerts share, `internal/outbound`,
  `internal/nflog` (`smtp_snoop.go`), the CLI's IP lookup, and ten detectors
  when `ENRICH_DIRS` is not set. `cfm status` never looked in the updater's
  directory at all, so elsewhere it had no country. titan has databases from September
  2025 in `/etc/cfm`, so there these answer from 15-month-old data. Compared
  on its log of 2026-12-24: for 6,033 of 33,839 clients (18 %) the old file
  names another country, and 36 of 2,130 Greek clients are placed abroad. The
  other 7 nodes have no such file. Fix: one order everywhere, the updater's
  directory first.
- **The updater leaves its temporary files when it is interrupted.** Seven of
  them, about 270 MB, on titan, orion, rigel and qualityweb. Fix: remove old
  ones before a download.

## What has to be there too

From CFM's list for every native job:
- **the downgrade guard:** the drop-in names the cfm-edge it needs, and an
  older one does not get it;
- **status:** the `geo` part of the native module's status (below), read by
  `edge_health`, with a warning when the table is older than 14 days or older
  than the databases on disk;
- **the panel listeners** (2083 / 2087 / 2096): covered, the variables exist
  there;
- **tests:** Test::Nginx for the three answers per field, IPv4, IPv6, each IPv4
  prefix, one database absent, a truncated, a corrupt, a too large and a
  wrongly owned file, a swap under load; the ASan build; the fuzzer.

### The native module's status

Asked for by the operator (2026-12-24), for the whole module and not only for
this table: is it loaded, how big is it, what memory does it use, did it fall
back and why.

- **Where:** `/cfm-admin/native-stats`, next to `/cfm-admin/lua-stats` and
  behind the same check: an admin session, a site owner's token is refused. The
  daemon reads the same JSON over loopback with the bridge's token, for
  `edge_health`, the CLI and MCP. cfm-admin shows it later, as a card of its
  dashboard.
- **How:** one function of the module, `cfm_native_status_v1`, writes the JSON
  (in cfm-edge with `geo`; `modules/ngx_cfm/README.md` has its keys), and a few
  lines of Lua serve it. Read-only, no lock a request waits on, no
  walk over a table.
- **One answer for the node.** The counters `cfm_certs` has today
  (`cfm_certs_callback_stats_v1`, gone since) are each worker's own, so an endpoint on top
  of them would show another number at every refresh. The counters go to shared
  memory, and what is truly a worker's (its generation, its last error) is
  listed per worker.

| | |
|---|---|
| every part | on / shadow / off, version, last load (time, duration), last error and its time |
| memory | the zone's size and what is used of it |
| fallbacks | how many, by reason, and the time of the last: "the Lua answered", "the daemon was asked", "not reported" |
| `geo` | MaxMind or IPLocate, each database's date, generation, ranges, agreed / disagreed in shadow |
| `certs` | names, wildcards, version, breaker, which steps are on |
| `waf` | rules loaded and left out, the reason, hits |
| `body` | on or off, bodies read, cut, malformed |

- **A part that does not answer is "not reported"**, never "off" and never 0:
  so on an older cfm-edge, and for a counter that does not exist yet.
- **No visitor data:** no address, name, path or query. Counts, times and
  reasons.
- **When:** the endpoint and `geo` come with G2. `certs`, `waf` and `body`
  follow, one PR each. In the same step `lua-stats` says which file
  `cfm_geo.lua` opened, its date and its last error, which nothing shows today
  and G2's comparison needs anyway (gone with it, G5).

## G1 as measured, 2026-12-24

All 8 nodes made the table by themselves about a minute after the daemon's
start: 0.6 to 4.0 s of one core, 11.7 MB, 250 countries, about 84,100 ASNs.

The full comparison, on titan at the lowest priority, eight threads:

| | MaxMind (the node's own files) | IPLocate (its files of the day) |
|---|---|---|
| table | 11.7 MB, built in 1.1 s | 12.7 MB, built in 1.2 s |
| ranges, IPv4 / IPv6 | 684,943 / 440,886 | 722,042 / 500,345 |
| countries / ASNs | 250 / 84,155 | 248 / 82,932 |
| prefixes that stand for IPv4 | `::/96`, `2001::/32`, `2002::/16` | `::/96` |
| addresses compared | 103.3 M over 19.6 M networks | 31.8 M over 3.9 M networks |
| **differ** | **0** | **0** |
| inside a divided /64 | 0 | 72,731 |
| time / CPU / peak memory of the command | 24 s / 184 s / 127 MB | 5.5 s / 35 s / 251 MB |

IPLocate's table was built in a mount namespace of its own; no node uses those
files. What the build adds to the daemon's own memory was not isolated: about
260 MB is allocated in passing.

## G2 as measured, 2026-12-24 and 25

A table loads in 11 to 101 ms on the nodes. The first reading, minutes after
the last node: countries 6,772 IPv4 and 679 IPv6 agree, ASNs 14,750 and 1,102,
none differ, none not reported; 137 fell around the load, where the versions
cannot be told apart. qualityweb had met no IPv6 client yet.

After 12 h, 6.95 million comparisons and none differs: countries 2,060,694 IPv4
and 224,436 IPv6 agree, ASNs 4,273,742 and 392,038; none not reported, no failed
lookup in the Lua, and the 137 of the load are still the only ones on another
version. No crash and no refused table. A worker holds 44 to 106 MB (PSS),
growing more slowly than in the first hours; there is no reading of workers of
the same age without the table. Still to be seen on a node: a change of
database, and an IPv6 client on qualityweb.

## G3 and G4 as measured, 2026-12-25

Early readings, all 8 nodes; the 24 h one comes on 2026-12-26.

- **The comparison that goes on** (one country in 16, every ASN), read at 19:37
  Athens time: 50,078 countries since 17:51 and 221,151 ASNs since 19:04 agree;
  none differs, none on another version, none not reported, no failed lookup.
- **The cold start:** after the evening's upgrade restarted every edge the table
  answered 70,144 countries in the first 10 minutes and the Lua none, on every
  node. The load took 9 to 72 ms.
- **Memory:** most workers hold 34 to 65 MB (PSS), one on orion 93 and one on
  rigel 113. Watched.
- No crash, no refused table.

**The Deny**, armed for one address of ours:

| | |
|---|---|
| compared (`log`), 8 nodes | 178 both refuse, 0 only the edge, 0 only the daemon |
| `enforce` on virgo | 6 of 6 visits refused by the edge itself (3 sites, 3 panel ports) |
| from the arm to the nodes | 40 to 80 s, the daemon's pull |
| an "allowed" cached just before | kept two panel ports open for up to 90 s more in `log`; the edge's match comes before that cache in `enforce` |
| after the disarm | the client was back in within 90 s |

Static files do not ask about a Deny, in any mode.

**A WAF exclude for one ASN**, on rigel, one rule (201), one path of a test
domain: for the client's own ASN the rule did not fire and the request reached
the site; for another ASN the same request met the rule. CFM refused an exclude by ASN
without a rule, and one that named a webshell rule.

Not tried on live traffic: a Deny on a country or an ASN, a Deny on a client that
holds a clearance, a WAF exclude by country. The tests cover them.

## G5, first step, as measured, 2026-12-25

In a container, with the cfm-edge package, before a node had it:

| | |
|---|---|
| the table against the daemon's reader, 97.9 M addresses | 0 differ |
| 3,000 clients under Denies, panel ports and WAF excludes, with the Lua and without | 0 answers differ, also with the table missing, cut, damaged, too large or of the wrong owner |
| the same clients at each state of the switch, the Lua's file deleted too | 0 differ; no worker maps a database |
| 1.9 M answers while tables were swapped, with 14 reloads and 4 hot upgrades | 0 wrong |
| private memory of a worker over 35 swaps | about 9.4 MB, flat |

The one difference: with no table, a WAF exclude by country stops matching.

On the nodes, on at all 8 from 21:19 to 21:21 Athens time (titan first). At
21:52, half an hour later:
- about 250,000 countries from the table since the switch (880,848 since the
  edges' last restart, 629,200 of them before it) and none left to the daemon;
- 263,707 ASNs agree since 21:15 and none differs, none on another version, none
  not reported;
- no worker maps a MaxMind database; each holds 30 to 72 MB (PSS), still
  growing after the reload. There is no reading of workers of the same age and
  traffic with the Lua, so this is no measure of what the switch saves;
- no crash, no refused table, no new error.

The gate's changes of database with the switch on: the ASN database changed on
rigel (2026-12-25 23:23) and on earth, mars, qualityweb and virgo (with the
restarts of 2026-12-26 02:11 to 02:21), and no ASN differed. The second, of the
country database, came on speedhost at 13:43 the same day, minutes after CFM
without `cfm_geo.lua` was installed on all 8 (merged on the first change alone,
the operator's decision): built in 0.7 s, loaded by the running edge, and `cfm
edge geo check` compared 103.4 M addresses with the databases, 0 differ.

Both removals on all 8, read at 15:36, an hour and a half after the second:
685,360 countries from the table since the edges' upgrade at 14:08 and none left
to the daemon; 800,751 ASNs agree since the daemons' restart at 13:43 and none
differs; no crash. A worker holds 59 MB on average (PSS), 88 at most, still
growing; the workers before them levelled at about 79 on average, 110 at most.

## Not measured yet

- The lookup on a node. In the lab, the module's own code with its reader slot,
  random addresses: 0.20 µs for IPv4 and 0.07 µs for IPv6.

## The first consumer (G4)

The country / ASN / IP policies, the operator's go-ahead of 2026-12-25; live on
all 8 nodes the same day, compared first (above). An
armed Deny is then answered without the daemon, which counts in the flood it is
armed for. A client that passes still asks the daemon for its decision, and a
Challenge is still checked there.

The panel ports' login pages do the same (`cfm_panel.lua`), and send the country
with their question to the daemon. The API, SSO and transfer paths are never
asked about: they must not break.
