# Native country and ASN at the edge: plan

**Status, 2026-12-24: plan only.** Nothing is built. It is CFM's
`docs/ROADMAP.md` §9f "mechanism jobs" item 5, first part (country and ASN);
the client policies and the proxied-client filter follow in the same table.

**In one line:** the CFM daemon writes one small file with the country and the
ASN of every address range, `ngx_cfm` loads it once per node into shared
memory, and every request can read `$cfm_geo_cc` and `$cfm_asn` from the first
step of the access phase.

## Today

- **The country** comes from `configs/lua/cfm_geo.lua` in CFM: `resty.maxminddb`
  (FFI on libmaxminddb) on `/var/lib/cfm/maxmind/GeoLite2-City.mmdb`. The
  answer is cached per address for 90 s in the shared dict `cfm_geocache`.
- **The ASN does not exist at the edge.** The daemon resolves it when the edge
  asks for a decision.
- **It comes late.** `cfm.lua` asks for the country in two places: Step 2b (a
  client with a clearance cookie) and Step 3 (the decision). The WAF, its
  excludes, the bypasses and the panel listeners have neither.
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
| daemon and edge disagree on a client | possible (different generation, different reader) | no: same source, and the version is in the file |
| new crate in the edge | yes | no |
| a database overwritten in place, not renamed | the worker dies (SIGBUS on the mapping) | nothing: the edge reads a copy, checked before use |
| memory | the page cache the daemon uses anyway | about 12 MB per half, two halves, estimated from the counts below |
| something of our own per range later (hosting, a feed, a policy) | no | yes |
| works with the daemon stopped | yes | yes: the file stays |

Speed does not decide between them; both are far below what a request costs.

### The file

`/var/lib/cfm/edge-geo.bin`, 0644, temporary file and rename. A flat blob, no
pointers, as `cfm_certs`' blob:

- header: magic, format version, length, SHA-256 of the body, the build time
  and type of both databases;
- IPv4: sorted range starts (u32) and one value index each;
- IPv6: the same with the top 64 bits;
- pairs: country (2 letters), ASN (u32), flags (reserved, 0).

Counted on titan's databases of 2026-12-24, neighbours with the same answer
merged: 684,943 IPv4 ranges, 440,886 IPv6 ranges, 115,963 distinct
(country, ASN) pairs.

Two details the counting showed:
- the tree holds the IPv4 part three times: MaxMind points IPv4-in-IPv6 ranges
  at it. The table keeps it once, and the lookup unwraps those addresses the
  way the database does;
- only one IPv6 range starts below a /64. The builder counts such ranges and
  says so; the top 64 bits decide.

**Three answers, never two:** a value; "looked up, no record" (`--`, ASN `0`);
"not reported" (an empty variable: an older cfm-edge, no table, a failed load).
CFM treats the last as unknown, never as "not from GR" and never as "no
policy".

### The load

As `cfm_certs` does it: one worker claims the load, writes the idle half,
checks all of it (length, SHA-256, starts strictly ascending, every index in
range), then one word makes it current. Readers take no lock. A table that
fails keeps the old one and logs an error. A reload keeps the zone.

The reader-slot code (`Readers`) and the claim are `cfm_certs`' and are shared,
not copied. The new crate (`modules/cfm_geo`) is `#![forbid(unsafe_code)]` with
no dependency, and gets `make fuzz-geo`.

The loading worker serves requests too, so how long it stops is measured on a
canary; past 20 ms the load is split over timer ticks.

### The lookup

- On first use in a request, from the client's address after the real-IP
  step, so a visitor behind Cloudflare is the visitor, not Cloudflare.
- No cache per address: the lookup is cheaper than the cache's own.
- A request that reads neither variable pays nothing. Without the directive
  there is no zone and no timer.

## Who will use it

| consumer | today | with the table |
|---|---|---|
| Decision (traffic rules, access control, arming) | the edge sends the country, the daemon finds the ASN | the edge sends both |
| Country / ASN / IP policies (Challenge, Challenge + click, Deny) | the daemon, per new address | matched at the edge; needs its own review |
| WAF rules and excludes | neither | both available before the WAF |
| Challenge excludes | the daemon | the daemon decides; the edge can later |
| Panel ports | neither at the edge | the same variables |
| Logs, evidence, ASN reputation | the daemon | one source for both |

Rules that stay whatever the speed:
- **An ASN or a country never arms anything alone** (P10,
  `challenge-arming.md` §6.6). It is a population. A Deny on one is the
  operator's, with an expiry.
- **A country or an ASN never switches the whole WAF off.** An exclude that
  uses one also names a rule and a host or a path, and never the
  `WAF_CVE` / `WAF_WEBSHELL` families.
- Country is weak evidence for a hosting address or a VPN; geolocation is wrong
  for some addresses, and both sides get the same wrong answer.

## Phases

Each is its own PR, with the author's review and an independent one. Nothing
moves on a node without the operator.

| | What | Goes on when |
|---|---|---|
| **G0** | CFM clean-up, useful without the rest (below): written 2026-12-24 | - |
| **G1** | The daemon writes the file; nothing reads it. Test: the table answers as the daemon's own lookup does, on databases of both formats | build time, CPU and size read on a canary |
| **G2** | `ngx_cfm` loads it (`cfm_geo_table`, off by default). Shadow: the Lua compares the country at every lookup it does today, the daemon compares the ASN the edge sends | no unexplained disagreement, 48 h on a canary, then 48 h on the fleet; different database versions are counted apart |
| **G3** | Native first, the Lua behind it where the variable is empty; the decision carries country and ASN | one quiet week |
| **G4** | Consumers, one PR each: policies at the edge, then WAF conditions, then the panel | each its own reading |
| **G5** | `cfm_geo.lua`, `cfm_geocache`, `lua-resty-maxminddb` and the libmaxminddb dependency go; a record in CFM's `edge-native/` | every node runs a cfm-edge that has it |

Rollback: G2 and G3 are one directive in a drop-in, removed and reloaded.

### G0: found while measuring

- **Daemon readers look in `/etc/cfm` before `/var/lib/cfm/maxmind`:**
  `internal/logingeo` (mailbox hijack and account takeover checks), the
  firewall backend's reader, which the alerts share, `internal/outbound`,
  `internal/nflog` (`smtp_snoop.go`), `cfm status`, the IP lookup, and ten
  detectors when `ENRICH_DIRS` is not set. titan has databases from September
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
- **status:** generation, database dates, ranges, last error, read by
  `edge_health`, with a warning when the table is older than 14 days or older
  than the databases on disk;
- **the panel listeners** (2083 / 2087 / 2096): covered, the variables exist
  there;
- **tests:** Test::Nginx for the three answers, IPv4, IPv6, IPv4-in-IPv6, a
  truncated and a corrupt file, a swap under load; the ASan build; the fuzzer.

## Not measured yet

- IPLocate's files: range counts and size. No node uses them now, but a node
  without a key gets them.
- The build in Go. The same walk in LuaJIT took 4 s on titan.
- The load, in milliseconds of a serving worker.

## Open questions for the operator

1. The daemon builds the table, instead of the edge reading the mmdb.
   Recommended: yes.
2. G0 as a small CFM PR of its own, first. Recommended: yes.
3. After G3, which consumer first. Recommended: the country / ASN / IP
   policies, because in a flood of new addresses they spare the daemon a
   question for each.
