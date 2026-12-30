# Bans, denies, lockdown and policies, answered by cfm-edge

**Status, 2026-12-29: done (T0 to T4), on all 8 nodes since 02:07 (Athens).** The daemon writes the
file, cfm-edge alone answers for all six lists, and the Lua that did it is gone (CFM's
`edge-native/0007-edge-lists`), as are the bridge's routes for it in the next CFM. Piece 4 of the road
to an edge without Lua (CFM `docs/ROADMAP.md` §9f).

**In one line:** the daemon writes one file with every list the edge now asks it for, and
`ngx_cfm` answers from it, instead of five Lua modules that each keep a copy of their own.

## What there is today

| List | Lua (lines) | How the edge gets it | Who is checked |
|---|---|---|---|
| Edge bans | `cfm_edgeban.lua` (358) | asked every 5 s, changes only, into a shared dict | clients behind a trusted proxy, static files too |
| Client denies (country, ASN, address) | `cfm_client_deny.lua` (339) | asked every 5 s by each worker | who reaches the daemon's decision, a cleared client, a panel login |
| Fingerprint policies | `cfm_fppolicy.lua` (297) | one question per new fingerprint, kept 30 s | TLS requests that reach the main flow, panel logins |
| Vhost lockdown | `cfm_lockdown.lua` (140) | asked every 5 s by each worker | crawlers on the bypass list |
| Clearances taken back | in `cfm_clearance.lua` (~120) | asked every 5 s, into a shared dict | cleared clients |
| User-agent emergency rules | `cfm_ua_emergency.lua` (432) | a JSON file, read every 3 s by each worker | every request in the main flow |

About 1,700 lines. The rest of the roadmap's ~2,500 is not a list: the throttle that carries
out a traffic rule (`cfm_rules.lua`), and the helpers `cfm_selfip.lua`, `cfm_ipkey.lua` and
`cfm_hostmatch.lua`, which other Lua uses too. **Traffic rules are matched by the daemon, not
by the edge**, so they move with the main flow (piece 7), not here.

## Measured, 2026-12-28 about 18:05 (Athens), the 8 nodes, read only

| | Whole fleet | The largest node |
|---|---|---|
| Requests a second (over each log's last 26 minutes to 4 hours) | ~375 | 88 |
| Of them behind a trusted proxy | ~15 % | 39 % |
| Addresses in the edge ban list | 17,360 | 4,493 (119 KB of JSON) |
| Of them IPv6 /64s | 188 | 62 |
| Clearances taken back | 23 | 13 |
| Client denies, lockdowns, user-agent rules | 0 | 0 |
| Client policies armed (a Challenge, not a Deny) | 1 | |

- **The lists are small.** All of them together fit in about 100 KB on the largest node.
  The ban list may hold 200,000 (the Lua dict's size); that is a few megabytes.
- **They change slowly**: one change in 20 seconds on earth, not a stream.
- **They matter in bursts.** On earth, 17:50 to 18:05, about 24,000 requests of banned
  clients behind a proxy were refused at the edge, up to 38 a second. An ordinary five
  minutes there has under 100. CFM's daemon was restarted for an upgrade at 17:52, in the
  middle of it, and the edge's own copy went on refusing.

**What the Lua costs** (one worker of the current build on a test machine, compiled code, the
best of five runs; a live request costs more):

| Question | Time |
|---|---|
| Is this client banned? (4,560 entries) | 0.3 µs |
| Does a client deny match? (5 armed) | 0.8 µs; none armed, under 0.05 µs |
| Fingerprint policy, answer already kept | **5.9 µs** |
| Was this clearance taken back? | 0.12 µs |
| Lockdown, user-agent rules (none) | 0.03 µs, 0.09 µs |
| Load the whole ban list | 1.5 ms, every 10 minutes |

Added up, about a thousandth of one core for the whole fleet (the regular questions to the
daemon were not measured). **So the reason is not speed.**

## Why do it

1. **No Lua in the end** (the goal, 2026-12-28). These modules stand on Lua's timers,
   sockets, JSON and shared dicts.
2. **One copy that is right or absent.** Today there are five ways of asking, three places
   to keep the answer and five rules for "the daemon does not answer".
3. **No question to the daemon for a fingerprint.** It is capped at 50 a second for the node,
   and a client that offers random ciphers can use the cap up. With a table there is nothing
   to ask.
4. The file is there before the first request: a reload or a restart of the edge starts with
   the bans, not with an empty copy.

## The design

**One file, written by the daemon**: a header, a checksum, then one part per list, sorted, so a
lookup is a binary search. Each worker looks once a second whether the file changed, reads it
into its own memory, checks the whole of it and changes over in one step. A file that fails a
check is refused and the last good one stays.

**No shared memory** (the plan had it, as for the country table). That table is 12 MB; this
file is under 40 KB on every node, and a copy per worker needs no zone, no lock and no reader
slots. At the list's limit, 200,000 bans, a copy is 1.6 MB of IPv4 (4.8 MB if all were IPv6):
115 to 345 MB on the node with 72 workers. No such list exists today, and `max=` (8 MB) bounds
it.

- **A change is written at once**, at most once a second; the whole file each time, since it
  is small. An unblock then reaches the edge in about 2 seconds instead of 5.
- **Every entry carries its expiry**, so a ban ends on time with no daemon.
- **A list the file does not have reads "not reported"**, never "empty". An older CFM and an
  older cfm-edge each go on with what they have.
- **A daemon that cannot write the file** (a full disk) writes a second one in `/run`, which is
  memory (`spare=`, T4), and removes it once the first works again. The newer of the two counts, so an
  unblock always reaches the edge. In T2 and T3 the Lua behind it covered this.
- **The daemon renews the file every minute** even with no change, and says for each list when
  it last had it itself. 10 minutes after that: bans, lockdowns and clearances taken back stay until their own expiry, as now; denies
  and policies are dropped, because nobody could have disarmed them.
- `cfm disable`, `cfm flush` and a cleared ban store write an empty list, not no list.
- Readable by root and the edge's group only: it holds visitors' addresses.

**What stays in CFM's daemon:** which bans go into the list (allows, trusted proxies and
`IGNORE_IPS` are already left out there), arming and disarming, traffic rules, and the
challenge tiers of the client policies (measured on 2026-12-25 and left for later: CFM
`docs/challenge-arming.md` §1.11). The large filter for proxied clients stays there too (CFM
`docs/proxied-ipfilter.md`, "A native copy").

**The rules that must not change**, each with a test of its own:

- fail open: no file, no list, a doubt means "not banned", "no policy";
- a direct client is never checked against the edge bans (an nft allow wins there);
- an IPv6 client is matched by its address and by its /64;
- only the bypass list comes before the ban check;
- `log` modes count and write, and refuse nobody; one log line per address a minute;
- the counts still reach the daemon and `edge_health`.

## How T1 compares

CFM's `cfm_tables.lua` asks cfm-edge wherever the Lua has just answered. The two copies are not
of one moment (the Lua asks the daemon every 5 seconds, and only while there are requests), so a
difference counts only when the same client still differs 15 seconds later and the two did not
agree on it in between; the first time is counted apart. Past about 83,000 bans, what the Lua's
64 MB dict takes, each one it had to leave out would differ for good: the file takes 200,000. `edge_health` `native-tables` shows both, and whether cfm-edge's copy is as new
as the daemon's file. For a fingerprint the id is compared with the daemon's on every request,
policy or not, so the second copy of that hash is proven by all the traffic. The Lua keeps such
an answer for 30 seconds, so there a difference has to last 45.

## Where cfm-edge decides (T2, T3)

The Lua modules stay where they are asked from. They take cfm-edge's answer when it has one; "not
reported", or a deny that needs a country or an ASN that is not known, leaves the Lua's own. Two
things are kept apart on purpose:

- **A client that has just solved the challenge** is told so by the daemon's answer to its own
  request. For 5 seconds that word is above both copies of the list.
- **The user agents' throttle** counts in the Lua's shared dict as before; only which rule applies
  is cfm-edge's. The counter moves with the main flow.

A fingerprint is not asked of the daemon at all then, so there is nothing to compare it with: the
comparison is the shadow's, before.

## Two parts that need care

- **The fingerprint's id.** It is the first 4 bytes of a SHA-256 over the handshake's fields
  without GREASE, and today only the daemon computes it, on purpose. The module would be a
  second place, so both run one shared file of vectors, as for the clearance cookie, and the
  log compares the two ids in the shadow step.
- **The user agent's one form** (`NormalizeUA`): Go and Lua already share
  `fixtures/ua_norm.txt`; the Rust one joins it. Its throttle also needs a counter shared by
  the workers.

## Steps

| Step | What | Gate for the next |
|---|---|---|
| **T0** | The file: the daemon writes it, `cfm edge` shows what is in it. The edge does not read it | the file agrees with the bridge's lists on all 8 |
| **T1** | `ngx_cfm` reads it and answers; the Lua decides and counts where the two differ | no difference that is not a list in the middle of changing |
| **T2** | The module's answer decides for bans, denies, lockdown and clearances taken back; the Lua is behind it | no miss, an unblock seen to work on a node, daemon stopped and started on one node |
| **T3** | The same for fingerprints and user agents | the same id for every handshake compared |
| **T4** | The Lua and its bridge routes go, with their record in CFM's `edge-native/`; a shared dict (64 MB reserved) goes with them | done 2026-12-29: 42 minutes of `native on` on 8 nodes, 9,066 requests of banned clients and ~96,000 fingerprints alike, 10 momentary differences, none that lasted; 13.7 million questions about random lists, none |

**The proof need not wait for days.** Only the bans have traffic of their own, so for the
rest time alone shows nothing. T1 is proven by a replay: every address of a node's list and
the last hours of its log, put to both by a read-only test program on the node itself (no
address leaves it), plus one test entry of each kind armed on one node for a test address.

**Turning it off:** a switch per step in `detectors.conf`, which returns the answer to the Lua
until T4.

## What could go wrong

| | |
|---|---|
| A wrong match refuses visitors | shadow first; a lookup answers only for an exact address, a /64 or a listed network; fuzz of the file's reader |
| An unblock does not arrive | the file is written at the unblock; `edge_health` compares the file's number with the one the edge holds |
| A damaged file | the checksum; the last good one stays, and `edge_health` says so |
| The daemon writes too often in an attack | at most once a second, and a few megabytes at the list's limit; to be measured in T0 with 200,000 entries |

## Not in this piece

The main flow (`cfm.lua`) still asks the questions and gives the refusal until piece 7. The
module can refuse by itself then, without a request reaching Lua.

# The addresses left alone, and a client's key 

**Status, 2026-12-30: done, on all 8 nodes since 19:50 (Athens).** cfm-edge decides: CFM has neither `cfm_selfip.lua` (359 lines) nor
`cfm_ipkey.lua` (117) (its `edge-native/0019-addresses-uploads`). A1 ran on all 8 nodes from 2026-12-30 03:43 (Athens): 13.3 million answers
compared in nine hours, none differed. They answered four questions about an address:

| Question | Asked by | Where the answer was |
|---|---|---|
| Does CFM leave this client alone? The node's own addresses, loopback, `IGNORE_IPS`, `IGNORE_NETS` | the main flow, the panel ports, the Site Cache's stamp | two Lua files the daemon writes, read again every 30 s by each worker |
| Under which key is it counted? An IPv6 client by its /64, unless that /64 holds an address left alone | the WAF's counters, the traffic rules' throttle, the main flow | the same two files, and code |
| Which client is this, for a ban? (its /64) | edge bans, the purge | code |
| Is this peer a trusted proxy? | the WAF | nginx's own `trusted_proxies.conf`, read again every 60 s |

## Measured, 2026-12-29 about 21:00 (Athens), the last 120,000 requests of each of the 8 nodes, read only

| | Whole fleet | From node to node |
|---|---|---|
| Requests of clients left alone | 8.0 % | 1.1 to 20.5 % |
| of them loopback / own addresses / `IGNORE` | 6.4 / 1.1 / 0.4 % | |
| Requests over IPv6 | 5.5 % | 0 to 12.2 % |
| Requests through a trusted proxy | 15 % | 0 to 33.8 % |
| Own addresses | | 3 to 15 |
| `IGNORE_IPS`, `IGNORE_NETS` | | 0 to 3, 3 to 13; no IPv6 network anywhere |
| Clients in a /64 that holds an address left alone | 0 on the 4 nodes looked at | |

| One question, Lua (best of five runs, compiled, on a test machine) | IPv4 | IPv6 |
|---|---|---|
| Left alone? | 0.7 µs | 3.5 µs |
| The counter's key | 0.01 µs | 6.6 µs |
| A trusted proxy? | 0.3 µs | 3.0 µs |

At the fleet's ~520 requests a second that is about a thousandth of one core: **the reason is not
speed**, but that nearly every piece still to move asks one of these.

## The design

- **Two more lists in the daemon's file**: `alone` (own addresses and `IGNORE`, as prefixes: an address is a
  /32 or a /128; one inside another is left out, so one search answers) and `proxies` (the ranges of `trusted_proxies.conf`, which the daemon reads already). They have no
  expiry and are believed as long as the file is: an operator's address does not become a visitor
  because the daemon stopped.
- **An older cfm-edge refuses a file with lists it does not know.** Its workers keep the last one, but a new worker (a
  reload) would have none, so the daemon writes the two lists only when the installed cfm-edge and the running one know them.
  `cfm_throttle` still wants cfm-edge upgraded before CFM, or both together. A newer cfm-edge with an older file says "not reported".
- **Compiled in, whatever the file says:** loopback and 169.254/16 are left alone, `fe80::/10` never is
  (a neighbour on the same network can pick any such address), nor is what does not parse.
- **An IPv4 client written as IPv6 (`::ffff:a.b.c.d`) is that IPv4 client**, as in the daemon. The Lua compares it with neither
  the IPv4 networks nor the addresses, so the comparison leaves such a client out.
- The key is CFM's `internal/ipkey`, a third copy held to the same `ipkey.txt`.
- **No list, no exemption:** without the file only loopback is left alone. The daemon knows a client left alone too, and
  bans none; what such a client could meet meanwhile is a challenge.

| Phase | What | The Lua |
|---|---|---|
| A1 | the lists in the file, cfm-edge answers, `cfm edge tables` and `edge_health` show them | decides, and compares every answer |
| A2 | cfm-edge decides; without the daemon's file only loopback is left alone, and `edge_health` is critical | gone, with its record in CFM's `edge-native/` |

**A1, tested 2026-12-29:** 3.6 million made-up addresses, IPv4 and IPv6, against 12 made-up sets of lists written
by the daemon's own code, through the Lua and through the built edge: whether they are left alone, whether they are a
proxy's, the counter's key and the ban's key. None differed.

In A1 every difference on a node was counted, and the edge's error log had an address of it. The Lua read its files every 30
seconds (the proxies' every 60), cfm-edge every second, and the daemon the proxies every 2 minutes, so the ones in the first 3 minutes of a kind were counted
apart.

| One question, in the built edge on a test machine (best of five) | Lua | cfm-edge |
|---|---|---|
| Left alone, IPv4 / IPv6 (cfm-edge: a proxy too, in the same answer) | 1,144 / 4,023 ns | 187 / 229 ns |
| The counter's key, IPv4 / IPv6 | 314 / 7,323 ns | 176 / 478 ns |

# The throttles

**Status, 2026-12-30:** cfm-edge counts on all 8 nodes since 03:43 (Athens), and the next CFM has no counter of its own behind it (its
`edge-native/0020-throttle-counters`). Tried on a node that day with a rule of 5 requests in 10 s: of three rounds of 8 requests, 5 were answered and 3 had 429
each time.

A traffic rule or a user-agent emergency rule can let only so many requests a window through. The daemon says
which rule applies; the edge only counts. `cfm_throttle on;` gives cfm-edge a memory for that which all
workers share, and `cfm_throttle_v1` counts one request and says whether it may pass, or how long to wait.

- **The WAF's counter, in a memory of its own** (`modules/cfm_waf/src/rate.rs`, 576 KB), so a flood on a throttled site does
  not push out the counts of failed logins.
- **cfm-edge decided at once, with CFM's Lua counter behind it** where cfm-edge did not count. There was nothing to
  compare: two counters whose windows begin at different moments never agree to the request.
- **What changes:** a window opens with a client's first request, not at every tenth second. As before, close to two budgets
  can pass around the moment one ends. A budget over 3,595 a window is counted in shorter windows of the same rate.
  A forced unblock (`cfm unblock`) no longer clears a throttle: it ends by itself within 10 seconds.
- **It is not faster:** 847 ns a request against 332 for the shared dict (the key is a keyed SHA-256, so nobody can choose
  clients that share a place). It runs only where a rule that throttles applies.
