# Native certificates: phase 4

**Status, 2026-12-23: 4a (`callback=on`) is on on all 8 nodes since 01:23
Athens; its first night was clean (3.1 M of 3.3 M handshakes native, no
disagreement, no failed set). 4b's plan is approved; both parts of it
(`alone=on` here, `cfm edge certs alone on` in CFM) are written, on nowhere.** The store itself (load, blob,
guards, lock-free lookup) is built and runs on all 8 nodes: ROADMAP.md §4.
This file is only the last phase: the native store answers every handshake,
and the Lua store goes.

## Why

Measured on earth on 2026-12-22 (7,552 names, 1,059 pairs, 6 workers):

- **Every new certificate version stops each worker for about 2 s** (log
  times of `ingest` and `gc`), one after another, while the Lua reads and
  parses its 60 MB. The native store loads once per node, in one worker, in
  350-560 ms.
- **Every worker holds its own copy.** Workers are at 360-640 MB. The native
  store is one shared zone. What this saves is measured in 4b, not promised.
- **Every worker can fetch every private key of the node** over the daemon's
  socket, with a token on disk. Natively the worker reads one file.
- **3b does the work twice:** the native lookup, then the Lua's checks.

Speed per handshake is not a reason: 3b's p50 is 25-60 µs against
300-400 µs for a full handshake.

## What changes from the ROADMAP's first text

It had `ngx_cfm` install its own callback, refuse a configuration that also
has the Lua's, and take the Lua away in the same step. The first serving
canary would then have had nothing behind it. This plan puts a stage in
between: **the native store decides, the Lua is still there** (stage 3 of
CFM's `edge-native/` rules).

| Stage | Who answers | Lua store | Way back |
|---|---|---|---|
| 3b (today) | the Lua, with native objects when both agree | full | `serve off` |
| **4a** | native first; the Lua when native passes | full, warm | `native off` + reload |
| **4b** | native only | asleep: not loaded, started by itself only if the native store cannot answer | `alone off` + reload |
| **4c** | native only, its own callback | removed | the previous CFM release |

## 4a: native first, the Lua behind it

### How it hooks in
A small patch to lua-nginx-module: `ngx_http_lua_ssl_cert_handler` first
calls a function pointer that `ngx_cfm` sets (null: nothing changes). It
answers *done* (certificate set) or *pass* (the Lua runs, as today).
- It covers exactly the servers the Lua covers: 9043 (TCP and QUIC) and the
  panel listeners.
- No configuration change, no order between modules to get right. (OpenSSL has
  no getter for a callback already set, and the Lua's handler fails the
  handshake on a server without the Lua block, so chaining from outside
  would be fragile.)
- An OpenResty bump re-applies it, like the shdict patch; a test fails if it
  is lost.

### One handshake
1. No SNI: *pass* (today: the default certificate).
2. Pin the current half and look the name up. The pair is parsed from the
   zone itself while pinned, so no copy of a private key's PEM is made.
3. The parsed objects come from a per-worker cache, or are parsed now. Key:
   the pair's SHA-256, taken once per pair and version, so a new version
   costs no parsing for unchanged pairs. Bounded, as today's (4,096 pairs).
4. Set certificate, chain and key in one OpenSSL call, clear every
   certificate, set them again. The first call is where OpenSSL refuses a
   pair, before it changes anything: the Lua then finds nginx's defaults
   whole, as it may have no pair for the name either.

It never waits, never reads a file, and leaves no error on OpenSSL's queue.

### When it passes to the Lua
- no name found (the Lua looks too: a miss must be a miss on both);
- no reader slot, nothing loaded, or a blob that failed its check;
- a pair that does not parse or set;
- **the store is behind:** the file on disk has not been taken for 5 minutes
  (30 intervals), or is gone; or the store has been at another
  version than the daemon's current one for as long, and the Lua holds that
  one: the daemon answers on its socket but cannot write the file. The Lua
  says so with `cfm_certs_callback_current_v1`, at **every** poll of the daemon
  that finds the worker at the daemon's version (a report counts for 60 s). A
  `held-` file differs by design and never counts. A store that stopped loading must not serve old certificates
  while the Lua has new ones;
- the certificate has expired;
- **the breaker is open** (below);
- 1 handshake in 64, on purpose: the Lua path keeps running for real and
  keeps comparing both stores (3a / 3b), so the evidence does not stop.

### The breaker
The worst case is not a wrong answer but a crash on a certain certificate:
workers would die and come back in a loop, for every site. Each worker marks
its slot while it is inside the native callback. A worker that starts and
finds a dead one's mark counts it in the zone; at the second within 10
minutes native serving stops for the whole node, the Lua answers, and an
error line says so. It stays open over reloads (earth has had 18 in a day,
and each would cost two more workers); `native off`, then `on` closes it (so does a
restart or a hot upgrade: a new zone). It
does not see a crash after the callback returned (signing, sending), nor two
that are more than 10 minutes apart: for those, worker exits are watched.

### New check at load
A pair whose key does not match its certificate is refused like one that does
not parse, and the name keeps its old pair. The Lua does not check this
today, and with no Lua behind it nothing else would. In 4a the Lua still
takes such a pair, so the two stores differ for that name, and a handshake
passed to the Lua fails, as it does today. So the daemon has to refuse it
too, before the canary (item 2).

### The switch
`callback=on` on the `cfm_certs_shadow` line, `cfm edge certs native on|off`
on the CFM side. Same protection as `blob=` and `parse=`: an exported symbol
(`cfm_certs_callback_v1`), CFM's start guard, the package's downgrade guard,
edge_health check K. Off by default.

## 4b: the Lua store sleeps

### What 4a's passes would do without the Lua
The first text of this section had only the cold start to solve. Reading
the code for the detailed plan (2026-12-23) found more: 4a passes a handshake
in eleven cases because the Lua is there. With no Lua store behind it, a pass
is the self-signed certificate. So each case needs its own answer:

| 4a passes because | Without a change, in 4b | 4b does |
|---|---|---|
| 1 in 64, on purpose | 1 visitor in 64 gets a certificate error | no sample |
| the store is behind its file for 5 min | **the whole node** self-signed, for a missing or refused file | keeps serving what it holds; check L is critical |
| the certificate has expired | self-signed for an expired one | serves it, as the Lua does today |
| the breaker is open | the whole node self-signed, until a human comes | wakes the Lua store |
| nothing loaded (or a file without one usable certificate), or a damaged blob | self-signed until a load works | wakes the Lua store after 30 s |
| no reader slot in this worker | this worker self-signed | wakes the Lua store in this worker |
| a pair that does not parse or set | self-signed | every pair parsed at load, so its bytes were damaged since: the store is checked and loaded again at the next tick; a refused pair is tried again after a minute (parse) or ten (set) |
| no name, or an unknown one | the default certificate | the same as today |

### Asleep, not gone
Where the switch is on, `sslcollector.lua` does not load, poll or fetch. Each
worker only asks the native side once a second whether it is needed (a call
that reads a word of shared memory). If it is, that worker starts the Lua
store as today, from the file or from the daemon's socket, and keeps it until
the next reload. So the memory is saved while all is well, and the two cases that
would take a node down (the native code crashes; the file cannot be written
or read after a restart) still end on the Lua by themselves.

The price: from the moment it is needed until it has loaded, that worker's
visitors get the self-signed certificate. 1 s to notice plus the ingest, 2-3 s
on earth. Today it is zero, because the Lua is already warm.

It is not woken for a store that is only behind: what it holds is valid for
weeks yet, and an alert is enough. A new site or a renewal then waits for the
file; that is what check L has to say loudly (below).

### The switch
`alone=on` on the `cfm_certs_shadow` line, `cfm edge certs alone on|off`.
- An option of its own, not a third value of `callback=`: both guards remove
  an option by its name and its symbol (`cfm_certs_alone_v1`), so a downgrade
  to a cfm-edge with 4a goes back to 4a and not to a refused configuration.
- `alone=on` without `callback=on` is accepted, does nothing and says so: an
  older `cfm edge certs native off` removes only `callback=`.
- The Lua asks `cfm_certs_alone_v1` (0: not alone, start as today; 1: sleep;
  2: needed). No symbol, an error, or any other answer: it starts as today.
- An older CFM on this cfm-edge starts its store always: more memory, nothing
  else.
- `alone on` refuses unless native is on with its breaker closed and the store
  holds the daemon's version.

### The cold start
A new zone (restart, hot upgrade) is empty, and the first load runs 1 s after
the workers start and takes 0.35-0.6 s on earth. With `alone=on` and an empty
store, `init_process` does it before the worker takes connections: one worker
takes the claim and loads, the others look every 10 ms, 3 s at most. New
connections queue in the kernel.
- No file, or a refused one: nobody waits. The store is empty, so the Lua
  wakes, at once here rather than after 30 s.
- A reload, or a worker that replaces a dead one: the zone is there, no wait.
- A worker that dies in this load leaves its content marked as tried, as today:
  the next one does not try it again, and the Lua wakes.

### What else reads the Lua store
- **`/__ssl_debug`** `ready=` / `version=`: from the native store while the Lua
  sleeps. They live in a shared dict that survives a reload, so left alone they
  would show the last version the Lua had, for up to 48 h.
- **Check J** then works as it is, except for a `held-` version: the Lua never
  has one, so J has to know it, or it reports the edge behind.
- **Check L** gets stricter with `alone=on`: a store behind is critical, not a
  warning. "The daemon has not written its index's version" is `ok` today,
  because the Lua reads the socket; past 10 minutes it becomes a warning. A
  woken Lua store is reported, with why.
- **`cfm-admin`**'s certificate counts: from the native store.
- The "cache miss" log line needs nothing: the Lua's `set_cert` still runs on
  a miss and writes it, with an empty store.

### What we lose
The two stores are no longer compared. What is left is check J (50 names of
the daemon's index against what the edge serves) and the store's own checks at
load and every 10 minutes.

## 4c: the Lua goes

Only once all 8 nodes have run 4b for two weeks.
- `ngx_cfm` installs the callback itself; the Lua patch and block go.
- Removed: `sslcollector.lua`, its 256 MB shared dict, the edge's socket
  token. The daemon's socket stays for its own tools.
- an `edge-native/` entry (the next free number) holds the Lua and the way back.
- Then, separately, the ROADMAP's "the edge follows the blob, not the JSON".

## What can go wrong

| Failure | 4a | 4b |
|---|---|---|
| wrong pair for a name | 1 in 64 compared (once CFM's Lua compares each handshake it is passed; today it samples 1 in 64 of those again), `disagree` line, check J | check J |
| crash in the callback | breaker: the Lua serves | breaker: the Lua wakes, a few seconds of the default certificate, then it serves |
| store empty or damaged | the Lua serves | rebuilt at the next tick; after 30 s the Lua wakes |
| store behind | the Lua serves after 5 min | the old store serves; check L critical |
| daemon cannot write the file | the Lua serves, from the socket | renewals and new sites wait; check L warns |
| daemon down | store stays as it is | the same |
| a scan loses many names | names held 1-2 h in the file, then `shrink_hold` | the same |
| downgraded cfm-edge | guard removes `callback=`; the Lua serves | the same |

## How we judge it

Baseline per node, taken the day before: worker RSS, handshake CPU, p50 / p99
of 3b, handshake errors, misses.

**Stop and switch off at once:** any `disagree`, any failed set, a worker
exiting on a signal, the breaker, check J not ok, misses above the baseline.

**4a passes on a node** after 24 h that include a forced renewal
(our own test domains), a reload, a hot upgrade, and a stop of the daemon; with
native answering all but the 1 in 64 and a few during version changes.
**4b passes on a node** after 48 h that include a forced renewal, a reload, a
hot upgrade and a full restart under traffic, a stop of the daemon, and the
wake-up (the breaker opened on purpose, as on titan on 2026-12-23). A probe asks
for a known name every 100 ms: no self-signed certificate, except in the
wake-up test, where it measures how long.

**What it has to show:** worker memory at the same age, before and after (earth,
2026-12-23: 380-880 MB a worker, up after each new version), and no worker
stopped for the 2-3 s of an ingest. If memory hardly moves, the parsed objects
or the allocator hold it, and that is looked at before the next node.

Order: titan, virgo (slowest CPU), earth (most names), then the other five.

## Work

| # | Repo | What |
|---|---|---|
| 1 | cfm-edge | the hook patch, the callback, the object cache, the breaker, the key check, `callback=`, counters and log line |
| 2 | cfm | the Lua says at every poll that it holds the daemon's current version (`cfm_certs_callback_current_v1`) and, with `callback=on`, compares every handshake it gets; the daemon refuses a pair whose key is not its certificate's; `cfm edge certs native on\|off`, the guards, checks K and L, docs, the `NATIVE:` notes |
| | | *canary 4a, all 8 nodes* |
| 3 | cfm-edge | `alone=`: the passes' new answers, when the Lua is needed, the symbol, the package's guard; the cold start |
| 4 | cfm | the Lua sleeps and wakes, `/__ssl_debug` and the counts from the native store, checks J, K and L, `cfm edge certs alone on\|off`, the start guard, the `NATIVE:` notes |
| | | *canary 4b, all 8 nodes, two weeks* |
| 5 | both | 4c |

Tests for 3: Test::Nginx for each row of 4b's table (no pass that ends on the
default certificate while the store holds the name), the cold start with a
slow, a missing and a refused file, a worker killed in that load, `alone=on`
without `callback=on`; ASan over the same cases. For 4: the Lua stays asleep,
wakes for each reason, and starts as today without the symbol.

Tests for 1: Test::Nginx for each reason to pass, the served certificate and
chain byte for byte against the Lua's (RSA and ECDSA, TLS 1.2 and 1.3, QUIC),
a new version in the middle of handshakes, a dead worker's mark for the
breaker; ASan over the same cases (the object cache's lifetimes). A lost hook
patch does not link. No fuzz target of its own: the bytes go through the
store's readers, which have theirs, and OpenSSL's PEM reader. Two
independent reviews, as for every `ngx_cfm` change.

## Decisions for the operator

1. **4a in between, with the Lua behind it**, instead of straight to native
   only. Recommended: it costs one more canary round and gives a way back
   that never drops a handshake.
2. **Cold start: wait up to 3 s** for the first load instead of answering
   with the self-signed certificate. Recommended: a visitor waits half a
   second once, instead of seeing a certificate error.
3. **The breaker** in 4a, off for good until switched off and on. Recommended.
   (Approved as "until a reload"; the review found that too weak.)

For 4b (approved 2026-12-23, both as recommended):

4. **The Lua sleeps and wakes by itself**, instead of never starting.
   Recommended: the same memory saved, and a crash in the native code or an
   unreadable file still ends on the Lua without a human. The other way is less
   code, and an open breaker or an empty store then means certificate errors on
   the whole node until someone runs `alone off`.
5. **A store that is behind keeps serving**, with an alert, instead of waking the
   Lua. Recommended: its certificates are good for weeks; a wake-up costs every
   worker its memory again and a few seconds of certificate errors.
