# Native certificates: phase 4

**Status, 2026-12-22: plan approved by the operator; 4a in cfm-edge written
(`callback=on`, off by default), CFM's switch to come.** The store itself (load, blob,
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
| **4b** | native only; a pass gets nginx's default certificate | not started, code still shipped | `native off` + reload |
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

## 4b: the Lua store is not started

Same Lua code, but where the native callback is on *alone*, `sslcollector.lua`
does not load, poll or fetch. On an older cfm-edge, or with the switch off, it
starts as today by itself.

**Must be solved first: the cold start.** After a restart or a hot upgrade
the zone is new and empty. The first native load starts 1 s after the workers
do and takes up to 0.6 s; today the Lua covers that. Without it, visitors in
that window would get the self-signed certificate. Plan: with an empty zone,
one worker loads at start, before it takes connections, and the others wait
for it, 3 s at most; new connections queue in the kernel meanwhile. A reload
keeps the zone and waits for nothing.

**Also moves:** `/__ssl_debug`'s `ready` / `version`, check J (which waits for
the Lua's version), `cfm-admin`'s certificate counts, and the "no certificate
for this name" log line, which the native side then writes.

**Not covered any more:** a name neither in the zone nor in the file gets the
default certificate. That is today's behaviour too.

## 4c: the Lua goes

Only once all 8 nodes have run 4b for two weeks.
- `ngx_cfm` installs the callback itself; the Lua patch and block go.
- Removed: `sslcollector.lua`, its 256 MB shared dict, the edge's socket
  token. The daemon's socket stays for its own tools.
- `edge-native/0001-certificates/` holds the Lua and the way back.
- Then, separately, the ROADMAP's "the edge follows the blob, not the JSON".

## What can go wrong

| Failure | 4a | 4b |
|---|---|---|
| wrong pair for a name | 1 in 64 compared (once CFM's Lua compares each handshake it is passed; today it samples 1 in 64 of those again), `disagree` line, check J | check J |
| crash in the callback | breaker: the Lua serves | workers restart; `native off` |
| store empty, damaged or behind | the Lua serves | old store stays; damaged: rebuilt at the next tick, default certificate until then; checks J and L |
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
**4b passes** after 48 h with the same steps plus a full restart under
traffic, with no self-signed certificate served to a probe that asks every
100 ms for a known name.

Order: titan, virgo (slowest CPU), earth (most names), then the other five.

## Work

| # | Repo | What |
|---|---|---|
| 1 | cfm-edge | the hook patch, the callback, the object cache, the breaker, the key check, `callback=`, counters and log line |
| 2 | cfm | the Lua says at every poll that it holds the daemon's current version (`cfm_certs_callback_current_v1`) and, with `callback=on`, compares every handshake it gets; the daemon refuses a pair whose key is not its certificate's; `cfm edge certs native on\|off`, the guards, checks K and L, docs, the `NATIVE:` notes |
| | | *canary 4a, all 8 nodes* |
| 3 | cfm-edge | the cold start |
| 4 | cfm | the Lua store not started, checks J and `/__ssl_debug` from the native store, the counts |
| | | *canary 4b, all 8 nodes, two weeks* |
| 5 | both | 4c |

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
