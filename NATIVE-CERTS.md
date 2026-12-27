# Native certificates: phase 4

**Status, 2026-12-27: 4c (`own=on`) answers every handshake on all 8 nodes,
and CFM has no Lua certificate code since the same day. cfm-edge's half of step
C (#150) is on all 8 since 2026-12-27 02:42 Athens. What it gave is under "What
it gave, measured".
The sections on 3b, 4a and 4b are history: what they describe (`serve=`,
`parse=`, `callback=`, `alone=`, their symbols, the hook, the package's guard) is
gone with it.** The store itself (load, blob,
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
| **4c** | native only, its own callback | removed; when the store cannot serve, the origin does | step A: `own off` + reload; then the previous CFM release |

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
  a miss and writes it, with an empty store. (Gone with `own=on`: `miss=`
  counts them, and no line names the host.)

### What we lose
The two stores are no longer compared. What is left is check J (50 names of
the daemon's index against what the edge serves) and the store's own checks at
load and every 10 minutes.

## 4c: the Lua goes

**Approved 2026-12-24, with decisions 6 and 7 as recommended. Steps A and B
are written (B ships after its 7 days of A); "As built" says where they
differ.**

### What reading the code changed
The first text was four lines: `ngx_cfm` installs the callback, the Lua is
deleted. Four things stand in the way:

| Found | What would happen | 4c does |
|---|---|---|
| 4b still has the Lua to wake | an empty or damaged store, or an open breaker, is the self-signed certificate on every site until a human comes | the edge says it cannot serve, and CFM's failsafe takes it out of the path (below) |
| the store is a hand-made drop-in, off by default | a **new node** has no store: self-signed for everything | the store is in CFM's shipped configuration, on |
| the CFM package owns the Lua files, and a deploy whose test fails leaves the old configuration in place | the file is gone, the old configuration still calls it: at the next reload no handshake gets its certificate | configuration first, the file a release later (steps B and C) |
| a cfm-edge without its own callback, under a configuration without the Lua block | it starts, and serves the self-signed certificate, silently | that configuration uses a directive an older cfm-edge refuses: loud, and the running edge stays |

### The callback of its own
`own=on` on the `cfm_certs_shadow` line. At postconfiguration `ngx_cfm` calls
`SSL_CTX_set_cert_cb` on every server that has a certificate context and the
store is meant for: 9043 (TCP and QUIC) and the panel listeners.
- It replaces the Lua's callback where a server still has the block: the
  Lua's is set earlier, when the servers' configurations are merged. So one
  configuration works with the switch on and off, which is the canary's way
  back.
- OpenSSL copies the callback with the context when the server name picks
  another server, as it does for the Lua's.
- Same code behind it (`answer`), same counters. Only the last step differs:
  what it cannot answer keeps the server's own certificate, and the handshake
  goes on, never fails.
- To settle first: reaching a server's `SSL_CTX` from Rust (the bindings read
  `ngx_http.h`, which should bring `ngx_http_ssl_module.h` in; a few lines of C
  in the module otherwise), and how a server keeps a certificate of its own.

### What replaces waking the Lua
The origin has every certificate, and CFM already knows how to step aside:
its failsafe asks `/__ssl_debug` every 2 s and after 3 answers that are not
200 takes the DNAT off; 5 good ones put it back. Today that endpoint answers 200
whatever the store's state. In 4c it answers **503 when the native store
cannot serve the node**, and only then:
- nothing loaded, or a damaged blob, for 5 s (a cold start loads in under 1 s);
- the breaker is open.

A worker without a reader slot is no reason either: it is one worker, and the
check reaches a random one. In 4b it wakes its own Lua; in 4c it asks for a slot
again every minute, as it always did, and check L names it.

Not for one name, one refused pair, a store that is behind, or an error in
asking: those stay 200. A false 503 takes the WAF off a whole node.

| | 4b | 4c |
|---|---|---|
| empty or damaged store | default certificate for 30 s plus the Lua's load | default certificate for about 11 s, then the origin |
| breaker open | 1 s plus the Lua's load | about 6 s, then the origin |
| meanwhile | WAF and challenge work | **no WAF, no challenge** until the store serves again (the breaker: until a human) |
| a boot with no file | the Lua asks the daemon | the DNAT stays off until the store has loaded |

**A wrong certificate is not caught by this.** The 503 is the store's own word,
and a store that answers with another site's certificate thinks it is well.
Step A adds that to the failsafe: every minute the daemon asks the edge for a
few names (check J's sample) and compares with its own index. Only when
**every** name asked is wrong, three times running, does it take the DNAT off;
fewer is an alert, never an action. Not while a renewal is on its way to the
edge, and an unreadable answer counts as unknown.

It needs a running daemon: with `cfm` down AND the store unable to serve,
nothing takes the edge out, and visitors get the self-signed certificate.
That takes two failures at once; 4b's Lua covers one half of it, an open
breaker with its file on disk.

### The breaker gets narrower
Because an open one now costs the node its WAF. The mark a worker leaves
while it is inside the callback also says which pair it is on. The second
death on the **same** pair within 10 minutes sets that pair aside: its names
get the default certificate, an error line and check L (critical) name it, and
every other site goes on. The node's breaker opens at a death after that, or
when the deaths are on different pairs.

### As built (step A)
- The bindings do have `ngx_http_ssl_module`: no C was needed. The callback
  goes on every server with an SSL context and a certificate. A server keeps
  certificates of its own by a variable in `ssl_certificate`: nginx's callback
  stays there, and a warn line counts them.
- `own=on` implies `callback=on alone=on`; CFM writes all three, so a guard
  that strips `own=` leaves 4b. `own off` clears the pairs set aside; the
  breaker still needs `native off` and `native on`.
- The 5 s are one clock in the zone, not each worker's: the probe reaches a
  random worker each time.
- A pair is known by its content (a hash of certificate and key), so a renewed
  one is served again. At most 8 are set aside; the ninth opens the breaker.
  A death on a pair already set aside (a worker that went in before) counts
  for nothing.
- A node with no certificate at all is `empty`: 503, so no DNAT before its
  first one.
- The wrong-certificate guard is in the daemon (`served_cert_guard.go`), only
  where `own=on` runs. It asks only for names whose certificate in the index
  is good, so a self-signed or missing one never counts. It acts only when at
  least three certificates are wrong, and more than are set aside: a small node
  must not lose its WAF for one bad pair. Its verdict outlives a daemon
  restart.
- A pair set aside gives its place back at the first load that no longer holds
  it.

### What else goes, or moves
- `/__ssl_debug` and `cfm-admin`'s counts read the native store through a
  small `cfm_certs.lua` (the state and the counts, no key ever); the endpoint
  stays Lua on purpose, it proves the Lua the WAF needs is alive.
- `init_worker`'s bootstrap, the shared dict `sslcache` (256 MB reserved, a
  few keys used: hardly any real memory), the edge's socket token, and the
  daemon's reload of the edge at its first certificates (the store finds the
  file by itself).
- The daemon's socket stays for its own tools. Lua-nginx stays for the WAF
  and the challenge: 4c is about certificates only.
- The switches `serve`, `native`, `alone` and their guards go after step C, once
  no node can go back to the phases before it.
- `sslcollector.lua` itself is not lost: step C moves it whole to CFM's
  `edge-native/`, outside every package, with the steps to put it back
  (operator, 2026-12-24).

### Three steps, each its own release
| Step | What | Way back |
|---|---|---|
| **A** | cfm-edge: `own=`, the narrow breaker, its symbol and guard. CFM: `cfm edge certs own on\|off`, the 503, checks K and L. The Lua sleeps behind the switch, as in 4b | `own off` + reload: 4b |
| **B** | CFM: the shipped configuration has the store on and no Lua block. The deploy, and the package before it installs, refuse a cfm-edge without `own=`. `sslcollector.lua` is still shipped, used by nobody | the previous CFM package |
| **C** | CFM: `sslcollector.lua` leaves the package and is kept whole in the repo, in its `edge-native/` entry, with the steps to put it back; the rest goes; the package refuses to install where the live configuration still names the file. cfm-edge, later: patch `0002` goes | the previous CFM package |

**Step B, as built** (CFM `docs/ssl-collector.md`, "Phase 4c, step B"):
- the line in CFM's configuration is `cfm_certs_shadow … blob=on own=on;`. It
  replaces the include of the drop-in, which stays on the node, unread: the
  previous CFM package reads it again;
- `cfm edge certs` only reports there, its switches refuse: with no Lua behind
  the store there is nothing to switch to. The breaker is closed by a restart;
- the refusal is in three places: the packages (rpm `Conflicts`, deb
  `Breaks`), the deploy and the installer (the symbol in the installed
  binary, before the configuration test, which would refuse too);
- `cfm edge on` asks `/__ssl_debug` first. On a new node it leaves the redirect
  off and the failsafe turns it on once the store can serve;
- `tests/cfm-conf.sh` runs CFM's configuration as it ships: started with no
  snapshot, then its first one, a renewal, a damaged one, a restart. With an
  older CFM checkout it runs the 3b to 4c blocks as before.

A downgrade of cfm-edge below step A, on a node at B or C, needs CFM
downgraded first. Without that the older binary refuses the configuration: a
running edge goes on, a cold start fails, and the failsafe leaves the origin
serving.

### Step C, cfm-edge's half (approved 2026-12-26; on all 8 nodes 2026-12-27)

CFM's half is on all 8 nodes since 2026-12-26: no Lua certificate code, no
switches. What is left here is the code of the phases, in the callback every
handshake runs through. It goes for less code there and for one more reason:
`cfm_certs_lookup_v1` still hands any Lua in the worker the private key of any
site. Nothing asks for one any more.

**What a visitor gets does not change.** `own=on` answers as today: the store's
pair, or the server's own certificate.

**Goes**
| What | Why it is safe |
|---|---|
| `patches/lua-nginx-module/0002` (the hook) and `install()` | only `callback=on` without `own=on` uses it; with `own=on` the callback is set on the SSL_CTX (`take_over`) |
| in the callback: the 1 in 64 sample, "behind" and "expired" as reasons to pass, the wait for the Lua's store (`need`), the Lua's word on the version (`older`) | all behind `!alone`, or for a Lua store that sleeps; `own=on` never takes them |
| `cfm_certs_serve_v1`, `_parse_v1`, `_alone_v1`, `_callback_current_v1`, `_callback_stats_v1` | no reader in CFM since its cleanup |
| the certificate and the key in `cfm_certs_lookup_v1`'s answer (any `opts` but NO_PEM: BAD_ARGS) | CFM asks with an empty name and NO_PEM, for the version |
| the package's `certs-serve-guard`, its scriptlets and its test | it edits the drop-in, which no current configuration reads; a cfm-edge before `own=` is refused by CFM's package (`Conflicts` / `Breaks`) |
| the 3b to 4b blocks of `tests/cfm-conf.sh`, the tests of what goes | with their code |

**Stays**
- `own=on|off`, `blob=`, `max=`, `interval=`, `owner=`, `shrink_hold=`. `own=on`
  goes on parsing every pair at load.
- the breaker, the pairs set aside, the 503, the cold start's wait, the shrink
  guard, the log's lines and counters (`behind` stays as a line: check L's
  refusals are read next to it).
- `cfm_certs_lookup_v1` (state and version), `_callback_v1`, `_own_v1`,
  `_aside_v1`, `_counts_v1`, `_blob_v1`: CFM's Lua, its checks or its
  installer read them.
- `serve=`, `parse=`, `callback=` and `alone=` are **accepted and ignored**, with
  one warn line. Refusing them would fail `-t`, and so a cold start, on a node
  whose CFM was rolled back and whose drop-in has them.

**The way back to the Lua still works, with fewer steps in between.** CFM
2026.12.25-1.195219 on such a cfm-edge (run in a container, 2026-12-26: its
own Lua and config, a node's full drop-in):
- its drop-in says `own=on`: the native store answers, as today (the Lua ran
  for 0 of 80 handshakes, after a cold start too);
- `cfm edge certs own off`: the Lua answers every handshake (80 of 80, all
  right, after the reload, a cold start and a renewal). It finds none of the
  phases' symbols, so its store is loaded from the start (memory in every
  worker, with `own=on` too). Phases 3b, 4a and 4b are not to be had there; for
  those, cfm-edge goes back too (1.31.11-20261226.195734, to be kept next to
  that CFM package).
- **`cfm edge certs own on` is then refused** (that CFM asks for
  `alone=on` and for the package's guard, both gone). To native again without a
  package change: write in `/etc/cfm-edge/cfm-certs.conf` the one line
  `cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json blob=on own=on;`, then
  `cfm-edge -t` and `systemctl reload cfm-edge`.
- What that CFM says about the store is partly wrong there: `cfm edge certs`
  and check K read `callback=on` in the drop-in as "native answers first" after
  `own off`, check K warns that the package has no guard, and the Lua's
  10-minute compare counts `bad` (it asks the lookup for the certificate). None
  of it changes a certificate served.
- With `own=` off the loads check a pair's shape only, so a pair OpenSSL refuses
  can replace the good one `keep_old` held; after `own=on` that name gets
  the server's own certificate until its next good pair.

**Seen at the upgrade, and harmless.** The package being replaced runs ITS guard
against the new binary, misses three symbols, and removes `serve=`, `parse=` and
`alone=` from the drop-in, with three "WARNING ... an older build" lines. The
first ends "the certificate store is back to shadow and serves nothing": not
true. The changelog has to say it, before the operator reads it eight times.

**One PR** (the plan said two, for one release: the callback with its
parameters and names, then the lookup, the guard and `cfm-conf.sh`'s old
blocks; they touch the same files and the same tests).

**Tests**
- `make lint package test-all`, the ASan build over the same, `make fuzz-certs`.
- Every `own=on` case stays. A case of today that covers something `own=on`
  still does and runs with `callback=on` only (a refused pair, a pair whose key is not
  its certificate's, two default certificates, handshakes while the store
  changes, a damaged pair) moves to `own=on` before its old form goes.
- New: each ignored parameter passes `-t` with its warn line and changes nothing
  of what is served; the lookup refuses to copy a certificate or a key.
- The way back, in a container: CFM's `f994875` on the new binary, with the
  drop-in of a node (every word in it): `own=on` serves, `own off` and a reload
  gives the Lua's certificates, a cold start passes. And an upgrade and a
  downgrade of the package itself between the last release and this one, on
  EL and Debian.
- Two reviews. The independent one is asked for one thing first: a handshake
  that ends otherwise than today with `own=on`.

**Run so far** (2026-12-26): the way back as above; the package upgraded and
downgraded between 1.31.11-20261226.195734 and this one, running, on EL10 and
Debian 13, with CFM's line and with a drop-in: hot upgrade each way, the same
certificates after it, after a reload and after a cold start.

**Rollout.** Written and reviewed now, merged once all 8 have run clean without the
Lua for 3 days (from 2026-12-29). titan and virgo for 24 h, with a forced
renewal, a reload and a hot upgrade on our own test domains; then the other
six. The way back is the previous cfm-edge package: CFM needs no change either
way. (As it went: merged and installed on all 8 at once on 2026-12-27, at the
operator's word; the read 3 minutes later was clean on all 8.)

### When
The first text asked for two weeks of 4b before anything. Proposed instead,
because step A keeps 4b one reload away:
- **A** is written now; its canary starts on titan once all 8 nodes have run 4b
  clean for 3 days, and goes on to all 8 after 48 h.
- **B** after 7 clean days of A on all 8.
- **C** after 7 clean days of B on all 8.

**B and C ship as one CFM release** (operator, 2026-12-25), after a day of A on
all 8 (7.4 million handshakes in its first night, no wrong certificate), the
upgrade and downgrade runs in containers, and a review of the native store
against the Lua's. What kept them apart was a node whose live configuration
still calls the file. The package now looks for that before it installs
anything, and refuses unless `own=on` serves there. The canary stays: titan
first, then the other seven.

That review found, and this release fixes:
- one oversized certificate file (over 1 MiB, on a Virtualmin node a tenant's
  own) made the store refuse the whole snapshot, so no renewal reached the
  node: the daemon now sends of a large file the PEM blocks only, and leaves out a pair, alone,
  when even those are too much;
- a worker killed while loading into an empty store left it empty until the
  file changed: the load is tried again, three times in all.

### Tests
- For A: each reason not to answer (the handshake completes, with the
  default certificate); a configuration with and without the Lua block, the
  switch on and off; two servers with different contexts; TLS 1.2 / 1.3, QUIC, a
  panel port; a pair set aside while the others go on; ASan over the same.
- The failsafe end to end, with CFM's real configuration: an empty store
  answers 503, a loaded one 200, a store behind 200.
- For B: a deploy over an older cfm-edge changes nothing; a **new node** from
  nothing: no DNAT before the first certificate is loaded. For C: a node that
  skipped B is refused.
- On the canary, at the operator's word: a forced renewal, a reload, a hot
  upgrade, a stop of the daemon, and once the failsafe for real (the breaker
  opened on purpose), with a probe every 100 ms that measures how long the
  default certificate is seen.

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

## What it gave, measured

Read on the nodes, 2026-12-18 to 2026-12-27. Different days and builds, so
other changes are in the numbers too.

**Memory: the gain.** RSS per worker, MB, 6 workers a node:

| Node | Lua store loaded, workers ~2.5 h old (2026-12-24 03:04) | No Lua store, ~2 h old (2026-12-27 00:10) |
|---|---|---|
| earth | 626-638 | 115-123 |
| orion | 320-328 | 122-137 |
| mars | 235-239 | 107-119 |
| titan | 234-241 (46 min old, 01:20) | 121-135 |
| virgo | 215-220 | 92-103 |
| rigel | 195-205 | 103-125 |
| speedhost | 113-117 | 66-75 |
| qualityweb | 99-109 | 69-77 |

On the left one worker was higher on most nodes (on titan 329). Summed over the
workers it is about 7 GB less on the 8 nodes, 3 GB of it on earth: an estimate,
since RSS counts the shared zones in every worker.

**Time per handshake: no clear difference.** titan, µs, for finding and setting
the certificate only:

| | p50 | p99 |
|---|---|---|
| Lua alone | 13-15 | 25-29 |
| native through the Lua (`serve=on`) | 30 | 56 |
| native first, the Lua behind it (4a) | 21-23 | 38-47 |
| native alone (`own=on`) | 18 | 34 |

The Lua's clock started after its own lookup and native's covers the whole
callback, so the first row does not compare with the last. With `own=on`, one
worker's last summary per node, 2026-12-27: p50 10-27 and p99 19-103 (earth, the
most pairs).

**A new certificate** was loaded about 3-5 s after it was installed in the
forced renewals on titan; the Lua's workers followed the native store by 10-20 s
(the renewals of 2026-12-18).

**Not measured:** handshake CPU before and after, which the baseline above
asked for.

## Work

| # | Repo | What |
|---|---|---|
| 1 | cfm-edge | the hook patch, the callback, the object cache, the breaker, the key check, `callback=`, counters and log line |
| 2 | cfm | the Lua says at every poll that it holds the daemon's current version (`cfm_certs_callback_current_v1`) and, with `callback=on`, compares every handshake it gets; the daemon refuses a pair whose key is not its certificate's; `cfm edge certs native on\|off`, the guards, checks K and L, docs, the `NATIVE:` notes |
| | | *canary 4a, all 8 nodes* |
| 3 | cfm-edge | `alone=`: the passes' new answers, when the Lua is needed, the symbol, the package's guard; the cold start |
| 4 | cfm | the Lua sleeps and wakes, `/__ssl_debug` and the counts from the native store, checks J, K and L, `cfm edge certs alone on\|off`, the start guard, the `NATIVE:` notes |
| | | *canary 4b, all 8 nodes* |
| 5 | both | 4c, step A: `own=`, the narrow breaker, the 503 |
| 6 | cfm | 4c, step B: the store in the shipped configuration, no Lua block |
| 7 | cfm | 4c, step C: the Lua out of the package and into its `edge-native/` entry, whole (done, on all 8 nodes 2026-12-26) |
| 8 | cfm-edge | 4c, step C, cfm-edge's half: the phases' code, patch `0002` (plan above) |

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

For 4c (approved 2026-12-24, both as recommended):

6. **When the store cannot serve a whole node, CFM takes the edge out of the
   path**, instead of leaving the self-signed certificate up. Recommended: a
   site without the WAF for some minutes, against a site nobody can open. It
   uses the failsafe that already guards a dead edge.
7. **The schedule**: 3 days of 4b, then 7 days for each step, instead of two
   weeks of 4b first. Recommended: step A's way back is one reload, and only
   step B removes it. (Shortened 2026-12-25: "When", above.)
