# Native client fingerprints at the edge

**Status, 2026-12-27: F1 to F6 run on all 8 nodes since the evening; the SYN's own
layout (below) is written, in no package yet.** The edge's `ja4`, `ja4n` and `qtp` are the
only ones CFM reads (F4: `edge-native/0004-client-hello-fingerprints` there). The
`tls_fp` tuple is the edge's alone too (F6: `edge-native/0005-tls-tuple`). It is CFM's
`docs/ROADMAP.md` §9f "mechanism jobs" item 4. The header order, the first
piece of that item, moved on 2026-12-21 (`patches/nginx/0007`).

**In one line:** `ngx_cfm` reads the ClientHello once, when it arrives, keeps
the fingerprints on the connection itself, and every request reads them as
variables, instead of Lua computing some at the handshake and rebuilding the
rest on every request.

## Before (the state F1 started from)

| Value | Made by | When | Read by |
|---|---|---|---|
| `ja4`, `ja4n` (the JA4 without the two resumption extensions, 41 and 42) | `cfm_ja4.lua`, over the FFI on `patches/openssl/0001` | every handshake of the web listeners | logs and shadows: the ledger, the groups, the farm shadow, `ua_stack` (its Continue button, `CHALLENGE_V2_ASK_UA_STACK`, is off by default and set on no node) |
| `qtp` (QUIC transport parameters) | `cfm_ja4.lua` | the same, HTTP/3 only | the ledger only |
| the TLS tuple (protocol, ciphers, curves, ALPN), whose hash is the `tls_fp` id | `cfm_tlsfp.lua`, from nginx's `$ssl_*` | **every TLS request** | the operator's fingerprint policies (web and panel ports), **the group challenge and the Continue asks** (below), the solver-farm detector, WAF attribution, cfm-web's store |
| `$cfm_tcpfp` (the SYN) | `patches/nginx/0004`, already native | accept | **`os_lie`, which rejects a solve**, **the group challenge**, the ledger |
| `$cfm_tls_rtt` | patch 0003, already native | the connection | **the group challenge** (its relay reading), the ledger |
| `$cfm_h2fp` | patch 0002, already native | the connection | logs and the ledger |

What decides today, with CFM's defaults and no policy armed:

- **the group challenge** (`CHALLENGE_GROUP_ARM`) finds a client's group by its
  `tls_fp`, then wants both the relay reading of `$cfm_tls_rtt` and a SYN that
  is not the browser's system. It challenges on any vhost, armed or not;
- **the Continue asks** of a group and of a device seen on many networks
  (`CHALLENGE_V2_ASK_GROUP`, `CHALLENGE_V2_ASK_DEVNETS`) are keyed on the
  `tls_fp`;
- **`os_lie`** reads the SYN and rejects a solve.

So an error in the `tls_fp` or in the SYN changes who is challenged on every
node, at once. The JA4, `ja4n` and `qtp` decide nothing, which makes them the
safe piece to move first.

`cfm_ja4.lua` handed its value from the handshake to the request through a
per-worker LRU keyed on the address of OpenSSL's `SSL` object. Addresses are
reused, so it also checks the port and the client address. It works (below),
but it is the fragile part: state on the connection needs none of it.

## Measured, 2026-12-26 about 17:50 Athens time

Read only, on all 8 nodes: the last 250,000 lines of each access log, the last
60,000 of each `cfm.clients.log`. Totals only; no address left a node.

| Node | TLS requests/s | new connections/s | peak second | resumed |
|---|---|---|---|---|
| orion | 82 | 31.4 | 133 | 1.4 % |
| titan | 74 | 27.1 | 128 | 1.5 % |
| rigel | 47 | 15.6 | 156 | 1.6 % |
| mars | 40 | 16.6 | 130 | 1.0 % |
| earth | 34 | 13.8 | 132 | 1.8 % |
| qualityweb | 33 | 14.4 | 75 | 14.8 % |
| virgo | 19 | 8.3 | 183 | 0.3 % |
| speedhost | 9 | 3.4 | 252 | 1.7 % |
| **together** | **~338** | **~131** | | 3.3 % of the sampled lines |

A new connection is a first request over TLS (`creq=1`): a handshake that never
sent a request is not in the log and is not counted.

- **Coverage:** 340,927 direct TLS visits carry a `ja4n`, 920 do not (0.27 %).
- **Behind a trusted proxy** (no fingerprint, on purpose): 19 % of the TLS
  requests.
- **HTTP/3:** 422 of 712,926 first requests. `qtp` has 1 to 4 values a node.
- **Distinct values a node:** `ja4n` 194 to 329, the SYN 400 to 662. The ten
  most common `ja4n` cover 64 to 82 % of the visits.
- **`tls_fp` is coarse:** in titan's challenge log one id, `c28caa00`, covers
  10 `ja4n`; no `ja4n` there falls under two ids.

### Cost

The shipped binary, CFM's Lua as on the nodes, one thread of a 2.1 GHz Xeon,
curl's hello (31 ciphers, about twice a browser's, so the high side):

| | each | how often | the fleet |
|---|---|---|---|
| `cfm_ja4.hello()` | 24 µs | a handshake | 0.3 % of a core |
| `cfm_tlsfp.value()` | 34 µs | a TLS request | 1.1 % |
| `cfm_fppolicy.key_input()` | 6.5 µs | a TLS request | 0.2 % |
| the RTT, SYN and HTTP/2 shape checks | 8 µs | a new connection | 0.1 % |

**Under 2 % of one core for all 8 nodes together. Speed is no reason to do
this.** An upper bound: a request that leaves before Step 0c builds no tuple.

## Why do it, then

1. **Less Lua, and Lua out of the handshake.** Since the certificates moved,
   `ssl_client_hello_by_lua_block` is the Lua that every web handshake still
   runs for CFM. `cfm_ja4.lua` goes whole, `cfm_tlsfp.lua` nearly whole.
2. **State on the connection**, so no reused address, LRU or lost entry.
3. **The panel ports** have no hello hook, so no JA4. The native hook sits in
   nginx's own callback and covers every TLS listener.
4. **It is one part of a reject before the handshake** (§9f): a key known at
   hello time. The rest is missing. Today's policies are keyed on the `tls_fp`,
   which holds the negotiated protocol and ALPN, unknown at the hello; and the
   hook below cannot refuse. A policy kind keyed on the JA4 would be a change of
   its own, with its own decision.
5. **The SYN's layout** (next section).

## The licence: only the SYN is affected

Checked against FoxIO's repository on 2026-12-26:

- **JA4** (TLS) is BSD 3-Clause, and FoxIO says it has no patent claim on it.
- **JA4+** (JA4T among them) is patent-pending, FoxIO License 1.1: internal use
  is permitted, monetization needs an OEM licence. Its FAQ counts a company that
  uses JA4+ to serve paying customers, even without showing a fingerprint.
- **CFM's `ja4n` is not FoxIO's JA4N.** Theirs fingerprints NTP. Ours is the JA4
  with two extensions left out: CFM's own variant of the BSD method, which only
  shares the name. CFM's roadmap listed it as covered by the FoxIO License;
  that was a mistake.

So there is nothing to replace in `ja4` and `ja4n`. What is left is `$cfm_tcpfp`,
whose first part is laid out as JA4T, and it is on its way out ("The SYN's own
layout"). Not legal advice.

## The design

**Where it hooks.** nginx 1.31's `ngx_ssl_client_hello_callback()` runs on every
TLS listener, QUIC included. Where the Lua block exists, lua-nginx-module calls
that function itself before its Lua. A new patch, `0008`, calls a function
pointer at its start when set, as `patches/lua-nginx-module/0002` (gone since) did for
certificates. The hook returns nothing: it cannot fail or delay a handshake.

**Where it is kept.** In the `SSL` object's ex_data, freed with it: one small
allocation a handshake, also for a hello without a fingerprint, so that a second
hello is not taken for the first.

**The first hello counts.** When the server asks for a second one
(HelloRetryRequest), OpenSSL calls the callback again. lua-nginx-module does not
run the Lua a second time, so today's value is the first hello's. The native one
keeps the first too, or the two can differ on those connections. On a listener
without the Lua block (the panel ports, and all of them in the end) nothing but
this rule stops the second hello from replacing the first.

**What it gives.** `$cfm_ja4`, `$cfm_ja4n`, `$cfm_qtp`. "Not computed" stays its
own answer, never an empty fingerprint.

**What stays per request.** Whether a trusted proxy relays it
(`$realip_remote_addr`) and the HTTP version. The variables hold the
connection's fingerprint, so behind Cloudflare the proxy's: every reader asks
about the proxy first, the shadow's counters too.

**The transport letter** (`t` / `q`) comes from the connection, never from the
hello: any TCP client can send extension 57.

**The `tls_fp` tuple must not change by a byte.** Its hash names every
fingerprint in cfm-web (420 today) and every policy the operator arms. The
native code takes the four lists from nginx's own `$ssl_*` variables, once per
connection and at its first request (some are not known at the hello), and
repeats the Lua's cleaning, cutting and `TRUNC` rules. The Lua's cut also
depends on the length of the request's protocol, so the cleaned lists are kept on
the connection and the cut and the join are each request's, with its own.

**The SYN's own layout.** A second variable, `$cfm_syn`, the same facts from the
same reading: `OPTIONS/WINDOW/MSS/SCALE/TTL/FLAGS`, as `mstnw/64240/1460/7/57/d`. A
letter per TCP option in wire order (`m` MSS, `s` SACK permitted, `t` timestamps, `n`
NOP, `w` window scale, `z` end of list and its padding, `x34` any other kind); `-`
for what is absent. In two steps:

- **S1 (2026-12-27): the edge gives both.** The daemon keeps every SYN in this
  layout and reads either (`internal/tlsfp/syn.go`), so its readers (`os_lie`, the
  group challenge, the ledger) know one. CFM's Lua sends the older value
  everywhere, as before, and `$cfm_syn` beside it in the log socket only, on a
  connection's first request; the daemon counts whether the two say the same
  (`edge_health` `native-fp`, `evidence.syn`). The two packages go in either order.
  Measured before it shipped: 1.2 million made SYNs, real layouts and malformed
  ones, through this patch's parser under ASan and UBSan and then the daemon's
  reader: the 1,030,900 it gave a value for read the same from both.
  `make fuzz-syn` repeats the parser's half and compares the two layouts; the
  readers' cases are CFM's `scripts/tests/fixtures/syn_layouts.txt`.
- **S2: `$cfm_tcpfp` goes.** Gate, on each of the 8 nodes after a day of traffic:
  `same` in the thousands, `differ` and `new_only` 0, and `older_only` no longer
  growing once the edge's old workers are gone (a connection without `$cfm_syn` is
  counted there, whatever the reason). The Lua's `tcp_field()` reads `$cfm_syn` only, and the older
  layout leaves the patch, the daemon and the tests (`tests/fuzz-syn.c` too). From there CFM needs a
  cfm-edge with `$cfm_syn`: without one the SYN is "not reported", which switches
  off `os_lie` and the group challenge without a word, so `edge_health` has to say so.

**On by default, unlike the other parts** (operator, 2026-12-26). It decided
nothing then, and without a drop-in there is no step to forget and no order between
the two packages: an older cfm-edge has no `$cfm_ja4`, which CFM reads as "not
reported". `cfm_fp off;` (http block) is the way out; the hook is then not set
(and from F6 no policy on a fingerprint acts).
CFM's config includes `/etc/cfm-edge/cfm-fp.con[f]` for it and writes no such
file; `cfm-edge-waf-guard.sh` moves one aside before a cfm-edge without the
directive starts.

## Phases

- **F1, the parser.** A crate `cfm_fp` with no nginx in it: JA4, `ja4n`, `qtp`.
  CFM's test vectors on both sides; hellos mutated at random through the Lua and
  the Rust, where a disagreement fails; `make fuzz-fp`. The hello is the
  client's bytes before any check, so this is the part to be strict about.
  *Done 2026-12-26:* 300,000 random and broken hellos and 65,776 chosen edge
  cases, 0 differ from the Lua; 10 minutes of fuzzing, nothing found. About
  1.6 µs for a browser's hello.
- **F2, shadow.** `patches/nginx/0008`, the module, the variables. CFM compares
  on a connection's first request and counts: agree, differ, only the Lua, only
  the native. `edge_health` shows it (`native-fp`), the panel ports apart: the
  Lua has nothing there. All 8 nodes at once, in one package with F1
  (operator, 2026-12-26).
- **F3, it decides.** CFM reads the native `ja4`, `ja4n` and `qtp`, the Lua
  behind them. The panel ports then have a JA4 for the first time. It reaches
  logs and counts only: the `ua_stack` button wants a web solve. In one release
  with F1 and F2 (operator, 2026-12-26): nothing decides from the values, the
  Lua still computes its own, and the comparison goes on.
  *Gate, before F4* (operator, 2026-12-26; it was 24 hours): 1,000,000 new
  connections and 500 over HTTP/3 on the fleet with 0 differ and nothing only the
  Lua has, the workers' memory level, no crash. *Met* on 2026-12-27 at 00:50
  (Athens), after two and a half hours on all 8: 1,043,456 connections and 770
  over HTTP/3 the same, 0 differ, nothing only the Lua or only the edge; 2,963
  panel connections, none without; workers at 39 to 96 MB, no crash. *Next to it:* 1,065,782 random,
  broken and chosen hellos through both, 0 differ.
- **F4, the JA4's Lua goes.** `cfm_ja4.lua` and the hello block, once every node
  runs an edge that carries F2, with the `edge-native/` record. `native-fp` then
  counts the connections with and without a fingerprint. `cfm_fp off;` no longer
  brings a Lua back: nothing is reported. *The way back* is the CFM package
  before it, on any cfm-edge. The Lua stays here as the frozen twin of
  `modules/cfm_fp/tests/lua.rs`.
- **F5, the tuple.** `$cfm_tls_tuple` (`cfm_fp::tls`): fields 1 to 7, the four
  lists read once per connection. Shadow: CFM's Lua decides, and every time it
  builds the tuple (`cfm_tlsfp.lua` `value()`) it compares the two byte for byte.
  `native-fp` counts them, the panel ports apart; one that is not the same is a
  warning. Behind a trusted proxy the Lua has none and nothing is compared.
  *Written 2026-12-27:* 1,003,671 random and chosen handshakes through both, 0
  differ. The first live readings: 18,368 the same on all 8 in four minutes, 0 differ;
  the comparison costs 0.8 µs, the Lua's `value()` 30, the variable 0.6 (the
  build machine, curl's hello).
  *Gate* (operator, 2026-12-27; it was a day): 1,000,000 readings the same on the
  fleet and 20,000 on each node, 0 differ, the panel ports and HTTP/3 among them
  (requests that end before the policies' step read none, nor does most of a node
  with `FP_POLICY = 0`). 0, because a different `tls_fp` moves the group
  challenge and the asks, not only an armed policy.
  *Met 2026-12-27, 09:02 Athens, 2 h 44 min after the deploy:* 1,030,816 the same,
  0 differ, 0 on one side only. By node: orion 272,608, titan 233,888, qualityweb
  131,184, earth 110,720, mars 102,944, rigel 99,968, virgo 48,944, speedhost
  30,560. Of them 2,288 on the panel ports. The count does not tell HTTP/3 apart:
  393 HTTP/3 connections came in the same time. No worker crashed on orion, titan
  and speedhost (looked at 07:53).
- **F6, the tuple's Lua goes**, with the `edge-native/0005-tls-tuple` record.
  `cfm_tlsfp.lua` keeps the trusted-proxy check, fields 8 to 12 and the header;
  `cfm_fppolicy.lua` stays: asking the daemon what is armed is policy. **From here
  the edge's fingerprints are not only logged:** `cfm_fp off;`, or a cfm-edge
  before F5, leaves CFM without a `tls_fp`, so no policy on a fingerprint acts, a
  Deny included, and the group challenge, the solver-farm detector and the
  Continue ask by networks stop; the group ask goes on without it in its key. `native-fp` then warns, as it does for
  one request without a tuple. *The way back* is the CFM package before it. The
  Lua stays here as the frozen twin of `modules/cfm_fp/tests/tls.rs` and
  `tests/t/cfm_tls_tuple.t`.

**A good place to stop: after F4.** By then the Lua is out of the handshake and
the address-keyed LRU is gone, which is most of the gain. F5 is the riskier half
for the smaller one. Decide it on F3's readings.

The SYN's layout depends on none of these and can go before or after.

## Not measured

- handshakes that never send a request (a scan or a flood pays `hello()` and
  shows in no access log);
- why the 0.27 % have no `ja4n`;
- how often a client gets a HelloRetryRequest.
