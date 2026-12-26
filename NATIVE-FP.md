# Native client fingerprints at the edge

**Status, 2026-12-26: measured and planned, nothing built.** It is CFM's
`docs/ROADMAP.md` §9f "mechanism jobs" item 4. The header order, the first
piece of that item, moved on 2026-12-21 (`patches/nginx/0007`).

**In one line:** `ngx_cfm` reads the ClientHello once, when it arrives, keeps
the fingerprints on the connection itself, and every request reads them as
variables, instead of Lua computing some at the handshake and rebuilding the
rest on every request.

## Today

| Value | Made by | When | Read by |
|---|---|---|---|
| `ja4`, `ja4n` (the JA4 without the two resumption extensions, 41 and 42) | `cfm_ja4.lua`, over the FFI on `patches/openssl/0001` | every handshake of the web listeners | logs and shadows: the ledger, the groups, the farm shadow, `ua_stack` (its Continue button, `CHALLENGE_V2_ASK_UA_STACK`, is off by default and set on no node) |
| `qtp` (QUIC transport parameters) | `cfm_ja4.lua` | the same, HTTP/3 only | the ledger only |
| the TLS tuple (protocol, ciphers, curves, ALPN), whose hash is the `tls_fp` id | `cfm_tlsfp.lua`, from nginx's `$ssl_*` | **every TLS request** | the operator's fingerprint policies (web and panel ports), the solver-farm detector, WAF attribution, cfm-web's store |
| `$cfm_tcpfp` (the SYN) | `patches/nginx/0004`, already native | accept | **`os_lie`, which rejects a solve**; the groups' SYN reading, the ledger |
| `$cfm_h2fp`, `$cfm_tls_rtt` | patches 0002 and 0003, already native | the connection | the relay reading, the groups, the ledger |

So two of these decide something today: the **SYN**, through `os_lie` (on by
default, on all 8), and the **`tls_fp`**, through a policy the operator arms. The
JA4, `ja4n` and `qtp` decide nothing, which makes them the safe piece to move
first.

`cfm_ja4.lua` hands its value from the handshake to the request through a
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
| **together** | **~338** | **~131** | | 3.3 % |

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
4. **It is what a reject before the handshake needs** (§9f): a key known at
   hello time. Only the operator's armed Deny, its own decision, later.
5. **The SYN's layout** (next section).

## The licence: only the SYN is affected

Checked against FoxIO's repository on 2026-12-26:

- **JA4** (TLS) is BSD 3-Clause, and FoxIO says it has no patent claim on it.
- **JA4+** (JA4T among them) is patent-pending, FoxIO License 1.1: internal use
  is permitted, monetization needs an OEM licence.
- **CFM's `ja4n` is not FoxIO's JA4N.** Theirs fingerprints NTP. Ours is the JA4
  with two extensions left out: CFM's own variant of the BSD method, which only
  shares the name. CFM's roadmap listed it as covered by the FoxIO License;
  that was a mistake (a comment in `hdrorder_readings.go` still says it; F2's
  change to CFM fixes it).

So there is nothing to replace in `ja4` and `ja4n`. What is left is `$cfm_tcpfp`,
whose first part is laid out as JA4T. Not legal advice.

## The design

**Where it hooks.** nginx 1.31's `ngx_ssl_client_hello_callback()` runs on every
TLS listener, QUIC included. Where the Lua block exists, lua-nginx-module calls
that function itself before its Lua. A new patch, `0008`, calls a function
pointer at its start when set, as `patches/lua-nginx-module/0002` does for
certificates. The hook returns nothing: it cannot fail or delay a handshake.

**Where it is kept.** In the `SSL` object's ex_data, freed with it.

**The first hello counts.** When the server asks for a second one
(HelloRetryRequest), OpenSSL calls the callback again. lua-nginx-module does not
run the Lua a second time, so today's value is the first hello's. The native one
keeps the first too, or the two differ on exactly those connections.

**What it gives.** `$cfm_ja4`, `$cfm_ja4n`, `$cfm_qtp`. "Not computed" stays its
own answer, never an empty fingerprint.

**What stays per request.** Whether a trusted proxy relays it
(`$realip_remote_addr`) and the HTTP version.

**The transport letter** (`t` / `q`) comes from the connection, never from the
hello: any TCP client can send extension 57.

**The `tls_fp` tuple must not change by a byte.** Its hash names every
fingerprint in cfm-web (420 today) and every policy the operator arms. The
native code takes the four lists from nginx's own `$ssl_*` variables, once per
connection, and repeats the Lua's cleaning, cutting and `TRUNC` rules.

**The SYN's own layout.** A second variable, `$cfm_syn`, with the same facts in
CFM's order (options first, then window, MSS, scale, TTL, flags). The daemon
learns to read both before any edge sends it. The two carry the same facts, so
old log values can be converted.

**Off by default**: `cfm_fp on`, in a drop-in, like the others. Off, the hook is
not set.

## Phases

- **F1, the parser.** A crate `cfm_fp` with no nginx in it: JA4, `ja4n`, `qtp`.
  CFM's test vectors on both sides; hellos mutated at random through the Lua and
  the Rust, where a disagreement fails; `make fuzz-fp`. The hello is the
  client's bytes before any check, so this is the part to be strict about.
- **F2, shadow.** `patches/nginx/0008`, the module, the variables. CFM compares
  on a connection's first request and counts: agree, differ, only the Lua, only
  the native. `edge_health` shows it. Titan and virgo first.
  *Gate:* 24 hours on all 8 with 0 differ and nothing only the Lua has.
- **F3, it decides.** CFM reads the native `ja4`, `ja4n` and `qtp`, the Lua
  behind them. The panel ports then have a JA4 for the first time: check first
  what `ua_stack` does with a panel solve, should its button ever be turned on.
- **F4, the tuple.** Once per connection, compared byte for byte with the Lua's
  before it is used. *Gate:* 0 differ over every request of a day.
- **F5, the Lua goes.** `cfm_ja4.lua`, the hello block, most of `cfm_tlsfp.lua`,
  with the `edge-native/` record. `cfm_fppolicy.lua` stays: asking the daemon
  what is armed is policy.

The SYN's layout depends on none of these and can go before or after.

**A good place to stop:** F1 to F3 remove the handshake's Lua and the
address-keyed LRU, which is most of the gain. F4 is the riskier half for the
smaller one. Decide it on F3's readings.

## Not measured

- handshakes that never send a request (a scan or a flood pays `hello()` and
  shows in no access log);
- why the 0.27 % have no `ja4n`;
- how often a client gets a HelloRetryRequest.
