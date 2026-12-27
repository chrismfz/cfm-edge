# The clearance cookie, checked and made by cfm-edge

**Status, 2026-12-28: C1 and C2 run on all 8 nodes since 01:23 (Athens), and the Lua
decides.** C3 is written in CFM, behind a switch that is off. The panel ports' part of its
gate was tried on every node with made cookies: 559 read alike, 229 new ones taken by both,
no difference.

**In one line:** `ngx_cfm` checks and makes `cfm_clearance`, the cookie that lets a visitor
who solved the challenge pass, instead of CFM's Lua (`cfm_clearance.lua`).

## Why

Not for speed. Measured 2026-12-27, 22:50 to 23:50 (Athens), on all 8 nodes, from the logs:
about 487,000 requests reached a site, about 2,200 of them (0.45 %) from a visitor who had
solved a challenge there. The Lua takes about 15 µs to check a token and 17 µs to make one
(a loop in one worker on a test machine, compiled code; a live request costs more), and
HMAC alone takes 1 µs. Ten times that would still be a second of CPU an hour for the whole
fleet.

The reason is the goal: **an edge of nginx, our patches and our module, with no Lua**. While
one line of Lua is left, the edge carries LuaJIT, the Lua modules and OpenSSL's symbols for
their FFI. This piece is small, has clear edges, and its input is hostile: a visitor writes
every byte of it.

## The cookie (nothing of it changes)

Base64url of `{"v":"1","exp":…,"ip":…,"host":…,"scope":…,"nonce":…,"hmac":…}`, the HMAC-SHA256
of `v|exp|ip|host|scope|nonce` under the node's secret. CFM's daemon makes it at a solve, the
edge makes a new one on each accepted request (unless `CHALLENGE_COOKIE_REFRESH = 0`), and
both read both. A cookie made before the
move is good after it, and the other way round.

## The parts of `cfm_clearance.lua`

| Part | Where it goes | Step |
|---|---|---|
| Check a token, make a token, the host's one form | `cfm_clear_check_v1`, `cfm_clear_mint_v1` (`modules/cfm_clear`) | C1 to C4 |
| Which addresses had their clearance taken back (a list polled from the daemon) | a table the daemon writes, with the bans | with that piece |
| A site may not set or delete the challenge's cookies | a header filter of `ngx_cfm` | C5 |
| When a clearance passes, is renewed or is asked for | `cfm.lua`, `cfm_panel.lua` | with the main flow, last |

## Steps

- **C1, cfm-edge:** the two functions, exported for the Lua's FFI. No directive, no state;
  the secret is given to them.
- **C2, CFM, shadow:** the Lua decides, and each token it is asked about is read by both.
  Each side also reads the other's new token. Counts in `edge_health`'s `native-clearance`.
- **C3, CFM: the native side decides** where `[webdetector] EDGE_CLEARANCE_NATIVE = 1`, off
  by default. Both still read every token. It passes only when both take it, a new token is
  the native one once the Lua has read it, and without a native answer (an older cfm-edge, a
  fault) the Lua's stands.
- **C4, CFM:** the Lua's check and mint go, with their HMAC (`edge-native/`).
- **C5, cfm-edge and CFM:** the filter on the site's `Set-Cookie`.

**The gate for C3**, on every node: `differ`, `mint_bad` and `error` 0, over some thousand tokens for
the fleet and both kinds of scope (`web`, `panel:<port>`), and no crash. At the
rate of the hour measured, a day has tens of thousands. `reason` may be above 0: both refuse, and only the reason they give is not
the same. So may `odd`: what is signed is the values, not the text, so the holder of a good
token can write it another way (below), and the Lua alone takes that.

## What is stricter than the Lua

A token written as neither side writes one: a nested value, `null` or `true`, a number
that is not 1 to 15 plain digits, one of its names in other letter case, `+`, `/`
or `=` in the base64, more than 4096 characters. Only the holder of a good token can write its
values so, and gains nothing: the native side refuses it.

With C2 the Lua and the daemon refuse two things more, as the native side does: a value of
another type than either side writes (the daemon did already), and a `|` in any field, which is
what parts them in the signed text. No token either side makes is affected.

## Tests

- `modules/cfm_clear/tests/tokens.txt`: tokens with the answer expected, the same file as CFM's
  `scripts/tests/fixtures/clearance_tokens.txt`, read by the Rust, CFM's Go and CFM's Lua.
- `cargo test` (every character of a token changed, its form, RFC 4231), `make fuzz-clear`,
  `tests/t/cfm_clear.t` in the built edge; `tests/cfm-conf.sh` sends a good and a damaged
  cookie through CFM's whole config and reads the counts.
- Once, 2026-12-28, in the built edge: 800,000 random and damaged tokens through CFM's
  comparison, `differ`, `mint_bad` and `error` 0. In a loop the native check takes 2.3 µs and
  the mint 2.1 µs.

## Way back

C1 and C2 change no answer. An older cfm-edge has no such functions and the Lua goes on
alone. C3: `EDGE_CLEARANCE_NATIVE = 0` in `detectors.conf`, about 15 seconds, no reload; the
cookies made meanwhile stay good.
