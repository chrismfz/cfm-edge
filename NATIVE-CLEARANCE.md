# The clearance cookie, checked and made by cfm-edge

**Status, 2026-12-28: cfm-edge checks and makes the cookie on all 8 nodes, and CFM's Lua for
it is gone (C4).** The filter on a site's `Set-Cookie` (C5) is written, with CFM's Lua
behind it for one release.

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
- **C2, CFM, shadow** (2026-12-28, 01:23): the Lua decided, and each token it was asked about
  was read by both. Each side also read the other's new token.
- **C3, CFM: the native side decided** on all 8 nodes from about 13:55 the same day, with the Lua behind
  it: a token passed only when both took it.
- **C4, CFM: the Lua's check and mint are gone**, with their HMAC (CFM's
  `edge-native/0006-clearance-cookie`). `edge_health`'s `native-clearance` counts the cookies taken,
  refused by reason, and made.
- **C5, cfm-edge and CFM: a site may not set or delete the challenge's cookies.** A
  cookie-consent plugin that deletes every cookie it does not know deleted the clearance, and
  each visitor of that site met the challenge again on every page. `cfm_clear_guard on;` (http,
  server, location; off by default, and then nothing is installed) takes those `Set-Cookie`
  lines out of an answer of the site (`$cfm_upstream`), in front of every other header filter.
  What the edge itself added (`$cfm_edge_sc`, line by line) stays, as do the challenge server's
  own answers.
  - *First release:* CFM's config turns it on, and the Lua that did it alone stays behind it. It
    runs after, so each line it still finds is one the module missed: counted, and `edge_health`'s
    `native-clearance` warns.
  - *Then* the Lua goes. **Gate:** on every node `guard: true`, `setcookie_missed` 0, and lines of the
    guard's own in the log (`cfm_clear_guard: a site's Set-Cookie`) from more than one site.

**What C4 rested on:** 51,068 cookies and 50,504 new ones on the 8 nodes, 384 of the cookies on
panel ports, after 788 made there for a test, no difference and no fault; in the
first hour of C3 visitors solved no more challenges than in the hour before (87, 93).

## What is stricter than the Lua

A token written as neither side writes one: a nested value, `null` or `true`, a number
that is not 1 to 15 plain digits, one of its names in other letter case, `+`, `/`
or `=` in the base64, more than 4096 characters. Only the holder of a good token can write its
values so, and gains nothing: the native side refuses it.

With C2 the Lua and the daemon refused two things more, as the native side does: a value of
another type than either side writes (the daemon did already), and a `|` in any field, which is
what parts them in the signed text. No token either side makes is affected.

## Tests

- `modules/cfm_clear/tests/tokens.txt`: tokens with the answer expected, the same file as CFM's
  `scripts/tests/fixtures/clearance_tokens.txt`, read by the Rust and CFM's Go.
- `modules/cfm_clear/tests/setcookies.txt`: `Set-Cookie` lines and what becomes of them, the
  same file as CFM's `scripts/tests/fixtures/clearance_setcookies.txt`, read by the Rust and
  CFM's Lua. Once, 2026-12-28: 1.2 million made-up lines through both, 57,383 taken out, none
  differing. `tests/t/cfm_clear_guard.t` in the built edge.
- `cargo test` (every character of a token changed, its form, RFC 4231), `make fuzz-clear`,
  `tests/t/cfm_clear.t` in the built edge; `tests/cfm-conf.sh` sends a good and a damaged
  cookie through CFM's whole config and reads the counts.
- Once, 2026-12-28, in the built edge: 800,000 random and damaged tokens through CFM's
  comparison, `differ`, `mint_bad` and `error` 0. In a loop the native check takes 2.3 µs and
  the mint 2.1 µs.

## Way back

The CFM package from before C4, which checks the cookie itself; cookies made meanwhile stay
good. It needs `resty.sha256` here, so lua-resty-string stays in the build for now, though
no CFM Lua calls it any more. **CFM from C4 needs these two functions**: its packages refuse an older
cfm-edge, and nothing here may drop or change them (a change is a `_v2` beside them).
