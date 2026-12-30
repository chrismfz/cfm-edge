# The line reported of each request, natively

Of every request the edge sends CFM's daemon one line: 14 columns, then what a login's answer was, which fields a
form had, and the readings. The web detector, the challenge's arming and the statistics live on it. CFM's
`configs/lua/log-cfm.lua` makes and sends it; its comments say what each column and key is for. This plan moves
it into cfm-edge.

## Why

Not for speed: the line costs about 4 % of one core over all 8 nodes (measured 2026-12-22). For a
cfm-edge without Lua, and for the lines that are lost today: while the daemon restarts, a few seconds of them.

## Steps

1. **[done, 2026-12-30]** The other thing that ran in the log phase, a measurement of request bodies whose question is
   answered, is out of the Lua.
2. **[built, 2026-12-30]** cfm-edge makes the line (`modules/cfm_log`), and the Lua compares each with its own, byte
   for byte, through `cfm_log_compare_v1`. The Lua's is the one that is sent.
3. cfm-edge sends it, and keeps the lines while the daemon restarts, within a limit. `log-cfm.lua` goes, with its record in
   CFM's `edge-native/`. The counts it hands to `cfm_native.lua` (`fp_seen`) move too.
   Two things the comparison cannot show, for that step: an HTTP/3 request of exactly 1,000 header lines without a `Host` line (lua-nginx-module
   counts one more, and does not read its form; cfm-edge does), and an answer's `Location` that still begins with `/` (nginx hides it
   once it has made it absolute, and the Lua's reading brings it back; only with `absolute_redirect off`, which CFM does not set).
4. With the main flow: the question the Lua asks the daemon of a request. Most of what it asks for is in files that cfm-edge
   reads already.

## How it is compared

- **`make test-rust`** runs CFM's own `log-cfm.lua` in LuaJIT and `cfm_log` on the same 40,000 made-up requests, of the pieces that
  file looks for, and fails on one byte. `CFM_LOG_N` and `CFM_LOG_ROUND` ask for more and for others.
- **`tests/t/cfm_log.t`**: what `modules/ngx_cfm/src/log.rs` reads of nginx (a kept connection, the answer's headers, a body in
  memory, in several buffers, in a file, not read).
- **`make fuzz-log`**: any bytes as what a client and a site send.
- **`tests/cfm-conf.sh`**: the two agree on every request of that run, through CFM's real configuration.
- **On a node** every request is compared. `edge_health` `native-log` has the counts; the edge's error log says which columns differ
  (`[log-cfm] cfm-edge's line differs in …`), never a value. `trt`, the kernel's round trip, is read twice and may
  change in between: only whether both have it counts.

**A change to a column or a key in `log-cfm.lua` is a change to `modules/cfm_log` too**, until step 3. A new key in the Lua alone
shows as `ext.<key>` on every node.
