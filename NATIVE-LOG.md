# The line of each request, for CFM's daemon

Of every request cfm-edge sends CFM's daemon one line. The web detector, the challenge's arming and the statistics live on it. Until
2026-12-30 a Lua module of CFM made it (`log-cfm.lua`; CFM's `edge-native/0017-log-line`).

```nginx
cfm_log /run/cfm/ingest.sock;    # http block; without it nothing is installed and nothing sent
```

## How it is sent

- The line is made in the log phase, when the answer is out, and waits in its worker's queue for 0.1 s (0.4 s at most), so that many go at once.
- Nothing waits for the daemon. The socket takes what it can, the rest goes a moment later.
- **While the daemon is away the lines are kept**: 2 minutes of them, since it looks no further back, and 4 MB a worker; the oldest go
  first. They are sent when it is back. The daemon counts each in the time it is from.
- A line cut in two by the end of a connection is sent again whole. The daemon reads none without an end, so none counts twice.
- A daemon at its limit of connections takes one and closes it: a new connection is given nothing for 10 ms, and each is asked whether it is
  open before it is given more. One that takes nothing for 5 s counts as away.
- A worker that ends sends what it has first, for 0.3 s at most. What is left then, as when a CFM upgrade restarts the daemon and reloads
  the edge, waits in shared memory for the new workers: 2 MB of it, the newest.
- What is lost: what the daemon had received and not read when it ended; and what waits when cfm-edge itself is stopped or upgraded.

`cfm_native_status_v1` has `log`: `sent`, `dropped`, `failed`, each with its last time, `away_at`, and `fp`, how many TLS connections had
cfm-edge's fingerprints (CFM's `edge_health`: `native-log`, `native-fp`). The error log says when the daemon went and came back.

## The columns

TAB between them, a LF at the end. `-`: nothing to say. In what a client sends, a TAB, CR or LF is a space.

| | | |
|---|---|---|
| 0 to 11 | `$msec`, `$remote_addr`, `$host`, `$request_method`, `$request_uri`, `$server_protocol`, `$status`, `$body_bytes_sent`, `$request_time`, `$upstream_response_time`, `$http_referer`, `$http_user_agent` | the referer and the UA are empty, not `-`, when there is none |
| 12 | `$cfm_upstream` | where the request went: `cfm_apache…` the site, `cfm_challenge…`, `cfm_own`, `cfm_block…` |
| 13 | `$cfm_bypass_ip` | 1 a crawler, 2 a CDN of the bypass list |
| 14 | a login's answer (`src/auth.rs`) | only of a POST to a login: `WP_LOGIN;li=1;a=…;x=1;tc=1;l=<path>;c=<names>`. `li` 1: it left a WordPress login's cookie, 2: it set one and took it back; `a` the query's `action`; `x` a redirect to another scheme or host; `tc` WordPress's test cookie; `l` the redirect's path; `c` the names of the cookies it set |
| 15 | a form (`src/form.rs`) | only of a POST that looks like one: `b=1;ac=0;aj=0;j=0;aa=…;f=<fields>`. `b` the body was read; `ac` as `li=1`; `aj` sent by a script; `j` as JSON; `aa` the plugin's action; `f` which fields of a list it has. Never a value |
| 16 | the readings (`src/ext.rs`) | one flat JSON object of numbers and words of `[A-Za-z0-9_./-]`; a key that is not there was not reported |

The last three are there only up to the last that says something. The readings' keys: `px` relayed by a trusted proxy (then only the visitor's
own headers follow); `sf` which of a browser's headers it has (1 `sec-fetch-site`, 2 `-mode`, 4 `-dest`, 8 `sec-ch-ua`, 16 TLS); `cr` which
request of its connection; with the first one `rs` the TLS session was resumed, `j` the JA4N, `qt` the QUIC parameters, `rtt` the handshake's
times, `tcp` the SYN, `h2` a hash of the HTTP/2 fingerprint, `trt` the kernel's round trip in µs; `ho` and `hn` a hash and the number of the
headers in their order, of a page; `ck` how many cookies of the site's; of a page `pf` the platform, `al` the language, `ac` what it
accepts; the Site Cache's `cs` hit or miss, `cy` why not, `cn` which cookie, `cw` it changed the site.

The daemon's side is CFM's `internal/webdetector` (`parseTSVCols`, `ingest_ext.go`). **A new key is a change in both**; the daemon passes one that it does not know.

## Tests

- **`modules/cfm_log`**: 40,000 lines as the Lua made them (`tests/lines.txt`, `sums.txt`), and the queue under whatever can happen to it.
- **`tests/t/cfm_log.t`**: what is read of nginx; a daemon that is away, ends in the middle, does not read; a reload; the counts.
- **`make fuzz-log`**: any bytes as what a client and a site send.
- **`tests/cfm-conf.sh`** ("the log line"): CFM's real configuration, every request once.

## What is left in Lua

The question the edge asks the daemon of a request (the decision). Most of what it asks for is in files that cfm-edge reads already; it goes
with CFM's main flow.
