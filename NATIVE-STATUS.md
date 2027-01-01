# What the edge does right now (`cfm_stats`)

Asked for by the operator, 2027-01-01: one look that says whether a node is under attack or loaded, and by what, as Apache's `server-status` did; for people
(cfm-admin), for programs (JSON) and for an assistant (CFM's MCP).

**Status: the edge's side is built (`modules/ngx_cfm/src/stats.rs`), not deployed. CFM's side: its `docs/edge-stats.md`.**

## Who says what

CFM's daemon has a line of every request (NATIVE-LOG.md): requests a second, answers by status, how long the sites take, and all of it by site and client
are counted there, at no cost to the edge. The edge says only what no line can, for a line is written when a request is over:

| Part of the JSON | What |
|---|---|
| `conn` | nginx's own counters: active, reading, writing, waiting (kept open), and accepted, handled, requests since the start |
| `tls` | clients' TLS connections by how they ended: `used`, `idle` (no request came), `failed` (in the handshake). `counted` is false where nothing is (`cfm_fp off`) |
| `tls_clients` | the 30 addresses (IPv6: /64) with the most `idle` and `failed` ones of the last five to ten minutes |
| `workers` | each worker's connections and their limit, the requests it is answering, and `late_ms`: by how much its timer was late at the most in the last one to two minutes, or for how long it has been silent. What keeps a worker from its timer keeps it from every visitor (under a second is not seen). `leaving`: a worker of the configuration before a reload, which answers what it has. `told`: whether its requests are in `doing`; one that was held up before somebody asked has written none down |
| `doing` | the requests being answered: of each worker, those of before a reload too, at most its 40 oldest (fewer with very odd paths). Client, host, method, path, when it began, and what it waits for: `reading` its body, `edge` CFM's Lua or its daemon, `origin` the site, `sending` the answer has begun. Never the query: it may hold what is the visitor's alone |
| `flow`, `ask` | as in the native module's status: how many requests cfm-edge answered itself, how many went on to CFM's Lua, and what the daemon was asked |
| `zones` | the size of each shared memory and how much of it is in whole free pages |

`GET` on a location with `cfm_stats;`, with CFM's own token in `X-CFM-Token` (`cfm_ask` has the file). 403 without it, 503 where a worker has none yet.

## What it costs

- **Every build, with the directive or without:** nginx's own counters (`stub_status`), a few atomic adds for each connection and request.
- **A request:** two pointers in its worker's list, and a cleanup that takes them out.
- **A TLS connection:** a counter at its end (`patches/nginx/0010`: a hook in `ngx_ssl_shutdown`, which answers nothing); one without a request a look into a table of 2,048
  addresses under a lock.
- **Nobody looks:** a timer a second in each worker. The list is written down only for 30 seconds after somebody asked for it (`?doing`); until a worker has, it is `null`.

## TLS without a request

A connection whose handshake is done and that asks nothing costs the server more than the client. But browsers open such connections too, ahead of a click, and a proxy in front (Cloudflare) keeps some.
So this is a count, and nothing acts on it. Whether many of them from one address are an attack is to be read from the nodes first.

## Not in it

- HTTP/3's connections are in none of the `tls` counts: their requests are not counted on the connection, and each would look like one that asked nothing.
- A TLS connection is `used` from its first byte, so one that never finishes its first request is too; until then it is in `conn`'s `reading`, and not in `doing`.
- After a hot upgrade the counts begin anew, and what the old binary still answers is not told. There are places for 128 workers, those before a reload among them: one that finds none looks again every ten seconds.
- A connection that never sent a byte, or sent something that is no TLS at all, is in `conn` only: nginx makes no TLS for it.
