# A request's way through the edge, natively

What happens to a request is still decided by CFM's `cfm.lua`: whom to leave alone, whom to refuse, when to ask the WAF, the clearance and the
daemon, when to challenge. It joins what cfm-edge already answers natively. This plan moves that into `ngx_cfm`, then the panel ports, and
then lua-nginx-module leaves the build.

**Status (2026-12-30): step 1 is built (`cfm_flow static`, `modules/ngx_cfm/src/flow.rs`), not deployed. The rest is a plan, with the
measurements it rests on.**

## What there is

14,714 lines of Lua are left in CFM (`configs/lua`, comments included; 2026-12-30), and about 300 inside `cfm-edge.conf`.

| Part | Lines | Who |
|---|---:|---|
| The WAF's shell: `cfm_waf*.lua` | 6,042; 1,500 since the verdict's Lua went, that night | `NATIVE-WAF-DECIDE.md`, and the excludes per site |
| The flow: `cfm.lua`, `cfm_decision`, `cfm_cfg`, `cfm_bridge_cfg`, `cfm_filecache` | 3,417 | this plan |
| What asks cfm-edge for it: `cfm_tables`, `cfm_clearance`, `cfm_cache`, `cfm_tlsfp`, `cfm_native`, `cfm_edgeban`, `cfm_fppolicy`, `cfm_rules`, `cfm_pcw`, `cfm_clamav`, `cfm_hostmatch`, `cfm_shdict` | 2,038 | goes with it: a native flow calls the Rust itself |
| The panel ports: `cfm_panel`, `cfm_panel_tunnel`, `cfm_panel_hosts` | 2,109 | this plan, last |
| Around them: `cfm_origin_ka` (gone since), `cfm_h3_config`, `cfm_stats`, `cfm_purge`, `cfm_certs` | 1,108 | this plan, one at a time |

## What was measured (2026-12-30, evening, all 8 nodes)

**Which way requests go.** The last 250,000 lines of each node's access log, weighted by its rate (413 requests/s together):

| | Share |
|---|---:|
| Static files: a location of their own, a few lines of Lua (is the client banned, is it a read, may it come from the cache) | 48 % |
| To the site, through `cfm.lua` | 33 % |
| The edge's own pages (the challenge and its check) | 10 % |
| Challenged | 6 % |
| Refused | 2 % |

**The CPU.** All workers of all nodes together use 0.8 of one core. On titan `perf` saw 1,311 samples in 45 s (3,500 requests): **LuaJIT
7.6 %** of them, the rest cfm-edge itself with OpenSSL (53 %), the kernel (31 %), libc (8 %). What nginx does on the Lua's behalf is in the 53 % and
cannot be told apart. So the Lua is of the order of a tenth of a core for the fleet.

**The wait.** Of the GETs that go through `cfm.lua` to the site, 28 to 70 % (by node) take under 1 ms: mostly, the decision came from the edge's own copy. The others take 1 to
2 ms on six nodes, 2 to 3 ms on the two with 72 cores. 0.2 to 1.1 % take over 5 ms. One question asked on its own, over the same socket: 0.4 to 0.5 ms (virgo); the
daemon's handler has under 1 ms at its 99th percentile. The rest of the wait was not taken apart.

**What does not run anywhere:**

- The bypass for cPanel and webmail at the top (`cfm_panel_trusted_bypass`): no node's configuration sets its variables.
- Lines logged at `info`: the edge logs from `warn` on. A blocked request's line is the one that is written: 39,000 and 60,000 on two nodes that day.
- On the same two nodes: no error in the flow, none in the WAF's check, no request whose body could not be read. The daemon was counted as away 5 times, at its restarts.

`ORIGIN_KEEPALIVE` was on on 7 of 8 nodes (it is gone since 2026-12-31), and all three switches of the panel ports are at `enforce` on all 8: both have to move whole.

## What it is for

**An edge without Lua**: one language less in the way of every request, one place that says what happens to it, and no LuaJIT whose version, garbage
collector and LTO rule the build has to follow. **Not speed**: there is about a tenth of a core to win.

## How

**From the front, not all at once.** nginx runs `ngx_cfm`'s access handler before the Lua's (lua-nginx-module puts its own last). So the native flow can take the first
steps, end the requests that end there, and leave the others to `cfm.lua`, which then starts after them. Each step moves the border.
The other way, a complete native flow behind a switch, would be 3,400 lines that run for the first time on one day.

- The native handler says in a variable (`$cfm_flow`) what it did. `cfm.lua` returns at once for a request that is done, and skips the steps that were taken.
- **Off, `compare` or `on`**, by a variable of the configuration. `compare`: the native side works out its verdict and changes nothing; the Lua decides, and a difference is
  counted and logged by step, without anything the client sent.
- **By site first**: `on` can be limited to some hosts, so a step decides on one of the operator's own domains before it does for a node.
- The steps themselves are Rust without nginx (the first ones `modules/cfm_tables/src/front.rs`): facts in, verdict out, as `cfm_log` and `judge.rs`. It can be compared with the real `cfm.lua` on made-up
  requests, by the hundred thousand.

**The daemon still decides what it decides today.** The question, its address and its answer stay as they are, so either side can be the older one.
What is new is who asks: a client in `ngx_cfm`, with connections it keeps, that never blocks a worker. The breaker (3 failures in a row, 3 s of rest) and
"no answer lets it through" stay.

**Nothing waits that need not.** Of the messages that only tell the daemon something, a visitor waits for each today. They go like the log's lines do. One
stays in front of the answer: the mark of a challenged client, since the challenge page asks for it.

**What is dead is not moved**: it goes first, in a change of its own.

## Steps

Each is built, compared, then on for one site, one node, eight; its Lua goes one release later, with its record in CFM's `edge-native/`.

| | What | Requests that no Lua decides about then | Needs |
|---|---|---|---|
| 1 | **Static files, and what does not run.** The Lua of the static location; the dead bypass of `cfm.lua` goes. *Built: "Step 1" below* | 48 % | - |
| 2 | **The first steps**: the bypass list with a site's lockdown, banned clients, the node's own addresses, `/.well-known/`, user agents under an emergency rule, a fingerprint's deny. *Built, compared by default: "Step 2" below* | a few % more, and all that is refused there | - |
| 3 | **Asking the daemon**: the client, the edge's copy of its answers, the breaker. `cfm.lua` still says when; compared by asking once and reading twice. *Built, compared by default: "Step 3" below* | - | - |
| 4 | **A POST through a challenge**: keeping it and putting it back. *Built, compared by default: "Step 4" below* | - | - |
| 5 | **The middle**: clearance, the WAF's verdict, a country's or network's deny, the decision, the traffic rules, inline ClamAV, the Site Cache's locations. `cfm.lua` is empty after it | all but the panel's | 3, 4, and the WAF's excludes natively |
| 6 | **Around it**: the origin's connections (*built, "Step 6" below*), the header filter (HTTP/3's header: *built, there too*; the cookies of a page that is stored, the debug header: *built, compared by default, there too*) and the log phase's mark (*there too*), which run for every request; the pages the daemon reads, purge | - | any time; good for a day between two others |
| 7 | **The panel ports**, and the tunnel for account transfers: a plan of its own, `NATIVE-PANEL.md` | all | 5 |
| 8 | **lua-nginx-module, LuaJIT and the Lua libraries leave the build** | | 7, on all nodes for a release |

1, 2, 3 and 6 do not touch the WAF's files.

## Step 1: static files

```nginx
location ~* \.(css|js|…)$ { cfm_flow static @cfm_static_write; … }    # in both servers of CFM's configuration
```

A handler of the access phase, in this order: a banned client behind a trusted proxy is refused; what is not a GET, HEAD or OPTIONS, and a GET with
`cfm_rt`, goes to the named location, where `cfm.lua` runs; the file may come from the cache where the site's policy says so.

- **It decides at once**, with nothing to compare: each of the three answers was cfm-edge's own already (`cfm_tables`, `cfm_cache_policy`), and the Lua only
  asked. `tests/t/cfm_flow.t` and `tests/cfm-conf.sh` ("static files") hold the rest.
- **It ends the phase**, so the server's `cfm.lua`, which the location inherits, does not run. For that it puts itself behind all other access handlers (`deny`,
  `auth_request`) and in front of the Lua's.
- **A panic is caught**: that request gets `cfm.lua`, all of it, and is counted (`flow.failed` in the native status).
- **A location inside such a one does not inherit it**, and there the Lua runs as anywhere.
- **What the cache of static files does not see**: a file made for one visitor whose answer has neither `Set-Cookie` nor a private `Cache-Control` would be
  given to others on a site with it on (accepted; CFM's `docs/site-cache-design.md`).
- `SITE_CACHE = 0` is in the policy file for static files: CFM's daemon writes that none may be cached.
- The header filter and the log phase still have their Lua, a few lines each: step 6.

## Step 2: the first steps

```nginx
map $host $cfm_front { hostnames; default compare; include /etc/cfm-edge/cfm-flow.con[f]; }   # "example.com on;"
server {
    set $cfm_flow "";
    cfm_flow front $cfm_front;                       # server and location, inherited
    access_by_lua_file /var/lib/cfm/lua/cfm.lua;
    location = /__cfm_challenge { cfm_flow off; access_by_lua_block { return; } … }
}
```

The order is `modules/cfm_tables/src/front.rs`, without nginx, with a test over every combination of answers: the bypass list (a crawler's site under lockdown
holds it), a banned client behind a trusted proxy, whom CFM leaves alone and the node itself, a plain fetch under `/.well-known/`, a user agent's rule, a
fingerprint's policy.

- **`on`**: who is refused, or passes to the site unchecked, meets no Lua. For anyone else `$cfm_flow` tells `cfm.lua` that these steps are done (`on:`,
  `held:` for a crawler whose site is under lockdown, then the challenge a fingerprint's policy asks for), and it starts after them.
- **`compare`**: `cfm.lua` takes the steps and decides. `$cfm_flow` is `=` and the native word, `cfm.lua` says at the step that ends or decides the request
  whether its own is the same (`cfm_flow_compared_v1`), and the status counts `same` and `differ`. CFM's `edge_health` `native-flow` warns of one.
- **Left to `cfm.lua` whole**, compared or not: a URL with `cfm_nc` (it has to leave the query first), a crawler of a site with the page cache (step 5
  has that), and a request on which the native side panicked (`front_failed`).
- **Private networks are no exemption any more** (decided 2026-12-31; none had come in 8 days on 8 nodes). One that has to pass goes into `IGNORE_NETS`.
- **A location where `cfm.lua` does not run needs `cfm_flow off;`**: the module cannot see that. CFM's `cfm_flow_front_test.lua` holds its configuration to it.
- **A request that passes goes to the configuration's upstreams** where it has them (step 6).
- **What it was asked and could not say** (no list from the daemon, no counter for a rule that throttles) lets the request go on, and is counted (`none`).
- `tests/cfm-conf.sh` ("first steps") asks CFM's real configuration the same 25 questions on both listeners by the three modes, and wants one answer.

## Step 3: asking the daemon

```nginx
cfm_ask /run/cfm/cfm_nginx.sock token=/var/lib/cfm/lua/cfm_bridge_token.lua;                      # http block; copies=8m timeout=300ms
map $host $cfm_ask_mode { hostnames; default compare; include /etc/cfm-edge/cfm-ask.con[f]; }      # "example.com on;"
```

What `cfm_decision.lua` does for the web: the question (`GET /nginx/decision?…`, byte for byte the same), the answer, the copies of the answers that let a
request through, and the breaker. `modules/cfm_flow` has all of it without nginx; `modules/ngx_cfm/src/ask.rs` is the way to the daemon and back.

- **Who waits**: only the request that asks. The socket is in nginx's event loop. `cfm.lua` still says when, and sleeps on a semaphore of lua-nginx-module's that
  the answer posts; step 5 puts the native flow in its place.
- **`compare`**: the Lua asks. Then `cfm_ask_compare_v1` makes the question natively from the same request, and says whether it is the same and whether the
  answer would have been kept. The daemon is asked once. The log names the parameters that differ, never what is in them.
- **`on`**: `cfm_ask_start_v1` and `cfm_ask_take_v1`. The Lua gets the daemon's text, or why there is none, and what follows is as before: `CFM_FAIL_OPEN` is its to follow.
- **The copies** are in memory of their own (8 MB, 32,768 answers, all workers), apart from the POSTs that are kept. A key is a hash that nobody can aim at (SHA-256), over
  what the Lua's had and whether the client came through a trusted proxy.
- **The time is for the whole question** (300 ms), where the Lua had as much for each part of it.
- **A connection that the daemon closed meanwhile costs nobody an answer**: the question goes out once more on a new one. The Lua let the request through then.
- **512 connections a worker at the most.** A question over that is the Lua's to ask, and is counted (`full`); it says nothing of the daemon, so the breaker
  does not hear of it. Step 5 needs another answer to it: a queue.
- **The breaker** is as it was: 3 times in a row without an answer, 3 s of rest. The client policies' question (`cfm_fppolicy.lua`), still the Lua's, follows it too.
- **The panel ports** ask by the Lua until step 7. What only tells the daemon something (a WAF hit, a solved challenge's sign of life) does too: next, with this client.
- `tests/t/cfm_ask.t`: a daemon that hangs, dies, talks nonsense, closes; a new token; a client that leaves; 150 at once; a reload. `tests/cfm-conf.sh` ("the
  daemon asked"): CFM's real configuration by the three modes, the same questions and the same outcome.

## Step 4: a POST through a challenge

```nginx
cfm_post 16m;                                                                                    # http block: the memory for them
map $host $cfm_post_mode { hostnames; default compare; include /etc/cfm-edge/cfm-post.con[f]; }  # "example.com on;"
```

A form that is sent when its visitor has to solve a challenge first is kept, the visitor goes to the challenge with a token in the address, and the GET that
comes back with it becomes the POST that was sent. `cfm.lua` did both (`store_post_resume`, `try_apply_post_resume`), in the memory that has the bans.
`modules/cfm_flow/src/kept.rs` is the store, without nginx; `modules/ngx_cfm/src/post.rs` reads the request and makes it the other one.

- **How often** (3 nodes, 3 to 5 days, 2026-12-31): 24,800 kept, 11 came back. Nearly all that send a POST into a challenge are bots, so what is compared on the
  nodes is the keeping. That what comes back is right is the tests' to show.
- **Memory of its own**: what waits can no longer take room from bans and decisions. A client (an IPv6 one is its /64) has 16 at the most and one large one (over 64 KB), all large
  ones half of the memory; where there is no room the oldest goes, a small one never for a large one. `cfm.lua` refused a large one when room was short.
- **As before**: 90 s, 512 KB, forms, JSON, text and multipart; only for the address and the host it came from, once. A token is 128 random bits.
- **The address goes to the site byte for byte as it was sent.** From `cfm.lua` it was nginx's own spelling of the path (`//` was `/`).
- **A form on a page that itself came back this way** has that page's token in its address, in front of the new one. `cfm.lua` read the first, and the form was lost;
  here the last counts first.
- **Only for the path it came with, byte for byte.** What nginx knows of an address (is it as it was sent, has it to be escaped for the site) is in bits of the request that belong to
  the address the GET came with. Any other path leaves it where it is (`unfit`); a browser that follows the redirect has the same.
- **Only a plain GET is made a POST**: HTTP/1.0 or later, no body, no length above 0, no transfer encoding, and its body read (`cfm.lua` calls `ngx.req.read_body()`; step 5 has to).
- **`compare`**: `cfm.lua` keeps it and puts it back; cfm-edge keeps it too, and says then whether address, path, type and body are the same (`same`, `differ`; `gone`: it had to go here already, which `cfm.lua` has no limit for).
- **`on`**: cfm-edge keeps it; one that it cannot keep is `cfm.lua`'s. A token says by its first letter whose it is, so changing the mode loses none.
- A worker that dies in the middle leaves nothing half linked: an entry counts from its last write, and a block says itself whose it is.
- `tests/t/cfm_post.t`, and `tests/cfm-conf.sh` ("a POST through a challenge"): CFM's real configuration by the three modes, the challenge's redirect, another
  client that comes first, and what reaches the site.

## Step 5: the middle

The clearance, the WAF's verdict, an armed deny, the daemon's decision, the rules, and where the request goes. One look at titan (2026-12-31, 120,000 requests):
of those that come this far, over 90 % are a GET without a body, whose only wait is the daemon's answer; 6 % are a POST, which has to be read first. So it goes in parts, each
compared, then on by host:

| | What | |
|---|---|---|
| 5.1 | **The order and the end**, without nginx: `modules/cfm_flow/src/middle.rs`. What is known goes in; out comes what has to be asked next, or the end | *built* |
| 5.2 | **What only tells the daemon something** goes without a visitor who waits for it: a WAF hit that is no challenge, a refusal, a cleared client's sign of life, the WAF's counters. A challenged client's mark stays in front of the answer, for the challenge's page asks for it | *built* |
| 5.3 | **The comparison**: `cfm.lua` says at its end what it knew and where the request went, and cfm-edge whether it would have gone there | *built* |
| 5.4 | **A request without a body**, from the first step to the last, by cfm-edge: the cookie, the deny, the question, the pages that are kept. One with a hit of the WAF is `cfm.lua`'s at first | *built, off* |
| 5.5 | **The WAF's hits** on such a request: telling the daemon, the crawler's redirect, the login limit, the challenge and its mark | *built, off; compared* |
| 5.6 | **A body**: reading it, the login limit, keeping a form (step 4), an upload that its visitor waits for | *built, off; compared* |
| 5.7 | **More questions than connections**: a queue in place of `full`; `cfm.lua` asks them now | |

**5.1.** `next()` begins at the front each time and needs no state but what is known, so the caller can wait in between. Nothing is asked that the end does not need.
`modules/cfm_flow/tests/middle_cfm.lua` runs CFM's real `cfm.lua` with made-up answers and writes down what it asked, in which order, what it told the daemon, and where the
request went; `tests/middle.rs` has this one do the same: 3,000 of them in the tree, 300,000 at the desk, all 21 ends. After a change of `cfm.lua`'s middle the file is made anew.

**5.2.** `cfm_ask_tell_v1`, on the connections of step 3, wherever `cfm_ask` is `on`: it is sent, and the request goes on. 3 s and 16 KB at the most, and half of the connections
(else `cfm.lua` tells it, and its visitor waits: that slows a flood down as before). What becomes of it says nothing about whether the daemon answers questions, so
the breaker does not hear of it. `told` and `untold` in the status, a line a minute in the log, and a warning of `edge_health` where it is more than a few. **Accepted**: a block that is told
can reach the daemon after the challenge of the same client's next request, which waits, and end that challenge early. Requests side by side could always do that. The WAF's counters are sent by a timer already, for nobody waits there.

**5.3.** `cfm_middle $cfm_middle_mode;` (http block; `modules/ngx_cfm/src/middle.rs`), by host in `/etc/cfm-edge/cfm-middle.conf`, `compare` by default in CFM's configuration, for
hosts whose first steps are cfm-edge's. `cfm.lua` has some twenty ends, and most of them (`ngx.exit`, `ngx.exec`, `ngx.redirect`) do not come back, so nothing can be asked after them. What stays is the request:

- **cfm-edge finds out for itself what needs no waiting**, before `cfm.lua` runs (in the handler of `cfm_flow front`): is the cookie good, was it taken back, does the location want a
  challenge, is there an armed deny.
- **`cfm.lua` leaves what only it learnt** in a variable, `$cfm_middle`, as it learns it: the WAF's verdict, the daemon's decision, a scan, a form that was kept, a throttle. A variable is
  still there after `ngx.exec`.
- **At the end of the request** (the log phase, where `cfm_log` is) `middle::next` gets both, and its end is held against what the request says: `X-CFM-Action` and `$cfm_upstream`.
  `middle_same`; `middle_differ`, another end; `middle_fact`, where the cookie, its being taken back or an armed deny is not what `cfm.lua` found; `middle_short`, where it asked for something that `cfm.lua`
  never learnt: an order of questions that is not the same. A line a second and worker in the error log has what was known (words of ours, nothing of the client's) and both ends.
- Not compared: a request whose client went away (499), one that nginx ended inside `cfm.lua` (a body that never came whole, a full disk), and one on which `cfm.lua` failed. Where the
  answer has no action at all, nginx took the headers off (a 412, a site's 103 before its answer), and only where it went is held.
- The generator of 5.1 leaves `$cfm_middle` in `middle_cfm.tsv`, so the notes of the real `cfm.lua` are tested with every one of its ends; `tests/cfm-conf.sh` holds all requests of "the
  daemon asked" and "a POST through a challenge" to it.

By host, as the others; nothing changes for the visitor.

**5.4.** `$cfm_middle_mode` `on` (`/etc/cfm-edge/cfm-middle.conf`; no host has it unless it is put there): a GET or HEAD without a body, on a host whose first steps are cfm-edge's, goes
from `cfm_flow front`'s handler to its end in the same handler (`modules/ngx_cfm/src/get.rs`). The order is `middle::next`'s, which 5.3 compares with live requests: it is on nowhere
before that is clean on all nodes.

| | What |
|---|---|
| a | **The node's switches**: `cfm_node <file>;` (`node.rs`, `cfm_cache`'s `node.rs`), written by the daemon as the lists are (CFM's `edge_node.go`): is the clearance made anew and how long is it good, the cache and its pages, the pace of cleared clients, the WAF's test addresses, and what the node sets for its WAF (`w on`, `w <setting> <value>`: `waf_settings.rs`). A file with a line that this build does not know, or without one that it needs, is not used: requests are `cfm.lua`'s. The Lua's environment variables (`cfm_cfg.lua`) are constants here: nginx hands three of them to its workers, and none concerns a GET but the daemon's timeout, which `cfm_ask` has |
| b | **The verdict** (`verdict.rs`): cfm-edge gives `cfm_waf_decide_v1` what `cfm_waf_native_request.lua` gives it for the same request. A hit hands the request to `cfm.lua`, and `cfm.lua`'s own question for that request is given the same verdict, so nothing counts twice (logins, `xmlrpc.php`). Until a worker's Lua has said what the node sets for its WAF (`cfm_waf_told_v1`, at its first request) the worker's requests are `cfm.lua`'s |
| c | **The wait** (`ask.rs`): the handler returns `NGX_AGAIN`, and the answer runs the request's phases on, in the same round of nginx's loop. A client that goes away is noticed, and its question is let go of. One that closes only its own half of the connection meanwhile has gone away too (499), as it has for nginx while a site answers |
| d | **The ends**: to the site, the challenge's page, 403, 429 with `Retry-After`, with `cfm.lua`'s headers, `$cfm_upstream` and lines in the log |
| e | **What goes with it**: the cookie made anew, the client's sign of life every 120 s, `cfm_pcw` (kept as evidence: CFM's `docs/challenge.md`), and the WAF's count of requests by host, which is one count now, for `cfm.lua` too (`cfm_waf_seen_v1`) |
| f | **The proof**: `tests/cfm-conf.sh` asks everything of "the daemon asked" of a fourth host that has it on, and its answers, its questions and a cleared client's cookie are those of `cfm.lua` alone; `MIDDLE=on make bench-flow` |
| g | **The pages of the Site Cache** (`cache.rs` `way`; second dose, 2027-01-01): what `cfm.lua`'s `micro_cache_target` and `cfm_cache.lua`'s `micro_gate` do for a request that passes, a cleared client's too: the policy's word, the page's mark, the version in the key (`t2…`), the location by its lifetime, and on in `@cfm_micro_<n>s` as `ngx.exec` goes, straight from the handler or after the daemon's answer. **The pages that cannot be stored** are remembered here (`cfm_cache`'s `marks.rs`): written by this module's log handler, whoever did the request, by what `cfm_cache_answer_v1` said of the answer, and asked by CFM's Lua (`cfm_cache_marked_v1`). With a CFM from before that the Lua goes on with its dict next to it: both see every answer. The header filter, which takes cookies out and says what may be stored, is still the Lua's (step 6); a trial's version goes to it in `$cfm_cache_gen`. Which 8 places a page's mark can be in depends on a random key that the zone has, so nobody can choose addresses that push it out. A request that nginx sent on inside is never one of these (`request.c`: nginx's own bit, which the bindings read wrong). A configuration whose page cache has other locations than these (`$cfm_micro_max`) leaves the site to `cfm.lua`. Crawlers of the bypass list do not come here |

**Left to `cfm.lua`, whole**, each counted by its reason (`left_…` in the status): a body, a form that comes back (`cfm_rt`), a hit of the WAF, a site with pages in the Site Cache where the configuration has not all of its variables or other locations, a host of
cPanel's own services, a WAF test address, a client whose clearance was taken back, a cleared one while there may be a deny that is not known here or only logged, more header lines than the WAF reads, `FP_POLICY = 0`, and a question for which this worker has no
connection left; and all while a list, a switch, the token, the
WAF's settings or excludes are not there.

**5.5.** The same host's requests with a hit of the WAF, where its mode is `all` (`"~." all;` in `cfm-middle.conf`) and not `on`: `on` is in that file on every node, and a deploy must not turn
this on. With `on` and `compare` a hit stays `cfm.lua`'s, and is compared. **A cfm-edge from before `all` takes the word for off**: it starts, every request is `cfm.lua`'s whole, and nothing is compared. So `all` is for a node whose *running* cfm-edge has it, and
goes back to `on` before an older package is put on.

| | What |
|---|---|
| a | **What follows from a verdict** (`modules/cfm_waf/src/told.rs`, without nginx): which hit is told and as what for a client who has solved a challenge, the JSON for `/nginx/ip` and `/nginx/observe`, the other rules and the site's modes in it, by which key a client is told of once and for how long, where a crawler is sent. CFM's own Lua writes `tests/told.tsv` (its `scripts/tests/cfm_waf_told_test.lua`), and both sides' tests go by it |
| b | **Doing it** (`modules/ngx_cfm/src/hit.rs`, from get.rs): the steps in `cfm.lua`'s order, with its lines in the log, those of evidence too. What the daemon is told nobody waits for, but a challenge: its page asks for the mark, so the request waits until the daemon has it (`ask::tell_first`), or has not answered in `timeout`; then it goes on without, as in the Lua, and that is counted (`hit_untold`). At most 128 of a worker's 512 connections wait so: with a daemon that hangs the next challenge is `cfm.lua`'s, before anything of it is done. `modules/ngx_cfm/src/get.rs` has the ends: 403, the challenge, 301, or on to the site past the page cache |
| c | **One window for both**: a client whose GETs are cfm-edge's and whose POSTs are `cfm.lua`'s is told of once. `cfm_waf_push_v1`, in shared memory next to the WAF's counts (`cfm_waf_rules`, 720 KB more); `cfm_waf.lua`'s `should_push` asks it, and goes by its dict on an older cfm-edge. It survives a reload, and begins anew with a restart or a hot upgrade. **An unblock ends it** (`cfm_waf_push_forget_v1`, from CFM's `cfm_purge.lua`): a number of its own for the client, an IPv6 one by its /64, goes into the key from then on, so its next hit is told, marked or banned as if it were the first. However many are unblocked at once, none gets an old window back; some other clients are told of once more |
| d | **The comparison**: after the verdict `cfm.lua` says all that it tells and does of a hit, in its order (`cfm_hit_hold_v1`, `cfm_hit_said_v1`): the JSON, the key and window, that the daemon had heard of this client, the Location. cfm-edge makes its own of the same verdict and holds them against each other, the fields of an object in any order; at the end of the request the action, `$cfm_upstream` and status. `hit_same`, `hit_differ`, and a line a second and worker in the error log with the names of what differs, nothing of the visitor's |
| e | **What the node sets** (`push_cooldown_sec`, `wc_cart_crawl_redirect`): the daemon's file says it since 2027-01-02 (`cfm_node`, `waf_settings.rs`), and with an older CFM a worker's Lua tells it at its first request (`cfm_hit_told_v1`). Without either, or with a window that is no whole number of seconds within a day, hits are `cfm.lua`'s |

Still `cfm.lua`'s, counted as `left_hit`: a verdict that the judge fell over on, or with a rule that could not say or a login that could not be counted (`cfm.lua` counts and says those); a WAF test address; and every request with a body (5.6). One whose news for the daemon has no
connection left, or that would be one more challenge than may wait, is `left_busy`. Rules 501, 502 and 512 count logins, which are POSTs; the limit for a cleared client is here all the same, for a verdict that has 501 in it.

Not the same as `cfm.lua`, and accepted: where no connection is there for what nobody waits for, `cfm.lua` tells the daemon itself and its visitor waits; here such a request is left to it before anything is done, and only one that loses its connection in
between is not told (`hit_untold`, `edge_health` warns). The once-a-minute lines of evidence are remembered by each side for itself.

The proof before `all` is used anywhere: a day of `hit_same` on all nodes with no `hit_differ`. `tests/t/cfm_hit.t`, and `tests/cfm-conf.sh` ("the WAF's hits"): CFM's real configuration, rules and Lua by four hosts, each answer with its headers, each line in both logs and all that the
daemon hears.

**A fault in the flow itself lets the request pass, with an alarm** (decided 2026-12-31): counted, and a warning of `edge_health`. It is what `cfm.lua` does; else one fault of ours
would take all sites of a node down.

**But for a request that was already to be refused** (2027-01-01, with step 5.5; *not* part of the decision above, which speaks of letting requests pass: the operator can object, and then `guarded` in get.rs is the one place).
Where the fault comes after it is known that the WAF refuses this request (a block, or a cleared client's login limit), or that an armed deny or the daemon does, it is refused all the same, as `middle::refused` says: 403, counted in `get_failed` and `get_failed_refused`, the same alarm.
What was not done by then is not made up for: the daemon may not have been told of it. A challenge that was known passes, as anything else does. `tests/t/cfm_hit.t` TEST 13 has the fault, in the ASan build alone: its module has a cargo feature, `faults`, that the package's `%check` refuses in any other.

**5.6.** Requests with a body, and those that are no GET or HEAD, where the host's mode is `whole` (`"~." whole;` in `cfm-middle.conf`). A word of its own: `on` and `all` are for what has no body, and a deploy must
not turn this on. The words are steps: `whole` has all of `all`, `all` all of `on`. **A cfm-edge from before it takes the word for off**, as with `all`.

What `cfm.lua` does with such a request, read and measured (65,000 in three hours on 8 nodes next to 840,000 GETs; 2 of them POSTs that came back from a challenge):

| | `cfm.lua` | here |
|---|---|---|
| **Is the body read** | `waf_should_read_body_or_soap`: a POST to a path of a list (`/wp-admin/`, `*.php`, `/api/` …) always; any other by its type, its length (1 MB at the most) and whether the location holds bodies back anyway (`$cfm_body_buffered`); a PUT or PATCH by type and length; any other method with a length, the same. One that is not read goes on as a stream | `cfm_flow::body::read`, the same answer for the same words: CFM's own Lua writes `tests/body_cfm.tsv` |
| **Reading it** | `ngx.req.read_body()`: nginx's own, into memory up to `client_body_buffer_size`, else a file; `Expect: 100-continue`, 408, 413, 400 are nginx's | the same call with the same three bits (`request.c`), so the site gets the same bytes the same way. While the client sends, no handler runs |
| **The WAF** | the first 32 KB, `$cfm_waf_hits` and `$cfm_body_facts` (written while the body is read), the budget by its type | the same engine call; the budgets a worker's Lua tells at its first request (`cfm_waf_budgets_v1`) |
| **An upload** | `cfm_upload_v1` hands it over and nobody waits; on a site in inline mode the Lua asks `/nginx/upload/scan` and the visitor waits 3 s at the most; no answer: it passes | the same function; the question goes over `cfm_ask`'s connections, 64 of a worker's 512 at the most |
| **The login limit** | rule 501 for a client who has solved a challenge: 403; the one login that came back from the challenge passes, once in its window (`abrs\|`) | the same, and that "once" is one count for both sides (`cfm_waf_spare_v1`) |
| **A challenge** | the POST is kept (`cfm_post`, step 4), 303 to the challenge with its token; what is no form, longer than 512 KB or without room gets the challenge's page | `post.rs` without the Lua |
| **It comes back** (`cfm_rt=n…`) | the request becomes the POST again, and begins at the clearance; challenged once more it is refused (`block_replayed`) | the same, in the same handler |

In doses, each of use alone:

| | What |
|---|---|
| a | **The comparison** (`on`, `all` and `compare`; whatever `cfm.lua` still does): at the engine's call for a request with a body cfm-edge makes the whole question itself and holds it against the Lua's, the fact that a body was read among it; what an upload is handed over as; what is told of a hit (5.5 d) for requests with a body too; the end (5.3) has them already. `body_same`, `body_differ`, and a line with the names of what differs. The engine is asked once, so this costs the making of a question |
| b | **Doing it** (`get.rs`): what can be known without the body is known before it is read, so a request that is left to `cfm.lua` is left untouched as a rule. One that is left later has its body read, which `cfm.lua` finds |
| c | **The forms**: kept, and put back |
| d | **The wait for ClamAV** |

**Nothing twice.** What counts, tells or writes (the verdict counts logins) comes after the last thing that takes the client's time: an upload that is to be scanned is read before the verdict, also where the WAF gets none of it (`cfm.lua` reads that one after it, so an upload that is
refused for its address is read to its end here). Before the verdict the request takes a place for its question to the daemon (`ask::hold`) and, where its visitor will wait for ClamAV, one for the scan; with the verdict it takes what its hit has to tell the daemon, a mark above all.
What is held nobody else gets: not the Lua's own questions, not what the daemon is told. Without them the request is `cfm.lua`'s (`left_busy`). From the verdict on it is never left to `cfm.lua`.

**Who comes back for a form has its places before it is the POST again.** The GET may take its time to end (HTTP/2, HTTP/3), and a GET it still is: without its places it is `cfm.lua`'s, and the form stays kept until that puts it back. So no form whose visitor has not solved the challenge passes because cfm-edge's
connections are taken.

**What can change while a request waits** is looked at where `cfm.lua` looks. "Head": before the body; for who comes back for a form all of it once more when its GET has ended, as `cfm.lua`, which reads that first.

| What | `cfm.lua` | Here |
|---|---|---|
| bans, a user agent's rule, a fingerprint's policy and floor, lockdown | head, and not again for who comes back | the same (`cfm_flow front`) |
| the clearance, and whether it was taken back | head | head; a cookie that is good there is made anew at the end, by both |
| `FP_POLICY`, the WAF test addresses, the forced challenge, the site's own pages | head (the tests again at the deny) | head; a test address is `cfm.lua`'s |
| is the WAF on, the site's excludes, the number of header lines | head | head |
| how the forms are kept | at the challenge | at the challenge |
| the WAF's rules, its settings, the count of logins | after the body | after the body |
| the uploads' policy, how long a visitor waits | after the verdict | before it (whether to read, a place) and after it |
| **an armed deny** | after the body, the WAF, the scan and the mark | the same; at the head too, where the daemon would have to be asked about one who is cleared (`left_deny`). Where that comes up only later, the daemon is asked here, and no answer of it that was kept will do; it is the whole question (`/nginx/decision`), of which only the deny counts |
| the daemon's decision, a throttle, the page cache | last | last |

**Nginx can end the reading of a body itself** (too long, not as it has to be). With an `error_page` that leads on to a location, the request there is a new one, as where the body was refused before it was read.

**No form is lost that `cfm.lua` would keep.** Where `cfm_post` could not keep this one, should it meet a challenge, the request is `cfm.lua`'s before anything is done (`left_no_place`): its type comes twice, its address is a whole URL without a path, it is longer than 512 KB where the node lets it be
(`CFM_POST_RESUME_MAX_LEN`), or there is no room for it. One that the WAF challenges is kept first, before its hit is told, and anew once its visitor has waited for ClamAV or the daemon: for its whole time, wherever others took its room meanwhile. What the node sets is honoured: whether a form is kept at all, the longest, and for how long (an hour at the most), also for a form that `cfm.lua` gives cfm-edge to keep.

**What stays `cfm.lua`'s**: those; a form that it kept itself (a token without the `n`, `left_form`); every body of a host whose `$cfm_post_mode` is not `on` (`left_body`); a worker that was not told the settings of the forms yet, or by an older CFM the WAF's (`left_waf_settings`: its first request; the WAF's own are in the daemon's file since 2027-01-02); one
more visitor than may wait for a scan, or no connection for the question (`left_busy`); and what 5.5 leaves.

**What can still go wrong**, each counted, said once a minute in the error log, and a warning of `edge_health`:

- `body_lost`: a challenged form that is not kept after all and has to be filled in again. Between the look whether it fits and the keeping others may have taken the room (by the daemon's word it can be 300 ms and a scan later; a long one may not find room a second time after a scan), or there was no randomness or memory for it. (One whose body nginx had to put in a file is kept by neither side, and not counted here. A form that
  waits can also be pushed out by newer ones, `pushed_out` in `edge_health` `native-post`, or come back too late: as with `cfm.lua`.)
- `back_unread`: a form that came back, once it is a POST again, is nobody else's. All that could leave it is asked before; where the engine then has no verdict, a rule fell over or the rules on its body say nothing, it passes on what is known, as with `cfm.lua`.
- `unasked`: a request passed without the daemon's word. It had its place, but nginx itself had no connection or no memory for the question. It passes, as where the daemon does not answer [decided 2026-12-31].

**The client is gone**: while it sends, nginx ends the request (400, 408) as it did. While ClamAV or the daemon is waited for, what came whole is delivered all the same, as by `cfm.lua`: an order is an order. It waits no longer than any other (the daemon's `timeout`, `CLAM_INLINE_TIMEOUT`, and a
second). A GET ends at once. **A fault of ours** passes, as in 5.4, but for a request that the WAF has refused already; where the verdict itself fails, `cfm.lua` has the request, its body read.

Not the same as `cfm.lua`, and accepted:

- The wait for ClamAV is `CLAM_INLINE_TIMEOUT` all told; the Lua's was so long for each of connecting, sending and the answer. The name of the file in that question is read as for all other uploads: the first in quotes of either kind.
- A small upload whose visitor waits is written to `/var/lib/cfm/scanner/pending`, where the daemon takes it from; the path is in the binary, as the policy's.

**What the comparison does not cover**, so that a day without a difference says nothing of it:

- a form that came back: cfm-edge compares neither the question nor the hit of it (the keeping and giving back has its own count, `native-post`);
- the wait for ClamAV: what is asked and what follows from the answer. Only what an upload is handed over as is compared;
- what a cleared client is told and counted by: the cookie made anew, its sign of life, `cfm_pcw`;
- the node's switches and settings themselves (`cfm_node`, the forms'): each side reads its own;
- time: a body that comes slowly, clients that leave, workers that reload.

**Before `whole` is used anywhere**: a day of `body_same` on all nodes with no `body_differ`, no `hit_differ` and no `middle_differ`. Then a site of ours, by hand, in a browser and by `curl`, each once without and once with a solved challenge, and the site's own log next to it: a contact form; a login, a wrong
password, and so many that the limit comes; a shop's order to its end, paid and not; a media upload, small and of some MB, several at once; a form that meets a challenge and comes back; the same filled in on a phone; an upload with the EICAR file on a site in inline mode, and with the daemon stopped; a script's JSON and
an app that sends PUT, DELETE or chunked bodies; a backup plugin's large upload. Then one node for a day, `edge_health` `native-flow` and the sites' 4xx and 5xx next to the day before.

Tests: `tests/t/cfm_whole.t`, `tests/cfm-conf.sh` "with a body" (CFM's real configuration, rules and Lua by three hosts: each answer, each line in both logs, all that the daemon and ClamAV hear, every header and the sum of the body that the site gets), `make fuzz-flow`. What it costs: BENCHMARKS.md.

## Step 6: around it

**HTTP/3's header** (`modules/ngx_cfm/src/http3.rs`): `cfm_http3` has the daemon's list of the sites that offer it, `cfm_alt_svc on;` in the HTTPS server adds the header for them. It decides
at once: one question with a yes or no, asked of both sides in the same words (`edge_http3.asks`), and in doubt the visitor is on HTTP/2. It touches nothing of the steps before.

**The connections to the site's own web server** (`modules/ngx_cfm/src/origin.rs`): `cfm_origin <port>;` in an upstream makes the address that the visitor came to its one peer, a copy of the connection's own.
All else is nginx's. CFM's configuration keeps no connection for the next request (`keepalive 0`): nginx compares addresses, and the sites of an address belong to different people. CFM's Lua
(`cfm_origin_ka`) and its three settings are gone (`edge-native/0025-origin-connections` there). It decided at once: there is nothing to choose. An older CFM, whose configuration still has the Lua's upstreams, runs on it; what cfm-edge lets pass itself goes to the address directly then.

**What the daemon is told with a solved challenge** (`modules/ngx_cfm/src/stamp.rs`, `modules/cfm_flow/src/stamp.rs`): `$cfm_tls_stamp`, the client's TLS, HTTP/2 and TCP in one text, for
`proxy_set_header X-CFM-TLS $cfm_tls_stamp;` on `/__cfm_verify`, the panel's ports too. CFM's `cfm_tlsfp.lua` made it. It decided at once: the same fields byte for byte, by random connections through both. So a visitor's way through the challenge's check has no Lua.

**What follows for an answer of a site with the page cache on** (`modules/ngx_cfm/src/answers.rs`, `modules/cfm_cache/src/answered.rs`): may nginx store it, which cookies leave it, for how long is it good, does the old copy go;
of a site on trial, whether it could have been stored; and `X-CFM-Cache`, the header that shows it to CFM's own. By host in `/etc/cfm-edge/cfm-answers.conf`:

```nginx
map $host $cfm_cache_answers { hostnames; default compare; include /etc/cfm-edge/cfm-answers.con[f]; }   # "example.com on;"
```

- **`compare`**: `cfm_cache.lua` does it. cfm-edge's header filter is in front of the Lua's and around it: it works out what it would do, lets the Lua and all behind it run, and then looks at what was done: what the Lua asked and by which version,
  `$cfm_sc_unsafe`, the lifetime and the old copy's, whether the old copy went, each `Set-Cookie` line, the log line's word, the header. `same`, `differ`, and a line a second and worker in the error log with the names of what differs, nothing of the site's or the
  visitor's. CFM's `edge_health` `native-cache` warns of one. It costs what a second look costs, so it is for days.
- **`on`**: cfm-edge does it, and leaves `done` in the variable, at which the Lua stands back: its header filter, and its part of the log phase.
- **There is no directive.** cfm-edge looks for the variable by its name when it reads the configuration. So CFM's configuration passes `-t` on a cfm-edge from before this, which never says `done`, and the Lua goes on; an older CFM has no such
  variable, and then there is no filter. No package has to wait for the other.
- **The rules are not written twice**: the Lua's question (`cfm_cache_answer_v1`) and this one are the same function. What was the Lua's own is in `answered.rs`.
- **In doubt nothing is stored and the visitor is served.** `$cfm_sc_unsafe` is "1" before anything is asked. A panic is caught, for the Lua's question too, which ended a worker before: nothing is stored, the lines of an answer that was fetched go on as the
  site sent them, and a copy loses every cookie but the edge's own, for they are another visitor's. So does a copy whose host has no policy any more.
- **What is stored** are the headers as the site sent them: nginx reads `proxy_no_cache` after all header filters, and writes what it got from the site. So a tracking cookie is in the file, and is taken out of every copy as it is given; the
  edge's own line (the cleared visitor's new cookie, `$cfm_edge_sc`) was never the site's, and is in no file.
- **The pages that cannot be stored** are in one memory: cfm-edge's (`cfm_cache::marks`, step 5.4), which its log handler writes whoever did the answer, and which both sides ask. The Lua's dict is written and read only on a cfm-edge that has no such memory; then
  all of this is the Lua's too, whatever the host's mode is.
- **Only where the configuration has set `$cfm_sc_unsafe`**, which is the HTTPS server. Behind `cfm_clear_guard`, so a line for the challenge's cookie that a site sends is no reason to keep its page out.
- Tests: `tests/t/cfm_answers.t`, each case by three hosts, one a mode, and the bytes of what is stored; `tests/cfm-conf.sh` ("the answers"): CFM's real configuration and Lua by four, the fourth without `cfm.lua` either.

**Before `on` is used anywhere**: a day of `same` on all nodes with no `differ`. Then a site of ours, its pages asked with and without the clearance cookie, and the stored files next to it.

What is left of this step is not for any time, as the table above says, but for after step 5, each for its own reason:

| Still Lua | Waits for |
|---|---|
| `/cfm-admin/purge-ip` | what it takes away is what `cfm.lua` keeps in its shared dict. With step 5 that dict goes, and what is left is cfm-edge's own |
| `/cfm-admin/native-stats`, `/cfm-admin/lua-stats` | half of each is counted by the Lua itself |
| `/__ssl_debug`, the health probe of CFM's DNAT failsafe | **on purpose the last.** With a `cfm.lua` that does not run, the probe has to fail, so that CFM hands the sites to their own server. Step 2 had broken that on every node (the node's own requests meet no Lua there): CFM's configuration has `cfm_flow off;` in that location since 2027-01-01, and `tests/cfm-conf.sh` breaks the file and looks |

## It must not get slower

Measured for each step, before it decides anywhere, and written into `BENCHMARKS.md`:

- **In a container, both sides in one run** (`make bench-flow`, built with step 1): the same cfm-edge and the same requests, once by the Lua and once natively, through the whole edge with
  a daemon and a site that answer at once. The CPU of a request, and how long it takes: a static file, a page, a page of a cleared visitor, a refused client, a POST.
  **A kind of request that costs more than the Lua, beyond the noise of the run, stops the step** until it does not.
- **On the nodes**, `tools/edge-cost.sh` before and after a deploy, at the same hour: CPU a request, and the wait in the flow. It is coarse, and shows
  only a large mistake.
- **The workers' memory**, as at every deploy.
- **The hostile case too**: the longest path, the most headers, a daemon that does not answer.

While a step is at `compare` both sides run, so a request costs more then. That is why it is `compare` for days and not for weeks.

## What can go wrong

- **A step that ends a request too early lets it past the WAF.** So the order is the crate's own and tested as such: a banned client is refused before every exemption
  but the bypass list, and a site under lockdown exempts nobody.
- **nginx's request flags cannot be read from Rust** (the bindings have them 2 bits off): what is needed of them is asked through nginx's functions or variables.
- **Two waits in one handler** (a body, the daemon): the request can end in between. Both get cases in `tests/t` where the client leaves, and an ASan run.
- **A panic ends a worker.** The flow is caught as the log line is: the request goes on to the Lua while there is one. What it does after that has to be
  decided before step 5: today an error in `cfm.lua` lets the request through.
- **The copy of answers and the kept POSTs** share one memory with 90 s and 64 MB today. Each gets its own, so that POSTs cannot push the answers out.
- **The panel ports** are where a mistake locks people out of cPanel: last, and with a site's own login as the test.

## To be decided by the operator

1. **[decided] 2026-12-31: neighbours in a private network** (10/8, 172.16/12, 192.168/16) no longer pass without WAF and challenge. `IGNORE_NETS` is the list.
2. **After step 5, an error in the flow itself:** let the request through, as today, or refuse it?
