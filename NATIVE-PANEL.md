# The panel ports, natively

**Status, 2027-01-02:** P0 and P1 are built and run on the nodes (the tests, the alarm, the tunnel, which is off); the operator has decided what was open (at the end). P2 is built (`modules/cfm_flow/src/panel.rs`, the order; `modules/ngx_cfm/src/panel.rs`, its place in nginx): with the next CFM `cfm_panel.lua` decides and cfm-edge says of every request whether it would have done the same. This is step 7 of `NATIVE-FLOW.md`.

**In one line:** cPanel's, WHM's and webmail's ports go through the edge by two Lua files today. cfm-edge takes their place, and so that **whatever
breaks on our side, cPanel's own login answers**.

## What there is

`cfm dnat cpanel on` sends the ports 2082, 2083, 2086, 2087, 2095, 2096 and 2222 to listeners of cfm-edge (12082 …, CFM's
`configs/cfm-panel-listeners.conf.in`). Behind them is cPanel's `cpsrvd` on the loopback.

| Lua | Lines | What it does | Becomes |
|---|---:|---|---|
| `cfm_panel.lua` | 1,436 | every request: refuse, challenge, or hand it to cpsrvd | `cfm_flow panel` |
| `cfm_panel_tunnel.lua` | 434 | `/acctxferrsync`, `/acctxferdsync`: an account transfer's bytes, both ways | a small module around nginx's own pump |
| `cfm_panel_hosts.lua` | 218 | the list of cPanel's own API and transfer paths | data, one list with the web's step 0d |
| `cfm_tlsfp.stamp()` at `/__cfm_verify` | 1 | the fingerprint that goes with a solved challenge: twelve fields, and nothing for a visitor behind a trusted proxy | a variable of `ngx_cfm` with the same value (the web's check needs it too) |

What `cfm_panel.lua` does, in its order:

| | What | Ends the request |
|---|---|---|
| 1 | A Basic `Authorization` that is no base64, over 4,096 bytes, or has a line break or a NUL in it | 403 |
| 2 | The edge's own addresses, asked from outside | 404 |
| 3 | cPanel's API, single sign-on and transfer paths | **to cpsrvd**, nothing looked at |
| 4 | `/healthz`, `/ping`, `/.well-known/` | to cpsrvd |
| 5 | The WAF, without the body, but not inside a session (`/cpsess<digits>/…`, since 2027-01-01). Only a rule at `block` acts, the others are logged | 403 |
| 6 | A fingerprint's policy. Only `deny` acts | 403 |
| 7 | **Only at the front door** (`/`, `/login`, `/cpanel`, `/whm`, `/webmail`): the daemon's decision. Only a block acts, a solved challenge or not | 403 |
| 8 | There: a solved challenge (a cookie per port). It is made anew, and the daemon hears of it every 120 s | to cpsrvd |
| 9 | There: a browser without one | 307 to the challenge |
| 10 | Everything else | to cpsrvd |

What goes with it, and has to move too:

- 5, 6 and 7 have a switch each (`PANEL_WAF_MODE`, `PANEL_FP_POLICY_MODE`, `PANEL_DECISION_MODE`: `off`, `logonly`, `enforce`), all three at `enforce`, the default. nginx's environment has one
  more for each (`CFM_PANEL_WAF`, `CFM_PANEL_FP_POLICY`, `CFM_PANEL_DECISION`), which wins.
- 5 and 6 leave out the node's own addresses and `IGNORE_NETS`; the edge's own look at an armed deny (7) also leaves out the WAF's test addresses.
- Too many header lines are a block of their own in 5, where the node says so.
- 4 has the challenge's own addresses too, and 9 takes care of `next`: decoded up to six times, a `next` inside it taken out, an address of the edge's own becomes `/`.
- Headers: `X-CFM-Panel-Scope` and `X-CFM-Panel-Clearance` at the front door; `no-store` on the 307, `private, no-store` on the 403.
- An error lets the request through, with one exception: without `cfm_panel_hosts` nothing is let through at 3, and the rest looks at cPanel's API as at anything else.

## Measured, 2027-01-01, the 8 nodes, 7.6 days, read only

557,000 requests, 73,000 a day for all eight: about one in 500 of the web's. All eight have cPanel, and **none has DirectAdmin**.

| | Requests | |
|---|---:|---|
| Inside a session (`/cpsess…/`), pages | 211,700 | |
| Inside a session, API | 57,000 | 24 terminals among them (`101`), the longest 3.8 hours |
| API and sign-on without a session | 108,400 | nearly all on one node: a tool of our own network |
| The front door | 73,600 | 55,800 sent to the challenge |
| The challenge's page and its check | 60,100 | **696 solved** |
| Everything else | 46,400 | icons, scanners |
| **Account transfers** | **0** | |

- **What the front door turns away is bots**: of 100 that are sent to the challenge, one solves it.
- **The edge refused** 500 (without the challenge's own check): half at the front door, half for a scanner's path. **One was a person**: logged in to cPanel, who opened the database
  `information_schema` in phpMyAdmin. Its name in the address is rule 301's.
- **Port 2222** got 34,000 requests, all of them strangers: nothing listens behind it.
- **The wait the edge adds** is under 1 ms for half of the requests and 1 to 2 ms at the 99th percentile (one node). Nothing to win there, nor in CPU.
- **Large**: 65 uploads over 1 MB, the largest 165 MB.
- **No account was moved from one of these servers in that time.** cPanel's own lists, looked at on four of them, have no transfer since the start of December either, only restored packages. What
  is known of transfers is from May 2026 (CFM's commits of `cfm_panel_tunnel.lua`): 99 GB in one, and three ways to hang at its end.
- **No test ran it**: `tests/cfm-conf.sh` had a stand-in for the panel's listeners, CFM's Lua tests have a stand-in for nginx. (`tests/panel-conf.sh` does now.)

## What it is for

The edge without Lua: 1,870 lines go, and with them the last place where a visitor's request meets LuaJIT. **Not speed, and no new protection.** What an
operator sees must be what it was, but for what "Decided" names.

## Nobody is locked out

It is the one thing that must not go wrong, so it comes first. Six ways to be locked out, all possible before 2027-01-01:

| | Today | Then |
|---|---|---|
| **Our code does not run** (a file that does not load) | 500 for all of cPanel | a port that is `on` (P3) does not meet the Lua at all. **The address of cpsrvd is written into the configuration**, where the Lua sets it in a variable today. A step can only refuse or challenge, so one that does not run, fails or panics leaves a request that goes to cpsrvd |
| **The daemon is down** | the decision is skipped, but a browser goes to the challenge, whose page is the daemon's: 502, or up to 300 s of waiting when it hangs. Seen 13 times in the week. The fail-safe that would switch the DNAT off is in the daemon too | the daemon is asked at the front door anyway (7). When it gave no answer, or is being left alone for that, nobody is sent to the challenge (decision 1; the Lua does so already). That is known of the node and not of one visitor's failed page: what a visitor can bring about must not open the door |
| **Its decisions come, its challenge page does not** (another listener of the daemon's) | 502 | where nobody takes the connection, the browser goes back to the front door, and for 30 s nobody is sent to the challenge (in the Lua already) |
| **The daemon's secret cannot be read** | no cookie is ever good: a browser solves the challenge and gets it again, for ever | no secret: no challenge, and an alarm |
| **A challenge was solved, and the cookie is not good** (the edge has an old secret, the daemon has none) | the same, for ever | the edge remembers for 10 minutes that this browser (address, port, host, User-Agent) solved the one of this port. It comes back with no good cookie: it goes in, with a line in the log. *Built, and the Lua asks the same memory*; `cfm_flow solved <port>;` is in the locations the cookie comes from. Ten minutes and not the 60 s first meant here: who types a password for longer would lose it to another challenge. What refuses (the WAF, a policy, the daemon) comes first. A browser that keeps no cookie at all is not helped: the daemon takes no solution without the page's own cookie, and cPanel's login keeps its session in one |
| **The edge is there, and refuses everybody** | nobody notices: the daemon's fail-safe asks whether the ports can be connected to, and the web's health | it asks the way a visitor does, and past the edge (below) |

cpsrvd has a login of its own, so an open front door is a smaller harm than a closed one. Who counts the failed logins is CFM's own detector, and the daemon may be what is
missing; cPHulk does where it is switched on. That is not so on the web's ports, and
nothing here is to be taken over to them.

**The fail-safe's question** (CFM's `internal/dnat/panel_front_door.go`), once a minute: every port as a browser (307, then the challenge's page with 200), and one of them, in turn, as a program through to cpsrvd.

- It comes from the node itself, which the WAF and the policies leave alone. So it does not see a WAF that refuses everybody. For that `edge_health` watches what real visitors get: the
  share of 403 and 5xx inside sessions and at the front door, against the day before. That only warns.
- cpsrvd that does not answer directly either is cPanel's own matter (it restarts at night), and is no failure of the edge.
- **Off and on again must not turn in a circle.** The fail-safe takes the DNAT back on after five good answers, 10 s. With a fault that comes and goes that is a door that swings all day. So after this
  question switched it off it stays off for 10 minutes, and after the second time within a day until somebody switches it on (decision 2).

**The way out never depends on the edge**, and is tried before P3, not after: `cfm dnat cpanel off` over SSH; `ssh -L 2087:127.0.0.1:2087 <node>`, which the DNAT leaves
alone (`iif lo accept`); an address in `cfm.dnat_cpanel_bypass`.

## How

```nginx
map $server_port $cfm_panel_mode { default compare; include /etc/cfm-edge/cfm-panel.con[f]; }     # "12087 on;"

server {
    listen 12083 ssl;
    set $cfm_upstream "cfm_panel_2083";
    cfm_flow panel 2083 $cfm_panel_mode;                 # the port names the clearance's scope: the configuration's, never a header's
    location / { proxy_pass https://127.0.0.1:2083; proxy_redirect off; proxy_ssl_session_reuse off; … }  # all else as it is
}
```

- **The order is a crate's, without nginx** (`modules/cfm_flow/src/panel.rs`, *built*): what is known goes in, what has to be asked next or the end comes out, as `middle.rs`. It has the paths too, the
  check of a `Basic` login, who is a browser, where the challenge leads back to, the headers and the log's lines. All of it is compared with the real `cfm_panel.lua`, which runs inside cfm-edge for that
  (`tests/panel_cfm.lua`), so that what it calls of nginx's is nginx's; what it is answered (the WAF, the daemon, the lists) is made up, and what it asks them with is looked at. `tests/panel-conf.sh` has the Lua do it again at every
  run: **whoever changes `cfm_panel.lua` or its lists makes the files anew and `panel.rs` with them**, or cfm-edge's CI is red.
  - **Left to the caller**, and only the Lua's side of it is held by those files: the cookie's text, what is done or logged only once in a while, with which scope the clearance and the daemon are asked. The head of `panel.rs` lists it.
  - **Left out**, because nothing goes by it: the lines `CFM_PANEL decision` (below the log's level), the cookie `cfm_vd_loop` with what reads it (without the daemon's secret everybody goes to cPanel with it and without it),
    `CFM_PANEL_FAIL_OPEN` (nginx does not hand it on, so the Lua always lets pass what it fails on), the 403 for a listener without cpsrvd's address (every one has it), and an answer of the daemon's that is JSON and no object.
  - **Not there yet:** `[cfm_panel_trace]`, which is to stay only for a cookie that is there and not good (below).
- **Compared, as it is built** (`compare`, for every port that nothing else is said of): what needs no waiting is looked at before the Lua runs; the Lua is given the same verdict of the WAF, but only where its question is ours,
  field by field (who asks another has an answer of its own, and that counts as a difference); what the daemon said, and whether it is taken for away, the Lua tells (`cfm_panel_said_v1`, `cfm_panel_away_v1`), so the daemon is asked once, and its question too is compared (`ask_differ`); and in the log phase the two ends are side by side:
  where it went, `$cfm_upstream`, the three headers, the cookie, `Cache-Control`, the way to the challenge. `[cfm_panel] native_differ in=<what>` has no word of the client's until nginx adds its own (the request, its host and Referer). The status (`flow.panel`) counts the same ends by what ended
  them, so that what was seen can be told from what was not, and the daemon's own question, once a minute on every port, apart (`own`).
  - **The host's name says nothing there**, since 2027-01-02, in the Lua too: whether it is one of cPanel's proxy subdomains (`cpanel.X`) matters to rules on a session's pages, which are not looked at on these ports, and to a Web Disk, which has ports of its own.
  - **Not compared** (`skipped`): what a worker gets before a request told it what the node sets for its WAF; and for 15 s after the daemon wrote other settings or another token, for the Lua looks at its copies every 10 s and this module every second.
  - A fault here is counted there too (`failed`), though nobody notices: where a port is `on`, that request would have gone to cPanel as it is.
- **Decided here** (`on`; no node has it): `tests/panel-conf.sh` runs all of CFM's real listeners a second time that way, with a `cfm_panel.lua` that answers 500 to whoever meets it, and holds the lines of the log against the Lua's.
- **No connection left is not a daemon that is away.** A worker has 512 for its questions. Who takes them all would else open the front door without the challenge: such a request goes on as if the daemon had said nothing of it (`unasked`): a browser meets the challenge, and a program or a solved one goes in without the daemon's word, as with an answer that is none.
- **What it asks is there**: the verdict (`verdict.rs`), the cookie and its mint (`cfm_clear` has a scope already), the daemon (`ask.rs`; its question has one too), the
  armed denies, the fingerprint and the node's own addresses (`cfm_tables`). It needs none of what 5.5 to 5.7 add: here a hit of the WAF is only logged or refused, no
  body is read, no form is kept. What it does need is 5.4 deciding on the nodes, and nobody else changing `get.rs`, `ask.rs` and `verdict.rs` meanwhile.
- **New, next to the web's way** (today `ask.rs`, `clear.rs`, `get.rs` have the scope `web` written into them, and `verdict.rs` leaves cPanel's hosts and too many header lines to `cfm.lua`):
  - **A POST that waits for the daemon with its body unread** (`/login/`, a few hundred a day). The body stays in the socket, and
    the proxy sends it on afterwards without keeping it (`proxy_request_buffering off`). *Built.*
  - **The engine is told that there is a body that nobody read** (`body_unread`). Else rule 501 takes cPanel's logins for cut ones.
  - **The WAF's excludes are not asked**, as today.
  - **The WAF's settings without Lua.** *Built (2027-01-02, `waf_settings.rs`).* A worker learned them from its first request through the Lua (`cfm_waf_told_v1`), so without the panel's Lua a port that is asked before any site would have
    had no WAF. Now the defaults are cfm-edge's, and a node's own stand in the daemon's file (`cfm_node`, its `w` lines). With a file from an older CFM, which has no `w on`, it is as it was: a port that is `on` has its WAF only once the Lua told the worker, or the new daemon wrote its file. So no port is `on` before both
    packages are of 2027-01-02 or later, and running.
  - **The three modes** are in the node's file (`cfm_node`), `p waf logonly`, **but only where one is not `enforce`**: a line that an older cfm-edge does not know switches its native way off for all sites, and no node has another mode today. *Built.*
  - **The redirect to the challenge stays a path** (`/__cfm_challenge?…`). With nginx's own `Location` it would get a name without the port (`port_in_redirect off`), and the visitor would land on 443.
  - **The list of step 3** is matched on nginx's decoded path. It moves as data with one fixture, which the web's step 0d, its Lua and the daemon's Go read too.
- **A path in these lines has no blanks** (`\x20`), since 2027-01-02, in the Lua too: it could make up fields for who reads them. And it ends after 512 bytes, so that the rule behind it is in the line.
- **The log lines stay byte for byte**: `[cfm_panel_waf]`, `[cfm_panel_decision]` and `[cfm_panel_fppolicy]` are what CFM's `waf_fp_hunt` reads. `$cfm_upstream` too, by which the 403 counters skip
  a policy's refusal. `[cfm_panel_trace]` has no reader: 58,000 lines in the week, all but some 360 for a visitor without any cookie. It stays for a cookie that is there and not good.
- **A panic goes to cpsrvd**, not to the Lua, also while there is one.
- **Without the daemon's lists, rules or switches** the step that needs them is skipped and counted, and `edge_health` warns. On the web such a request is `cfm.lua`'s; here there is a day when there is none.

### What the address in the configuration changes

`proxy_pass` with a variable and one with an address are not the same to nginx:

- **`proxy_redirect`** works by itself with an address, and would change a `Location` of cpsrvd's that names it. With a variable it does not. `off` keeps that.
- **TLS sessions** to cpsrvd would be used again. `proxy_ssl_session_reuse off` keeps today's.
- **Connections** are not kept for a bare address (nginx does that by default for a named `upstream` only). A test counts them all the same.
- The address the visitor asked for reaches cpsrvd byte for byte with both.

## The tunnel for account transfers

WHM's transfer tool opens one connection to the source server's 2087, sends `GET /acctxferrsync/<account>?…` and then speaks rsync on it, both ways. No proxy for HTTP can carry
that, so the Lua copies bytes: cpsrvd gets the client's own request line and headers, and after that each side what the other says.

**nginx has the pump** already: what carries a WebSocket after its `101`, and what `ngx_http_tunnel_module` begins for `CONNECT` before the server has said anything (`ignore_input`). Around it goes a
small C module of our own, built from nginx's tunnel module: it takes a GET, speaks TLS to the server, sends the client's request with our addresses in it, and keeps nginx's own answer from going in front of cpsrvd's.
**No patch of nginx**: one of the proxy module would sit in the way of every site, and would be made anew at every version. A reviewer built a sketch of it, and it carried every byte both ways, with TLS on both
sides and HTTP/1.0 and 1.1. C and not Rust, because it sets bits of the request (`CLAUDE.md`).

Not chosen: a pump of our own in Rust (TLS to a server, which `ngx_cfm` does nowhere), and transfers past the edge by address (who fetches an account is not known before).

**What it has to do, each a test before the module is written.** 1 to 4 are what hung transfers in May 2026; 5 to 12 came out of three reviews and the building, by experiment or from nginx's source:

1. **The end of cpsrvd's side is the end**, and the client hears of it at once: it waits for that close.
2. **The visitor's address goes along, and only ours.** Every `X-Forwarded-*`, `X-Real-IP` and `CF-Connecting-IP` of the client is taken out and ours put in. Without it cpsrvd never ends the
   transfer; with the client's, it believes the client. A folded line is a 400 of nginx's. A name that nginx leaves out of its list (an underscore) does not go along, as in every other location of these ports.
3. **An hour of silence is normal**, while the source reads its disk. Three limits say so, not one: for cpsrvd's answer, for what it takes (600 s today) and for what the client takes (300 s).
4. **The client's HTTP version stays** (1.0; without one it is refused), and nginx adds nothing: no header, no chunk at the end. The connection to cpsrvd is for this request alone, and says so (`Connection: close`, whatever the client wrote).
5. **Nothing is lost at the end.** `lingering_close off`, which the Lua's location has, closes at once: if the client still sent something, the kernel throws away what it has not read yet. In the experiment 188 of the
   last 200 KB were lost, over TLS all of them; with `always` none, and the client heard of the end as soon. nginx then listens for the client for a minute after its last byte, 5 minutes in all (5 and 30 s by default: too short for a slow disk). The Lua does lose it: of 3 MB, 60 KB arrived at such a client (`tests/panel-conf.sh`
   prints it at each run).
6. **Bytes that come with the headers** reach cpsrvd, and are copied out first: nginx's pump uses the buffer that they came in, and writes the next ones over the request's own line. The log then has rsync in the place of the address.
7. **A length or an `Expect` in the request is not waited for**, as the Lua does not.
8. **A 502 before the pump closes the connection**, so that no byte of rsync is read as a request.
9. **What cpsrvd does not take any more ends nothing, while the client takes what is left.** nginx's pump ends at the first send that fails, and what it holds for the client is lost. The module has no send fail: it lets go of what
   cpsrvd does not take, and carries on with what it can still read of cpsrvd's. A client that only sends and takes nothing ends the tunnel after the silence there may be. (The Lua ends at once.) One thing stays lost, as without
   any edge: what is still in cpsrvd's own socket when a byte of the client's comes after cpsrvd closed (some MB, and only with a client that is slow and still writes).
10. **Early bytes are the pump's from the start** (`u->from_client`, not `r->header_in`). From there nginx's pump ends its first buffer where they end, and carries all that follows in pieces as small: one early byte, and a worker does
   nothing else meanwhile. And it loses what cpsrvd has not taken of them when the client closes.
11. **The request goes out at once, or not at all** (64 KB at the most; else 500): with `ignore_input` anything from cpsrvd begins the pump, a TLS session ticket too, and what is not sent by then never is: our headers, and the client's
   own bytes come in their place. So the module looks whether all of it went
   (`request_body_sent`), and answers 502 otherwise; that is also what a server gets that speaks or closes before it was asked.
12. **No limit of nginx's on a length** (`client_max_body_size`): found while it was built, a 413 before a byte went out.

**Left as it is:** a client that closes its sending half ends the transfer, as with the Lua (rsync and dsync do not).

**Open, to decide before a port is switched on:** nothing limits how many tunnels one address holds (the Lua does not either), and a byte either way keeps one alive, where the Lua timed each side by itself. A `limit_conn` for each client in
that location would do, above what WHM opens side by side: a real transfer shows how many that is.

```nginx
cfm_tunnel https://127.0.0.1:2087 [timeout=1h];      # location; http:// too; only an address of 127.0.0.0/8, whose certificate is not looked at
```

It sets 3, 5, 8 and 12 itself, whatever the configuration says for the location. `X-Forwarded-Port` is the port cPanel has (2087), as in every other location; the Lua said the listener's (12087).

Each transfer writes what the Lua writes: the start, which side ended it, and the bytes each way. The location stays in front of the broader `/acctxfer` one, and `cfm_flow panel` is off in it.

**The proof** is a test server that does all of this, is slow, is silent and ends each side in the middle, and a reload and a hot upgrade of cfm-edge while bytes flow. Then **a real transfer**: one account of ours from
one node to another and back, with mail (`dsync`) and some GB, once to a slow destination. Traffic will not show it: there is none for weeks. So the Lua's tunnel stays in the package, one line of configuration away, until
the first transfer of a customer went through.

## Steps

| | What | Where | Needs |
|---|---|---|---|
| **P0** *built* | **The tests and the alarm.** `tests/panel-conf.sh` (with `cfm-conf`, on every image) serves CFM's real listeners with a stand-in for cpsrvd: every end of the table above, the headers cpsrvd gets, a terminal, a large upload, a client that leaves, the daemon away. The fail-safe's question and the watch over real visitors, both only reporting | both | – |
| **P1** *built, off* | **The tunnel** (`modules/cfm_tunnel`), by port: `/etc/cfm-edge/cfm-tunnel-<port>.conf`, the Lua's by default | both | P0 |
| **P2** *built* | **The order, and the comparison.** The Lua decides. At the end of a request cfm-edge says what it would have done; a difference is counted and logged without anything of the client's. cpsrvd's address goes into the configuration | both | 5.4 on all nodes |
| **P2, too** | CFM's own question to the panel ports (`panel_front_door.go`) has to go on meeting what decides. When step 2 took the node's own requests past the Lua on the web's ports, the DNAT failsafe's probe went deaf to a broken `cfm.lua`, and nobody saw it for a day | CFM | with P2 |
| **P3** | **On**, by port and node: the three without TLS, then 2096, 2083 and 2087 on one node, then the others | configuration | P2 clean |
| **P4** | **The Lua goes**, with its record in CFM's `edge-native/`. `cfm dnat cpanel status` and `edge_health` ask cfm-edge what it does, where they look for the Lua's file now | both | P3 on all for a release, a real transfer, the WAF's settings without Lua |

- **P0 and P1 touch none of step 5's files**, so they can go beside it. P1 is a module in every node's binary all the same: ASan, and a canary. P2 on cannot go beside step 5.
- **The gate of P3 is what was seen, not days**: on every node solved challenges and cleared visitors on 2083, 2087 and 2096, logins (a POST at the front door), a refusal by each of the WAF, a policy and the daemon,
  and no difference. What the week does not bring (one small node has eight requests in a session) the generator has.
- **While P2 compares, no counter may count twice**: rule 512 fires here. The Lua's question is given cfm-edge's verdict, as in 5.4 b, here also where nothing hit: a login under the limit was counted too.
- **A port is switched on** by a line in `/etc/cfm-edge/cfm-panel.conf` (`12087 on;`, the listener's port) and a reload, and off by taking it out again. No other file, and no restart.
- **Each port's first hour is the operator's own**: WHM and a customer's cPanel, webmail, a file saved, an upload, a terminal, phpMyAdmin, a backup download, WHMCS's "log in to cPanel", an application's API token.

## What can go wrong

- **A step too many.** One path that is not on the list of step 3 any more, and WHMCS, a backup or a transfer meets the challenge. So the list is compared whole, and a path that was let through once is in the fixture.
- **The cookie's scope.** A clearance of 2083 must be worth nothing on 2087. The port is an argument of the directive, and no header is asked.
- **An answer that waits for a request that is gone**: a POST whose client leaves while the daemon is asked. ASan runs, as in 5.4 c.
- **The Lua's file goes before its configuration does.** An upgrade takes the old Lua away, and if the new configuration does not pass its test the old one stays, which names it: 500 for all of cPanel. So for
  one release P4 leaves a `cfm_panel.lua` that only hands the request to cpsrvd.
- **An edge that is older than the configuration** refuses `-t`. cfm-edge first, then CFM with the floor in its packages, as always.
- **A downgrade of CFM** brings the Lua's listeners back, and cfm-edge still has Lua until step 8. After that there is no way back to them: P4 says so in its record.

## Decided by the operator, 2027-01-01

1. **The daemon does not answer: a browser goes to cPanel's login**, with a line in the log and an alarm ("no service stops because CFM does"). Also where cfm-edge cannot read the daemon's secret. Where cPHulk is off,
   nobody counts failed logins for those minutes. *In the Lua since CFM's change of that day.*
2. **The fail-safe's new question may switch the DNAT off by itself**, with the two limits above, after it has only reported for two weeks. *It reports; `would_off` in `edge_health`'s `panel-front-door` is the count to decide on.*
3. **No WAF rule runs inside a session** (`/cpsess<digits>/…`, nginx's decoded path), on the panel ports: wider than the three rules for phpMyAdmin that were proposed. cpsrvd refuses a session that is not one: tried on 2083, 2087
   and 2096, without a cookie and with a made-up one. A fingerprint's `deny` holds there. *In the Lua since the same change.*
4. **2222 is not redirected on a cPanel node without DirectAdmin.** *Since the same change; so P3 has no port that only strangers try, and begins with the three without TLS.*
5. **P0 and P1 go now**, beside step 5.
