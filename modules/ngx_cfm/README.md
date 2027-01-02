# ngx_cfm: cfm-edge's own nginx module, in Rust

In every cfm-edge build, off by default. `%check`, `smoke.sh`,
`test-nginx.sh` and `cfm-conf.sh` fail a binary without it. It was a
canary-only build (`CFM_EDGE_RUST=1`, Release `.rust`) until virgo (EL8,
from 2026-12-14) and titan (EL9, from 2026-12-15) ran it with `cfm_body on`
(read 2026-12-15, ROADMAP.md §4); `make sync` still refuses an old `.rust`
rpm.

**Off costs nothing.** When no location of the configuration has `cfm_body
on`, the module installs neither its request body filter nor its log
handler (it checks at postconfiguration, after nginx has merged every
location): a request never enters them (a config that reads
`$cfm_body_facts` still calls its handler, which answers "not found"). The directive and
`$cfm_body_facts` exist either way, so a config that names them still
passes `-t`; the variable is then always empty. Each process (workers, cache manager and loader) says at info
(a node logs at warn) which it is: `ngx_cfm: cfm_body off everywhere:
nothing installed` or `ngx_cfm: cfm_body on: body filter installed`.
`tests/t/cfm_body.t` 18–21 check both directions through that line (off
everywhere; `on` in a nested location or at http level only), and
`tests/cfm-conf.sh` runs CFM's real config first without the drop-in
(uploads answered, no facts), then with it.

## What it does

`cfm_body on;` (http, server or location; default off) reads each request
body through the [`cfm_body`](../cfm_body/README.md) scanner as nginx
receives it: a request body filter, so every chunk, any size, HTTP/1.1
chunked, HTTP/2 and HTTP/3, before the body is buffered or written to a temp
file. Its summary line is `$cfm_body_facts`. It decides nothing: the
variable is for an access log (shadow) until the facts are trusted.

- A body nothing reads (a request refused before its body) is never seen:
  `$cfm_body_facts` is empty, `-` in a log.
- An internal redirect (error_page, a named location, `ngx.exec`) keeps
  the facts: nginx zeroes the module contexts, and the module finds its
  context again through its pool cleanup entry, as `ngx_http_realip` does.
- A body cut short (the client went away, an unbuffered upstream answered
  early) is finished at the log phase, marked `partial=1`. The module's log
  handler runs before the access log's for that reason.
- Every line ends with `us=<n>`, the scanner's own time for that body. A
  summary over 4 KB drops whole parts to fit, plain fields first and the
  files PHP reads with evidence last (in a compact token when needed), and
  says so: `drop=<parts left out of the line> hidden=<parts with evidence
  not in it, dropped or never kept>` (`cfm_body` `summary_max`,
  `Part::rank`). Only a head longer than 4 KB would still be cut (`cut=1`).

## The native WAF engine (`cfm_waf_rules`)

`cfm_waf_rules <absolute path>;` (http block) loads CFM's rules file with
the [`cfm_waf`](../cfm_waf/src/lib.rs) crate and answers `$cfm_waf_hits`
for each request whose body was read whole. The plan, the schema and the
fallbacks are in [`NATIVE-WAF.md`](../../NATIVE-WAF.md). It decides nothing:
CFM's Lua reads the line and decides as it does on its own detectors' tags.

- **Loading.** The file is read once per configuration load, in the
  master (the workers inherit it; a reload reads it again), and freed with
  its cycle. One line at `warn` (nginx copies only warn and above to the
  stderr of `-t`, where CFM reads it) says
  `engine=16 sha256=<file> set=<12 hex> window=<n> loaded=<n>`, then `disabled=<id>,…`
  (rules whose mode it is: counted in `loaded=`, never run),
  `error=` (nothing loaded) or `not_loaded=<id>:<reason>,…` (percent-escaped).
  CFM's deploy reads it from `cfm-edge -t`.
- **Never breaks an edge.** A missing file, a file that is not JSON, an
  unknown `version` or a newer `engine_min` loads no rule and does not fail
  `-t`. A rule this engine cannot run is left out; the rest load.
- **The line.** `v=1 set=<12 hex> done=1`, then `nr=<id>,…` when a rule's
  input was missing, and one
  `<id>:<tag>;t=<target>[;k=<name>];o=<offset>;past=<0|1>` per hit (`o=`: the
  offset in the raw body, of a `"scope": "whole"` rule the one behind the match; a hit on a part's name or type says where its
  content starts, one on a `header` or `body_status` is the offset in that
  value; `rx` says where its match ends). `k=` is the field's name, at most 64 bytes of it. No line ("not
  found") for a body not read, cut short, or without a loaded rule: not
  reported, never clean.
- **`nr=`: not reported.** The rule applies to the request (`when`), but the
  engine did not have what it reads: a file or a field with `cfm_body` off, a
  Content-Type changed after the body came, no hit in parts PHP may read
  otherwise (`glued=1`), or the request's budget spent
  (4 MB of matching, about 5 to 10 ms at worst; 20 MB for the rules the
  Lua asks, whose request may have 512 KB of headers and 32 KB of body). Rule 614 says so. A rule is
  never in `nr=` and hit in the window; one with `"scope": "whole"` may also
  have a `past=1` hit, next to either.
- **Per request** it keeps the body's first bytes, in the same body filter as
  `cfm_body`: as many as the rules that the request's method and Content-Type
  let run read (256 for 416; at most `window`), freed once the line is made.
  A rule with `"scope": "whole"` searches the whole body as it goes by, of
  which nothing is kept.
  It evaluates on the variable's first read. The parts are the scanner's
  (`Facts::ranges`), so a rule on a file or a field needs `cfm_body on`; so
  does `body_status` (`malformed` for a multipart body without a boundary;
  `unparsed` without it).
- **FFI** (exported, `-Wl,-E`): `int cfm_waf_v1(void)` is the engine
  version; `int cfm_waf_loaded_v1(const unsigned char *set, size_t len,
  unsigned id)` is 1 only for this worker's own set (`set` NULL: whichever it
  has) and an id it runs, and 2 for one whose mode is `disabled`. The Lua
  trusts a hit only then.
- **The rules the Lua asks** (`"phase": "request"`, since engine 7,
  [`NATIVE-WAF-REQUEST.md`](../../NATIVE-WAF-REQUEST.md)) are never in the line.
  The Lua asks them all in one call at the start of its own rules:
  `int cfm_waf_request_v1(void *r, const cfm_waf_request_t *in,
  cfm_waf_answer_t *out)`. The structs and the answers are in
  [`src/waf_request.rs`](src/waf_request.rs): 0 is "every rule asked, none hit",
  a positive number counts the hits and the rules not reported, a negative one is
  not reported. "Every rule" is every one that loaded: the Lua asks
  `cfm_waf_loaded_v1(NULL, 0, id)` for each of its own, once per worker. It gives the path, query, host and cookie its twins read, and since engine 10 the bytes
  of the body it holds, with how many of them its own text of that Content-Type reads (a
  caller whose struct ends in front of these two has no body, and no rule on one hits), and
  since engine 11 what became of a body it does not give (`body_flags`: 1, it is asked about
  in a second call; 2, it was not read; since engine 12 also 4, the request says no length
  of one and it was not read) and how much of one it reads (`body_read`), and since engine 14
  the client's address, the connection's, whether the first is a trusted proxy
  (`client_flags`: 1) and the `$cfm_body_facts` it read;
  the header lines are nginx's own, as `ngx.req.get_headers` gives them (over
  HTTP/3 the host comes from `:authority`). A rule the request has nothing for (no
  such header, method or string) is answered without being run. With a file of such rules only, the
  body filter is there and passes every body on.
- **The rules that count** (501, 502 of a HEAD, 512, since engine 14) say in their hit only that
  the request counts, and the tag as what. `int cfm_waf_rate_v1(uint32_t rule, const unsigned
  char *kind, size_t kind_len, const unsigned char *client, size_t client_len, uint32_t
  window_ms)` counts it and returns how many there were since the client's window opened
  ([`src/waf_rate.rs`](src/waf_rate.rs)); below 1 is "not counted" (-1: no `cfm_waf_rules`).
  `cfm_waf_rules` brings the memory for it, 576 KB shared by the workers and kept by a reload.
- **A rule that panics on a request** (a bug: none is known) costs its own answer
  for that request, not the worker: `[crit] ... rule N panicked`, and after three in
  a worker that rule is not run there again. A panic in what they share, before
  the first of them, leaves that request's rules all unreported (rule 614 speaks for it); the next request is asked about all the same (since engine 22: it
  counted like a rule's before, and three such requests left the worker without a rule). For this the module is built to
  unwind. But for `cfm_waf_body_v1` and `cfm_waf_decide_v1` (next), everywhere else a panic ends the worker: every function nginx
  calls is `extern "C"`, which lets none through.
- **A body the Lua holds.** `int cfm_waf_body_v1(void *r, const unsigned char *body, size_t
  len, cfm_waf_lines_t *out)` (since engine 16; `src/waf_body.rs`) answers with the two lines,
  `$cfm_waf_hits` and `$cfm_body_facts`, of a POST that CFM kept during a challenge and puts
  back, which never passes the body filter. Called with the method and the Content-Type
  already the POST's. A panic in it costs that answer (-4, and a `[crit]` line), not the worker.
- **What is done with the hits.** `int cfm_waf_decide_v1(void *r, const cfm_waf_request_t *in, const cfm_waf_decide_t *how,
  cfm_waf_decision_t *out)` (since engine 21; `src/waf_judge.rs`, `cfm_waf/src/judge.rs`) asks the rules, counts the login, looks at more of the body where
  the verdict needs it, and decides, for a client with and without a solved challenge. A judge that panics costs its verdict: the
  strongest action of the hits stands in for it, or, where even the rules could not be asked, rule 614's hit. It is the one that CFM asks
  (since 2026-12-30); the calls above for a request, its hits and their files are the CFM's before it.
- **What a node sets for its WAF** is in the daemon's file (`cfm_node`, `src/waf_settings.rs`); `unsigned int cfm_waf_settings_v1(cfm_waf_settings_t *out)` is what the Lua is given of it. By a file of an older CFM the Lua tells it: `int cfm_waf_node_v1(const unsigned char *name, size_t name_len, const unsigned char *value, size_t value_len)`
  (since engine 22; `src/waf_judge.rs`, `Node::set` in `cfm_waf/src/judge.rs`): a rule's mode by its number, or a setting by CFM's name for it, for this worker until
  it ends. 1: taken; 0: none that this engine knows, which CFM says in the log.
- **Off costs nothing.** Without the directive nothing of it runs; each
  process says which at info (`cfm_waf_rules not set: no WAF engine`, `…: N
  rules loaded, set=…`).

The engine implements the targets `raw_head`, `header`, `body_status`, `raw`
(with `head`), `file` (with `class` / `class_not`, `ct`, `ext`), `field` (with `part`),
`file_name` and `file_ct` (the last four with `raw_max`), `legs`, the
transforms `php`, `lowercase`, `lua_normalize`, `lua_base64`,
`json_unescape_ascii`, `remove_sql_comments`, `html_entity`, `remove_nulls`,
`compress_ws`, `cmdline`, `escape_seq`, `json_doc_unescape_ascii` and
`plus_to_space`, the operators `pm`, `pm_all`, `eq`,
`prefix`, `suffix`, `rx`, `byte_range`, `validate_utf8`, `validate_urlenc` and
`check` (`php_file_start`, rule 416's twin; `php_short_echo` and
`php_opener_loose`, rule 402's; `php_short_tag` and `php_short_tag_code`, rule
415's; `php_char_pool` and `php_decode_chain`, rules 431 and
436; `php_webshell_score`, rules 404
and 417; `obfuscation_score`, rules 403 and 405; `php_numeric_xor`, rule 439;
`multipart_filenames` and `upload_filename`, rule 401; `zip_php_entry`, rule 414)
with `negate`, `multi`
(what each means: NATIVE-WAF.md, "As built (PR 4)"), `"scope": "whole"` ("As
built (PR 5)"), and `all_of`, `when` (`method`, `ct`, `media`, `media_not`; for a rule or one leg), `engine_min`, `head`. A rule's `name`
(its nickname, CFM's CFG key) and `description` are read and checked, for
excludes, searches and the CLI, never matched on. `mode`, `modes`, `hold` and `cfm` (since
engine 16) are CFM's, checked and not acted on, but for `"mode": "disabled"`. The rest of the
schema is reserved: a rule that uses it is left out. It says
`engine=16`. For a request's rules it has the targets `uri`, `raw_uri`, `query`,
`host`, `cookie`, `method`, `content_type` (every line of it, as PHP joins them),
`header` and `request` (all of it, for a check that reads that), `when.header_absent`
and `when.header_present`, the operator `lines` (so many lines of a header), the
checks of `cfm_waf/src/heads.rs` (`long_path_segment`, `raw_path_dotdot`,
`bad_ua_score`, `shellshock_header`, `content_type_anomaly`, `smuggling_lengths`,
`header_flood`, `php2shell_boundary`, `oversized_auth`), which may take
`lists` of strings from the rules file and give a hit its number, the transforms `cut_query`,
`basename` and `trim_tilde`, the checks `ip_host` (rule 602) and
`ua_fetch_metadata` (612); and `pm`, `eq`, `prefix` and `suffix` may list their
strings by tag, in either phase. On the texts made of a query (`scan_query`,
`scan_query_nodata`, `scan_query_plus`, `scan_args`, `scan_args_wide`) it has the checks of
`cfm_waf/src/query.rs` (`cmd_param`, `cmd_payload_*`, `path_no_data_uri`, `php_code_args`,
`debug_toggles`, `oast_host`, `lfi_abs`). Of the body it has the target `body` (as it was
sent), the texts `scan_args_all`, `scan_body`, `scan_all`, `scan_post`, `scan_marks` and,
without SQL's comments, `sql_query`, `sql_query_ws`, `sql_post`, `sql_post_ws`, `sql_fields`, and the
checks of `cfm_waf/src/body.rs` and `shell.rs` (`string_tautology`, `number_tautology`,
`union_operand`, `superglobal_key`, `b64_injection`, `xxe`, `java_text`, `java_body`,
`lookup_strong`, `lookup_weak`, `lookup_header_strong`, `lookup_header_weak`,
`control_query`, `control_body`, `crlf`, `request_line`,
`dword_address`, `tunnel_host`, `xss_body`, `shell_write`). Of the request as a whole, with
its fields as PHP registers them (`cfm_waf/src/fields.rs`), it has a check for each of 27
rules, on the target `request`: `php_object`, `php_object_login`, `plugin_dropper`,
`cart_crawl`, `litespeed_cookie`, `revslider`, `w3tc_comment`, `post_smtp`,
`fusion_builder`, `kirki_password`, `gf_uploader`, `batch_route`, `batch_oversize`,
`gravity_smtp`, `pys_cookie`, `pys_session`, `pagename_traversal`, `reset_preview`,
`reset_preview_login`, `translation_ids`, `fabrik_eval`, `drupal_render`, `rocket_beacon`,
`sneeit_callback`, `joomla_public` and `vb_runmaths`; since engine 12 one for each of 17 more
(`upload.rs`, `magento.rs`); since engine 13 `b64_nested` (`nested.rs`), `yootheme_customizer`
(`customizer.rs`) and, on a text of the query, `query_shell_redirect`; since engine 14
`login_sent`, `wp_login_probe`, `xmlrpc_multicall`, `xmlrpc_pingback`, `xmlrpc_post` (`login.rs`),
`wishlist_crawl`, `proxy_no_client` (`client.rs`), `facts_past`, `facts_disguise` and
`facts_glued` (`facts.rs`); since engine 15, on a text of the query and the body,
`ssrf_address` (`ssrf.rs`). (Engine 10:
none of those 27; engine 9: none of the body's either;
engine 8: no text of a query either and none of its checks; engine 7: of these none of `method`, `content_type`, `request`, `header_present`,
`lines`, `lists` and the checks of `heads.rs`, and no number; engine 6: none of these at all; engine 5: all of the
others but the last three checks; engine 4: the three
checks before those neither, nor the last two
transforms, `media` / `media_not`, `file`'s `ct` / `ext` and a leg's `when`; engine 3: the checks of
431 and 436 neither; engine 2: rule
415's neither; engine 1: `raw_head`,
`header`, `body_status`, `php`, `lowercase`, `pm`, `pm_all`, `eq`,
`php_file_start`). A change to `cfm_waf` runs `make fuzz-waf` before a canary.

## The certificate store (`cfm_certs_shadow`)

`cfm_certs_shadow <path> [max=<size>] [interval=<time>] [owner=<uid>] [blob=on|off] [shrink_hold=<time>] [own=on|off];` in
the http block (default `max=96m`, one half of the zone; `interval=10s`;
`owner=0`: only a root-owned file, as the daemon writes it, in a directory
only root or `owner=` can write) loads the cfm daemon's sslcollector snapshot
into shared memory (`../cfm_certs`) and checks it from every worker. With
`own=on` it answers every TLS handshake; without it, it serves nothing (the
directive's name is from that first phase). The design and its history:
`NATIVE-CERTS.md`, ROADMAP.md §4. Without the directive nothing is set up and
each process says so at info
(`ngx_cfm: cfm_certs_shadow not set: no certificate store`).

`serve=`, `parse=`, `callback=` and `alone=` were the switches of the phases
before `own=on`. They are taken and ignored, with one warn line: a node's old
drop-in must not fail `-t`.

**`own=on`** (off when absent). At postconfiguration the module puts its own
certificate callback on every TLS server, in place of the Lua's where a
server has an `ssl_certificate_by_lua` block, and says on how many at info.
The Lua is never asked: what the store cannot answer gets the server's own
certificate, and the handshake goes on. A server whose `ssl_certificate` has a
variable keeps nginx's callback (a warn line).
- What it cannot answer: a name it lacks, a client with no name, no reader
  slot, an empty or damaged store, a pair OpenSSL refuses, a pair set aside,
  and everything once the breaker is open. An expired certificate is served,
  and a store behind its file goes on serving (a warn line after 30
  intervals).
- Every pair is parsed with OpenSSL at load. An entry whose certificate, chain
  or key does not parse (an encrypted key too: there is no password), or
  whose key is not its certificate's, is refused: a warn line names it, a name
  keeps the dump's last good entry, and one with none keeps its current pair
  (`keep_old`). The `loaded` line counts them in `fail=` and says `parse_ms=`.
  Each process parses a pair once (by its content's SHA-256, the last two
  loads' pairs kept). A daemon's blob with such a pair is not used: the file
  is parsed.
- The breaker opens when two workers die in the callback within 10 minutes:
  the server's own certificate for every name, until `own=` is turned off and
  on again, or a restart. If both died on the same pair, that pair is set aside
  instead (8 at most): its names get the server's own certificate, with an
  error line that names one, until the store no longer holds that pair (a
  renewal) or `own=` goes off.
- A worker that starts with an empty store loads it before it takes
  connections (one loads, the others wait 3 s at most).
- Each worker's summary every 10 minutes: `cfm_certs_callback: since start
  set=… miss=… … us=<p50>/<p99> cache=<pairs>`, the counts since the worker
  started, the times of the last 256 set, from the callback's first line.

What other code asks, by exported name (`-Wl,-E`; `smoke.sh` and the rpm's
`%check` fail a binary without them):
- `cfm_certs_own_v1()`, whether the store can serve the node: 0 `own=` is
  off, 1 it can, 2 the breaker is open, 3 it is empty, 4 damaged (3 and 4
  after 5 s, or at once when the load at the start failed). CFM's
  `/__ssl_debug` answers 503 for 2, 3 and 4, and its failsafe takes the edge
  out of the path. A worker whose store did not start says 4. A name the store
  lacks, a store behind its file and a worker without a reader slot are none
  of them.
- `cfm_certs_callback_v1()`: 0 off, 1 on, 2 on with the breaker open.
- `cfm_certs_aside_v1()`: how many pairs are set aside.
- `cfm_certs_counts_v1(uint64_t *exact, uint64_t *wild)`: how many names and
  wildcard zones the store holds.
- `cfm_certs_blob_v1()`: whether `blob=on`.
- `cfm_certs_lookup_v1`: the store's state and version, and whether it has a
  certificate for a name and under which. It copies the version and the
  matched name into the caller's buffer, never a certificate or a key (`opts`
  is 2; anything else is a bad argument), with no lock: the half it reads is
  pinned in a slot of the worker's own, and the loader never writes or zeroes
  a pinned half (`cfm_certs::readers`). Without the directive it answers "not
  configured" (`-1`). C declaration and results: `src/certs.rs`
  (`CfmCertsAnswerV1`, `LOOKUP_*`); a change to the struct is a new symbol
  (`_v2`).

A generation its worker already found good is opened without the full check
(`BlobView::open_trusted`: the O(1) part of `open`, fuzzed for no panic on any
bytes and for the index's answers).

**`blob=on`.** The CFM daemon writes `dump.blob` and `dump.manifest` next to
`dump.json`. Each load reads the manifest through the directory its read of
the file checked, and, when it is bound to the file just read (its size and
sha256, OpenSSL's `SHA256`), the blob it names. Without `blob=on` the blob is
only compared with the file's own encoding (`blob=same|differs|...` on the
`loaded` line). With it, a bound blob that opens at the manifest's version and
holds a name is published in place of the parse (`blob=used`), merged into
what is loaded for an incomplete dump; anything else parses the file and
compares.

**The shrink guard.** A complete dump with under two thirds of the names of the
last complete dump that replaced the store (at least 3 before) is merged into
what is loaded instead of replacing it (`mode=merge_shrink` on the `loaded`
line, a warn line saying both counts), so a scan that lost a mount cannot
strip the edge. A shrink that lasts `shrink_hold=` (default `1h`, `1s` to
`1d`) from when it was first seen is taken: the file is read again and
replaces. The hold's state is kept with the zone, so a reload neither ends
nor restarts it (a reload re-reads the merged store, `reason=reload`, and
merges again, an incomplete file too). A dump back to its size ends the hold,
and so does an incomplete dump that is not a shrink; an edge restart or hot
upgrade (a new zone) starts with no baseline.

**`keep_old`.** A name whose entry the dump refuses keeps the pair the current
store holds for it, rather than going to the server's own certificate, unless
another entry of the same dump holds that name; a warn line names what was
kept (`fail=N: K names keep their current pair (keep_old): ...`). A refusal
for the PEM's shape (no PEM, or one without a certificate or private-key
block) marks the generation PARTIAL. A generation that kept a pair is not the
file's alone, so a reload re-reads the file and keeps the pair again. Only
from a current half the loader wrote (its checksum), never after a failed
check; a new zone (a restart, a hot upgrade) has nothing to keep. The daemon's
blob does not say which names were refused, so under `blob=on` a complete
dump with refused entries replacing a loaded store is parsed.

A worker killed while it loads into an empty store (out of memory, a crash)
does not leave it empty: the next one tries the same file again, three times in
all (`died in it, and nothing is loaded: tried again`). A store that holds
something keeps it and waits for new content.

## The WAF's excludes (`cfm_waf_excludes`)

`cfm_waf_excludes <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];` in the http block
(the parameters are `cfm_tables`' below): what CFM excludes from its WAF, in the text file the daemon writes
(`/var/lib/cfm/waf-excludes.policy`; the lines and how a value is read: `modules/cfm_waf/src/excludes.rs`,
`NATIVE-WAF-EXCLUDES.md`). Off by default: every answer is then "not reported".

For LuaJIT's FFI, `cfm_waf_excluded_v1` in `src/waf_excludes.rs`: is the whole WAF off for this host and path, or some
rules, or all but the kept families? The answer is written into the caller's memory. **That is the only answer there is**
since CFM's X2 (2026-12-31); before, its Lua decided and compared. Not reported: every rule runs. The native status has the list's number and counts, why a file was refused, and panics (`waf_excludes`).

## The site's own web server (`cfm_origin`)

`cfm_origin <port>;` in an `upstream` block: the upstream's one peer is the address that the visitor's connection came to, at that port. IPv4 and IPv6; a visitor over a unix socket has none, so 127.0.0.1.

```nginx
upstream cfm_origin_http {
    server 0.0.0.1;           # nginx wants one; nothing connects to it
    cfm_origin 80;
    keepalive 0;              # a connection for each request
}
```

**`keepalive 0;` belongs into it.** nginx keeps connections without being told since 1.29.7, by address and whatever the site, and the sites of an address belong to different people; over TLS the connection was opened for one name besides, so the
locations of an `https://` upstream also say `proxy_ssl_session_reuse off;`. Where one owner has the whole address, nginx's `keepalive` works on top of it. `-t` fails on what is no port, on a second `cfm_origin`, beside another balancer (`least_conn`, Lua) and with a `zone`. Tests: `tests/t/cfm_origin.t`.

## Who offers HTTP/3 (`cfm_http3`, `cfm_alt_svc`)

`cfm_http3 <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];` in the http block (the parameters are `cfm_tables`' below):
the sites whose owner turned HTTP/3 on, in the text file the daemon writes (`/var/lib/cfm/http3.policy`; the lines: `modules/cfm_cache/src/hosts.rs`).
Where `cfm_alt_svc on;` stands (http, server or location, off by default) every answer for a host on it says `Alt-Svc: h3=":443"; ma=300`, in the place
of any the site sent. No list, or a host that is not on it: no header, and the visitor stays on HTTP/2. A header filter, there only where a location has it on;
each process says at info whether it is. The native status has the list's number and counts (`http3`).

## The Site Cache's rules (`cfm_cache_policy`)

`cfm_cache_policy <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];` in the http block
(the parameters are `cfm_tables`' below): the policies of CFM's Site Cache, in the text file
the daemon writes (`/var/lib/cfm/site-cache.policy`; the lines: `modules/cfm_cache/src/policy.rs`).
Without it every answer is "not reported". **It stores and serves nothing**: `proxy_cache` does.

- `$cfm_cache_answers` (`src/answers.rs`; NATIVE-FLOW.md, "Step 6"), by a `map` in the configuration and with no directive: who does what follows for an
  answer of a site with the page cache on. `on`: this module, in a header filter in front of the Lua's, which then finds `done` there; `compare`: the Lua, with
  this module's word held against what it did; anything else, or no such variable: nobody here. It needs `cfm_cache_policy`, and `$cfm_sc_unsafe` set by the server. `answers` in the status.
- For LuaJIT's FFI, in `src/cache.rs`: `cfm_cache_page_v1` and `cfm_cache_asset_v1` (may this request be
  served from a stored page, a stored file), `cfm_cache_answer_v1` (may this answer of the site be
  stored; it can take the cookies of ads and statistics out of it). Each with the policy's version,
  which is part of the cache's key, and a reason.
- `cfm_cache_keep on|off;` (http block, off by default) allows three more, for a header filter while an
  answer is fetched: `cfm_cache_keep_v1` (good for this many seconds, in place of
  `proxy_cache_valid`) , `cfm_cache_old_v1` (for so many seconds after that it is given
  at once, and a new one fetched behind) and `cfm_cache_drop_v1` (the expired copy it was to replace goes, file and
  all: its page may not be stored any more). A directive of its own so that a cfm-edge without them refuses a
  configuration whose zones count on them. `tests/t/cfm_cache.t` 8 to 10.
- `cfm_cache_hide_consent on|off;` (http block, off by default): a request's consent cookies (Complianz' `cmplz_*`) keep no page out of
  the cache, nor does WooCommerce's `woocommerce_recently_viewed` where the site's policy ignores it (`r`). Only with `proxy_set_header Cookie $cfm_cache_cookie;` where pages are stored: the variable is the request's
  `Cookie` without them.
- `$cfm_cache_wrote`: did this request change its site? 1 a save, 2 an order, else empty (`cfm_cache::wrote`); for
  the log, whether or not the directive is there.
- A purged path (`p` in the file) has its own version, in the key of its page and its static file.
- They read the request and the answer themselves, a header's lines joined as nginx's
  `$http_…` has them.
- A host with a line this build does not know caches nothing: a newer daemon's limit is not
  ignored.
- The status (`cache`) has the file's content number, how many hosts have static files (`static`), pages
  (`pages`), neither (`opted_out`), a line that is not known (`unknown`), and pages on trial (`trial`); `keep` is the directive.

Tests: `tests/t/cfm_cache.t`, `modules/cfm_cache/tests`, `make fuzz-cache`.

## The throttles (`cfm_throttle`)

`cfm_throttle on|off;` in the http block (off by default): a store of counts in shared memory (576 KB, `src/waf_rate.rs`), for
CFM's rules that let only so many requests a window through. `cfm_throttle_v1` counts one request of
`who` for `what` and says 0, it may pass, or the seconds until its window is over; less than 0, not counted.
A reload keeps the counts. The native status has `"throttle":{"lost":N}`, `null` without the directive.

## The line of a request (`cfm_log`)

`cfm_log <socket>;` (http block) sends CFM's daemon a line of each request (`src/log.rs`; the line and the queue: `modules/cfm_log`):
`NATIVE-LOG.md`. Without it no handler is installed. Tests: `tests/t/cfm_log.t`, `make fuzz-log`.

## The uploads (`cfm_uploads`)

`cfm_upload_v1` (`src/uploads.rs`) hands a multipart POST or PUT with a file in it to the cfm daemon, for its ClamAV
scan. CFM's Lua calls it once the WAF is done with the request. It decides nothing about the request, and nobody waits.

- **The policy** is a small text file the daemon writes every minute: `/var/lib/cfm/nginx/uploads.conf`, or
  `cfm_uploads <path>;` in the http block. It names the directory and each site's mode: `scan`, `off`, or `inline` (the visitor
  waits for the verdict: CFM's Lua does that, but for a panel's account transfer, `/acctxfer*`, which never waits), and the largest body the scanner takes (`max`): of a larger one only a note
  goes, for the daemon's log. Without the file, or with one that is older than 3 minutes or
  not whole, nothing is handed over, and the function says so. So it is off until a daemon turns it on.
- **The directory holds about 1,000 bodies, and next to them 500 of over 1 MB, 2 GB together** (each worker looks before it adds one), whatever becomes of the
  daemon; then it is a failure, as below. The large ones wait for a slow queue of their own, and never take the small ones' place.
- **The body**: one that nginx wrote to a file is linked into the directory (`<name>.body`), which must be on the same mount as
  `client_body_temp_path`. One in memory is written there, up to `client_body_buffer_size`. `<name>.note`
  (JSON: the client, the site, the address, the file's name, what the WAF did) comes last, by a rename.
- A failure (a full disk) is a line at `warn`, and neither file stays: that upload is not scanned.
- **The native status counts what was not handed over** (`"uploads"`, `null` without `cfm_log`, whose memory it uses): `failed`, and `unknown`: a form that came
  while there was no policy to go by. Each with the time of the last.
- It opens files in the worker, like nginx's own temporary files.

What it reads and writes is in `modules/cfm_tables/src/uploads.rs`, and `make fuzz-tables` covers it. Tests: `tests/t/cfm_uploads.t`.

## The edge tables (`cfm_tables`)

`cfm_tables <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];` in the http block (default
off) reads CFM's edge bans, client denies, vhost lockdowns, clearances taken back, fingerprint
policies, user-agent rules, the clients it leaves alone and the trusted proxies' ranges from the file its
daemon writes (`/var/lib/cfm/edge-tables.bin`; NATIVE-TABLES.md). CFM's Lua asks and refuses; nothing here refuses anybody.

- Each worker looks at the file every `interval` (default 1s, 100ms at least) and reads another
  one into its own memory, up to `max` (default 8m, 64k to 64m). It has it before it takes its
  first connection. There is no shared memory.
- The file must be a regular file of `owner` (default 0, root) that only its owner can write, in
  a directory that only root or `owner` can write. One that is not, or that fails its checks
  (`modules/cfm_tables`: the checksum, then every rule of the layout), leaves what the worker
  has. The first worker says why at `warn`, once and then hourly, the others at `info`.
- `spare=` is a second file of the same kind, where the daemon writes while it cannot write the
  first (a full disk; CFM's is in `/run`, in memory). The newer of the two is used; its absence is
  no trouble.
- A daemon that stopped leaves the last file. Bans, lockdowns, clearances taken back and
  user-agent rules stay until each one's own end; denies and fingerprint policies until 10 minutes
  after the daemon last confirmed them.
- The functions CFM asks, for LuaJIT's FFI, are in `src/tables.rs`: `cfm_tables_ban_v1`,
  `_revoked_v1`, `_lockdown_v1`, `_deny_v1`, `_fp_v1`, `_ua_v1`, `_addr_v1`, `_client_v1`. For the first six -1 is "not reported", which is never "not listed".
  CFM looks for the first name in the binary to know that the directive is there.
- `cfm_native_status_v1` has a `tables` part: `state` (`on`, `off`), `path`, `loaded` (the
  content number, when it was written and read, whether it is the spare, how many of each) or null, `trouble`.

## The country and ASN table (`cfm_geo_table`)

`cfm_geo_table <path> [max=<size>] [interval=<time>] [owner=<uid>];` in the
http block loads the table the cfm daemon builds
(`/var/lib/cfm/edge-geo.bin`; NATIVE-GEO.md) into shared memory, once for all
workers. Off when absent: no zone, no timer, and each process says so at info
(`ngx_cfm: cfm_geo_table not set: no country and ASN table`).

| | default | |
|---|---|---|
| `max=` | 32m | the largest table (1m to 512m); two of these are reserved, and only what a table fills is used |
| `interval=` | 10s | how often each worker looks at the file (1s or more); every second while nothing is loaded |
| `owner=` | 0 | whose file it must be, writable by nobody else |

Two variables answer for the client's address, after the real-IP step. They
always exist, and the module decides nothing from them (CFM's Lua may, where
`cfm edge geo native on`; NATIVE-GEO.md, G3):

| | `$cfm_geo_cc` | `$cfm_asn` |
|---|---|---|
| a value | `GR` | `6799` |
| looked up, no record | `--` | `0` |
| not reported (no directive, no table, no database for it, a unix socket) | empty, nil in Lua | empty, nil in Lua |

- The first use in a request looks both up, without a lock; the answer is kept
  for the request, so both come from one table.
- One worker loads a new file, in slices of about 4 ms between which it serves
  requests, into the half no lookup reads. The table is checked there (the
  checksum and every rule of its layout, `../cfm_geo`), and then one word makes
  it the current one: `loaded gen= bytes= ipv4= ipv6= pairs= country= asn= ms=
  slices= work_us= longest_us=` at warn.
- A file that is not a good table is refused once (`refused`, at error) and not
  read again until it changes or nginx reloads; so is one whose load three
  workers did not live to finish. Anything that may pass (no file, a link, a
  directory others can write) is `not loaded`, said once and then hourly. The
  table in place stays in all of these.
- A reload keeps the table, also one that names another path or `owner=`, until
  a good file is there. Another `max=` starts empty: one smaller than the file
  leaves no table at all (`refused ... over`).
- An empty zone (a restart, a hot upgrade, another `max=`) is filled before the
  workers take connections: one loads, the others wait for it, about 1 s at
  most, after the certificate store's own wait (`no table after 1s at the
  start`, then the timer goes on). No file, or one
  that is refused, holds nobody up.
- A cfm-edge older than the directive refuses it at `-t`. `cfm edge geo on`
  writes it.

## `cfm_flow`

`cfm_flow static @writes;` (location only, never inherited; off without it) does for a static file what CFM's Lua did: the edge
ban, `@writes` for what is no plain read, `$cfm_cache_skip` and `$cfm_cache_gen` by the site's policy. No Lua of the access phase runs for such a
request. It needs `$cfm_upstream`, `$cfm_cache_skip` and `$cfm_cache_gen` in the configuration, and is nothing without `cfm_tables` and
`cfm_cache_policy`: nobody is refused then, and nothing cached. `NATIVE-FLOW.md`, "Step 1".

`cfm_flow front $mode;` (server, location; inherited, but not through a location with `static`) takes the first steps of CFM's `cfm.lua` where the
variable is `on`, and only says what it would do where it is `compare`; with any other value, and in a location with `cfm_flow off;`, nothing. It needs
`$cfm_flow`, `$cfm_upstream`, `$cfm_pass`, `$cfm_lua_ms` and `$cfm_micro_why` in the configuration. Give every location that has an access block of its own
`cfm_flow off;`. `NATIVE-FLOW.md`, "Step 2".

`cfm_flow panel <port> $mode;` (server, location; inherited the same way) is for a listener of cPanel's: `compare` holds what CFM's `cfm_panel.lua` did with a request against what cfm-edge would have, `on` decides here, with no Lua; anything else does nothing. `port`
is cPanel's own, 2083 and not the listener's 12083: a clearance is for it. It needs `$cfm_upstream`, and a `proxy_pass` with cPanel's address in it: whatever fails goes there. The edge's own locations there have `cfm_flow off;`. `NATIVE-PANEL.md`, P2.

## What the edge does now (`cfm_stats`)

`cfm_stats;` (location): the connections, the TLS that asked nothing, each worker's load and the requests being answered, as JSON, for whoever has
the daemon's token (`src/stats.rs`, `patches/nginx/0010`): `NATIVE-STATUS.md`. Without it in any location ngx_cfm counts nothing. Tests: `tests/t/cfm_stats.t`.

## `cfm_ask`

`cfm_ask <socket> token=<file> [copies=<size>] [timeout=<time>];` (http block; off without it): how CFM's Lua has cfm-edge ask CFM's daemon about a request
(`src/ask.rs` has the calls and what they answer, `modules/cfm_flow` what is asked). `token` is the file CFM writes for its Lua; it is looked at every
second, and at once when the daemon refuses the token. `copies`: 8m (64k to 256m); a reload with another size begins with none. `timeout`: 300ms (10ms to 10s).
`NATIVE-FLOW.md`, "Step 3".

## `cfm_post`

`cfm_post <size>;` (http block; off without it; 1m to 1g): memory for the POSTs that wait for their visitor to solve a challenge. CFM's Lua says which to keep and
when to look for one (`src/post.rs` has the calls, `modules/cfm_flow/src/kept.rs` whose they are and what goes when there is no room). A reload with the
same size keeps what waits. How long, how large and whether at all is the node's word (`cfm_post_told_v1`, once in a worker; 90 s without it). `NATIVE-FLOW.md`, "Step 4".

## `cfm_middle`

`cfm_middle $mode;` (http block; off without it): `compare` has cfm-edge say at the end of each request whether it would have sent it where CFM's `cfm.lua` did. The configuration
needs `set $cfm_middle "";`. `on`: a GET or HEAD without a body is cfm-edge's to its end, with `cfm_node <file>;`, the node's switches. `NATIVE-FLOW.md`, "Step 5".

## The clearance cookie (`cfm_clear`)

`cfm_clear_check_v1` says whether a `cfm_clearance` token is valid for a client, a host and
a scope, and `cfm_clear_mint_v1` makes one (`src/clear.rs` has their C form,
`NATIVE-CLEARANCE.md` the plan). For CFM's Lua, by FFI: no directive, no state, and the
secret is the caller's.

`cfm_clear_guard on;` (http, server, location; default off) keeps a site from setting or
deleting the challenge's cookies: `cfm_clearance`, `cfm_clearance_p<port>`, `cfm_ok`,
`cfm_chal`, in any letter case (`src/guard.rs`; which lines, `modules/cfm_clear`). It is for
CFM's config, and needs two variables of it, or `-t` fails: `$cfm_upstream`, which is
`cfm_apache`, `cfm_apache_static` or `cfm_apache_micro` where the site answered, and
`$cfm_edge_sc`, the `Set-Cookie` lines the edge itself added, one to a line. It runs in front of
every other header filter, the Lua's too. In each worker the log
has one warning for a host in ten minutes, and 50 at most. An older cfm-edge refuses the directive at `-t`.

## The ClientHello's fingerprints (`cfm_fp`)

`$cfm_ja4`, `$cfm_ja4n` (the JA4 without the two extensions of a resumed
connection) and `$cfm_qtp` (HTTP/3's transport parameters), as CFM's
Lua computed them before (`modules/cfm_fp`, `NATIVE-FP.md`). On unless the
http block says `cfm_fp off;`. CFM logs these three; nothing decides from
them.

`$cfm_tls_tuple` is the tuple whose hash is CFM's `tls_fp` id:
`1|protocol|ciphers|curves|ALPN|HTTP version|resumed`, the lists as nginx's
`$ssl_ciphers` and `$ssl_curves` have them, cleaned and cut to 1024 bytes each and
2048 in all by the rules of CFM's old Lua (`modules/cfm_fp/tests/cfm_tlsfp.lua`). The handshake's part is read at
the connection's first request that asks and kept; the HTTP version is each
request's. A hello without a JA4 still has one. CFM's fingerprint policies and its
group challenge act on it (`NATIVE-FP.md`, F6): with `cfm_fp off;` they do not.

nginx's ClientHello callback calls the module first (`patches/nginx/0008`), on
every TLS and QUIC listener, with an `ssl_client_hello_by_lua` block or
without. The answer hangs on the connection's `SSL` object and goes with it.
After a HelloRetryRequest the first hello's stays. "Not found" means not
reported: plain HTTP, off, or a hello without a fingerprint (past 8 KB, broken,
SSLv2). The values are the connection's: behind a trusted proxy, the proxy's.

Each process says at info whether it is on (`tests/t/cfm_fp.t`).

## The module's status (`cfm_native_status_v1`)

`int cfm_native_status_v1(unsigned char *out, size_t cap)`, for LuaJIT's FFI:
one JSON object, its length returned. A length above `cap` means nothing was
written; 0, that this process has nothing to report. CFM's Lua reads it, and
CFM looks for the name in the binary to know that `cfm_geo_table` is there.

`{"v":1,"geo":{...},"fp":{"state":"on","tuple":true},"waf":{"rate_lost":0}}`. A part without a status (`certs`,
`body`, and `waf` without `cfm_waf_rules`) is absent, which means "not reported", never "off". `waf` has
`rate_lost`: how many counts of `cfm_waf_rate_v1` were given up with their window open since
the memory was made, a flood's own most of all. `fp` has a `state`: `on`,
`off` or `failed`, and with `on` a `tuple` where `$cfm_tls_tuple` exists. `geo`:

| | |
|---|---|
| `state` | `off` (no directive), `shadow`, `failed` (this worker's part did not start: the error log says why) |
| `path`, `interval_ms`, `max_bytes` | the directive |
| `zone_bytes`, `used_bytes` | the shared memory reserved, and what the tables in it take |
| `reader_slot` | false: this worker has no slot, so its variables report nothing |
| `table` | null when nothing is loaded, or when this worker has no `reader_slot` and cannot look; else `gen`, `bytes`, `ipv4`, `ipv6`, `pairs`, `loaded_at` (Unix time), `ms`, `work_us`, `longest_us`, and per database (`country`, `asn`) `from` (`MaxMind`, `IPLocate`, `absent`) and `build` (its Unix time) |
| `trouble` | null when none was noted; else the last one: `at` (when it was last logged: one that stands is logged again every hour), `refused` (the file is no good; false: tried again), `now` (it still stands), `why` |

All but `state`, `reader_slot` and a `table` that is null for want of a slot is the
node's, the same from every worker. It
holds nothing of a visitor, takes no lock and walks over no table.

## Build

- nginx's official Rust bindings (crates.io `ngx` / `nginx-sys`, pinned in
  `Cargo.lock`). bindgen runs against the configured nginx tree, so the build
  needs libclang (`clang-devel`, in EL8's AppStream).
- `auto/rust` is ngx-rust's `examples/auto/rust` at commit ebbcd51
  (2026-11-03), unchanged: it adds the `cargo rustc` step to nginx's
  Makefile. nginx's own `nginx-acme` ships the same file.
- The toolchain is rust.org's `rust-<RUST_VERSION>` tarball, pinned in
  `versions.env` (sha256 and a signature by the Rust release key in
  `keys/rust/`). The crates are vendored by `tools/fetch-sources.sh`
  (`cargo vendor --locked`) into `SOURCES/ngx_cfm-vendor.tar.gz`; rpmbuild
  builds offline with `--locked`. A crate changes only through a reviewed
  `Cargo.lock` diff.
- The module is static (`--add-module`). The binary links `-static-libgcc`,
  so `cfm-edge` itself still needs only glibc, pcre2 and zlib; `%check`
  fails on a `libgcc_s` NEEDED. (The package Requires `libgcc_s` anyway, for
  LuaJIT's library and CLI, as the normal package does.)
- Rust's prebuilt std objects are not CET-marked, so the binary is not IBT /
  SHSTK marked either. The hardening check does not measure CET; the other
  flags (PIE, full RELRO, BIND_NOW, non-exec stack) hold.

## Lessons

- **The nginx pool aligns to 8.** `ngx::core::Pool::allocate` does not check
  the type's alignment: a `u128` in the request context made it 16-aligned
  and the worker died with SIGSEGV on the first large body (an aligned SSE
  store). `Ctx` carries a compile-time assert; keep it.
- **Log-phase order.** Handlers run in insertion order, and the access log
  is already there, so the module moves its handler to the front. So does
  lua-nginx-module, and the last postconfiguration wins: the module is an
  `HTTP_AUX_FILTER` module, added after lua, so its own runs later. As an
  `HTTP` module it ran first, lua's handler ended in front, and a
  `log_by_lua` read a cut body's line empty.
- **Redirects zero `r->ctx`.** `ngx_http_internal_redirect`, a named
  location and `ngx_http_filter_finalize_request` (`filter_finalize`) clear
  every module's context. A context that must outlive them is found again
  through the pool's cleanup list; check both `internal` and
  `filter_finalize`, as realip does (an `error_page … = @named` after a 502
  takes the second).
- **The filter chain is a process global.** `ngx_http_top_request_body_filter`
  is rebuilt by every configuration that gets as far as postconfiguration.
  A reload that fails after the `http{}` block (a bind, a log file, a
  `stream{}` error) keeps the old cycle but the failed configuration's
  chain. Stock nginx never notices (its chain is the same every time);
  here a worker respawned after such a reload may have the filter when the
  running config is off (inert: it reads the running LocConf), or lack it
  when the running config is on (empty facts until the next good reload).
  Shadow data only, no safety issue; the worker's info line says which.
- **Make the crate wait for nginx's headers.** auto/rust's target depends on
  a phony target only; under `make -j` bindgen ran before `--with-openssl`
  had built OpenSSL's headers. `config.make` adds `$(CORE_DEPS)
  $(HTTP_DEPS)`.

## Tested

On a host build (nginx 1.31.11): multipart and urlencoded, Content-Length,
chunked and HTTP/2 prior knowledge, 5 MB bodies (~2 ms/MB), aborts
(`partial=1`), unbuffered proxying with a reading and a non-reading backend,
an `error_page` redirect after the body was read, `cfm_body off`, GETs. A
stress run of 8000 requests (random bodies, chunked, aborts, redirects, 32
threads): no crash, worker RSS flat at ~5 MB. `tests/smoke.sh` checks
every package for a 4 MB upload with a webshell at its end
(Content-Length, chunked, and redirected after it was read).
`tests/t/cfm_body.t` (Test::Nginx, `make test-nginx`) sends what curl cannot: the same body as Content-Length, chunked,
delayed pieces and HTTP/2 DATA frames, unbuffered, after an `error_page`
redirect and an `ngx.exec`, all with one facts line; cut bodies; `past=1`;
urlencoded; `log_by_lua` reading the line. `tests/t/cfm_waf.t` does the
same for `cfm_waf_rules`: rule 416 through `raw_head` (octet-stream,
urlencoded, chunked), a multipart body, a cut body, a GET, a bad, missing
and partly unloadable file, the FFI, `body_status` with `cfm_body on`, and
the body targets with rule 402's shape (legs, `nr=`, small chunks, HTTP/2
frames, the 2 KB line), the transforms and operators, and `"scope": "whole"`
(past 32 KB, on disk, in small chunks and HTTP/2 frames).
`tests/t/cfm_waf_request.t` asks the rules on a request as the Lua is to: each of
the first six, HTTP/2, a value not given and an empty one, a rule that panics.
`tests/t/cfm_geo.t` asks the module for every edge of four tables CFM's Go
wrote and compares with what CFM's own lookup says; the refusals, a swap and
the reloads are there too. A stress run (45 s, two builds, a new table every
second, reloads, workers killed at random): 1.85 M requests, no wrong answer.
`tests/t/cfm_fp.t` makes real handshakes (TLS 1.2 and 1.3, resumed, early data,
a HelloRetryRequest, HTTP/2, HTTP/3, broken hellos) and compares with a JA4
written anew in the test; `tests/t/cfm_tls_tuple.t` compares the tuple with
CFM's Lua in the same request; `tests/cfm-conf.sh` with CFM's own Lua.

## Turning it on

A node turns it on with a file CFM's config includes when present
(`include /etc/cfm-edge/cfm-body.con[f];` at http level), e.g.:

```nginx
cfm_body on;
log_format cfm_body '$time_iso8601 $remote_addr $host $request_method $request_uri $cfm_body_facts';
map $cfm_body_facts $cfm_body_log { "" 0; default 1; }
access_log /var/log/cfm-edge/body_facts.log cfm_body if=$cfm_body_log;
```

and a reload. On a CFM node that is CFM's `cfm edge body on`, and since
2026-12-20 every CFM package deploy turns it on where no file is there
(`cfm edge body default`, CFM `docs/edge-body-facts.md`). Off again: `cfm
edge body off`, which replaces the file with an OFF marker (comments only)
that the deploy keeps; a file simply removed reads as "not decided", and
the next CFM upgrade turns it back on. Every cfm-edge from this one on has
the module, so no package *update* can make that config fail `-t`. A
**downgrade** can: every older normal package has no module. Before `dnf
downgrade` / `dnf history undo` to one of those, run `cfm edge body off`
(or, without CFM, remove the file) and reload; otherwise the upgrade script
keeps the running edge (its `-t` fails), but the binary on disk refuses the
config and the next restart or reboot leaves the edge down. (CFM's next
deploy also removes CFM's own drop-in, with a WARNING, once it sees a
cfm-edge without the module.)

The scanner reads every file of a body. `cfm_body_max_uploads <n>;` (http,
server or location, 1 to 1000, not set by default) makes it skip the files
past the n-th, as a PHP with that `max_file_uploads` does. PHP saves
`max_file_uploads` files (default 20) and skips the rest, and that value is
`PHP_INI_SYSTEM|PHP_INI_PERDIR` (php-src `main/main.c`): a php.ini, a
php-fpm pool or httpd `php_admin_value`, and also a directory's
`.user.ini` or `.htaccess` `php_value` raise it (earth's ea-php82: 50). A
file PHP saves that the scanner skipped has no facts, so a shell in it
would be invisible to rule 419; no host-wide value bounds what a tenant's
directory allows, hence no limit by default. (Up to 2026-12 the default was
1000.) Set the directive only where no PHP takes more; a block inside one that sets
it can raise it to 1000, not back to no limit. CFM writes nothing for
it. A cfm-edge older than the directive refuses it at `-t`. What is kept of a
body stays bounded (`Limits::max_evidence_files`). Past a vhost's own limit
the scanner reads files that vhost's PHP skips; a body where PHP could
find other parts inside such a file is marked `glued=1`
(`modules/cfm_body/README.md`, "Not mirrored"), and CFM's rule 420 refuses it.

The canary nodes of the `.rust` build were pinned (`dnf versionlock add
cfm-edge`): once a normal build with the module is in the repo, remove the
pin (`dnf versionlock delete cfm-edge`) and update; the file stays.
