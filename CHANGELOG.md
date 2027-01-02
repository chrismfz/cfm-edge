# Changelog

What changes in the cfm-edge package, for the operator. The package version
is nginx's plus a build stamp (`versions.env`, `make package`), so entries go
under `[Unreleased]` and move under the build's date when it ships
(`YYYY-MM-DD`, UTC, as the rpm Release). Group by **Added / Changed /
Fixed / Hardened / Security / Removed**.

## [Unreleased]

### Removed
- **The comparison on cPanel's ports** (`compare`, `[cfm_panel] native_differ`, `same`, `own`, `differ`, `short` and `skipped` in `flow.panel`; `cfm_panel_said_v1`, `cfm_panel_away_v1`, `cfm_panel_solved_v1`): **cfm-edge decides there now, whatever
  `$cfm_panel_mode` says**, but for `off`, which takes a port out of the way: whoever comes goes straight to cPanel. CFM's `cfm_panel.lua` is asked by nobody any more, an older CFM's neither. No order of upgrade.
- `cfm_waf_judge_v1`, `cfm_waf_upload_v1`, `cfm_waf_fields_v1`: only a CFM from before 2026-12-31 asked them. **Upgrade CFM with it, or first**: with
  such a CFM, where its Lua still decides, WordPress's own media uploads can be refused and the WAF's log has no file names.

### Security
- `cfm_waf_excludes`: an entry on a path counts only for a request whose path is as the client sent it; for any other, one with a doubled slash
  among them, the rules run.

### Fixed
- A fault while an answer of the page cache is looked at no longer ends the worker: the answer is not stored, its visitor has it, and a stored copy is given without any cookie but the edge's own. So is a copy that nothing can be said of because there are no policies, whoever asks (`cfm_cache_answer_v1`).
- The WAF: on a site that set a rule to log only, a tag of that rule that does more elsewhere could still bring a challenge, where the engine had no answer for the rule (614). No rule of CFM's has such a tag today.
- Where the WAF's verdict itself fails on a request, what stands in for it could do less than the verdict would have: where a node raises a rule that does
  less for some of what it finds (418 and nine others), and the rules file has a tag above that rule. None of those ten has such a tag in CFM's file today.
  So it is for a mode that the file has for what an uploaded file is called (401, 414, 415), for what a second look at a longer body finds (427, 428), for the rules of
  another method's body (448) or for 511's own word: it takes the most that applies. CFM's file has none of these either.
- There it also said nothing of a request to WordPress's login as no browser sends it (rule 502, where it needs no count), which the verdict challenges: now it
  challenges too. This one is with CFM's own rules.

### Added
- **What a node sets for its WAF needs no Lua**: cfm-edge has the defaults itself, and a node's own from the daemon's file of switches (`cfm_node`; `[waf]` in the next CFM's `detectors.conf`). A worker knows them from its start, a change is there within a
  second and without a reload, and a setting that is not known is said in the error log and changes nothing (`waf_settings` in the native status). An older CFM goes on telling them by its Lua. **Upgrade it with CFM, or first**: an older cfm-edge leaves every
  request of a site to the Lua while the next CFM's daemon writes the new lines, and a port of cPanel's that is `on` has no WAF there, for that CFM's Lua tells it nothing.
- **What follows for an answer of a site with the page cache on can be cfm-edge's too** (NATIVE-FLOW.md, step 6): may it be stored, which cookies leave it, for how long is it good, does the old copy go, and the `X-CFM-Cache` header. By host in
  `/etc/cfm-edge/cfm-answers.conf` with the next CFM, whose configuration compares it with `cfm_cache.lua` by default: `answers` in the native status counts `same` and `differ`. Nothing changes until a host is `on`. No order of upgrade: without the
  variable `$cfm_cache_answers` there is no such filter, and an older cfm-edge takes no notice of it.
- **`cfm_flow panel <port> $mode;`: what becomes of a request to cPanel's ports, by cfm-edge** (NATIVE-PANEL.md, P2). With the next CFM, whose listeners have it, `cfm_panel.lua` goes on deciding, and cfm-edge says at the end of each request whether it
  would have done the same (`compare`): `[cfm_panel] native_differ` in the error log, `flow.panel` in the status. With `on` for a port, in `/etc/cfm-edge/cfm-panel.conf`, it decides itself and no Lua runs there; no node has that yet. Whatever fails or is missing then leads to cPanel's own login.
  **The next CFM's listeners need this cfm-edge**: upgrade it first.
- **Who solves the challenge on cPanel's ports and comes back without a good cookie is let in to cPanel's login**, and not sent round for ever, as an edge with an old secret of the daemon's did with everybody. For 10 minutes, that browser on that port,
  with a line in the log (`came back without a good cookie`). `cfm_flow solved <port>;`, `cfm_panel_solved_v1`; `flow.panel` counts them (`let_in`).
- **Requests with a body can go their whole way without the Lua** (NATIVE-FLOW.md, step 5.6), on a host with `whole` in `/etc/cfm-edge/cfm-middle.conf`: forms, logins and uploads, any method; the form that is kept while its visitor solves a challenge and comes
  back; the limit of logins; the visitor who waits for ClamAV. The site gets the same bytes the same way, and what streams goes on streaming. No host has it unless it is put there, and it needs `on` in `cfm-post.conf`. With the next CFM what
  cfm-edge would have read, asked the WAF and handed to ClamAV is compared with `cfm.lua` for every request with a body (`body_same`, `body_differ`). **Put `whole` only where this cfm-edge runs**: an older one takes the word for off.
  A form that it could not keep, should it meet a challenge, is left to `cfm.lua` (`left_no_place`). `CFM_POST_RESUME_ENABLE`, `_MAX_LEN` and `_TTL_SEC` (an hour at the most) count for what it keeps, which needs the next CFM: without that no host's bodies are its own. What goes wrong is
  counted: `body_lost`, `back_unread`, `unasked`.
- **A hit of the WAF on a request without a body can be cfm-edge's too** (NATIVE-FLOW.md, step 5.5), on a host with `all` in `/etc/cfm-edge/cfm-middle.conf`: telling the daemon, the refusal, the challenge with its mark, the
  crawler's redirect, without the Lua. No host has it unless it is put there. Where a host is `on`, as all are now, nothing changes: a hit is `cfm.lua`'s, and with the next CFM it is compared with what cfm-edge would have told and
  done (`hit_same`, `hit_differ`). **Put `all` only where this cfm-edge runs**: an older one takes the word for off. What a client was told of lately is one count now, for cfm-edge and the Lua (720 KB of shared memory); an unblock ends it.
- **`$cfm_tls_stamp`: what the client's connection says of it, in one text**, for the header that CFM's daemon reads with a solved challenge (NATIVE-FLOW.md, step 6). CFM's Lua made it. Empty without TLS, with `cfm_fp off;` and
  behind a trusted proxy. **The next CFM's config has it and needs this cfm-edge**: upgrade it first.
- **`cfm_tunnel https://127.0.0.1:2087;`** (a location; `modules/cfm_tunnel`, C): a cPanel account transfer, which is rsync behind the headers of a GET, carried by nginx's own pump in the place of CFM's Lua (NATIVE-PANEL.md, P1).
  In no configuration by itself: CFM's listeners take it by port from `/etc/cfm-edge/cfm-tunnel-<port>.conf`. The end of an answer is not lost on a slow client that still writes, which `lingering_close off` in the Lua's location can do.
- `tests/panel-conf.sh`, with `cfm-conf` on every image: CFM's real panel listeners between a visitor and a stand-in for cPanel (NATIVE-PANEL.md, P0). It needs the CFM of 2027-01-01.
- **`cfm_stats;`: what the edge does right now** (NATIVE-STATUS.md), for CFM's page "Live", its API and its MCP: connections, TLS connections that asked nothing (and whose), the load of
  each worker, the requests being answered. JSON, only for who has the daemon's token; nothing is decided from it. `stub_status` is in the build again, for nginx's own counters.
  **The next CFM's config has it and needs this cfm-edge**: upgrade it first.
- **The pages of a site in the Site Cache too go their whole way without the Lua** (NATIVE-FLOW.md, step 5.4), where the host is `on`: a copy, or the site's answer to be stored, by the rules there were. Pages that
  cannot be stored are remembered by cfm-edge, for all workers, in 2 MB of shared memory (`cfm_cache_marked_v1`, for CFM's Lua). `get_page` counts them. It works with the CFM before it too.
- **A GET or HEAD without a body can be cfm-edge's from the first step to the last** (NATIVE-FLOW.md, step 5.4), on a host with `on` in `/etc/cfm-edge/cfm-middle.conf`: the clearance, the
  WAF, an armed deny, the daemon's decision and its rules, without the Lua. 12 to 16 % less CPU for a page, over 40 % less for one that is refused. No host has it unless it is put there; what stays
  `cfm.lua`'s is counted by its reason. `cfm_node <file>;` reads the node's switches. **The next CFM's config has it and needs this cfm-edge**: upgrade it first.
- **`cfm_middle $mode;`: at the end of a request, where cfm-edge would have sent it next to where CFM's `cfm.lua` did** (NATIVE-FLOW.md, step 5.3). It changes nothing. **The next CFM's
  config has it and needs this cfm-edge**: upgrade it first.
- **`cfm_origin <port>;` in an upstream: the site's own web server at the address the visitor came to** (NATIVE-FLOW.md, step 6). CFM's Lua did it for each request. Off without the
  directive. **The next CFM's config has it and needs this cfm-edge**: upgrade it first.
- **What CFM's daemon is only told, nobody waits for** (`cfm_ask_tell_v1`; NATIVE-FLOW.md, step 5.2): CFM's Lua hands it over where `cfm_ask` is on. An older CFM does not use it.
- **Native WAF engine 24: a rule can do another thing on one site** (NATIVE-WAF-EXCLUDES.md, "Another mode"): only log, challenge or refuse, for a host or a path, where before it could
  only be switched off; and all rules of a site can only log. The hit says what it would have done without that. **The next CFM needs this cfm-edge**: upgrade it first.
- **`cfm_post <size>;`: cfm-edge keeps a POST that meets a challenge and puts it back** (NATIVE-FLOW.md, step 4), in memory of its own, with a limit for each
  client; the site gets the address byte for byte as it was sent. CFM's Lua still says when, and by host it does it itself with cfm-edge compared. Off without
  the directive. **The next CFM's config has it and needs this cfm-edge**: upgrade it first.
- **Native WAF engine 23: a rule can name a field** (NATIVE-WAF.md, "Engine 23"): `args`, `args_get`, `args_post` and `cookies` give a request's arguments one by one, as PHP
  decodes them, a JSON body's too. So a rule for a plugin's hole ships with CFM alone. And rule 448 says which rules a body would have met that no POST sent, for the log: it
  changes no verdict. **The next CFM needs this cfm-edge**: upgrade it first.
- **`cfm_ask <socket> token=<file>;`: cfm-edge can ask CFM's daemon for its decision on a request itself** (NATIVE-FLOW.md, step 3), without ever waiting for it
  in the way of other requests: it keeps connections and answers, and leaves a daemon alone that does not answer. Off without the directive. **The next CFM's config has it (compared) and
  needs this cfm-edge**: upgrade it first.
- **`cfm_http3 <file>;` and `cfm_alt_svc on;`: cfm-edge offers HTTP/3 itself**, for the sites on the daemon's list (NATIVE-FLOW.md, step 6). Off without the directives. **The next CFM's config has
  them and needs this cfm-edge**: upgrade it first.
- **`cfm_flow front $mode;`: cfm-edge can take the first steps of a request itself** (NATIVE-FLOW.md, step 2): the bypass list with a site's lockdown, edge
  bans, whom CFM leaves alone, `/.well-known/`, user-agent rules, a fingerprint's policy. By host: `on`, or `compare`, where CFM's Lua decides and a difference is
  counted. Off without the directive. **The next CFM's config has it (`compare`) and needs this cfm-edge**: upgrade it first.
- **`cfm_waf_excludes <file>;`: cfm-edge reads what CFM excludes from its WAF** (NATIVE-WAF-EXCLUDES.md) and answers for a request's host, path and client
  (`cfm_waf_excluded_v1`). Off without the directive. **CFM's config has it and needs this cfm-edge.** Since CFM's release of 2026-12-31 this is what decides; the one before compared it with its Lua.
- **`cfm_flow static @writes;`: a request for a static file is decided by cfm-edge itself** (NATIVE-FLOW.md, step 1): the edge ban of a client behind a
  trusted proxy, what is no plain read, and whether the file may come from the Site Cache. CFM's Lua did it. **The next CFM needs this cfm-edge**: upgrade it first.
- `make bench-flow`: what a request costs the whole edge with CFM's real configuration, now and before a change; `tools/edge-cost.sh`: the same of a node.
- **Native WAF engine 19: CFM's Lua needs no reader of a form of its own** (NATIVE-WAF.md, "Engine 19"). `cfm_waf_upload_v1` says of a
  hit on an uploaded file what the file is called and whether it is WordPress's own media upload; `cfm_waf_fields_v1` which of some names a form carries; rule 333 lets WP All Import's upload go by
  itself. **The next CFM needs this cfm-edge**: upgrade it first.
- **Rule 418 also names PHP that `cfm_body` found in any uploaded file** (`EARLY_…_FILE`, which CFM only logs): a second reading next to
  402's and 415's. It costs nothing, for `cfm_body` has read the file already.
- **An account transfer (`/acctxfer*`) on a site whose visitors wait for ClamAV's verdict is handed over like any other site's**: it never waits. The next
  CFM's Lua hands nothing over itself. **The next CFM needs this cfm-edge.**
- **Large uploads that wait for ClamAV no longer take the place of small ones**: 500 of over 1 MB may wait, next to 1,000 others. The native status counts what could
  not be handed over (`uploads`).
- **`cfm_log <socket>;`: cfm-edge sends CFM's daemon the line of each request** (NATIVE-LOG.md), which a Lua module did. It keeps the lines while the
  daemon restarts, up to 2 minutes and 4 MB a worker. Off without the directive; the next CFM's config has it, and **needs this
  cfm-edge**. An older CFM goes on with its Lua.
- **A twin in Rust of CFM's decision on the WAF's hits** (`modules/cfm_waf/src/judge.rs`, NATIVE-WAF-DECIDE.md): which rule counts, what it does, and
  which one heads it. `cfm_waf_judge_v1` (engine 20) answers with it, and the next CFM compares it with its own verdict on each request with a hit: CFM's
  Lua decides as before.
- **cfm-edge's verdict is the WAF's only one** (engine 22): it takes what a node sets for itself in CFM's `cfm_waf_config.lua` (`cfm_waf_node_v1`), and a request that
  makes the engine fall over is challenged as rule 614's (`WAF_UNREAD:ENGINE`) instead of having no answer, and never costs the requests after it their rules. **The next CFM has no WAF of its own in Lua and needs
  this cfm-edge.** With the CFM before it nothing changes.
- **cfm-edge can decide on the WAF's hits alone** (`cfm_waf_decide_v1`, engine 21): the rules, the counts of logins and the verdict in one call. Nobody asks
  it until a CFM with `WAF_JUDGE = native` does.
- **cfm-edge hands uploads to CFM's daemon for their ClamAV scan** (`cfm_upload_v1`; `modules/ngx_cfm/README.md`, "The uploads"): a body
  that nginx wrote to a file gets a second name, no copy, and the visitor waits for nothing. Off until a CFM that
  knows it writes its policy file. About 1,000 bodies and 2 GB may wait for the daemon, no more.
- **A site's page cache on trial** (NATIVE-CACHE.md; the policy file's `m 1`): cfm-edge says of each page whether it could have
  been a copy, or which cookie or header keeps it out, and never lets one be stored or served from a copy. The status counts such sites (`trial`).
  Nothing changes until CFM's daemon writes the line. An older cfm-edge caches nothing for such a site, its static files included, so **upgrade
  cfm-edge before you start a trial**.
- **A site can have WooCommerce's "recently viewed" cookie ignored** (NATIVE-CACHE.md; the policy file's `r 1`): its product pages can then be
  stored. `$cfm_cache_cookie` never has the cookie, so no stored page is made from a visitor's list; the widget is empty in stored pages, and
  does not remember what was seen on them. Nothing
  changes until CFM's daemon writes the line. An older cfm-edge caches nothing for such a site, so **upgrade cfm-edge first**.
- **cfm-edge knows which clients CFM leaves alone** (the node's own addresses, `IGNORE_IPS`, `IGNORE_NETS`), **which addresses are a
  trusted proxy's, and under which key a client is counted** (NATIVE-TABLES.md, "The addresses left alone"): two more lists in the
  daemon's file, `cfm_tables_addr_v1` and `cfm_tables_client_v1`. CFM's Lua still decides, and compares.
- **`cfm_throttle on;`: cfm-edge counts for the rules that throttle** (traffic rules, user-agent emergency rules), in a memory its
  workers share (NATIVE-TABLES.md, "The throttles"). Off unless the config says so; the next CFM's does, and **needs this cfm-edge**.
- **`make waf-corpus`: what CFM's WAF catches of labelled attacks, and what it holds up that is none.** It sends
  BlazeHTTP's and GoTestWAF's requests (34,697) to a running edge; `BASE_DIR=` or `BASE_BIN=` names the ones whose
  answer a change changed. It took the place of CFM's own runner, which went with the last rule's Lua. Nothing in
  the package changes.
- **PixelYourSite's `pys_start_session` cookie keeps no page out of the page cache** (NATIVE-CACHE.md). The plugin's script
  writes it in the visitor's browser and no page is made by it, but its name ends like a session's, so whoever carried it passed by
  the cache (`auth:pys_start_session`). A site's own session list can still name it. With strict cookies it still keeps a page out,
  and it cannot be listed as a tracking cookie.
- **PixelYourSite's `pys_advanced_form_data` cookie (a visitor's name, email and phone) now always does**: older versions of
  the plugin print it into the page, and such a page could be stored for everyone. Who logged in, ordered or filled in a form passes by the cache
  while the cookie lasts.
- **The page cache knows WHMCS' session cookie** (`WHMCS<random>`, NATIVE-CACHE.md): a request that carries one is never
  served from a stored page, an answer that sets one is never stored, and no site can list it as a tracking cookie.
- **A stored page gives nobody another visitor's cookie, whatever the rules were when it was stored**: the site's `Set-Cookie`
  lines are taken out of a copy like the tracking ones (the edge's own for this visitor stay). Until now a name that stopped counting as
  tracking came back out of the copies stored before, until they ended.
- **`cfm_cache_hide_consent on;`: Complianz' consent cookies (`cmplz_*`) keep no page out of the page cache**, and `$cfm_cache_cookie`, the
  request's cookies without them, for the site when a page is fetched to be stored (NATIVE-CACHE.md): what is stored is the page of a visitor
  who did not answer. A site's session list with `cmplz_*` keeps them as they were. Off unless the config says so. The next CFM's does, and
  **needs this cfm-edge**: upgrade cfm-edge before it, or both together.
- **An old copy of a page at once, while a new one is fetched** (NATIVE-CACHE.md, S4), for as long as its site
  says (the policy file's `o`; nginx patch 0009), and pages with a version of their own (`v`), so
  a purge can leave a site's static files. **`$cfm_cache_wrote`**: 1 when a request saved a change
  through WordPress' admin or its or WooCommerce's API, 2 for an order, for CFM's auto-purge.
- **`cfm_cache_keep on;`: a stored page's lifetime is its site's own, and an old copy can be taken out**
  (NATIVE-CACHE.md, S3): any time from 5 s to 24 h instead of the seven of the configuration's
  locations; when a page may not be stored any more, its old copy goes at once. The policy file
  can also hold purged paths. Off unless the config says so. The next CFM's does, and **needs this
  cfm-edge**: upgrade cfm-edge before it, or both together.
- **`cfm_cache_policy <path> [spare=<path>];`: the rules of CFM's Site Cache, answered by cfm-edge**
  (NATIVE-CACHE.md, S1 and S2): which request may be served from a stored page or static file and
  which answer may be stored, by the policies CFM's daemon writes. nginx stores and serves the
  copies as before. CFM's Lua asks and compares, or with its `SITE_CACHE_NATIVE = 1` takes the
  answer. Off unless the config says so. The next CFM's does, and **needs this cfm-edge**: upgrade
  cfm-edge before it, or both together.
- **`cfm_tables`: `spare=<path>`**, a second file for a daemon that cannot write the first (a full
  disk); the newer of the two is used. An old file is answered from again: a stopped daemon's bans
  stay until each one's end, its denies and policies for ten minutes. The next CFM, whose Lua no
  longer keeps these lists (NATIVE-TABLES.md, T4), **needs this cfm-edge**: upgrade cfm-edge
  before it, or both together.
- **`cfm_tables <path>;`: CFM's edge bans, client denies, vhost lockdowns, clearances taken back,
  fingerprint policies and user-agent rules, answered from the file its daemon writes**
  (NATIVE-TABLES.md, T1 to T3), without a question to the daemon. Each worker keeps its own checked
  copy, a second behind the file at most. The fingerprint's id and the user agent's one form are
  computed here, as CFM's daemon does. CFM's Lua asks, compares, and with `cfm edge tables native
  on` takes the answer. Off unless the config says so.
- **`cfm_clear_guard on;`: a site cannot set or delete the challenge's cookies**
  (NATIVE-CLEARANCE.md, C5), as a cookie-consent plugin that clears unknown cookies did: each of
  its visitors met the challenge again on every page. Off unless the config says so. The next
  CFM's does, with its Lua behind it, and **needs this cfm-edge**: upgrade cfm-edge before it, or
  both together.
- **The native WAF engine, version 18: a request that a rule could not read is a hit of its own**
  (NATIVE-WAF.md, "Engine 18"): it costs more work than a request may, its body can be read in
  more than one way, or a rule failed on it. The next CFM's rule 614 challenges it; until then,
  and with an older cfm-edge, nothing changes. And a request with more header lines than CFM
  reads is no longer left to the Lua: the first ones are read.
- **The native WAF engine, version 17: base64 opened in the whole body** (NATIVE-WAF.md,
  "Engine 17"). A rule can look for its words in what a field, a file or a JSON body holds in
  base64, and in base64 again, however large it is, without keeping the body. And
  `challenge_click`, a mode that asks for the button's click. No rule of today's CFM uses
  either: nothing changes until the next one. **That one needs this cfm-edge first.**
- **The native WAF engine, version 16: a rule's mode in the rules file** (NATIVE-WAF.md, "The
  road to no Lua"). `mode` (`disabled`, `logonly`, `challenge_v2`, `block`), `modes` (by what
  the rule found) and `hold` (a block without a ban) are CFM's to act on; the engine checks
  them and never runs a `disabled` rule. Today's CFM uses none of them, so nothing changes
  until the next one. **That one needs this cfm-edge first.**
- **`cfm_waf_body_v1`: the native WAF reads a POST that was kept during a challenge.** Until
  now only CFM's Lua looked at the body of one. A CFM that does not call it is unaffected.
- **`make bench-waf` measures requests that a rule hits, and compares the rules on a recorded
  body too** (handed to the engine with `cfm_waf_body_v1`). BENCHMARKS.md has the readings.
- **`facts_replay`** (`modules/cfm_waf/examples`, not in the package): what rules 418 to 420 say of a
  node's `body_facts.log`. It takes the place of CFM's `replay_body_facts.lua`, whose rules have
  no Lua any more.
- **`cfm_clear_check_v1` and `cfm_clear_mint_v1`: CFM's clearance cookie, checked and made
  by the edge** (NATIVE-CLEARANCE.md). A CFM since the removal of
  its own check (its `edge-native/0006-clearance-cookie`) has only this one: **it needs this
  cfm-edge** (its packages say so). `make fuzz-clear` fuzzes the reader.
- **`$cfm_syn`: the client's TCP SYN in CFM's own layout** (NATIVE-FP.md, "The
  SYN's own layout"): `mstnw/64240/1460/7/57/d`, the options as letters, then
  window, MSS, scale, TTL and flags.
- **`$cfm_tls_tuple`: what CFM's `tls_fp` id is made of, built by the edge
  (NATIVE-FP.md, F5).** Shadow: CFM's Lua still builds its own and uses it. A CFM
  with the comparison counts whether the two are the same, byte for byte
  (`edge_health`, `native-fp`); an older one ignores it. A CFM after that uses only
  the edge's (F6). `cfm_fp off;` turns it off too, and there no policy on a
  fingerprint acts any more. `cfm_native_status_v1` says `"tuple":true`.

### Changed
- **`make release` is shorter.** What a build needs (EL8's packages, the Rust toolchain) is installed once a week into an image of the build host and not for every
  build, and the tests of `make test-all` that waited for each other run side by side (Test::Nginx too, on a host with 16 CPUs or more). The package is the same: each build still compiles everything from the sources, and no
  test was taken out. `EDGE_BUILDER=0` builds without the image.
- **Ubuntu 22.04 is no longer tested**, in CI or by `make test-all`: no node with an edge runs it. Nothing in the .deb changes for it; Debian 12 / 13 and Ubuntu 24.04 stay. One can still be asked for:
  `IMAGE=mirror.gcr.io/library/ubuntu:22.04 tools/container-build.sh deb smoke cfm-conf`.
- `cfm_waf_excludes`: the same list written again, as CFM's daemon does every minute, is compared and not read again.

### Security
- **No Lua in the edge can read a site's private key from the certificate
  store.** `cfm_certs_lookup_v1` copied the certificate and, asked for it, the
  key. It now answers the version and the matched name only; anything else is a
  bad argument. CFM asks for nothing else.
- **The body facts mark an upload whose files hold the body's own multipart
  delimiter (`glued=1`).** PHP may read such a body differently from the
  scanner, whatever limits the host sets, so the parts listed cannot vouch for
  it. CFM's rule 420 refuses it with a 403; no browser or HTTP library sends
  one. An older CFM ignores the key, so install the two in either order. About
  1 to 2 ms more per MB of uploaded text.
- **The body facts cover every file of an upload.** The scanner read the first
  1000 files of a body; PHP's `max_file_uploads` is a directory's own to raise,
  so no number covers every site. `cfm_body_max_uploads` is now unset by
  default (no limit); set, it works as before. What a request can make the
  scanner hold is bounded, and lower than before (12 MB for the worst body known, was 19).

### Removed
- **The check of a rule CFM removed leaves the engine** (`rocket_beacon_unseen`, rule 10035). An
  older CFM's file that still names it has that rule left out, and its Lua decides, so the two
  can be installed in either order.
- **`$cfm_tcpfp`, the older layout of the client's SYN** (`patches/nginx/0004`): `$cfm_syn`
  has the same reading. Upgrade CFM before, or together with, this one: an older CFM
  reads only the old variable, so it has no SYN until it is upgraded (`os_lie`
  and the group challenge's SYN reading do nothing meanwhile).
- **The native WAF engine's checks for five rules CFM removed** (433, 435, 503, 610
  and 611; the other seven were data alone). As shipped they ran in shadow and decided
  nothing. **Upgrade CFM first.** With an older CFM the verdicts are the same, for the
  Lua answers these rules, but until it is upgraded `edge_health` warns that the engine
  left them out, and `cfm edge waf on` refuses the file (a node where it is already on
  goes on running the others).
- **The switches and the code of the certificate store's earlier phases
  (NATIVE-CERTS.md, step C).** `own=on`, which CFM's config ships, answers
  every handshake as before. `serve=`, `parse=`, `callback=` and `alone=` are
  still accepted, do nothing, and are named in one warn line. Gone with them:
  the hook in lua-nginx-module, five exported names nothing asks for, and the
  package's `certs-serve-guard`.
  **At this upgrade the package being replaced prints three "cfm-edge certs serve
  guard: WARNING: the cfm-edge now installed lacks ... (an older build)" lines on a
  node that still has `/etc/cfm-edge/cfm-certs.conf`, the first ending "the
  certificate store is back to shadow and serves nothing". It is not true:** that
  guard edits the file, which no current config reads.
  Going back to the Lua's store (CFM 2026.12.25-1.195219, then `cfm edge certs
  own off`) still works. `own on` is then refused by that CFM, and its phases
  before `own=on` need cfm-edge 1.31.11-20261226.195734 too: NATIVE-CERTS.md,
  "The way back to the Lua", has the line to write by hand.

### Added
- **`$cfm_ja4`, `$cfm_ja4n` and `$cfm_qtp`: the TLS fingerprints, computed by the
  edge itself** from each ClientHello, on every TLS port, the panel's and HTTP/3
  included (NATIVE-FP.md). On as soon as it is installed; it decides nothing, and
  no handshake waits for it or fails by it. A CFM of the same day logs these and
  compares them with its Lua's; a later one has no other source (`edge_health`,
  `native-fp`, says how many connections have them). `cfm_fp off;` in the http block turns it off.
  `cfm_native_status_v1` says `"fp":{"state":"on"}`.
- **`cfm_geo_table`: the table is there before the first request.** After a
  restart or a hot upgrade the workers served for a moment without it, and CFM's
  Lua and daemon answered instead. Now one worker loads it before any of them
  takes a connection (about 1 s at most; a missing or refused file does
  not hold them up). The hot upgrade waits up to 12 s, was 2, for the new
  workers.
- **`cfm_geo_table <file>`: the country and the ASN of every client, from the
  table the cfm daemon builds (NATIVE-GEO.md, G2).** Off by default; CFM's
  `cfm edge geo on` sets it. One worker loads the file into shared memory without
  stopping; `$cfm_geo_cc` and `$cfm_asn` answer from it (`--` and `0`: no
  record; empty: not reported). The module decides nothing from them; CFM does where
  `cfm edge geo native on`. An older cfm-edge
  refuses the directive.
- **The native module says what it is doing (`cfm_native_status_v1`).** For
  now the country and ASN table: on or off, from which databases and of which
  date, when it was loaded, its memory, the last trouble and whether it still
  stands. CFM's Lua reads it; no visitor data is in it.
- **`cfm_certs_shadow ... callback=on`: the native certificate store answers
  a handshake before the Lua (phase 4a, NATIVE-CERTS.md).** Off by default.
  The Lua's store stays loaded and gets every handshake the native one
  passes: 1 in 64 on purpose, an unknown name, an empty, damaged or outdated
  store, an expired certificate. Two workers dead in the native code within
  10 minutes turn it off until `callback=` is switched off and on. It also refuses at load a pair whose key is not its
  certificate's. lua-nginx-module gets a second patch (the hook); the
  package's downgrade guard removes `callback=` for an older cfm-edge.
- **`cfm_certs_shadow ... callback=on alone=on`: the native store without the
  Lua's behind it (phase 4b).** Off by default, and to be turned on only with
  a CFM whose Lua store asks `cfm_certs_alone_v1` (an older one keeps its
  store loaded, but is not asked while the native store is behind its file). A store behind its file
  goes on serving; one that is empty, damaged or shut off by the breaker
  wakes the Lua's. After a restart or a hot upgrade the workers load the
  certificates before they take connections. The downgrade guard removes
  `alone=` for an older cfm-edge.
- **`cfm_certs_shadow ... own=on`: certificates without the Lua (phase 4c,
  step A).** Off by default, and to be turned on only with a CFM that has
  `cfm edge certs own`. cfm-edge's own callback answers on every TLS server
  and the Lua's is never asked; a name without a certificate gets the
  server's own. When the store cannot serve the node, `cfm_certs_own_v1` says
  so and CFM hands the node to the origin. Two workers dead on the same
  certificate now set only that one aside; other sites go on. The downgrade
  guard removes `own=` for an older cfm-edge.
- **The native WAF engine is engine 15: rule 701 (SSRF) as CFM narrowed it.** A stack
  trace in a scanner's report, a post's link to a file on its author's own PC and a phone
  number (`tel://`) are no hit any more. The load line in the error log says `engine=15`.
  The rule stays in shadow; with a CFM from before that it is compared as before.
- **The native WAF engine is engine 14: it has what CFM's last ten rules need** (337, 418
  to 420, 501, 502, 510 to 512, 531): who the client is, the module's own body facts,
  logins and XML-RPC, a wishlist's link. The rules that count logins are told by a new
  call, `cfm_waf_rate_v1`, which keeps its counts in 576 KB of shared memory; an IPv6 client is
  its /64, as CFM's Lua gives it. The load line in the error log says `engine=14`, and
  `cfm_native_status_v1` how many counts were given up for want of room (`"rate_lost"`).
  Nothing changes on a node until CFM ships the rules, and then in shadow.
- **The native WAF engine is engine 13: it has what rules 338, 339 and 10045 need**: PHP,
  or a command that writes a file, inside a second base64; a shell's redirection in the
  query; and a change of YOOtheme's customizer (CVE-2026-154967). The load line in the error
  log says `engine=13`. Nothing changes on a node until CFM ships the rules.
- **The native WAF engine is engine 12: it has what 17 rules on uploads and on how PHP
  reads a body need** (10001 to 10003, 10014, 10016, 10021, 10022, 10024, 10027, 10028,
  10031, 10033, 10038 to 10041, 10044): upload holes of WordPress and Joomla plugins,
  PHP's own multipart bugs, FastCGI records in a body and three Magento CVEs. The load
  line in the error log says `engine=12`. Nothing changes on a node until CFM ships the
  rules.
- **The native WAF engine is engine 11: it has what 28 rules on a request as a whole
  need** (329, 333, 440, 503, 530, 10004 to 10011, 10013, 10017 to 10020, 10025, 10026,
  10029, 10030, 10034 to 10037, 10042, 10043): PHP objects, admin actions sent from another
  site, crawlers in a shop's cart and 23 CVE rules. It reads a request's fields as PHP
  registers them, multipart forms too. None of the 28 runs on an ordinary visitor's
  request. The load line in the error log says `engine=11`. Nothing changes on a node until
  CFM ships the rules.
- **The native WAF engine is engine 10: it has what 24 rules on a request's query and
  body need** (301, 303, 304, 305, 307, 309, 318, 319, 322 to 328, 330, 331, 334, 601, 605,
  606, 611, 701, 702): SQL injection, PHP wrappers, XML entities, Log4Shell, reverse
  shells, scripts in a form and the like. CFM's Lua gives it the first 32 KB of the body,
  which it already holds. An older CFM gives none, and those rules then say nothing. The
  load line in the error log says `engine=10`. Nothing changes on a node until CFM ships
  the rules.
- **The native WAF engine is engine 9: it has what 14 rules on a request's query
  need** (101, 302, 306, 310, 312 to 317, 320, 332, 335, 801): paths that climb out of
  their folder, script tags, serialized objects, commands and PHP code in a parameter,
  scanners' markers, debug switches. The query is decoded once for all of them, and only
  when one of them may match. The look that skips the rules a request has nothing
  for now reads their regular expressions too: a visitor's page runs hardly any rule, so
  37 of them take the time 23 did. The load line in the error log says `engine=9`. Nothing changes on a
  node until CFM ships the rules.
- **The native WAF engine is engine 8: it has what the other 17 rules on a
  request's line and headers need** (102, 103, 201, 202, 308, 321, 411, 603, 604, 607
  to 610, 613, 10012, 10023, 10032): scanners' and empty User-Agents, header floods,
  odd Content-Types and ranges, requests two servers may read apart. A hit can now
  carry a number (a score, a length). The longest request the edge takes (512 KB of
  headers) is read by all of them. A rule that a request has nothing for is not
  run, so the rules cost an ordinary request a few microseconds. The load line in the error log says
  `engine=8`. Nothing changes on a node until CFM ships the rules.
- **The native WAF engine is engine 7: it can answer for a request without a
  body** (phase 3, NATIVE-WAF-REQUEST.md). CFM's Lua will ask it once per request,
  about the path, the host and the headers; it has what rules 104, 336, 410, 413, 602
  and 612 need (files with secrets, webshell names, scanners' User-Agents, sites
  asked for by address, browsers without their usual headers). If one of these
  rules ever panics, that rule goes unanswered and CFM's Lua decides; the
  worker lives, and the error log gets a `[crit]` line. CFM can ask which rules a
  worker loaded (`cfm_waf_loaded_v1` without a set), so a rule the engine left out
  is never taken for one that found nothing. The load line says
  `engine=7`. Nothing changes on a node until CFM ships the rules.
- **The native WAF engine is engine 6: it has what rules 401 and 414 need** (the
  names of uploaded files, and the names inside an uploaded zip). CFM can then carry
  those two in its rules file, in shadow first; CFM's Lua still decides. The load
  line in the error log says `engine=6`. With the rules a node has today the engine
  costs what it did. Nothing changes on a node until CFM ships the rules.
- **The native WAF engine is engine 5: it has what rules 403, 404, 405, 412, 417
  and 439 need** (PHP shells and hidden code in a request body, scored; an image
  upload that opens with PHP or a script). A rule can also pick its requests by
  the type PHP reads the body as, and its files by type or extension. CFM can then carry those
  six in its rules file, in shadow first; CFM's Lua still decides. The load line
  in the error log says `engine=5`. With the rules a node has today the engine
  costs what it did. Nothing changes on a node until CFM ships the rules.
- **The native WAF engine is engine 4: it has the checks rules 431, 433, 435 and
  436 need** (PHP code that hides the names of the functions it calls, in the
  first 2 KB of a POST body). CFM can then carry those four in its rules file, in
  shadow first; CFM's Lua still decides, and all four only log. The load line
  in the error log says `engine=4`. Nothing changes on a node until CFM ships
  the rules.
- **The native WAF engine is engine 3: it has the two checks rule 415 needs**
  (PHP or JSP code in an uploaded file, in the body's first 16 KB). CFM can then
  carry that rule in its rules file, in shadow first; CFM's Lua still decides.
  The load line in the error log says `engine=3`. Nothing changes on a node until
  CFM ships the rule: 402, 416 and 426 run as before.
- **The native WAF engine looks for every rule's strings in one pass over the
  body.** The cost of a clean request no longer grows with each rule CFM adds:
  with 40 more rules a 300 KB upload takes 0.1 ms instead of 2.7. Rules 402 and
  416 answer as before, 3 to 7 µs a request instead of 4 to 20. The rules
  file does not change.
- **The native WAF engine is engine 2 (last of four steps, NATIVE-WAF.md).** It
  has the two checks rule 402 (PHP, JSP or ImageMagick code in an upload)
  needs, so CFM can carry that rule in its rules file, in shadow first. The
  load line in the error log says `engine=2`. Nothing changes on a node until
  CFM ships a rule for it: 416 runs as before.
- **The native WAF engine can search the whole body (engine 2, third of four
  steps, NATIVE-WAF.md).** A rule with `"scope": "whole"` looks for its strings
  in every byte of the body, an uploaded file or a form field as they stream
  past (an archive inside an upload is not unpacked, nor searched as a file), not
  only in the first 32 KB, and says whether a match ended past them
  (`past=1`). Nothing of the body is kept, and it costs 1 to 7 ns a byte (14 at
  worst, on a file of line ends).
  Nothing changes on a node: no rule in CFM's file uses this yet.
- **The native WAF engine has transforms, regular expressions and the other
  value operators (engine 2, second of four steps, NATIVE-WAF.md).** A rule
  can decode a value the way CFM's Lua or Coraza does before it looks at it,
  and match it with a regular expression that runs in linear time. An input
  that makes one too expensive leaves that rule to CFM's Lua (`nr=`). Nothing changes on
  a node: no rule in CFM's file uses this yet.
- **The native WAF engine reads uploads and form fields (engine 2, first of
  four steps, NATIVE-WAF.md).** A rule can now read the body's first bytes, each
  uploaded file, its name and type, and each form field as PHP decodes it, and
  can list several cases, each with its own tag. A rule whose input the engine
  did not have is named (`nr=`), so CFM's Lua decides it. Nothing changes on a
  node: no rule in CFM's file uses this yet, and rule 416 answers as before.

### Changed
- **CFM's WAF rules on a large body cost less.** The decoded text of its first 32 KB is made once a request, not once a rule, and the checks
  behind rules 431, 436 and 444 jump to what they look for. What the rules say is unchanged. CFM's rules 444 and 446 read that far.
- **No WAF rule of CFM has a Lua behind it any more** (its `edge-native/0014`): what the engine does not run, nobody
  does. Nothing changes in the engine. `make bench-waf` compares two checkouts of CFM (`BASE_DIR=`) or two builds
  (`BASE_BIN=`), no longer the engine with the Lua.
- **`make test-nginx` runs its cases side by side.** Nearly all of the suite
  was waiting, one case after the other: about 13 minutes, now about one on a
  4-CPU host. `TEST_NGINX_JOBS=` sets how many at a time. A run also fails now
  when any case of any file did not run (a forgotten `--- ONLY`, for one).
- **`make test-all` tests every image side by side.** The package is installed
  once per image, and smoke and cfm-conf each run in a fresh container of it
  with no network but loopback, so their ports never meet, nor a service of
  the build host. With the suite above: about 24 minutes, now under 4 on a
  4-CPU host. A pass prints one line and what was not tried; the logs are in
  `build/test-logs`. `TEST_IMAGES_JOBS=` sets how many at a time.
- **A damaged certificate blob found by a handshake is checked and loaded
  again at the next tick**, not at the 10-minute recheck and a tick after it.
  A pair a handshake could not parse or set is tried again later, not refused
  for as long as the store holds it.
- **`cfm_certs_shadow`: a shrunk dump that replaces a store that failed its
  check keeps the shrink guard's baseline, and is said at error.** With
  nothing trusted to merge into, the dump is taken (the phase 4 decision of
  2026-12-22, ROADMAP §4). The baseline was kept only when an earlier check
  had failed, not when the checksum failed at the load itself. The new line
  says `the blob before it failed its check`.
- **`cfm_certs_lookup_v1` takes no lock (a phase 4 prerequisite, ROADMAP
  §4).** A handshake's lookup used to take the store's data lock, so a
  lookup that met another worker's lookup or a publish answered BUSY and
  the Lua served (rare: 1 in ~400 windows on earth). In phase 4 nothing is
  left to serve a BUSY. Now the store's state is one word (generation,
  flags, current half), each worker pins the word it reads in a slot of its
  own in the zone's header, and the loader never writes or zeroes a half a
  slot names: it waits for those lookups (microseconds), clears the slot of
  a worker that died in one, and gives up a publish (or puts off zeroing
  the old half, zeroed by a later tick) rather than touch a half a live
  reader is in. A worker that finds no free slot asks again every minute
  (its lookups answer BUSY until then; said at start). The header's
  layout changes (`CFMCERT8`): a reload keeps the zone (same binary), a
  binary upgrade starts a new one as before.

### Fixed
- **An uploaded EPS or PostScript file is far less often refused for a few characters that stand in it by chance** (CFM's rule 418):
  one file of 1 MB in 200, no longer four in five; larger files more often. Images in such a file are written in an alphabet that has
  `<?=` in it, so PHP's short tags now need more PHP beside them there, and in uuencoded files. Every other file, a script's name
  above all, and every form field is read as before. In `body_facts.log` the class of such a file is `ps` or `uu`, no longer `text`. Any
  order of upgrades works.
- **A large upload with base64 in it (a database dump, an export, an SVG with images) is no longer refused by chance.** CFM's rule 418
  took five characters in a row for the name of a known tool: about 1.5 % of files with 4 MB of base64. The name now counts only where it stands
  as a word. In a file's own name it counts as before.
- **`$cfm_body_facts` is not lost when nginx ends an answer with an error page after it began**: a request's bits were read at the wrong place.
- **The native WAF asks its rules about a method in any case.** Its first look left out the
  rules of logins and XML-RPC (501, 502, 510 to 512) for a `PoST`, which they take for a POST.
  nginx refuses such a request, so nothing was missed. The fuzzer found it.
- **A test no longer fails for a bug of its client.** `tests/t/cfm_tls_tuple.t` 3 sends
  two HTTP/3 requests on one connection. Debian 13's curl at times never sends what
  the second one refers to, and waits for ever, with nginx.org's own nginx too. The
  case now uses Debian's `ngtcp2-client`. Nothing changes on a node.
- **The certificate store loads again when a worker is killed while loading
  it.** With nothing loaded yet (a restart), a worker stopped in the middle, by
  the kernel's out-of-memory killer for one, left the store empty until the
  daemon's file changed, and the node behind its origin. The file is now tried
  again, three times in all.
- **`cfm_certs_shadow ... alone=on`: every worker asks for the Lua's store at
  once when the file holds no usable certificate.** A worker that started just
  after another had loaded such a file waited 3 more intervals before it said
  so. `own=on`, which every node runs, was never affected.
- **`cfm_certs_shadow`: no more false `pid N has held the claim over 300s:
  nothing loads until it lets go`.** Two short collisions with the same
  worker, ten minutes apart, were counted as one long hold (seen on virgo,
  2026-12-23; the worker was idle and the store loaded normally). Now only a
  worker that is in the way at every check for 5 minutes is reported. Only
  the message was wrong: nothing about loading or serving changes.
- **The body facts read the Content-Type as PHP does behind Apache.** Apache
  trims the white space around each line and joins repeated lines with `, `;
  the scanner took the first line as sent. One tab after the boundary, or the
  boundary on a second line, was enough: PHP saved the file, and the facts
  said there was none. CFM's rule 419 then did not see it, and 418 could at
  most log it.
- **The body facts see a file hidden behind `MAX_FILE_SIZE`.** PHP stops
  reading a file over that form field's value and looks for the next part from
  the middle of it, so a second file placed exactly there was saved by PHP and
  was not in the facts (rules 418 and 419). The facts now list it next to the
  file around it, which is still reported whole.
- **One request can no longer make the body scanner hold ~80 MB.** Every
  listed part kept its whole name, up to 64 KB, for as long as the client kept
  the request open; a hundred such requests could exhaust a node's memory.
  Names are cut to 256 bytes: the same body holds under 1 MB.
- **A body of tiny fields costs the scanner a quarter of the CPU** (half when
  each holds a marker). `a&a&a&...` took twenty times a plain byte's time,
  enough for ~80 Mbit/s to fill one worker. The facts line of a body of
  thousands of files no longer holds a worker for 40 ms.
- **64 KB of spaces in front of a field name no longer hide a file from rule
  419.** PHP drops them and saves the file; the scanner lost the name and
  ranked the file behind a few hundred decoy fields.
- **Decoy files no longer push a shell off the facts line.** 19 odd-looking
  uploads in front of one with PHP past 32 KB filled the 4 KB line, and rule
  418's block became a log line. The files 418 blocks on are now written
  first, after those of 419.
- **Three more ways past rule 418's block are closed.** On a vhost that
  excludes rule 419, some 19 files that 419 blocks on filled the facts line and
  left out a real shell behind them: one file of each rule now goes first. On a
  node whose `cfm_body_max_uploads` is near PHP's own `max_file_uploads`, such
  files could also use up the places for listed files, and the shell was only
  counted: the first file 418 blocks on is now always listed. And a file
  with ten webshell names early and its only PHP past 32 KB lost the mark that
  says "past 32 KB" once the line was full. In all three, 418 only logged. The
  line's format is the same; CFM needs no change.
- **A shell glued into a file that looks like an archive is seen.** The scanner
  skips archives; PHP may read a second file from inside one that is over its
  own `upload_max_filesize`. The request's own boundary inside an archive now
  ends the skip, so rule 418 sees the PHP after it.
- **The body facts scan a text field that starts like an archive.** The first
  bytes of a zip, gzip or bzip2 in front of a shell made the scanner skip the
  field. Files that are archives are skipped as before.
- **`cfm_certs_shadow`'s `loaded` line says `parse_ms=` on the blob path
  too.** Under `parse=on` a load that takes the daemon's blob parses its
  pairs as well, but its line said `parse_ms=-`, which reads as if the parse
  were off (seen on the earth canary, 2026-12-21).
- **`cfm_certs_shadow` takes any number of parameters.** It allowed the path
  and three (`NGX_CONF_TAKE1234`), so `interval= serve= blob=` left no room
  for `shrink_hold=` or `parse=`: `-t` failed with "invalid number of
  arguments". A rollback to an older cfm-edge still needs the drop-in cut
  back to three parameters (the package's guard removes `parse=` itself).

### Added
- **`cfm_certs_shadow ... parse=on;`: every pair parsed with OpenSSL at load,
  as the Lua's `store_pair` (a phase 4 prerequisite, ROADMAP §4).** Off
  unless set. The same calls as lua-nginx-module's `parse_pem_cert` (the
  whole chain) and `parse_pem_priv_key` (no password: an encrypted key does
  not parse), entry by entry as the Lua's `store_pair`: a name keeps the
  dump's last entry that parsed; one with none is refused (a warn line names
  it) and keeps its current pair (keep_old). No lookup flag is set for it
  (the Lua refuses the same pair per name, so 3a/3b go on for the rest); the
  `loaded` line counts such entries in `fail=` as the Lua does and gains
  `kept=` and `parse_ms=`. Each process parses a pair once (cached by
  content); a reload that changes `parse=` re-reads the file. A kept pair no
  longer sets MERGED (the reload re-read comes from a header word). The
  zone's header is `CFMCERT7`. Under `blob=on`, a daemon's blob with a pair
  that does not parse is not used. The exported `cfm_certs_parse_v1` says a binary
  reads `parse=`; the package's downgrade guard removes a `parse=` an older
  binary cannot read, `%check` and `smoke.sh` require the symbol, and
  `cfm-conf.sh` runs CFM's config with `parse=on`.
- **The native WAF engine, phase 1 (`cfm_waf_rules`, NATIVE-WAF.md).** A new
  crate, `modules/cfm_waf` (its own strict JSON reader, no new dependency:
  `aho-corasick` at cfm_body's pin), reads CFM's rules file, and `ngx_cfm`
  answers `$cfm_waf_hits` for each request whose body was read whole. It
  decides nothing and is off without the directive. Each rule may carry its
  `name` (CFM's nickname for it, one rule per name) and a `description`, for
  excludes, searches and the CLI; neither is matched on. Engine 1 runs rule 416
  (a body that is a PHP file) through the body's first 256 raw bytes; the
  rest of the schema is reserved (such a rule is left out, its Lua decides).
  A bad or missing file loads nothing and never fails `-t`; the load line
  (warn, so `-t` prints it) carries the file's sha256 and `not_loaded=` for CFM's deploy.
  `cfm_waf_v1` / `cfm_waf_loaded_v1` are exported for CFM's Lua and guards
  (`%check` and `smoke.sh` check them). Tests: `cargo test`, `make
  fuzz-waf`, `tests/t/cfm_waf.t`.
- **`cfm_certs_shadow` keeps a refused name's current pair, as the Lua's
  `keep_old` (a phase 4 prerequisite, ROADMAP §4).** A name whose entry the
  dump refuses (no PEM, or one of the wrong shape) keeps the pair the current
  store holds for it instead of going to nginx's default certificate, unless
  another entry of the dump holds it; a warn line names what was kept. Under
  `blob=on`, a complete dump with refused entries over a loaded store is
  parsed, since the daemon's blob does not name them (the fleet's dumps have
  none). The native check is the PEM's shape, not an OpenSSL parse: a pair
  that has the shape and does not parse is not kept yet. A generation with
  a kept pair is MERGED (not the file's alone), so a reload re-reads the
  file and keeps the pair again; a failed check, an untrusted half or a new
  zone keep nothing. `cfm_certs` gains `BlobView::get`,
  `Index::keep_old_from_blob` (only the kept pairs are copied),
  `Index::build_owned_failed` / `keep_old`, and `examples/encode.rs` writes
  the new clean blob fixture the tests use.
- **`cfm_certs_shadow` holds back a sudden shrink, as the Lua does
  (`merge_shrink`; a phase 4 prerequisite, ROADMAP §4).** A complete dump
  with under two thirds of the names of the last complete dump taken (at
  least 3 before) is merged into what is loaded instead of replacing it, from
  the parse and from the daemon's blob alike; the `loaded` line says
  `mode=merge_shrink` and a warn line gives both counts. A shrink that lasts
  `shrink_hold=` (new parameter, default `1h`) is taken: the file is read
  again and replaces. The hold is kept across a reload (not across an edge
  restart or hot upgrade, a new zone); a dump back to its size ends it, and
  so does an incomplete dump that is not a shrink (as in
  the Lua); a reload during a hold merges an incomplete file too. Under 3b
  nothing changes for a visitor: a merged native
  store is not clean (MERGED), so the Lua's own store keeps serving, as it
  does under its own `merge_shrink`. The zone's header is `CFMCERT6` (three
  words added): a reload with an older binary's zone is never in question
  (a binary change starts a new zone).
- **`cfm_certs_shadow ... blob=on;` loads the cfm daemon's certificate
  blob in place of parsing the JSON (phase 3c, step 3; ROADMAP §4).** Off
  unless set. A blob bound to the file just read (the manifest's size and
  sha256), read through the same checked directory, that opens at the
  manifest's version and holds a name is published as it is (`blob=used` on
  the `loaded` line), or merged into what is loaded for an incomplete dump.
  No manifest, an unbound one, or any failed check parses the file as
  before (and compares, step 2), the reason logged at warn. The exported
  `cfm_certs_blob_v1` says a binary reads `blob=`; the package's downgrade
  guard (`certs-serve-guard-<V>-<R>.sh`) now removes a `blob=` an older
  binary cannot read, judged apart from `serve=`. `%check` and `smoke.sh`
  require the symbol.
- **`cfm_certs_shadow` compares the cfm daemon's certificate blob with its
  own reading of the JSON (phase 3c, step 2; ROADMAP §4).** When the daemon
  writes `dump.blob` and `dump.manifest` next to `dump.json` (CFM's
  sslcollector, from 2026-12-19), each load also reads the manifest; if it is
  bound to this `dump.json` (its size and sha256), it reads the blob it
  names, with the same trust checks as the JSON, and compares it byte for
  byte with this JSON's own encoding, before any merge. The `loaded` line
  says `blob=same|differs|mismatch|unbound|replaced|noblob|none|bad` and
  `blob_ms=` (what loading from the blob would cost instead of the parse,
  a lower bound); a difference is logged at error with what differs. Nothing is loaded from
  the blob yet; with no manifest (an older CFM) it is `blob=none` and
  nothing else changes. SHA-256 is OpenSSL's, already in the binary.
- **`$cfm_hdr_names`: the request's header names in arrival order**
  (`patches/nginx/0007`). Lower-cased and joined by `:`, at most 100: the
  list CFM's `log-cfm.lua` reads today through lua-nginx-module's internal
  FFI (`ngx_http_lua_ffi_req_get_headers`) for its header-order reading,
  because `ngx.req.raw_header()` refuses HTTP/2. That FFI is not a public
  API, and a lua-nginx-module bump could turn the reading off silently. The
  variable gives the same list from nginx itself; what CFM does with it (the
  names it skips, the hash) stays in its Lua, which compares the two in
  shadow first. It decides nothing, is computed only when read and never
  cached. `:` and not `,`: nginx never keeps a `:` in a name, while a `,`
  can stay in one under `ignore_invalid_headers off` (independent review).
  `tests/t/hdr_names.t` compares it with the FFI over HTTP/1.1, HTTP/1.0,
  HTTP/2, the cap and a header Lua adds after a first read. On HTTP/3 the
  FFI puts a `host` first (from `:authority`); the variable has `host`
  only where the client sent a Host header, where it sent it. An older CFM
  never reads it.
- **`$cfm_body_facts` says which markers ended past the 32 KB window.** A
  part's markers are followed by `+past_<marker>` for each with an
  occurrence beyond it, and the head carries `pm=1` after `past=1`
  (`modules/cfm_body/README.md`). The body-wide `past=1` alone let CFM's
  rule 418 count a post whose `<?php` sits in the first 32 KB, which the Lua
  rules read and pass, as soon as any later marker ended past them
  (independent review of the 418 promotion, so 418 blocks files only until
  CFM reads this). `past_` means some occurrence ended past the window, not
  that none came before (a second `<?php` block late in an article is
  marked), and it speaks for the listed parts only (`drop=` / `hidden=`
  mean unknown). An older CFM takes `past_*` for unknown markers and reads
  the rest as before. A compact token keeps a past marker of each kind
  first, so 32 KB of webshell names cannot take the slot of a late `<?php`
  (second independent review). `tests/past_markers.rs`, Test::Nginx
  `cfm_body.t` TEST 10 and 26, and the fuzzer under a 16- and a 200-byte
  window, which also checks the compact token keeps a past PHP-context
  marker.
- **The body scanner reads up to 1000 files of one body
  (`cfm_body_max_uploads <n>;`, default 1000).** (Since then every file is
  read by default: see Security above.) It took PHP's default
  `max_file_uploads` (20) and left every later file unread; a host that
  raised it (earth's ea-php82: 50) stores files the scanner never read, so
  a shell sent as the 25th file had no markers and no `~mm` in
  `$cfm_body_facts` and CFM's rule 419 (which blocks) could not see it.
  The default is the most the directive takes, not a host's value:
  `max_file_uploads` is `PHP_INI_PERDIR`, so a tenant's `.user.ini` or
  `.htaccess` raises it for its own directory and no host-wide reading
  bounds it (independent review of the CFM side, which first read the
  host's configs). The directive (http, server or location; 1 to 1000)
  lowers it where no PHP takes more. With more files than
  fit in the 4 KB line, the files rule 419 blocks on now rank first
  (`cfm_body::rule419`, against the fixture `tests/fixtures/rule419.txt`
  that CFM's Lua runs too), so one is always in the line: 127 decoy files
  with short tokens could otherwise push the shell out. The compact token
  of such a part keeps what the rule decides on (a context marker, a call,
  a superglobal) before the rest of its markers: in plain order the short
  tag and seven calls could take the eight slots and drop the superglobal
  (independent review). `tests/t/cfm_body.t`
  23–25, `tests/summary_budget.rs`, `tests/rule419.rs`, the fuzz target's
  invariants.
- **A downgrade no longer leaves the edge unable to start over the
  certificate store's `serve=`.** When another cfm-edge replaces this one
  (rpm preun, .deb postrm `upgrade`) and the binary now installed lacks
  `cfm_certs_serve_v1`, this build's
  `/usr/lib/cfm-edge/certs-serve-guard-<version>.sh` removes every `serve=`
  from `/etc/cfm-edge/cfm-certs.conf` (outside comments; the rest of the
  file, its mode and owner stay), so the older binary's config test, its
  restart and every reload pass, and the store goes back to shadow. A
  removal takes `serve=` out too (a later older install will not meet it).
  A newer binary changes nothing; it never fails the transaction. Verified
  by a real downgrade to 20261218.110632 on EL8/9/10 and Debian/Ubuntu. Not
  covered: a transaction without scripts, a downgrade FROM a build without
  this guard (20261218.150211 and older: CFM's guard before every start
  covers the cold start), a hand-quoted `"serve=on"`.
- **The certificate store's groundwork for 3b, off by default** (ROADMAP §4,
  3b design reviewed twice):
  - **A faster lookup.** It opens a generation its worker already found
    good without the full check (`BlobView::open_trusted`: the O(1) header
    and table bounds only, every read still bounds-checked). The first
    lookup of a new generation checks it in full. A generation found bad
    (by that check or by the worker's `verify`, the 10-minute recheck
    included) answers `-5`. Same symbol, same answers: `open` is
    `open_trusted` plus the per-entry loops, and a new fuzz leg checks that
    `open_trusted` never panics on any bytes and answers as the index the
    blob decodes to.
  - **`opts` bit 2:** copy no PEM, only the version and the matched name
    (an older binary answers `-6`).
  - **`serve=on|off`** on `cfm_certs_shadow`, off when absent;
    `cfm_certs_serve_v1()` says it in each worker, and each worker logs
    it at start. Nothing serves from the store yet: CFM's Lua reads the
    switch in its own, later, change. An older cfm-edge refuses the
    parameter at `-t`, so turn it off before a downgrade.
  - **The flip stores the generation before `active`.** A loader killed
    between the two leaves the old half under a new generation (checked
    in full before it is trusted), never the new half under an old one.
  - `smoke.sh` and `%check` check the new symbol.
- **`cfm_certs_lookup_v1`, the certificate store's lookup for LuaJIT's FFI
  (phase 3a, ROADMAP §4).** Exported from every build, it answers one SNI as
  the edge Lua's `set_cert` does (normalised, exact then the longest
  wildcard) from the shared store, under its data lock taken with a
  try-lock: it copies the store's version, the matched entry's name, the
  certificate PEM and, if asked, the key PEM into the caller's buffer, and
  says whether the match was exact or a wildcard and whether the current
  blob came from a merge. Anything but a hit or a miss (not configured,
  busy, nothing loaded, a short buffer, a damaged blob, bad arguments)
  means "not asked". No pointer into shared memory leaves the call; the ABI
  is versioned by the symbol's name. Nothing calls it yet: CFM's
  `sslcollector.lua` will ask it on a sample of handshakes and log a
  disagreement, still serving from its own store. `smoke.sh` and `%check`
  fail a binary that does not export it.
- `cfm_certs_lookup_v1`'s `flags` also says when the store's current blob
  came from a dump that said `complete: false` (bit 2, also when it
  replaced: after a reload, or on the first load) and when a pair of its
  dump was refused (bit 4). CFM's Lua skips its comparison on any bit;
  before, only a merge (bit 1) was said, and a replaced incomplete dump
  read as comparable (false "native=miss" lines after a reload). A reload
  now also re-reads a blob from an incomplete dump, as it does a merged one.
- **`cfm_body`: the marker `b64_php`**, base64 of `<?php` (`PD9waHA`), the
  start of a PHP payload smuggled in base64. CFM's rule 438 looks for it, and
  the body facts did not carry it: on 2026-12-17 the WAF's prefilter
  measurement counted 438 hits on bodies whose facts had no marker (a
  Jetpack backup helper, an admin-ajax save). The marker is found anywhere
  and in any case, so it is wider than 438 in what the parser scans. 438
  reads the raw body, so it still sees some bytes the facts never mark:
  what PHP never reads (a part header other than Content-Disposition /
  Content-Type, a part PHP skips, the multipart preamble and epilogue), a
  part or field whose first bytes are an archive (zip, gzip, …: never
  scanned), and a part past the 256th (`max_parts`, counted but not
  listed). The `<?=` and `<? ` forms (`PD89`, `PD8g`) are not markers: four
  base64 characters collide with ordinary data. Facts only, no CFM change
  needed.
- **`cfm_body`: two new kinds of marker in the body facts.**
  - The request superglobals (`sg_get`, `sg_post`, `sg_request`,
    `sg_cookie`, `sg_server`, `sg_files`, `sg_globals`).
  - The short open tag when PHP follows it (`php_short`: `<?`, white space,
    then `$`, a call or a statement such as `echo` / `eval`; never `<?php`,
    `<?=` or `<?xml`).

  A shell with no function name (`$f = $_GET[1]; $f($_POST[2]);`) or one
  opened with `<?` past 32 KB left no marker before. Facts only: CFM's rule
  418 is narrowed on them in a later change.
- **`cfm_certs_shadow`: the native certificate store, phase 1 (shadow).**
  A new directive of `ngx_cfm` (http block, off unless set; without it no
  zone and no timer). With `cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json;`
  one worker reads the cfm daemon's certificate snapshot when it changes,
  with the edge Lua's own rules (the new `modules/cfm_certs` crate, no
  dependency), into a shared-memory zone, and every worker checks what it
  reads there. It serves nothing: the Lua still chooses every certificate.
  The log lines (`ngx_cfm: cfm_certs_shadow: loaded ver= ...` at warn) are
  for comparing against the Lua's `[sslcollector] ingest` lines on a
  canary (ROADMAP.md §4). `make fuzz-certs` fuzzes its reader.
- **check-deps watches the Rust side.** A newer stable Rust than
  `RUST_VERSION` is reported (never bumped: a toolchain is a reviewed
  change), and every crates.io package in `modules/ngx_cfm/Cargo.lock` is
  checked against the RustSec advisories through OSV. A vulnerability or an
  `unsound` advisory is a SECURITY finding (exit 4): the workflow stays red,
  even next to a bump PR, until a reviewed `Cargo.lock` update or a dated
  exception in `modules/ngx_cfm/advisories.ignore`; an unmaintained crate is
  a note. Build-time crates (bindgen) count too. A failed or partial OSV
  answer is an error, never "no advisory", and a failed check now turns the
  job red even while another pin is behind. The bump PR's title says
  SECURITY only for an nginx fix on our line, and an nginx fix that exists
  only on a newer line now keeps the job red even when another pin is
  bumped. Python 3.7+ (the lock is read without tomllib).
  `tests/check-deps_test.py` runs in `make lint`.
- **`CFM_EDGE_ASAN=1`: an AddressSanitizer build on a nginx without its pool
  allocator**, for the Test::Nginx suite in a container (`make package deb
  test-nginx CFM_EDGE_ASAN=1`, `ngx_cfm` included). nginx's
  pool hides overruns and uses after free from ASan; openresty's no-pool
  patch gives every allocation its own malloc. The suite fails on any ASan
  report. Release `.asan`: `make sync` refuses it, and it never goes on a
  node. No package that ships changes. `tests/cfm-conf.sh` (CFM's real
  config and Lua) runs on it too, with the same report check.
- **`tests/cfm-conf.sh` sends a traffic mix through CFM's real config** on
  every build: WAF payloads (SQLi, XSS, traversal), a 6 KB URI and cookie,
  60 headers, the challenge, verify and cache locations, chunked and
  multipart uploads, HEAD / OPTIONS / PROPFIND, on HTTP/1.1 and h2, and raw
  requests (no Host, a bad Host, an upload cut halfway). Every request must
  get an answer; a worker crash fails it.
- **Test::Nginx cases for `ngx_cfm`** (`tests/t/cfm_body.t`): every way a body arrives (Content-Length,
  chunked, delayed pieces, HTTP/2 DATA frames, unbuffered proxying, an
  `error_page` redirect, `ngx.exec`) must give the same `$cfm_body_facts`;
  a cut body `partial=1`; off, a GET, a 403 and a 413 `-`.
- **Test::Nginx suite for the patches** (`tests/t`, `make test-nginx`, and in
  `make test-all` and CI on Debian 13). It sends cases curl cannot:
  - **`$cfm_h2fp`**: hand-written HTTP/2 prefaces (Chrome- and
    Firefox-shaped, empty, a PRIORITY frame split across reads, the caps, a
    second request);
  - **`$cfm_tcpfp`**: empty on a PROXY protocol listener and a UNIX socket,
    and kept on keepalive;
  - **`$cfm_tls_rtt`**: nginx's own proxy_ssl as the client, a full
    handshake and a resumption on TLS 1.3 and 1.2.

  Test::Nginx is pinned in `versions.env` (`openresty/test-nginx` v0.32 by
  commit) and watched by check-deps. Its Perl modules come from Debian's
  signed archive. No package contains it.
- **`make fuzz-body`: libFuzzer + AddressSanitizer on the `cfm_body`
  parser** (`modules/cfm_body/fuzz`). It checks that the scanner never panics,
  gives the same facts however a body is cut into chunks, and writes a
  well-formed facts line, and it exercises the C ABI the way `ngx_cfm` calls
  it. Build tooling only: no package contains it.
- **`ngx_cfm` module, Rust, off by default** (`modules/ngx_cfm`; first a
  canary-only `CFM_EDGE_RUST=1` build, in every build since: see Changed).
  `cfm_body on;` reads every request
  body, whole and as it arrives (chunked, HTTP/2, HTTP/3 alike), through the
  `cfm_body` scanner, and puts its facts in `$cfm_body_facts` for an access
  log: parts, PHP's field keys, file classes, markers and whether a marker
  lies past the WAF's 32 KB window, `partial=1` for a body cut short. It
  decides nothing. Off, it installs no filter and no log handler, and
  `%check` fails a binary without the module. The Rust toolchain is pinned in `versions.env`
  (sha256 + the Rust release key in `keys/rust/`) and the crates are
  vendored from `Cargo.lock`.
- **`$cfm_tcpfp`: the client's TCP SYN** (`patches/nginx/0004`), for CFM's
  stack-consistency readings next to JA4 and `$cfm_h2fp`. The format is
  `WINDOW_OPTIONS_MSS_WSCALE|TTL|FLAGS`: JA4T, plus the TTL as received and
  `d` (DF) / `e` (ECN) / `-`. The SYN is the operating system's own, so a
  relay that carries TCP shows its own stack under a client's UA. It is read
  once per connection (`TCP_SAVE_SYN` on the HTTP listeners, one
  `getsockopt` after accept), and it is empty on HTTP/3 and when the kernel
  kept no SYN (a SYN cookie). Nothing is refused.
- **`$cfm_tls_rtt`: the handshake's round trip, through TLS and through TCP**
  (`patches/nginx/0003`), for CFM's relay reading: a CONNECT or SOCKS proxy
  carries the TCP connection but not the TLS session, so the kernel's RTT is
  to the proxy while the TLS round trip reaches the real client. Format
  `tls_us/tcp_srtt_us/tcp_rttvar_us/retrans`, read once per connection at the
  client's Finished (the one client record that cannot be sent before the
  server's flight arrives); empty before that and
  on HTTP/3. The TLS figure includes the client's own handshake work, so it is
  compared with the TCP one, never read alone. Nothing is refused.
- **`$cfm_h2fp`: the client's passive HTTP/2 fingerprint**
  (`patches/nginx/0002`), for CFM's stack-consistency readings next to JA4.
  It is Akamai's format plus one field:
  `SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_HEADERS|HEADERS_PRIORITY`, read from
  the frames before the first request and from that request's HEADERS frame,
  then frozen, so every request on a connection reads the same value. It is
  empty on HTTP/1.1 and HTTP/3. Nothing is validated or refused differently.
  The record has a fixed size: at most 16 settings, 8 PRIORITY frames and 8
  pseudo-headers, and anything more only sets a truncation mark. Tested under
  AddressSanitizer with:
  - 1 000 settings in one frame;
  - 50 PRIORITY frames;
  - a preface written one byte at a time;
  - an unknown pseudo-header.

  The smoke test checks the shape on HTTP/2 and the empty value on HTTP/1.1.
- **The raw ClientHello extensions, for CFM's real JA4**
  (`patches/openssl/0001`). OpenSSL's own ClientHello accessors return only
  the extensions OpenSSL knows. That drops what real browsers send and OpenSSL
  does not implement (record_size_limit, delegated_credentials, ALPS, ECH),
  and those are exactly the extensions that tell Firefox from Chrome. The patch
  adds `cfm_SSL_client_hello_get0_extensions_raw`, the extensions block as the
  client sent it, which CFM's `cfm_ja4.lua` reads over the FFI in
  `ssl_client_hello_by_lua`. It is read-only: the block OpenSSL already keeps
  for the ClientHello callback, with no new parsing in C. The smoke test
  sends a hand-made hello carrying GREASE, 28 and 17613 and checks that all
  three reach the hook. Without this build, CFM writes no JA4 at all.
- **`make deb`: a .deb for Debian 12+ / Ubuntu 22.04+**
  (`cfm-edge_<v>-<r>_amd64.deb`). It is the shipped EL8 rpm repacked, not a
  second build, so Debian runs the very binary the EL8 build checked.
  - **No dpkg conffile.** CFM rewrites `/etc/cfm-edge/nginx.conf`, so a
    conffile would stop every `apt upgrade -y` at dpkg's question. The
    defaults ship under `/usr/share/cfm-edge/defaults/`, and postinst seeds
    `/etc` the way the rpm's `%config(noreplace)` does: a missing file gets the
    default, an untouched one the new default, an edited one stays, with the
    new default beside it as `.dpkg-dist` when it changed.
    `packaging/config-files.list` is the one list for both packages
    (`tests/config-files_test.sh` in `make lint`).
  - **The upgrade restart** runs from a dpkg trigger, at the end of the dpkg
    run, like the rpm's posttrans: the same `upgrade-restart.sh`. The unit is
    never enabled or started by the package.
  - Depends on `iproute2`: `upgrade-restart.sh` reads the edge's listen with
    `ss`, and without it a restart would read as failed and leave CFM's DNAT
    off. Depends on `procps`: the unit's `ExecReload` runs `/bin/kill`, which
    a minimal Debian does not have, so every reload (CFM reloads the edge on
    a cert or config change) would fail. `curl` is recommended (its serve
    check); `cfm` is only suggested, so installing the edge does not pull in
    the daemon (the rpm does not either).
  - postinst creates `/run/cfm-edge` itself when there is no
    `systemd-tmpfiles` (a container without systemd), as the tmpfiles line
    says: `cfm-edge -t` opens the pid file and failed without it.
  - Purge removes the seeded files still as installed (an edited one stays)
    and `/var/lib/cfm-edge` (nginx's temp dirs, the sums); the logs stay.
  - The placeholder `nginx.conf` names Debian's `nogroup`
    (`user nobody nogroup;`): Debian has no `nobody` group, and `-t` failed.
- **`make sync` uploads the .deb too**, with the rpm (both are checked before either goes):
  `~/packages/deb` on repo.nixpal.com, which `/root/repos-update.sh` (no
  `--rpm-only` now) adds to the `/debian/` repo. It refuses a .deb that did not
  pass `make test-all` (`dist/deb/.tested`), one that is not the rpm's repack,
  and a filename `~/packages/deb` or `/debian/pool/main/c/cfm-edge/` already
  has. `cfm-edge-checksums.txt` carries both sums.
- **`make test-all` (and CI) test the .deb too**: smoke + cfm-conf on Debian
  12 / 13 and Ubuntu 22.04 / 24.04 (`tools/container-build.sh deb`, images from
  mirror.gcr.io, Docker Hub's library mirror without a pull limit). It repacks
  the .deb from the rpm it tests first, and stamps both (`dist/deb/.tested`).
  The smoke adds the .deb's own checks: the restart trigger, no restart in
  prerm / postrm, no dpkg conffile, `/etc` seeded.
  - The tests name the workers' group (`user nobody nogroup` on Debian /
    Ubuntu, `nobody` on EL): `user nobody;` alone failed there.
  - The QUIC handshake check now skips by the system OpenSSL (< 3.2 has no
    QUIC client: EL8, Debian 12, Ubuntu), not by "EL8"; EL9, EL10 and Debian
    13 run it.
- **`make release`** runs the whole pre-publish chain in order (`lint`,
  `package`, `test-all`), so a release is `make release && make sync`;
  **`make distclean`** also drops the fetched `SOURCES/`.
- **An upgrade now applies itself to a running edge, without refusing
  connections** (`/usr/lib/cfm-edge/upgrade-restart.sh`, run by the rpm's
  `%posttrans`).
  - **Before:** the new binary and unit waited for a restart by hand, so a
    security fix (an OpenSSL CVE) did not apply until then.
  - **The steps, for a running cfm-edge:**
    1. Test the new binary on the live config, inside the new unit's sandbox
       where systemd-run can apply it.
    2. If CFM's web or panel DNAT is on *for cfm-edge*, take it out of the
       path: `cfm edge off`, and continue only when it reads OFF.
    3. Restart, and wait up to 30 s until it serves (it must listen on :9043
       as cfm-edge and answer).
    4. Put it back, with the web DNAT's live priority and ports (an Imunify
       node's `-101` is kept).
  - **What it costs:** while the old workers drain (up to `TimeoutStopSec`,
    90 s, with a long-lived connection open), the sites go straight to the
    origin, with no WAF/challenge. yum waits that long. No connection is
    refused.
  - **It does nothing when:**
    - the edge is stopped;
    - the new binary refuses the config (the old edge keeps serving);
    - the DNAT state cannot be read;
    - the node's cfm has no `cfm edge` (older than 2026.11.20);
    - the DNAT does not turn off;
    - `/etc/cfm-edge/no-upgrade-restart` exists.
  - **Another engine in the path:** a plain restart, and that engine's DNAT is
    never touched.
  - **If the restart fails or never serves:** the DNAT stays off (the origin
    serves) and the script logs a loud warning to the yum output and the
    journal (`journalctl -t cfm-edge-upgrade`).
  - The transaction never fails because of it.

### Changed
- `cfm_certs_shadow`: a reload's old workers are stale as soon as the
  master commits the new configuration (it raises the store's epoch then,
  not only once a new worker starts), and after a publish the header's
  bookkeeping is written right after the flip with the old half zeroed
  last. Together these leave an old worker almost no moment to publish over
  a reload's decision (before: until the first new worker started).
- **`cfm_certs_shadow`: the parse no longer holds the store's data lock.**
  One worker reads and parses a new snapshot under a claim of its own (the
  slab mutex of a small new zone, `cfm_certs_shadow_claim`); the main zone's
  lock is now taken only to make the new half current and zero the old one,
  a few milliseconds instead of the whole parse (~0.5 s on earth). Nothing
  reads the store at handshake time yet; this is the groundwork for phase 3a
  (ROADMAP §4), whose reader takes that lock with a try-lock and falls back
  to the Lua when it is busy. Both locks are freed by the master when a
  worker dies holding one. A new `[warn]`, `not published: the data lock
  stayed busy` (with the holder's pid; said once, then hourly, with a
  backoff up to 5 min between tries), can only appear once a reader
  exists. The old half is now zeroed after the data lock is released, and
  a reload is checked for once more right before the flip.
- **`cfm_certs_shadow`: a reload no longer re-parses the certificate
  snapshot it already holds.** Measured on the canaries (2026-12-17): on
  earth every reload re-read and re-parsed the 60 MB dump (~0.55 s in one
  worker, 18 reloads a day) for the content it already had. Now a reload
  keeps the blob without reading the file when it came from a complete file
  that the path still names; otherwise (a merged blob, a refused file, a
  file that changed since the last check, another `path=`) the next load
  replaces it from the file, as the Lua's new workers seed from it. A blob
  kept this way is not judged again under a changed `owner=` (a refusal
  never evicts what is loaded). A reload that fails changes nothing. The
  `loaded` line ends with `reason=file|reload|check`.
- **`cfm_body`: three rules from the fleet's `kind=parts` reading.** A
  script's name or declared type (`.php`, `.phtml`, `.htaccess`,
  `shell.php.jpg`, `x.cgi.png`, `.user.ini`, `application/x-php`, ...) is always scanned
  and sent to ClamAV whatever its magic, and an image under a `.php` name, or
  a `.php` sent as an image, is `~mm` (a PHP-in-JPEG upload raised nothing
  before). In a known binary format `php_echo` (`<?=`) counts only when PHP
  follows it (`$`, a backtick, `(`, a name then `(`; `@` and `\` may precede them): every bare hit there on
  2026-12-15 was chance bytes, and a PNG-prefixed `<?=`$_GET[c]`?>` is still
  caught. A raw MPEG audio frame (an mp3 with no ID3; not Layer I, which is
  a UTF-16 byte-order mark) is `mp3`, not `bin` (the one false `~mm`).
  Shadow only: nothing reads the facts yet.
- **`ngx_cfm` is in every build, off by default.** The Rust module
  (`cfm_body on;` → `$cfm_body_facts`, shadow) was a canary-only build
  (`CFM_EDGE_RUST=1`, Release `.rust`). After virgo (EL8, `cfm_body on`
  from 2026-12-14 16:42 Athens) and titan (EL9, from 2026-12-15 02:34),
  read on 2026-12-15 15:00 (no worker crash, worker RSS at its baseline,
  the module's own scan time 6.4 s in 12.5 h on titan: 1.3 ms/MB for large
  bodies, ~30 µs a small one), every package has it, and `CFM_EDGE_RUST` is gone
  (`=0` is a make error: no package without the module can reach a node
  whose config turns it on). **Nothing changes on a node that does not turn
  it on:** with `cfm_body` off in every location the module installs no body
  filter and no log handler, so no request enters its code. The canary
  nodes drop their `versionlock` once this package is in the repo; their
  drop-in stays. The build now needs the pinned Rust toolchain and the
  vendored crates (`make sources`, offline build). The binary still needs
  only glibc, pcre2 and zlib (`-static-libgcc`).
- **An upgrade replaces the binary in place, in the path** (nginx's USR2 /
  QUIT, `upgrade-restart.sh`). The new binary takes over the listening
  sockets, the old workers finish their requests in the background, and
  CFM's DNAT never moves: no time out of the path, where the restart took 27
  to 129 s with the origin serving without WAF or challenge. Only while the
  unit is the one the edge started with: the unit now records it at every
  start (`ExecStartPost`, `/run/cfm-edge/unit.digest`: the master's pid
  and a digest of the unit, its drop-ins and systemd's version), because the new
  master keeps the old one's sandbox. Otherwise, and on any failed step, the
  out-of-path restart as before. The first upgrade to this version still
  restarts (the running edge has no record).
  `/etc/cfm-edge/no-hot-upgrade` keeps the restart only.
- **`tests/cfm-conf.sh` tests CFM's `configs/cfm-edge.conf`**, the config
  adopted nodes run, and falls back to `openresty.conf` only on a cfm checkout
  without it. That config leaves the pid to the package, so the test adds one
  inside its scratch prefix (it would otherwise write the live pid file). The
  `make doctor` and `container-build.sh` checkout checks accept either file.
  This lets CFM drop `openresty.conf` without breaking `test-all`.
- **The upgrade restart treats any other running engine as "another engine
  in the path"**, not only `openresty` and `angie` by name: CFM dropped both
  (2026-12-13), and an older CFM can still report either. cfm-edge is then
  restarted without touching the DNAT, as before.

### Fixed
- **A stop after a hot upgrade no longer cuts the old master's connections
  when the new master drains first.** `upgrade-restart.sh --stop` followed
  the old master through `cfm-edge.pid.oldbin` only; once the new master
  exited, nginx renamed it back to `cfm-edge.pid`, the wait ended, and
  systemd SIGKILLed the old master and its last connection (virgo canary,
  2026-12-20: the test upload on the new master completed, an older
  connection on the old one was cut). Both pid files are now read each
  second (never following a symlink or blocking on a FIFO), even when
  `$MAINPID` itself is already gone, and every `cfm-edge` they name is QUIT
  once and waited for, within the same 85 s bound.
- **A stop or restart after a hot upgrade drains again instead of killing the
  edge.** After the USR2 + QUIT, systemd adopts the new master from the pid
  file while the old master is still its parent ("Supervising process ...
  which is not our child"), and keeps it marked alien until the next
  daemon-reload. For an alien main process systemd does not wait after
  `KillSignal`: `systemctl stop` / `restart` went straight to SIGKILL, cutting
  every open request with no 90 s drain (on all 8 nodes from the
  2026-12-19 17:46 upgrade until the cfm package's daemon-reload at 19:21).
  The unit now has `ExecStop=-/usr/lib/cfm-edge/upgrade-restart.sh --stop`,
  which QUITs `$MAINPID` and waits until it has exited, at most 85 s, then
  sends TERM (nginx's fast stop): systemd times ExecStop and its own
  KillSignal step separately, so an unbounded wait would let one long
  connection hold a stop for 180 s instead of 90. It signals a pid only
  while `/proc/PID/comm` is `cfm-edge` (a stale `$MAINPID` or a reused pid
  is left alone), and waits for the last hot upgrade's old master too while
  it still drains (`cfm-edge.pid.oldbin`). The unit changes, so the first upgrade to this package
  takes the out-of-path restart instead of the hot upgrade.
- **`upgrade-restart.sh` no longer leaves failed transient units behind.**
  Its sandboxed checks (`systemd-run --wait`: the property probes, the
  `-t`, the `/run` read-only probe) now pass `--collect`. The read-only
  probe is meant to fail, and without `--collect` each upgrade left a
  `run-uNNN.service` ("touch '/run/.cfm-edge-ro-probe-N'") in `systemctl
  --failed` until the next boot: 12 to 19 on each of the 8 nodes on
  2026-12-18. The exit codes the script reads are unchanged (checked on
  EL8's systemd 239); `tests/upgrade-restart_test.sh` fails a `systemd-run`
  without it. Units already left on a node go with `systemctl reset-failed`.
- **A reload during a certificate store load can no longer have its
  decision overwritten** (ROADMAP §4, the publish window, a 3b
  prerequisite). An old worker past its last check could write over the
  master's reload decision (a `reseed` put back to none, a file marked
  loaded that the new configuration must judge again). A worker whose load wrote to the
  store's header now fences and checks again before it lets the claim go,
  and the master fences between raising the epoch and reading the header;
  a worker that finds a reload committed meanwhile applies the reload's
  decision itself, so the file is judged again (info: `a reload was
  committed during this load: the file is judged again`).
- **A long body's facts no longer hide its evidence.** `$cfm_body_facts`
  is kept under 4 KB, and the line used to be cut there (`cut=1`, ~0.7% of
  the fleet's bodies on 2026-12-17, nearly all WordPress admin saves with
  100–2000 fields). A request that put ~100 padding fields before a
  `shell.php` sent as an image pushed the shell out of the line, where
  CFM's rules 418 / 419, which read only the parts the line lists, never
  saw it; past the 256th part it was not kept at all. Now each part has a
  rank by what CFM's rules read (`Part::rank`): the files PHP reads with
  evidence first (at most 20, always kept and always in the line, in a
  compact token when needed), then PHP in a field, then other evidence,
  then plain files and fields. The line drops whole parts from the
  highest rank down and ends with `drop=<parts left out of the line>
  hidden=<parts with evidence not in it>`; past `max_parts` a part is kept
  by the same ranks (PHP in a field up to 32 more, other evidence up to
  16). The independent review showed why ranks: cheap decoys such as 200
  `a=$_SERVER` fields count as evidence but no rule acts on them, and
  they had filled the line. CFM's Lua reads the new line unchanged (it
  ignores `drop=` / `hidden=`); `cut=1` now appears only for a head over
  4 KB. `tests/summary_budget.rs`, `tests/t/cfm_body.t` 22, the fuzz
  target's new invariants and the inputs in `fuzz/regressions/` pin it.
  Known gap, older than this: a host whose PHP `max_file_uploads` is above
  20 (earth's ea-php82: 50) reads files past the 20th that the scanner does
  not (`modules/cfm_body/README.md`).
- **`shdict:incr` with an init value no longer loses counters on a crc32
  collision** (`patches/lua-nginx-module/0001`, the same bug in upstream
  master). A new key was put in the dict's tree before its bytes were
  copied, so two keys with the same crc32 both stopped counting and the
  dict filled with orphan nodes. CFM's own counters never call it that way
  (`cfm_shdict.incr`); this protects any library or later code that does.
  `tests/t/shdict_incr.t` fails without the patch.
- **`ngx_cfm`: a `log_by_lua` handler reads a cut body's facts finished**
  (`partial=1 …`), as the access log does. It read them empty: lua's log
  handler ran before the module's. `ngx_cfm` is now an `HTTP_AUX_FILTER`
  module, as lua-nginx-module is, so its handler is the first of the phase.
- **`$cfm_body_facts`: a part's declared Content-Type is one clean field**
  (`.rust` build only). The sender's value was written as sent, so a `:`
  split the part's fields and non-ASCII bytes reached the line. It is now
  cleaned and cut (60 bytes) the way the Lua line cleans it, so the two
  compare field for field. The fuzzer found it.
- **A failed `cfm edge` call is logged with its real error.** The log kept
  the first two lines matching "error", and CFM's structured log lines
  (`[firewall] … status=ok error=""`) matched first: on virgo they hid the
  actual `dnat cpanel off failed: …` line. Lines with an empty `error=""`
  are skipped, and a call stopped by the 60 s timeout says so.
- **The post-upgrade restart no longer collides with cfm's own restarts.**
  cfm's rpm restarts its daemon in its `%post` (before this script), and its
  old package's `%postun` asks again: on EL9/EL10 that second restart is
  queued to the END of the transaction (the unit is marked
  `Markers=needs-restart`), so it came while this script ran (rigel,
  2026-11-23: the daemon put the panel DNAT back as it started, `panel off`
  never read OFF, and the edge was left unrestarted, safely). Now:
  - a cfm unit marked needs-restart hands the restart to a transient systemd
    unit, which runs after the transaction, once cfm has restarted
    (`journalctl -t cfm-edge-upgrade`);
  - a cfm daemon that is starting, stopping, or has run less than 30 s is
    waited for (its firewall setup), at most 10 minutes;
  - one run at a time (`/run/cfm-edge-upgrade.lock`), so a deferred run, a
    second transaction or a run by hand cannot turn the DNAT off and on
    across each other's restart;
  - a signal after the DNAT was taken out (the unit stopped, a reboot right
    after yum) puts it back, unless the new edge does not serve, in which
    case it stays off with an ERROR, as before;
  - an off that succeeded but does not read OFF is tried again, and a failed
    CLI call is logged by its error line (an nft failure prints its refused
    script after the error, which is all the log showed on virgo).
- **The post-upgrade restart no longer leaves the web DNAT off when one
  `cfm edge on` fails.** The same yum transaction often upgrades cfm too, and
  its post-install restarts the cfm daemon, whose firewall setup on EL8 holds
  nft for 30–55 s. `upgrade-restart.sh` tried `cfm edge on` once, threw its
  error away, and left the DNAT off (earth, 2026-11-22: 53 minutes with the
  origin serving directly, no WAF; orion's `panel off` failed the same way,
  so it was left unrestarted, safely). Now every `cfm edge off/on` and
  `panel off/on` is tried again after 10, 20, 30 and 60 s, each failure is
  logged with the CLI's own message (yum output and `journalctl -t
  cfm-edge-upgrade`), and the DNAT is read back after the restart: one that
  was on and is not ends in an ERROR naming the command to run, not in
  "restarted". The cost: up to 2 more minutes of the transaction while the
  daemon starts (longer only if the CLI hangs to its 60 s timeout each try).
- **The smoke test no longer touches a live edge's logs.** Its two forced log
  rotations ran `logrotate -f` on the packaged rule, which rotated every live
  `/var/log/cfm-edge/*.log` and sent USR1 to the master on a host with a
  live edge. They now run on a copy pointed at a scratch dir; the test fails
  if the copy still names a live path.
- **`upgrade-restart.sh` reads a DNAT state followed by a bypass note.** CFM
  prints `Panel DNAT:  OFF; 1 bypass source(s)` on a node with bypass
  sources.
  - **What went wrong:** the script read that line as unknown. On orion (the
    2026-11-21 fleet upgrade) it put the DNAT back as it was and did not
    restart, so the new binary and sandbox waited for a manual restart.
  - **Now:** a `;` after ON/OFF is read like a space.

### Hardened
- **The certificate store reads its file only from a directory that only
  root or `owner=` can write** (ROADMAP §4, trust boundary, a 3b
  prerequisite). The loader opens the directory (`O_PATH`: search
  permission is enough, as before), checks its owner and mode on that
  descriptor, and opens the file from it (`openat`), so the directory
  cannot be swapped between the check and the open. A group-writable
  directory let the edge's own user rename an older root-owned dump back
  in (a replay that every check on the file passed). CFM has made the
  directory `0750 root:cfm` at every daemon start since CFM #2123, and all
  8 nodes read that on 2026-12-18. A directory that fails is logged as
  `cannot read ...: its directory has mode M: ...` or `... is owned by uid
  N, ...` (ERR, hourly), keeps what is loaded, and is tried again each
  tick: once it is fixed, the file loads without changing. Only this
  directory is checked; the directories above it must not be writable by
  the edge's user either (CFM's `/var/lib/cfm` is `0701 root`).
- **The edge drops `CAP_NET_BIND_SERVICE` and hides other users' processes
  from its workers (`ProtectProc=invisible`).** Every listener in CFM's
  config is above 1024 on all 8 nodes, so the capability was unused; a
  listen below 1024 would now fail the start, naming the port. With
  `ProtectProc`, a worker sees only `cfm`'s own processes in `/proc` (11 of
  734 on rigel). `systemd-analyze security` 4.5 → 4.2 (EL9), 4.4 → 4.3 (EL8, virgo). Canary on rigel
  (EL9): restart, every listener (IPv4/IPv6, TCP + QUIC), the write paths as
  `cfm`, a reload, live traffic, `cfm edge check` all ok. EL8's systemd 239
  ignores `ProtectProc`; the bounding set applies there too (sandboxed `-t`
  on virgo).
- **`/run` is now read-only for the edge on EL9 and EL10 too**
  (`ReadOnlyPaths=/run`). Dropping `/run` from `ReadWritePaths=` made it
  read-only only on EL8. On EL9 and EL10, systemd leaves the `/run` tmpfs
  writable when `ProtectSystem=strict` comes with `ProtectKernelTunables=`
  or `ProtectControlGroups=`, as in this unit (measured on rigel after the
  upgrade, `/run/systemd/system` included, and on qualityweb).
  `/run/cfm-edge` stays writable. `upgrade-restart.sh` now probes the
  sandbox it tests the config in, and warns (still restarting) if `/run` is
  writable there again.
- **`/run` is read-only for the edge (EL8 from #13; EL9/EL10 only with the
  `ReadOnlyPaths=/run` above); the pid moved to `/run/cfm-edge/`.**
  The master runs as root, and `/run/systemd/system` is a unit load path, so
  with `/run` writable a compromised master could write an unsandboxed unit
  there. The pid (the edge's only write under `/run`, measured on virgo) now
  lives in the unit's `RuntimeDirectory=cfm-edge` (`--pid-path`,
  `PIDFile=`). **Needs a cfm with
  PR #1755**, whose cfm-edge config sets no `pid`: on a node whose live
  config still sets one, the post-upgrade restart is refused (the running edge
  keeps serving) and a later start would fail with "Read-only file system".
  The dir exists while the edge is stopped too (a tmpfiles.d entry, and the
  unit keeps it at stop): `cfm-edge -t` opens the pid file, and CFM runs `-t`
  with the edge stopped (the IPv6 listen check before every start, the
  install script). Canary on virgo (EL8) before the rpm.
- **logrotate signals the edge through systemd, not a pid file**
  (`systemctl kill --kill-who=main -s USR1`, only while it is active). A
  master killed at the end of a long drain left its pid file behind, and the
  hourly pass would then send USR1, which terminates, to whatever process
  had that number by then.
- **The edge's logs are no longer world-readable.** They were 0644: every
  local account with a shell could read every visitor's IP and full URL,
  query strings included. The rpm drops the world bits of the existing logs
  once, logrotate creates 0640 files, and `UMask=0027` covers what the edge
  opens at start. Only at start: nginx sets its umask to 0 when it
  daemonizes, so the rotated logs are 0640 through logrotate.
- **The static OpenSSL is now built with the stack protector, stack-clash
  protection, CET and FORTIFY.** Its own `Configure` ignores the distro
  flags, so until now libcrypto/libssl, the code every TLS handshake runs,
  were compiled with `-Wall -O3 -fPIC` only: the new `%check` counted 0% of
  their objects protected, against 69% of nginx's. The flags go in through
  `--with-openssl-opt`, and `%check` now fails a build without them.
- **Every build proves the link hardening of everything it ships.** The
  rpm's `%check` (`packaging/rpm/elf-hardening-check.sh`) fails the build
  when any ELF in the package (the binary, LuaJIT, `cjson.so`, the luajit
  CLI) lacks a non-executable stack, full RELRO (`GNU_RELRO` + `BIND_NOW`),
  or, for `/usr/sbin/cfm-edge`, PIE. LuaJIT and lua-cjson build with their
  own Makefiles, so a bump that stopped passing the distro's LDFLAGS would
  otherwise ship unnoticed. The same step reports, without failing, what
  compile hardening the static OpenSSL got (its own `Configure` does not
  read the distro flags): its Makefile's `CFLAGS` and the share of
  `libcrypto`/`libssl` objects with the stack protector and FORTIFY, next to
  nginx's own.
- **`cfm-edge.service` runs sandboxed** (ROADMAP.md §2, round 1):
  - the filesystem is read-only except the paths the edge writes (logs, Site
    Cache, the body/proxy temp dirs of CFM's config, the ClamAV pending dir,
    `/run`), and `/home` is not visible;
  - private `/tmp` and `/dev`, `NoNewPrivileges`, 7 capabilities, only
    unix/IPv4/IPv6 sockets, no new namespaces, the kernel and cgroup
    settings read-only.

  `systemd-analyze security` goes from 9.2 UNSAFE to 4.4 (EL8) / 4.5 (EL9)
  OK. Measured live on virgo (EL8) and rigel (EL9) first: restart, reload,
  uploads, Site Cache, WAF, sslcollector, panel listeners, IPv4 + IPv6.
  - **Takes effect at the next restart of the edge**, not at the rpm upgrade
    (the package never restarts a running edge).
  - EL8's systemd ignores `ProtectKernelLogs` / `ProtectClock` /
    `ProtectHostname` with an "Unknown lvalue" line in the journal.
  - **If CFM's edge config ever writes to a new path**, that path must be
    added to the unit's `ReadWritePaths=`, or requests that need it fail with
    "Read-only file system" while the edge looks healthy.

### Security
- **A tenant can no longer take the edge's QUIC port** (`patches/nginx/0006`).
  nginx set `SO_REUSEADDR` on every UDP listener, and on UDP that lets any
  user bind the same port if it sets the option too. The kernel then hands
  the newest socket the datagrams. So a process of any account on the node
  could bind udp 9043 and receive the edge's HTTP/3 traffic: a denial of
  service, and a view of visitors' QUIC Initial packets (IPv4 and IPv6,
  CFM `docs/ROADMAP.md` §9c). A UDP listener with `reuseport` (CFM's
  `listen 9043 quic reuseport`) no longer sets it. nginx's own sockets share
  the port through `SO_REUSEPORT`, which the kernel allows only for the same
  uid (root). Each master also clears the option on the UDP sockets it
  inherits, so the hot upgrade from an older build refuses new co-binds
  without a restart. **A tenant socket that was already co-bound is not
  evicted, and it now stops the edge from starting** (and from a reload into
  more workers): the old build bound next to it. Before restarting such a
  node, find the owner (`/proc/net/udp` / `udp6`, local port `2353`, a uid
  other than 0) and stop it. TCP listeners and UDP listeners without
  `reuseport` are unchanged. `tests/t/udp_reuseaddr.t` covers a fresh bind
  and the inherited socket.

### Removed
- **`lua-resty-maxminddb`, and with it the dependency on libmaxminddb.** CFM's Lua no
  longer looks up countries: `cfm_geo_table` answers them (NATIVE-GEO.md, G5). Meant for
  nodes whose CFM is without `cfm_geo.lua` already: upgrade CFM first. An older CFM
  under its default never loads the library. With `cfm edge geo off`, `native off` or
  `alone off` its Lua no longer has it, and then WAF excludes by country stop matching
  and a Deny on a country is the daemon's alone.
- **`--with-threads`, `--with-file-aio` and `stub_status`.** CFM's config,
  Go, Lua and scripts use none of them (no `aio`, `thread_pool` or
  `stub_status`), and a module CFM does not use is attack surface. `make
  test-all` runs `-t` on CFM's real config, so a later use fails the build.
