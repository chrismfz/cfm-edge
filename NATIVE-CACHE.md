# Site Cache, decided by cfm-edge

**Status, 2026-12-29: done but for its last lines of Lua.** S1 to S4 run on all 8 nodes, and the module decides there; with S5 CFM's
Lua has no rules, no policies and no counters any more, only what calls the module. Piece 3 of the road to an edge
without Lua (CFM `docs/ROADMAP.md` §9f).

**In one line:** nginx keeps storing and serving the copies, as today; `ngx_cfm` decides, instead of
CFM's Lua, what may be stored, for how long and when a copy is dropped. That also lifts the 5-minute
limit, and lets a site's own changes empty its cache.

What Site Cache is and why each of its rules exists: CFM's `docs/site-cache-design.md`. None of them
is loosened here.

## Measured, 2026-12-28, five nodes, read only

The access logs of one rotation per node (1 to 24 hours), counted on the node. No address, name or URL
left it. "People" and "bots" are told apart by a rough look at the user agent. Page tier: 40 host names
have it on.

| Node (hours) | Page requests of people | Served from a copy | A copy up to 5 min old | Up to 1 h | 5 min, then the old copy for up to 1 h while a new one is fetched |
|---|---|---|---|---|---|
| orion (10) | 27,868 | 15.3 % | 31.0 % | 50.9 % | 31.0 + 24.5 % |
| titan (10) | 22,511 | 2.2 % | 10.6 % | 31.1 % | 10.6 + 25.8 % |
| virgo (24) | 15,544 | 17.2 % | 26.9 % | 33.0 % | 26.9 + 7.8 % |
| rigel (5) | 5,954 | 0.9 % | 5.8 % | 13.2 % | 5.8 + 8.7 % |
| earth (1) | 369 | 3.0 % | 5.8 % | 9.7 % | 5.8 + 3.9 % |
| **Together** | 72,246 | **10.4 %** | 21.6 % | 37.6 % | 21.6 + 19.9 % |

The columns after the third replay the same requests against another lifetime. They are an upper
bound: a page that may not be stored is counted as if it could.

- **The buckets themselves cost almost nothing.** 37 s instead of 30 s gives 18.7 % instead of
  17.9 % on orion, 3.2 instead of 3.0 on titan. **Their ceiling does:** nothing may live longer than 5 minutes.
- **Bots are 63 % of the fetches** and ask for a URL once: 1 hour would serve 10 to 25 % of them.
- **What a fetch costs:** half of people's take under 0.04 to 1.2 s, by node; on virgo one in ten takes
  over 15 s.
- **Pages outside the page tier:** about 637,000 requests of people in the same logs, against 72,000 in
  it. 20 to 31 % of them repeat a URL within 5 minutes (logged-in visitors included, so
  again an upper bound).
- **Static tier:** 89 % of the requests for its sites are hits. 2.7 million requests were for sites
  that do not have it on.

**What a site's own changes would cost.** If each write to a site (its admin pages, the WordPress and
WooCommerce REST API) emptied its cache:

| Copies up to 1 h, people | Never emptied | Emptied on a write | And on an order |
|---|---|---|---|
| orion | 50.9 % | 50.4 % | 50.4 % |
| titan (one shop writes ~1,550 times in 10 h) | 31.1 % | 25.6 % | 25.5 % |
| virgo | 33.0 % | 33.0 % | 33.0 % |

So a long lifetime that ends when the owner saves keeps most of its gain. This was one holiday-week
Monday; the canary measures ordinary days.

## What changes for the operator

Kept as they are: the CLI, API, MCP and cfm-admin page, the hit and miss counts, the kill switches,
off until a site turns it on, every stored setting.

| | Today | Proposed |
|---|---|---|
| Lifetime | 5, 10, 30, 60, 90, 120, 300 s; anything else goes to the nearest | any, 5 s to 24 h |
| When it ends | the next visitor waits for the site | optional: the old copy at once, the new one fetched behind (`stale`, at most N minutes) |
| The owner saves a change | visitors see it when the copy ends | the site's copies go at once (`auto-purge`) |
| Purge | the whole site, up to 60 s | the site in ~2 s; also one URL or a path prefix |
| `www.` and bare name | two rows, which drift: one site has two different settings | one row covers both, unless a row of its own says otherwise |
| Recipes | labels: the name changes nothing | presets that set real values (below) |
| Paths | none | per site: a path never stored, or with its own lifetime |
| Numbers | live totals of both tiers, lost on a restart | also per tier, people and bots, bytes and origin time saved, why a page was not stored; 30 days |
| Which site to turn on | by feel | a list from the node's own traffic: what the site would gain, and rows whose site gets no traffic here any more |

Presets, all editable: **Safe** (60 s, nothing old served), **Normal** (5 min, old copy up to 1 h,
auto-purge), **Shop** (as Normal; also emptied by an order), **Long** (1 h, old copy up to 6 h,
auto-purge). An existing site keeps its lifetime and gets none of this until someone turns it on.

## The design

- **nginx's own cache stays**: its files, zones, lock, `Vary` and LRU. A cache of our own would be new
  code around every visitor's page for no gain.
- **The policy** is one file the daemon writes, read as the edge tables are (`cfm_tables`: shared
  memory, one copy per node). Not the same file: bans change it every few seconds.
- **The request side** (`micro_decision`, the cookie rules, `static_gate`) becomes a pure Rust crate,
  `cfm_cache`, run against the Lua's own fixtures, fuzzed. It answers: store or not, the key's
  version, the lifetime, and why not.
- **The answer side** is a header filter: the Set-Cookie rule, what may be stored, and the lifetime.
  No nginx patch: `ngx_http_upstream_send_response()` sends the headers before it works out how long the copy is
  valid, and keeps a `valid_sec` that is already set (read in 1.31.11; proven by a test first).
  So seven locations and zones become four (S3 as built, below).
- **Old copy while fetching.** CFM keeps nginx's background refresh off for pages for a reason: when the new answer may
  not be stored (the page now sets a cookie, or is gone), the old copy would be served for as long as someone
  asks. Here such an answer takes the old copy out (S3, `cfm_cache_drop_v1`).
- **Purge is still a version in the key**, never a walk over the disk: one per site, and one per purged URL
  or prefix, kept as long as a copy may live.
- **Auto-purge.** A POST, PUT, PATCH or DELETE to the admin or REST write paths of an app that is
  known, with a login cookie or credential, that the site answered with success and not by sending it to its
  login page. At most one per site in 10 s; one asked for sooner is done when they end, so the last save always counts. Someone who fakes it empties a cache; no page of anyone is shown to another.
  **It does not see everything:** changes by cron, by command line, straight in the database, or
  through `admin-ajax.php`, whose URL does not say what it did. So the lifetime is still the limit, with the time an old copy may be served added to it:
  1 h 5 min for **Normal**, 7 h for **Long**.
- **Counts** move into the module's shared memory and its status; the daemon reads them and keeps the
  history.

## Steps

| Step | What | It is done when |
|---|---|---|
| **S1** | The crate and the policy file; the module answers next to the Lua, which decides | the same decision, reason and lifetime for every request compared on 8 nodes, and the same "may be stored" for every answer |
| **S2** | The module decides, the Lua is behind it | hits and reasons as before; no page of a logged-in visitor in the cache (a test on a site of ours) |
| **S3** | Any lifetime, four zones, purge in seconds, one URL | the same settings give the same hits; a purge test on every node |
| **S4** | Old copy while fetching, auto-purge, presets, one row per site, the new numbers | a canary on 2 to 3 sites, chosen by the operator, for a few ordinary days |
| **S5** | The Lua goes (~1,900 of 2,200 lines, one shared dict), with its record in CFM's `edge-native/0015-site-cache-rules` | the cases, `cfm-conf` on CFM's real configuration |

S1 and S2 are one deploy with a switch between them, S3 and S4 another.

**S1 and S2 as built.** `modules/cfm_cache` has the rules, `cfm_cache_policy <path> spare=<path>;` the
policies (a text file; `cfm_cache::policy` says its lines), read as `cfm_tables` reads its own
(`src/watch.rs`, moved out of `src/tables.rs`). CFM's Lua asks `cfm_cache_page_v1`, `cfm_cache_asset_v1`
and `cfm_cache_answer_v1` (`src/cache.rs`); with the switch on they decide the request side and the
Set-Cookie rule. **Still the Lua's:** the marks of pages that could not be stored, the counts, the
choice of location, the debug stamp, and both kill switches. The maps of CFM's configuration still
decide the other reasons not to store an answer; the module's word on them is compared.

**The consent** (`cfm_cache_hide_consent`, 2026-12-29). A visitor who answered Complianz' banner carries `cmplz_*` cookies, and the site can make a
page by them. So such a request may have a copy, and the site is not sent them (`$cfm_cache_cookie`): each copy is the page of a visitor
who did not answer. The names under which the plugin tells others of it (`wp_consent_*`, WP Go Maps', WP DoNotTrack's) go too.
When a visitor did agree, ads' and statistics' cookies that the site takes back for want of the consent stay with the
visitor (a `Set-Cookie` with `Max-Age=0` of a known name, `SHREDDED`); any other such line keeps the page out, as ever. `a cmplz_*` in a site's policy keeps the consent a session's; a name in another
spelling, or with a session's word, always is one.

Two names end like a session's and are none (`AUTH_NOT`): WooCommerce's `sbjs_session` and PixelYourSite's `pys_start_session`. Their
scripts write them in the browser, and no page is made by them (PixelYourSite: read in Pro 12.6.15 and the free 11.4.10; its PHP asks
only whether the cookie is there, for the words of a log line). Its other cookie, `pys_advanced_form_data`, is a visitor's name, email and
phone, from a login, an order or a form. Versions up to 11.4.1 (Pro: 12.6.6 does, 12.6.8 does not) print it into the page, so it counts as a session's:
the first cookie had kept most of those visitors out of the cache, by chance.

WHMCS' session cookie is named `WHMCS` and what the install drew: a prefix on both lists. When a list changes,
the copies stored before still hold the lines that were tracking then, so with `strip` a stored copy loses the
site's lines as well (`cfm_cache_answer_v1`): they are another visitor's.

Before any node: 2.25 million random questions, cookies most of all, to the Lua and the crate, none
answered differently; 566 of them are both repositories' test (`tests/cases.txt`). Where the two
have another policy for a moment (the Lua asks the daemon once a minute, the module sees the
file in a second) that is counted apart from a difference, and a worker whose Lua has no fresh
policies does not compare. An answer is judged by the side that has the policy its request was let
in by, and a cookie of the site's keeps it out whatever other reason comes first.

**S3 as built.** CFM's Lua, whichever side decides, says for each stored page how long it is good for
(`cfm_cache_keep_v1`: 5 s to 24 h, no steps), and takes an old copy out when its page may not be
stored any more (`cfm_cache_drop_v1`). The status codes of an origin in trouble take nothing out.
- **Four zones, not one,** by the longest lifetime in them: 1 minute, 5 minutes, 1 hour, 1 day. While a page is
  fetched again, others are given the old copy *however old it is*. Only a zone's `inactive` bounds
  that, and a 5 s page must not share it with a 1 day one.
- **A purge of one path** (`/news/`) or all that starts with one (`/shop/*`), with any query: a version of its
  own in the policy file (`p`), at most 64: the next purges the site. No end by time: a copy from
  before may outlive any, as each start of the edge counts its `inactive` anew.
- **Another lifetime empties the site's cache**: a stored page keeps the one it was stored with.
- **A cfm-edge from before S3** refuses the new configuration (`cfm_cache_keep`), so the old one stays,
  and caches nothing for a site with a purged path: **cfm-edge first**, or both together.
- **Two things the first proof showed:** nginx finds the other variants of a page (`Vary`) by the first stored,
  so with that one gone they are fetched again too; and it looks at `proxy_cache_valid` in whole
  seconds.

**S4 as built.** Off for every site there is; a site turns it on.
- **An old copy while a new one is fetched** (`stale`): each stored copy carries its own time for it
  (`cfm_cache_old_v1`; the policy's `o`). nginx has the rest, but gives an old copy to the one who *fetches* only
  where the whole location has `proxy_cache_background_update on`: one line in nginx
  (`patches/nginx/0009`) lets the copy's own time do. Lifetime and window together are a day at most.
- **Pages have a version of their own** (`v`), so that a save empties the pages and not the static files,
  whose copies are most of what the cache gives.
- **Auto-purge**: the module says of each request whether it changed the site (`$cfm_cache_wrote`,
  `cfm_cache::wrote`: 1 a save, 2 an order), the log line carries it to the daemon, and the daemon
  gives the pages a new version, at most once in 10 s and always after the last save. WordPress and
  WooCommerce only. Not for a wildcard.
- **Presets** set these values (Safe, Normal, Shop, Long); **one row** covers `www.` and the bare name,
  unless something stored speaks of the other.
- **The numbers** (30 days, people and bots, bytes, the site's time, why a page was not asked for) are
  counted by the daemon from the log lines it has anyway, not in shared memory as first planned.
- **Left out:** a path that is never stored or has a lifetime of its own, and the list of sites that would gain. Neither needs
  a new edge.
- **HTTP/1.1:** a visitor who got an old copy and asks for the next thing on the same connection waits
  for the fetch behind it to end (nginx's own behaviour). HTTP/2 and HTTP/3 do not.

**S5 as built** (CFM's side; nothing changes here). CFM's `cfm_cache.lua` asks and acts: no word from the module is "do not
cache". Left in it, to go with CFM's main flow: the choice of location, the marks of pages that cannot be stored (the other
shared dict; cfm-edge's own since NATIVE-FLOW.md's step 5.4), the debug stamp and the switches. What it does with an answer (the header filter) cfm-edge can do itself since
2027-01-02, by host, and is compared with until then (NATIVE-FLOW.md, "Step 6"). The live counts are the daemon's, from its log lines. `tests/cases.txt` has no Lua
behind it any more: it is what a changed rule changes, in both repositories.

**A trial** (2026-12-30). A site whose page cache is off is not judged at all, so nobody knows what turning it on would give. With `m 1` in its
policy (`Policy::trial`) `cfm_cache_page_v1` answers as ever, but for `trial` where it would have said yes, and
`cfm_cache_answer_v1` says whether that answer could have been stored. CFM's Lua puts the word in the log line it has (`mwhy=`), and the
daemon counts. Nothing is stored: a yes does not exist for such a site, whichever Lua asks.

**WooCommerce's "recently viewed" list** (2026-12-29). Its widget has every product page set `woocommerce_recently_viewed`, for everyone, so a
shop with it has no stored product page. With `r 1` in a site's policy (`Policy::viewed`; one site's choice, off by default) the cookie keeps
no page out and its `Set-Cookie` line is taken out like a tracking one. The safeguard is the consent's: `$cfm_cache_cookie` never has it, so
each copy is the page of a visitor who saw nothing yet. It is hidden **whatever the policy says**: a request waits up to 5 s for the cache lock, and a
policy that changes meanwhile must not put its visitor's list in everyone's page. The exact name only, and nothing where
`cfm_cache_hide_consent` is off. The price is the widget: empty in stored pages, and products seen on them are not on the visitor's list. An older cfm-edge caches nothing for such a site.

## What could go wrong

| | |
|---|---|
| **One visitor sees another's page** | the only fault here that cannot be taken back. Every rule of the design's table (§4) keeps its test; in doubt the answer is "do not store". S1 compares before anything decides |
| An owner does not see a change | auto-purge, the lifetime as the limit, purge of one URL; the preset says what it does not see |
| A long lifetime and WordPress's one-time tokens | they live 12 h or more; the longest preset ends at 7 h, and a longer setting warns |
| Fuller disks | copies live longer: the zone keeps its size limit and the 2 GB floor. All page zones together hold under 60 MB a node today |
| The module fails | nothing is stored, sites are served as without a cache |

**Turning it off:** `SITE_CACHE = 0` and `MICRO_CACHE_ENFORCE = 0`, as today.

## Decided (operator, 2026-12-29)

1. A site may opt in to the old copy while the new one is fetched. Off for existing sites.
2. Auto-purge is on by default for a **new** site with a lifetime over 1 minute.
3. One row covers `www.` and the bare name; two rows that exist stay two.
