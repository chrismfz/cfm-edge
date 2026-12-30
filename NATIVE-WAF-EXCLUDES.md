# The WAF's excludes, answered by cfm-edge

**Status, 2026-12-30: a plan. Nothing is built.** It follows `NATIVE-WAF-DECIDE.md`, which left the excludes out.

**In one line:** CFM's daemon writes its excludes into a small file, as it does the bans and the site cache's policies, and cfm-edge says
from it what is excluded for a request, instead of a Lua module that asks the daemon for the list, keeps it and matches it.

## What there is today

An exclude switches the WAF, or some of its rules, off for a host or a path. The operator writes them (`cfm webtop waf exclude`,
cfm-admin), and a site's owner may write some for their own sites.

| An entry has | Meaning |
|---|---|
| `host` and a name | that host and what is under it (`shop.example` takes `www.shop.example`); or a pattern with `*`, `?`, `[ ]` |
| `path` and a path | that path and what is under it; or a pattern |
| `scope_hosts` | only on these hosts (and their `www.`); none: on every host |
| `rule_ids` | only these rules; none: the whole WAF |
| `keep_critical` | the whole WAF, but for named CVEs and webshells: what a site's owner switches off |
| `country_in`, `asn_in` | only for these clients; always with rules, the operator's only |
| `expires_unix` | until then |

| Piece | Where | Lines |
|---|---|---|
| The list, its checks, its API | CFM `internal/webdetector/exclude_*.go`, `waf_exclude_tenant.go` | stays |
| Handing it to the edge | the bridge's `/nginx/waf/excludes`, asked every 10 s | goes |
| Fetching and keeping it | `cfm.lua`, four keys of a shared dict | ~60, goes |
| Matching it | `cfm_waf_excl.lua` | 432, goes |
| Matching it, for the log and the pages | Go, `MatchWAFClient` | stays: the twin |

The panel ports (2083, 2087, 2096) read no excludes. That stays.

## Measured, 2026-12-30, the 8 nodes, read only

- **21 excludes on the whole fleet**, at most 9 on a node, none on one. 9 are for the whole WAF, 12 for a single rule.
- 8 name a host, 13 a path; one has a pattern. 12 have a scope, never of more than two hosts.
- None is a site owner's, none is for a country or a network, none expires.

**What the matching costs in Lua:** 4.5 µs a request with 9 entries of which none matches (LuaJIT on the build machine). The whole check of a
GET is 17 µs there since the Lua's verdict went, and this comes on top. Gone, it is worth about a fifth of that on the node with the most.

**Two things the Lua does otherwise than the daemon says.** Found by running both; with the entries of today neither lets anything through:

1. **When the daemon is silent for longer than about 15 seconds, every exclude is gone** until it answers again: the list's copy ends by itself. The WAF
   then refuses what somebody was promised it would not. A restart takes under a second; a daemon that does not come up does not.
2. **A path with Greek capitals, and `?` for a letter that is not plain ASCII, never match**: the daemon stores the path in lower case, and the Lua
   lowers ASCII only. `[ ]` in a path is a set of characters to the daemon and plain text to the Lua. No entry of today has any of these.

## Why do it

1. **It is the last list the edge asks for by itself** in the WAF. Behind it: Lua's JSON, a shared dict, a lock and a question every 10 seconds.
2. **It is there before the first request** and stays while the daemon is away.
3. **A change acts in about 2 seconds**, not 10.
4. The main flow (`cfm.lua`) can move without carrying it.

Speed is not the reason.

## The design

**A file of its own**, `/var/lib/cfm/waf-excludes.policy` (`spare=/run/cfm/…`), text, read by the watcher that the edge tables and the site cache's
policies have already (`src/watch.rs`): each worker looks once a second, checks the whole file, and changes over in one step. A file that fails a
check is refused, and the last good one stays. Not a list in `edge-tables.bin`: that one is fixed records for a search by address, and an entry here has
parts of any number; and what is wrong with one file must not cost the other.

```text
CFMEXCL1 <content number> <written, Unix seconds> <SHA-256>
e <host|path> <all|critical|rules> <until, Unix seconds, or 0> <how many r> <s> <c> <n> <the value, %XX for a byte that is not plain>
r <a rule's number, for the entry above>
s <a host it is for, or a pattern>
c <a country it is for>
n <a network (ASN) it is for>
end <how many entries>
```

**What must hold:**

- **In doubt the rule runs.** An entry with a line of a letter that this cfm-edge does not know, a value it cannot read, `rules` without an `r`, or a
  scope of which no host can be read, is left out whole, and counted. Such a line may be a limit: without it the entry would switch off more than
  somebody asked for.
- **An entry with a scope is never one for every host**, whatever becomes of its `s` lines. The Lua had that bug once. So the
  entry's own line says how many of each follow, and another number of them leaves the entry out.
- **No file is not an empty list.** It is "not reported": every rule runs, and `edge_health` says so.
- **The expiry is the edge's own to check.** An entry never outlives it, daemon or not.
- **A list never gets too old to believe**, unlike a deny. Nobody can write an exclude while the daemon is away, and nobody can take one back;
  dropping them is what refuses visitors. Each has its expiry if it was given one. *(A change: today they end after 15 seconds.)*
- **The host is `$host`, the path `$uri`**, as today: decoded, without the query. Never what the request line said.
- **Client:** the country and the network from cfm-edge's own table (`cfm_geo_table`), asked only if an entry that matched by host and path has them.
  Not known: the entry does not take the client.

**The question.** One function for CFM's Lua, until the main flow is native too:

```c
/* 1: the whole WAF is off; 0: it runs, without `ids`, and only the kept families where `critical`; -1: not reported */
int cfm_waf_excluded_v1(void *r, const cfm_waf_excluded_in_t *in, cfm_waf_excluded_t *out);
```

It is asked **before** the body is read, as today, and not inside `cfm_waf_decide_v1`: where the whole WAF is off, an upload is not held back to be
read, and that must stay so. Its answer goes into the verdict's question as now (`skip`, `critical_only`), so the judge does not change.

**Where the code goes:** the reader and the matcher in the `cfm_waf` crate (`src/excludes.rs`), without nginx; the directive `cfm_waf_excludes` and the
function in `ngx_cfm`. In CFM, `internal/webdetector/edge_excludes.go` writes the file when the list changes, at once for a removal as for an addition.

**The matcher has no regular expressions.** A pattern is `*` (any run without `/`), `?` (one character, not `/`) and `[ ]`; matched in time that is
bounded by the lengths of the two, for a site's owner may write a value. The daemon's reading counts where the Lua differs, with point 2 above
brought into line: lower case as the daemon makes it, one character and not one byte.

## How it is proven

1. **One set of cases for three.** CFM's fixtures (`waf_exclude_scope.txt`, `waf_exclude_client.txt`, and a new one for values) are run by Go, by the Lua as long
   as it is there, and by Rust.
2. **The same questions to all three**, by the hundred thousand, made from entries and requests that nearly match: each says all, critical, or which rules.
   Only the differences of point 2 may appear, and each is named.
3. **A file from the daemon** is a fixture in both repositories, as `tables.bin` is.
4. **The fuzzer** on the reader, and on the matcher with a hostile pattern (`make fuzz-waf`, a new target).
5. **Through nginx:** an entry added, removed, expired; the daemon gone; a damaged file; a reload; a kept connection; an upload on a site whose WAF is off is
   still not held back.
6. **On the nodes:** the Lua answers, asks cfm-edge too, and counts whether the two are the same (`edge_health`, `native-waf-excludes`).

## Steps

| Step | What | Acts on a node? |
|---|---|---|
| X1 | The daemon writes the file. cfm-edge reads it and answers. The Lua still decides, compares, counts | No |
| X2 | cfm-edge decides. `cfm_waf_excl.lua`, its part of `cfm.lua` and the bridge's question go, into `edge-native/` | Yes |
| X3 | Apart, and only if wanted: a node's own WAF settings (`/etc/cfm/cfm_waf_config.lua`, a Lua program that no node has) become a section of `detectors.conf`, and lines of this file | No |

**From X1 to X2** once each of the fleet's entries has been met by a real request, or by a test one where its site is quiet, and the two agreed on every
request in between: a matter of what was seen, not of days. With 21 entries, a day or two.

**The way back** from X2 is the previous CFM package. The list itself does not change, so nothing is lost in either direction.

**No behaviour changes on the way** but the three named here: excludes stay while the daemon is away, they act sooner, and the two readings of point 2
are the daemon's.

## Not here

- **Challenge excludes** and the ClamAV override. The daemon decides the first; cfm-edge has the second already.
- **What an exclude may be**: who may write which, for how long. That is the daemon's API and stays there.
- **`cfm.lua` itself.** When the main flow is native, it asks the same matcher from inside, and `cfm_waf_excluded_v1` goes.
