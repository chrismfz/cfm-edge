# The WAF's excludes, answered by cfm-edge

**Status, 2026-12-31:** X0 and X1 run on all 8 nodes since 01:33 (Athens). X2, where cfm-edge decides, is built; CFM's record of the Lua that goes with it is `edge-native/0023-waf-excludes`. It follows `NATIVE-WAF-DECIDE.md`, which left
the excludes out.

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
| `keep_critical` | the whole WAF, but for named CVEs, webshells and what the engine could not read (614): what a site's owner switches off |
| `country_in`, `asn_in` | only for these clients; always with rules, the operator's only |
| `expires_unix` | until then |

| Piece | Where | Lines |
|---|---|---|
| The list, its checks, its API | CFM `internal/webdetector/exclude_*.go`, `waf_exclude_tenant.go` | stays |
| Handing it to the edge | the bridge's `/nginx/waf/excludes`, asked every 10 s | goes |
| Fetching and keeping it | `cfm.lua`, four keys of a shared dict | ~60, goes |
| Matching it | `cfm_waf_excl.lua` | 432, goes |
| Matching it once more, before a hit is recorded | Go, `MatchWAFClient` | stays: the twin |

The panel ports (2083, 2087, 2096) read no excludes. That stays.

## Measured, 2026-12-30, the 8 nodes, read only

- **21 excludes on the whole fleet**, at most 9 on a node, none on one. 9 are for the whole WAF, 12 for a single rule.
- 8 name a host, 13 a path; one has a pattern. 12 have a scope, never of more than two hosts.
- None is a site owner's, none is for a country or a network, none expires.

**What the matching costs in Lua:** 4.5 µs a request with 9 entries of which none matches (LuaJIT on the build machine). The whole check of a
GET is 17 µs there since the Lua's verdict went, and this comes on top. Gone, it is worth about a fifth of that on the node with the most.

**What the present code does wrong.** Found by running the Lua and the daemon's matcher side by side; no entry of today is touched by 2 or 3:

1. **When the daemon is silent for 15 to 20 seconds, every exclude is gone** until it answers again: the list's copy ends by itself. The WAF then refuses
   what somebody was promised it would not. The same happens for a moment on a quiet node after 15 seconds without a request.
2. **The two sides read a value differently** where it has a letter that is not plain ASCII, a `[`, a `]` or a `\`: each takes requests that the other does not.
3. **An entry whose rule numbers are all unknown is read as one for the whole WAF**, and a list that cannot be read as an empty one. Neither can be
   written through the API.
4. **There is no limit** on how many entries a node has or how many hosts one names. The Lua goes through all of them on each request: 79 µs with 200.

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
e <host|path> <all|critical|rules|a mode> <until, Unix seconds, or 0> <how many r> <s> <c> <n> <the value>
r <a rule's number, for the entry above>
s <a host it is for, or a pattern>
c <a country it is for>
n <a network (ASN) it is for>
end <how many entries>
```

A value and a host are written with `%XX` for every byte but `A-Z a-z 0-9 . _ ~ / - * ?`, so neither can end its line. The same value on several
entries is normal (another scope, other rules), and so is a number that no rule has (`4xx` is a hundred).

**What must hold:**

- **In doubt the rule runs.** An entry is left out whole, and counted, if it has a line of a letter that this cfm-edge does not know, a value it cannot read, `rules`
  without one, another number of lines than its first one says, or a country or a network without `rules`. Such a line may be a limit. A single host of a scope that
  cannot be read is left out by itself; an entry left with none is for no host.
- **An entry with a scope is never one for every host.** The Lua had that bug once.
- **No file is not an empty list.** It is "not reported": every rule runs. Once cfm-edge decides, that is critical in `edge_health`.
- **The daemon never writes a list that it could not read itself.** Then the edge keeps what it has, the API refuses new entries, and `edge_health` says so.
- **The expiry is the edge's own to check.** An entry ends at that second, daemon or not.
- **A list does not get too old to believe while the daemon is away**: nobody can write or take back an exclude then. **While it is there, a change must arrive.** The
  daemon writes the file anew every minute, as it does the tables; `edge_health` compares its number with the edge's, and is critical when the edge refuses the
  file or is behind for more than 10 seconds, for then an exclude that was taken back goes on. *(A change: today they end after 15 seconds.)*
- **The host is `$host`, the path `$uri`**, as today, and given by the caller: decoded, without the query, `_` without a Host header.
- **An entry on a path counts only where the path is as it was sent** (since 2026-12-31): the site gets the target of the request as the
  client wrote it, so what the rules are switched off for has to be what the client asked for. Otherwise the rules run. An entry on a host is not asked that.
- **Client:** the country and the network as `cfm_native.lua` has them: only where cfm-edge's table decides (`cfm edge geo native`), and only of the client
  itself. Both lists on one entry: both must take it. Not known: the entry does not take the client.

**One reading of a value**, for the daemon and cfm-edge both. The WAF's matcher in Go is brought to it first (X0):

- Lower case letter by letter; bytes that are no letter of UTF-8 are compared as they are. The request is never trimmed.
- `*` is any run without a `/`, `?` one character that is none. **`[`, `]` and `\` are plain text**: no entry uses them as a set of characters, and `/img[1].jpg` is a real path.
- A pattern and a path are compared folder by folder, so they have the same number of `/`. No regular expression; the time is bounded by the two lengths.
- Plain values: a host takes itself and what is under it, a path itself and what is under it.

**Limits** (X0): 2,000 entries on a server and 1 MB for the file, of which site owners may fill 1,500 and three quarters, so that the operator always has room; 1,000
hosts and 1,024 bytes in one entry, and 128 KB of the file for one account. An add over one is refused. The daemon leaves out of a host entry's scope the hosts that its value cannot match (a site
owner's entry names all of the account's), which changes nothing it takes. What is stored already and does not fit, or is no entry by today's reading, is left out of the file, the
operator's before the site owners' first in, and counted in `edge_health`.

**The question.** One function for CFM's Lua, until the main flow is native too:

```c
typedef struct { uint32_t size, flags; cfm_waf_str_t host, uri; } cfm_waf_excluded_in_t; /* flags 1: the client's country and network count */
typedef struct { uint32_t size, critical, n, reserved; uint64_t seq; uint32_t ids[2048]; } cfm_waf_excluded_t; /* the caller's memory */
/* 1: the whole WAF is off; 0: it runs, without `ids`, and only the kept families where `critical`; -1: not reported */
int cfm_waf_excluded_v1(void *r, const cfm_waf_excluded_in_t *in, cfm_waf_excluded_t *out);
```

It is asked **before** the body is read, as today, and not inside `cfm_waf_decide_v1`: where the whole WAF is off, an upload to a `.php` is not held back to be
read, there is no limit on header lines and no ClamAV scan, and that must stay so. Reading a body lets other requests of the worker in between, so nothing
of the answer may be the engine's memory: the Lua copies it at once. A panic in it is caught and is -1. Its answer goes into the verdict's question as now (`skip`, `critical_only`), so the judge does not change.

**Where the code goes:** the reader and the matcher in the `cfm_waf` crate (`src/excludes.rs`), without nginx; the directive `cfm_waf_excludes` and the
function in `ngx_cfm`. In CFM, `internal/webdetector/edge_excludes.go` writes the file when the list changes, at once for a removal as for an addition.

Entries are found by the host's name and its parents, a path's by the sites it is for or else by its first folder, not one after the other: what site owners write costs
a request the same with 2,000 of them as with 9 (under 0.2 µs). Only patterns and paths for every host, the operator's, are gone through. The daemon's writer for the site cache's file (number, spare, one put back from a backup) becomes a shared piece.

## Another mode

Since 2026-12-31 (engine 24). An exclude is all or nothing: while it is there nobody learns whether it is still needed, and a site that
needs a rule to do *less* had to do without it. So an entry can also say **what the rule does there**: `logonly`, `challenge_v2`,
`challenge_click` or `block` instead of `rules`. `logonly` without a rule is for all of them: the site's WAF looks and stops nobody.

**What counts where two entries say another thing of one rule:** the one on a path before the one on a host. Of two of the same kind the one
that does less. One for all rules says nothing of a rule that is named, unless it alone is on the path. The whole WAF switched off is still
before everything, and `critical` leaves only the kept families, whatever their mode.

**What must hold** (`tests/judge.rs`: every pair of rules, and the fuzzer):

- **A mode is the most the rule does there**, whatever a tag of it does elsewhere. A tag that only logs goes on doing so: a rule set to
  `block` refuses what it is sure of.
- **Doing less hides nothing.** What the other rules say of the request is the same as before.
- **What the site set stays the site's**: a mistake on one must not cost a visitor the whole node. A `block` that was none refuses there and bans nobody. It
  waits behind the blocks that ban, as a held one does. Each hit carries what it was (`was`), by which CFM keeps such a block from its firewall and
  such a challenge from the address.
- **Rules that look at each other.** What is set for 329 is set for 333 too (329 with a login's cookie, which speaks in its place), and for 604 for 613, which stands
  down where 604 is off. 614 lets a body go that only 420 refuses where 420 only logs.
- **A challenge that the site set is over once it is solved**, of a high-risk family too. Another hit on the request is what it was
  only where it would have headed the verdict without the site's modes; or, where one of them lets this client go, without the rules that they
  are for: a rule that is let go hides no other.
- **To only log is never more than to be excluded**, for any two rules, with a solved challenge or without one.
- **What a node or the rules file switched off, no site switches on.**
- **In doubt the rule does what it does elsewhere**: an older cfm-edge leaves such an entry out, for it does not know the word.

**What it would have done** is not guessed: where a site has a mode of its own, the judge is asked twice, first as if it had none. Every hit
of such a rule says what it did there. Where another rule's block then stood before it, the judge is asked once more about this rule alone: a request that also meets a softened rule must not get by the ban. The questions
that count (a login, a second look at the body) are asked once for both. A site without modes is judged once, as before.

`cfm_waf_excluded_v1` hands them over in `ids`: the rule in the lower 16 bits, what it does above them (0: it does not count), and the number
0 for all rules not named; `cfm_waf_decide_v1` takes them the same way in `skip`. CFM's Lua passes them on unread, and one from before does too; but that one does not
hand on `was`, so until the edge is reloaded CFM takes a site's own `block` for any other.

## How it is proven

1. **One set of cases for three.** CFM's fixtures (`waf_exclude_scope.txt`, `waf_exclude_client.txt`, and `waf_exclude_value.txt`, new) are run by Go and by Rust, and by the Lua as
   long as it is there, but for the rows it is known to read otherwise.
2. **The same questions to all three**, by the hundred thousand, made from entries and requests that nearly match: each says all, critical, or which rules.
   The Lua may differ only on the letters of point 2.
3. **A file from the daemon** is a fixture in both repositories, as `tables.bin` is.
4. **The fuzzer** on the reader, and on the matcher with a hostile pattern (`make fuzz-waf`, a new target).
5. **Through nginx:** an entry added, removed, expired; the daemon gone; a damaged file; a reload; a kept connection; an upload on a site whose WAF is off is
   still not held back.
6. **On the nodes:** the Lua answers, asks cfm-edge too, and counts whether the two are the same (`edge_health`, `native-waf-excludes`), by kind: nothing excluded, all,
   critical, rules. The Lua is up to 10 seconds behind and empty now and then, so the two are compared only while both have the same list: the daemon says with its
   answer to the Lua which content number that list has in the file, and cfm-edge from which it answers. Then any difference is a real one, and counts at once. That proves that the list
   arrives, not what it means: no live entry has a country, an expiry or `critical`. Those get a test entry each, on a test domain.

## Steps

| Step | What | Acts on a node? |
|---|---|---|
| X0 | CFM alone: the daemon's reading of a value, the limits, a list that cannot be read or saved, the shared cases | Only on entries that no node has |
| X1 | The daemon writes the file, CFM's config has the directive, cfm-edge reads it and answers. The Lua still decides, compares, counts | No |
| X2 | cfm-edge decides. `cfm_waf_excl.lua` and its part of `cfm.lua` go, into `edge-native/`. **The bridge's question stays for one release**: an edge whose reload failed still runs the Lua that asks it | Yes |
| after | The bridge's question goes | No |

**From X1 to X2** once every node reports the file loaded, each of the fleet's entries has been met by a real request, or by a test one where its site is quiet, and
the two agreed: a matter of what was seen, not of days. CFM's package waits for the file (20 seconds at most) before it reloads the edge.

**The way back** from X2 is the previous CFM package. The list itself does not change, so nothing is lost in either direction.

**No behaviour changes on the way** but these: excludes stay while the daemon is away, they act sooner, and a value is read in one way.

## Not here

- **A node's own WAF settings** (`/etc/cfm/cfm_waf_config.lua`, a Lua program that no node has) as a plain file: apart, and only if wanted.
- **Challenge excludes** and the ClamAV override. The daemon decides the first; cfm-edge has the second already.
- **What an exclude may be**: who may write which, for how long. That is the daemon's API and stays there.
- **`cfm.lua` itself.** When the main flow is native, it asks the same matcher from inside, and `cfm_waf_excluded_v1` goes.

## What the review changed (2026-12-30)

An independent reviewer ran 89 values through the Lua and the daemon's matcher. The draft said "the daemon's reading counts"; that would have refused visitors whom
the edge lets through today (a pattern with a Greek letter), so there is one reading now, and the daemon is brought to it. "A list never gets too old" was
wrong while the daemon is there. New with the review: the limits, a list that cannot be read or saved, the order of the packages and the bridge's question for one more
release, the answer in the caller's memory, and the country and the network under today's condition. A list inside `edge-tables.bin`
was looked at again and left: an older cfm-edge refuses that whole file for a list it does not know, and the bans with it.

A second one, of the code of X0 and X1, asked 900,000 questions of its own and found no difference between the two matchers. What it changed: the comparison kept differences by request and lost
them on a busy site, so it goes by the list's number now; a change that could not be saved was undone by a config reload, so it is kept and saved again; a few accounts could take all the
room; the checks said "the same" where nothing had been compared or the file was refused; and entries on one path for many sites were gone through one by one.

A third one, again of the code (10.8 million questions, no difference), changed: a save no longer holds the list's lock, for the Lua decides by a list it asks for under it; a list of which
entries were left out has no number; one account has a share of the room; and the Lua's own copy of the list cannot carry another's number. Two things it measured: a file at its
limit of 1 MB took a worker up to 60 ms to read, once a minute (since X2 the same list written again is not read again, only compared: 4 ms for 0.9 MB), and an operator's pattern of a thousand letters against a path of 32 KB takes 63 ms (a site owner cannot write one).
The two sides lower-case 55 letters of recent alphabets otherwise, as their Unicode tables are of other years; none is Greek, Latin or Cyrillic in use.
