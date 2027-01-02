# The WAF's decision, natively

The engine says what a request hits (`NATIVE-WAF.md`, `NATIVE-WAF-REQUEST.md`). What is done with that was CFM's Lua: `check()` in
`configs/lua/cfm_waf.lua`. This plan moved it into the engine.

**Status (2026-12-30): done.** The engine decides (`cfm_waf_decide_v1`; the code is `modules/cfm_waf/src/judge.rs`), and CFM's Lua has no verdict of its own any
more (step 5; its `edge-native/0021-waf-verdict`). Approved by the operator, and reviewed twice before a line was written (the reviews changed it: last section).

## What there was

`check_impl` is 1,160 lines, about 120 blocks of one shape: did the rule hit, what is its mode, record it, stop if that blocks. Around it stand
the modes (144 lines, generated from `cfm-waf.rules`), the excludes (212) and the calls to the engine (438).

- About half of the 142 rules are the same but for their place and the words of their reason.
- The others differ in one or more ways, and no two groups of them in the same way.
- Where a rule stands matters. A block ends the check, and the first of the strongest hits is the headline, which decides who is banned.
- A block whose ban is held waits until the rules that ban have spoken.

It depends on the hits, the modes, the vhost's excludes and facts of the request; and on four questions asked on the way: is a login over its
limit (that counts it), what is in more of the body, what is the file's name, is it WordPress's own media upload.

## What it is for

- A new rule is an entry in `cfm-waf.rules` and its tests.
- One place that says which hit counts.
- The largest piece of the edge's Lua goes: about 2,000 of the 9,200 lines.

**Not speed**: the decision is a small part of the check. It must not get slower: no class of request in `make bench-waf` beyond noise.

## How

**In the file, two things and no more**, in the object `cfm`, which every engine since 16 accepts and leaves alone (so an older one still loads
the file):

- `pos`: the rule's place, a number. Not its place in the file: the engine asks the rules in the file's order, and when a request costs too much
  the last ones go unasked.
- `say`: its reason, where that is not its family and the hit's tag.

**In Rust, every rule that is not like the others**, by its id, each with its own test. No language of conditions in the file: the first draft of
this plan had eight fields for it, and three of them said something else than the code does. A field comes when three rules mean exactly the same
by it. The page of an installer, where the rules on an upload's PHP stand down, is the one there is.

`cfm_waf/src/judge.rs`: hits, facts, modes and excludes in; every hit in its order, the headline, and what is to be logged out. The four
questions are asked through its caller, so that a test can answer them and nothing is counted twice.

## Steps

1. **The order and the words** of each rule go into the file. Whether they are the Lua's is step 2's to show; on a node nobody reads them yet.
2. **The judge**, and the test that carries the plan: CFM's own `check()` and the judge on the same input, compared in every hit (id, action,
   ttl, reason, order), the headline and what is logged.
   - Every rule with every tag alone: each mode, excluded or not, the site owner's switch, each kind of page.
   - Every pair of them, then at random among those that depend on each other, 2 to 14 in one request.
   - A node with every setting of its own, pages made of random pieces, and who 614 speaks for.
   - Mistakes planted in the rules file, on every run: the comparison has to find each. Those planted in the judge's own code are tried by hand
     when it changes (76 on 2026-12-30). A random test alone missed two of seven.
3. **On the nodes, compared** (`[webdetector] WAF_JUDGE = compare`, CFM's default; `lua`: not). The Lua decides and counts; the judge is given
   the Lua's count, and the hits that the engine has said already: no rule runs twice. Only a request with a hit is judged. A
   difference is logged with the judge's input (ids, tags, excludes), nothing the client sent; `edge_health` `native-waf-judge` has the counts.
   A node with settings of its own compares nothing: the judge has those that ship.
   Before a node, real requests, for what a made-up input cannot show: `make waf-corpus`, `waf-verdict` (`make bench-waf`) and `tests/cfm-conf.sh`
   fail on one difference.
   **What ends it is what was seen, not a day**: a list of the rules and actions that occurred, in front and behind, and no difference that is
   not explained. What never occurs in some days is written down as tested here only.
4. **The engine decides** (`WAF_JUDGE = native`): one call, `cfm_waf_decide_v1` (engine 21), asks the rules, counts, takes the second look and
   says the verdict, and also what it is for a client who has solved a challenge (`Judge::cleared`; before it `cfm.lua` picked once more). The
   Lua's `check()` does not run then.
   - Built; the default stays `compare` until the counts of step 3 say that the rules and actions that the fleet sees agree.
   - A judge that panics gives the strongest action of the hits (`Judge::strongest`), as a hit of rule 614 (`WAF_UNREAD:JUDGE`), and for a client who
     has solved a challenge what is left of the strongest: a sender must not get through by it. It reads hit by hit, so one that is what fell over does not take the others with
     it. `tests/judge.rs` asks for each compared case that it is never less than the verdict. Logins that are only counted are left out, for
     their hit alone says nothing; 502's for what no browser sends is not. By CFM's defaults nobody is banned for it.
   - The way back is the switch, for one release. In that release the Lua also decides where the engine gives no verdict at all.
5. **The Lua is gone**, with its record in CFM's `edge-native/0021-waf-verdict`. What that asked of the engine (22):
   - **A node's own settings** (`cfm_waf_node_v1`): the modes, times and limits of CFM's `cfm_waf_config.lua`, told by each worker before its first
     request. Before, such a node was the Lua's to decide. Since 2027-01-02 they are in the daemon's file (`cfm_node`, `waf_settings.rs`; CFM's `[waf]` in `detectors.conf`, its
     `edge-native/0027`), known from a worker's start and changed without a reload; what a Lua tells counts only where that file does not say.
   - **No verdict without a hit of 614**: where even the rules could not be asked, for something in the request made the engine fall over, the
     answer is rule 614's hit (`WAF_UNREAD:ENGINE`), not -4. CFM's Lua gave up on the engine after three errors, and went on alone; now a worker
     always asks, for a sender who found an error could switch the WAF off with it. So it is with a panic in what the rules on a request share; one rule
     that panics three times is still given up alone (`cfm edge check` says so).
   - A client who has solved a challenge gets a hit of 614 logged only, as the operator decided for that rule, `ENGINE` too.
   - An engine that is missing is an alarm in CFM (`waf-native-rules` critical), not a warning, and the request passes.
   - `tests/judge.rs` compares with the Lua in CFM's record, with today's modes. A rule that came since is left out by itself; one that is judged
     otherwise on purpose goes into `OTHERWISE`, with a test of its own.
   - `cfm_waf_judge_v1`, `cfm_waf_upload_v1` and `cfm_waf_fields_v1`, which only the CFM before asked, went on 2026-12-31. `cfm_waf_request_v1`, the
     rules without the verdict, is what this repository's own cases ask.

**Not here: the excludes.** They have a matcher, a scope, an expiry and a writer of their own; the judge gets their result
from the Lua. Their plan is `NATIVE-WAF-EXCLUDES.md`. With it: `/etc/cfm/cfm_waf_config.lua` is a Lua program, no node has one, and it should become a plain
file; the known list of its keys is `Node::set`.

## What can go wrong

- **A ban that is not given, or given to a visitor.** Hence every hit is compared, not only the action.
- **Counted twice**: the limits on logins would be reached at half. Only one side counts, always.
- **A POST put back after a challenge**: its hits are in another place than the request's own. The judge is given them.
- **The panel ports** ask without a body and without excludes, and they refuse. They are compared on their own.
- **Only a node's own settings that the Lua has and no node uses** may differ: `true` as a mode, a whole program as the settings' file. They go with
  the Lua. Networks for Jetpack and the times by rule are in the judge (`Node`).
- **A rule that this engine cannot judge costs itself**, or its place, and is named (`Judge::problems`). A rule for a newer engine is none of its business,
  as for the engine.

**No behaviour changes on the way.** What looks odd is written down and changed afterwards, on its own.

## What the two reviews changed (2026-12-30)

The first draft put each rule's behaviour into the file and gave the comparison one day. One reviewer ran the Lua against the draft's
inventory: four rules (414, 418, 607, 613) would have answered otherwise, how held blocks wait was described wrongly, and two sides that both count
would have refused visitors. The other took the design apart: the fields are a second language, the file's order already has a meaning, and a day
is no measure. Both kept the direction, the comparison hit by hit, and that nothing changes on the way.
