# The native WAF engine: plan of record (phase 0)

Status: **proposal, for the operator's approval** (2026-12-21). Nothing here
is built. Once approved, this file is the plan of record; each phase updates
it in the same change, and CFM's `docs/ROADMAP.md` §9f points here.

Words: this plan has **phases** (0–4, below). A single rule moving from Lua
goes through **stages** (shadow, compare, native, Lua gone): the stages of
CFM CLAUDE.md §1, tracked by the rule's `NATIVE:` note and its "In flight"
row.

## Why, and why not

The direction is the operator's (CFM CLAUDE.md §1, 2026-12-16): move the
edge Lua into cfm-edge piece by piece, for **security, stability and
independence from the Lua stack**. Speed counts only when it is measured,
and here it does not count. The measurements of 2026-12-21 (earth, titan,
orion; 72 h):

- **CPU.** Few bodies go past the 32 KB window the Lua rules read: earth saw
  6 333 in 72 h, titan 1 874, orion 956. The WAF check of each costs
  11–17 ms. On earth that is 107 s in 72 h, about 0.04 % of one core, so
  moving the scan to Rust saves almost nothing (`kind=prof`, CFM
  `docs/waf.md` "Where a cut body's check spends its time").
- **Coverage.** In the same 72 h, 77 bodies had an attack marker past 32 KB
  (`kind=markers`). Almost all were benign:
  - `<?=` by chance in images;
  - plugin zips at `update.php`;
  - `base64_decode` in plugin settings at `admin.php`.

  The one real attack (a Joomla JCE profile-import webshell, earth,
  2026-12-20) was blocked by CVE rule 10002, and its marker was also inside
  the window. Rules 418 / 419 (cfm-edge's body facts) already see PHP and
  webshells in the whole body.

So the gains are the operator's three, plus two concrete ones:

1. **A rule sees the whole body**, and every part, not only 32 KB. This
   holds for every request whose body the WAF reads. Padding (wp2shell,
   2026-11-15: 2.7–3.1 MB) then stops being a bypass by construction. A body
   the WAF does not read (over `waf_body_read_max_cl`, or in a streaming
   location) stays unread, as today.
2. **The WAF's matching leaves LuaJIT** (its VM, its FFI, its memory), the
   part of the edge we do not own or fuzz.

**Non-goals.** This plan does not move the WAF's *decisions*:
- modes (`logonly` / `challenge` / `challenge_v2` / `block`);
- tenant excludes (`critical_only`) and rule-scoped excludes;
- the panel ports' gate;
- the push to the daemon and autoblock (`waf_security`);
- the late group and the headline order;
- the Lua gates in front of a detector (`body_inspect_ok`,
  `legit_archive_upload`).

They are policy, they change often, and they stay in Lua (phase 4 is a later
decision, not a commitment). Binaries and archives are not this engine's job
either: ClamAV stays their backstop.

## The constraint that shapes it: a rule ships in minutes

A CVE rule today is Lua in the CFM package: write it, test it, `make
release`, deploy. That takes minutes. A rule compiled into cfm-edge would
need a cfm-edge build, fuzz, ASan and a canary for every CVE. So:

**Rules are data, the engine is code.** CFM ships the rules as a file, and
cfm-edge ships the engine that runs them.
- A new rule, a changed needle or a rule turned off is a CFM release, as
  today.
- A new *kind* of condition (a target, transform or operator the engine does
  not have) is a cfm-edge release, and should be as rare as possible.

That is why the format below reserves now the kinds mature WAFs needed (see
"What other WAFs have"), even where phase 1 implements few of them.

## Architecture

```
 request ──► nginx ──► ngx_cfm: cfm_body (parse, as PHP does)
                         │        └─ parts, names, classes, PHP-decoded fields
                         └─ cfm_waf (new): rules × targets ──► $cfm_waf_hits
 Lua (cfm_waf.lua) ◄─────────────────────────────────────────┘
   reads the hits, applies gates / modes / excludes / tenants / late group /
   push, exactly as it records a Lua detector's tag today
```

### The rules file

**Path and directive.** The file is `/etc/cfm-edge/cfm-waf.rules`. The
directive `cfm_waf_rules <path>;` reads it at http level at configuration
load, so a reload applies it. Off is the directive's absence; there is no
`off` value overloading the path.

**Deploy.** The directive reads a file; it is not an `include`. So `-T` does
not list it, and the deploy's check that the test read the staged copy
(`package-proxy-config-deploy.sh`, the `# configuration file` lines) does
not cover it. Instead:
- CFM's Go validates the file against the same schema before it writes it.
- The deploy stages the file under a new name and runs `-t` with a config
  that names the staged path. It **fails on any `not_loaded=`** in the `-t`
  output.
- The load line prints the file's sha256, which the deploy compares with
  the staged copy.
- `CFM_SIDECARS` gains the file's name.

**Format: JSON.** One object: `{"version": 1, "engine_min": 1, "rules":
[ … ]}`. CFM's Go writes it from its rule registry. The parity between Lua's
`RULE_IDS` and Go's `waf_rule_ids.go` extends to it, `DefaultMode` and the
per-rule `source` included.

The parser is new attack surface, under cfm-edge's "a module goes in when
CFM needs it" rule:
- `serde` / `serde_json` are today only a dev-dependency of `cfm_body`.
- `cfm_certs` carries its own strict JSON reader (`cfm_certs/src/json.rs`).

Phase 1 extends that reader, fuzzed with the rest, rather than adding serde,
unless the review says otherwise (open question 1). Either way, crates move
only by a reviewed `Cargo.lock` diff and through RustSec.

**Nothing in the file can break an edge.** CFM CLAUDE.md §1: a feature must
degrade to "not reported" on an older cfm-edge, never break it.
- A file that is not JSON, or a `version` / `engine_min` the engine does
  not know: the engine loads **no** rule and logs it once at warn. Every
  rule then reads as not loaded (below). It does not fail `-t`, so a
  downgraded edge still starts.
- A rule the engine cannot run is not loaded (`not_loaded=<id>,…` in the
  load line). That covers an unknown field, target, transform, operator or
  check, a regex over its size cap, and a needle list that is too long.

**The worker says which rules it loaded.** `$cfm_waf_hits` starts with the
rule-set identity (`set=<sha256 prefix>`). Lua asks the worker's own loaded
set through a cheap FFI call (`cfm_waf_loaded_v1(id)`, the pattern of
`cfm_certs_lookup_v1`). A rule Lua cannot confirm loaded is **run by its Lua
twin**, whatever its `source`. Without this, a rule that failed to load
under `source = native` would be silently off.

### A rule (the schema phase 1 fixes)

The schema is reserved now, even where phase 1 implements less. An
unimplemented value means "rule not loaded"; it is never ignored.

```json
{"id": 416, "rev": 1, "tag": "BODY_IS_PHP_FILE",
 "tags": ["WAF_PHP_WEBSHELL_BODY"], "engine_min": 1,
 "phase": "body",
 "where": [{"t": "raw", "part": "value"}],
 "tf": ["lowercase"], "multi": false,
 "match": [{"op": "check", "v": "php_file_start"}],
 "all_of": [{"where": [{"t": "header", "key": "content-type"}],
             "tf": ["lowercase"],
             "match": [{"op": "pm", "v": ["multipart/"], "negate": true}]}],
 "when": {"method": ["POST", "PUT", "PATCH"]},
 "budget": {"bytes": 256},
 "weight": 0}
```

A second shape, for what phase 2 and 3 need (an argument rule with an
exclusion):

```json
{"id": 9999, "rev": 1, "tag": "EXAMPLE",
 "where": [{"t": "args_post", "part": "value", "not": ["_wpnonce", "re:^utm_"]}],
 "tf": ["php", "html_entity", "lowercase"],
 "match": [{"op": "pm", "v": ["<?php", "<?="]},
           {"op": "check", "v": "php_echo_expr"}]}
```

- **`where`: targets as objects.** A string list cannot grow into "every
  argument but `foo`" without a format break.
  - `t` ∈ `uri | query | args | args_get | args_post | cookie | header |
    file | field | raw | json | xml | body_status`.
  - `part` ∈ `value | name`.
  - `key` names one target; `not` lists names or `re:` patterns to skip.
  - Phase 1 implements `file`, `field`, `raw`, `header` and `body_status`.
- **`tf`: an ordered transform list** from a closed enum.
  - CFM's own names: `php`, `lowercase`, `html_entity`, `remove_nulls`,
    `compress_ws`, `cmdline`, `base64`, `json_unescape`,
    `remove_sql_comments`. The docs map each to its ModSecurity / Coraza
    name.
  - `php` means "as PHP reads it" (CFM's doctrine) and is the default.
  - Phase 1 implements `php` and `lowercase`.
  - `multi` (match before and after each transform, ModSecurity's
    `multiMatch`) is reserved.
- **`match`: operators, ANDed.** `all_of` chains a condition over other
  targets (ModSecurity's `chain`).
  - `op` ∈ `pm`, `pm_all`, `rx`, `eq`, `prefix`, `suffix`, `check`,
    `validate_utf8`, `validate_urlenc`, `byte_range`, `sqli`, `xss`.
  - `pm` is "any of the needles", with one Aho-Corasick automaton per target
    and transform list. `check` names a named check.
  - `"negate": true` inverts one operator.
  - `rx` is `regex::bytes` with `(?-u)`, ASCII case folding to match Lua's
    `lower`, linear time, size-capped.
  - Phase 1 implements `pm`, `pm_all`, `eq` and `check`.
- **The current rules are Lua patterns and plain finds, not PCRE.** No
  `cfm_waf*.lua` uses `ngx.re`. The detectors hold 25 `%f[…]` frontiers and
  10 `%b` balanced matches. `%b` has no regex form and `%f` needs a rewrite,
  so those, and every scorer, become **named checks**: Rust functions with a
  name, each fuzzed, each with a Lua twin until its Lua goes. A check may
  return a tag suffix (416's `PHP_FILE_OCTET`), which the hit carries in
  place of the rule's `tag`.
- **`when` only narrows.** The Lua gates in front of a detector stay
  authoritative: `body_inspect_ok`, `legit_archive_upload`, and the method
  and content-type checks. A native hit is recorded only where the Lua would
  have run that detector.
- **`body_status` is a target** (ModSecurity's `REQBODY_ERROR` /
  `MULTIPART_STRICT_ERROR`): `ok | malformed | unparsed | budget`, matched
  with `eq`. A malformed multipart can then be a rule instead of a silent
  "clean".
- **`rev`, `tags` and `weight`** pass through to the hit or are ignored.
  `weight` is reserved for a CRS-style sum that **Lua** may compute one day;
  the engine never sums and never decides.

### The engine

- **Body.** The engine reuses `cfm_body`'s streaming parser: PHP 8.3's
  `rfc1867.c` and urlencoded decoding, already fuzzed, ASan'd, and on the
  fleet since 2026-12-16. `aho-corasick` is already a runtime dependency of
  it.
  - The body filter sees every chunk (HTTP/1.1 chunked, HTTP/2 and HTTP/3
    alike) before nginx buffers it or writes it to a temp file.
  - The result is complete after `ngx.req.read_body`.
  - A regex or named check runs only on a part whose needles hit.
- **URI, args, headers.** These are read after nginx parses the request,
  decoded as PHP decodes them. This is phase 3. CFM's `php_request_fields`
  and its PHP oracle (`scripts/tests/php_request_fields_oracle.py`) define
  "as PHP reads it". The native reader must pass the same fixture, or a
  field the edge reads differently from PHP is a bypass.

  The Lua's `normalize()` URL-decodes **twice** (`cfm_waf_util.lua`), which
  PHP never does. A rule moving to `php` therefore reads differently from
  its twin, and the parity stage records that as expected, not as a native
  bug.
- **Bounds.** The existing caps apply (parts, 1000 files, line length), plus
  a per-request match budget. Past the budget, `body_status = budget` and
  the hit line says `partial=1`.
- **Memory and reload.**
  - The automata are built once in the master at configuration load and
    shared copy-on-write by the workers.
  - A reload holds two sets while the old workers drain.
  - A cleanup on the cycle's pool frees them; without it they leak on every
    reload.
  - Nothing more than 8-aligned goes into an nginx pool (CLAUDE.md).
  - **Off costs nothing:** without the directive there is no body filter
    work and no variable handler. Each process says which at info, with
    Test::Nginx cases like `cfm_body.t` 18–21.
- **Output.** `$cfm_waf_hits` is one line per request, written only when the
  scan **completed**:
  `v=1 set=3f2a9c done=1 416:UPLOAD_PHP_FILE;t=file;k=upload%5B0%5D;o=118;past=0`.
  - `t` / `k` are the target and its name, percent-escaped.
  - `o` is the offset.
  - `past=1` is a match that ended past 32 KB.
  - An empty variable, a missing `done=1` or `partial=1` means **not
    reported**, never clean.
  - Evidence bytes go to a separate, opt-in `$cfm_waf_evidence` (≤ 200
    escaped bytes), so they never inflate every log line.
- **Feature probe.** The engine exports a `cfm_waf_v1` symbol (as
  `cfm_certs_blob_v1`). `-V` cannot serve: every build since 2026-12-15
  shows `modules/ngx_cfm` there, with or without this engine.

### The Lua side

`cfm_waf.lua` reads `$cfm_waf_hits` once per request, next to
`$cfm_body_facts`. It turns each hit into the same `record(reason, ttl,
mode, rule_id)` call the Lua detector makes today, **at that detector's
position** (early vs late group). Excludes, `critical_only`, the push
cooldown and the headline order then apply unchanged, and the daemon, the
notifier, `waf_security` and tenants see no difference.

**The source switch.** Each rule has one in CFG:
- `lua`: today's behaviour;
- `shadow`: both run, Lua decides, disagreements are logged;
- `native`: the hit decides, and the Lua detector is skipped.

Whatever the switch says, the Lua twin runs instead when:
- the variable is absent or not `done=1`: an older cfm-edge, no directive,
  `cfm_body off`, a body not read, or `partial=1`;
- the rule is not confirmed loaded (above);
- **the body was put back by a challenge resume** (`cfm_resumed_post`,
  `ngx.req.set_body_data`). That body never passed nginx's body filter, so
  the hits describe nothing. Once a rule's Lua is gone (stage 4), the resume
  path needs a native scan of a Lua buffer (an FFI call). Until that exists,
  a rule whose Lua would go stays at stage 3.

**`past=1` is new enforcement and is never inherited.** A hit the Lua could
not have seen gets the rule's `past_mode` (default `logonly`). It has its
own promotion, logonly → challenge → block, and its own autoblock decision
(held by default), as CFM CLAUDE.md §6 requires of any new block.

## How a rule moves (CFM CLAUDE.md §1, "Moving edge Lua into cfm-edge")

1. **Shadow.** The rule ships in the rules file, and Lua still decides.
   Every disagreement is logged with the request's path and the parts:
   `kind=waf_parity rule=<id> lua=<tag|-> native=<tag|->`. `past=1` hits are
   logged separately.
2. **Compare.** Both run:
   - the same fixture (one file, read by the Lua test and by the Rust test);
   - the corpora (`make waf-corpus`, GoTestWAF);
   - a replay of the fleet's bodies, where they exist;
   - a canary's live parity log.

   The criterion: no hit inside the window that Lua has and native lacks
   (apart from the recorded double decode), and every native-only hit read
   and judged.
3. **Native decides.** CFM's CFG sets `source = native` for that rule, with
   Go parity like `DefaultMode`. The Lua detector stays as the fallback in
   the cases listed under "The Lua side".
4. **The Lua goes.** Three conditions:
   - every node runs a cfm-edge that loads that rule's kind;
   - the resume path has a native answer;
   - `partial=1` has a native answer.

   The same change writes the rule's record in CFM's `edge-native/NNNN-name/`:
   the removed Lua verbatim, what the native rule does, the rollback and the
   tests. The `NATIVE:` note, the doc's source and the "In flight" row are
   updated at each stage.

   Until then, "a rule not loaded runs its Lua twin" holds. After it, a rule
   not loaded reads as not reported, and the edge-health check names it.

## Phases

- **Phase 1: the engine and one rule.**
  - What gets built:
    - `cfm_waf_rules` and the loader (the whole schema parsed, the phase-1
      subset implemented);
    - the body matcher, `body_status`, and the named checks the first rule
      needs;
    - `$cfm_waf_hits` and the loaded-set handshake;
    - the parity log in Lua, the CFG `source` switch and `past_mode`.
  - The first rule is **416**: a non-multipart POST / PUT / PATCH body that
    *is* a PHP file (opens with `<?php` / `<?=` after a BOM and whitespace,
    or a GIF header and one; tags `PHP_FILE_<class>` / `GIF_POLYGLOT_<class>`,
    one named check). It reads only the first 256 bytes, so it gains nothing
    from the whole body: it is chosen to prove the plumbing (load, hits,
    `record()` at its position, fallbacks, parity) on the smallest twin, at
    `block` and armed with a clean record. The WebDAV gate stays in Lua.
  - 402 comes next, not first. It reads the whole lowercased 32 KB window,
    text fields included, and has three tags (`UPLOAD_PHP_TAG`,
    `UPLOAD_JSP_TAG`, `UPLOAD_PHP_SUPERGLOBAL`, the last a named check), so
    its twin is larger. 402 is where the coverage gain is.
  - Gates: fuzz (`make fuzz-waf`, like `fuzz-body`), ASan, Test::Nginx cases
    for the inputs curl cannot send, and a canary.
- **Phase 2: the body rules.** Each one goes through shadow → compare →
  native:
  - 402 and 415;
  - the webshell / backdoor detectors (404 / 417, 431–439);
  - the obfuscation scorer 403 and the polyglot upload 412, as named checks;
  - the CVE rules keyed on a body marker (10002 and its kind).

  Rules 418 / 419 merge into this engine (they already read the facts).
- **Phase 3: URI, args, headers.** SQLi, XSS, traversal, and the CVE rules
  keyed on a parameter. It is gated on the PHP-request-fields reader passing
  CFM's oracle fixture. It is the largest phase, and the scored rules (SQLi,
  XSS) may stay in Lua longest.
- **Phase 4 (a decision, later):** the decisions themselves.

## What other WAFs have, and what we take (2026-12-21)

The comparison covers ModSecurity v3, Coraza and OWASP CRS v4
([transformations](https://coraza.io/docs/seclang/transformations/),
[operators](https://coraza.io/docs/seclang/operators/),
[actions](https://coraza.io/docs/seclang/actions/),
[variables](https://coraza.io/docs/seclang/variables/),
[CRS anomaly scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/)).

**Reserved now in the schema:**

| Capability | Their name | CFM Lua today | Here |
|---|---|---|---|
| Transform pipeline per rule | `t:urlDecodeUni`, `htmlEntityDecode`, `removeNulls`, `cmdLine`, … | one fixed `normalize()`, ad hoc elsewhere | `tf` |
| Targets with exclusions, names vs values | `ARGS\|!ARGS:foo`, `ARGS_NAMES` | fixed per detector | `where` objects |
| Chained conditions | `chain` | Lua code | `all_of` |
| Body-processor errors | `REQBODY_ERROR`, `MULTIPART_STRICT_ERROR` | `cut=1`, rule 604 | `body_status`, implemented in phase 1 |
| Matched variable / data | `MATCHED_VAR_NAME`, `logdata` | `log_evidence` (≤ 200 bytes) | `t` / `k` / `o` in the hit, `$cfm_waf_evidence` |

**Later:**

| Capability | Their name | CFM Lua today | Here |
|---|---|---|---|
| Per-target exclusions | `ctl:ruleRemoveTargetById` | host / path + rule id | in Lua, from the hit's `t` / `k` |
| libinjection | `@detectSQLi`, `@detectXSS` | none (lexical SQLi rules) | `sqli` / `xss` reserved; shadow only; a new C dependency to justify |
| Encoding validators | `@validateUtf8Encoding`, `@validateUrlEncoding`, `@validateByteRange` | 611 (off), 601 | ops reserved |
| JSON / XML bodies as args | `requestBodyProcessor=JSON/XML` | readers for one rule each | `json` / `xml` targets reserved; JSON as PHP's `json_decode` reads it, with an oracle |
| Response inspection | phases 3 / 4, `RESPONSE_BODY` | none | `phase: response` reserved; logonly at most, and it must cost nothing when off |

**Not taken:**

| Capability | Their name | CFM Lua today | Why not |
|---|---|---|---|
| Anomaly score, paranoia levels | `tx.inbound_anomaly_score_threshold`, PL 1–4 | per-rule mode | Decisions stay in Lua, and the per-rule logonly → challenge → block promotion is CFM's paranoia level. At most a `weight`, summed by Lua |
| Rule control flow, state | `ctl:`, `skipAfter`, `SecMarker`, `setvar`, `initcol IP/SESSION` | early / late groups, shdict, daemon | Order, short-circuit and per-client state (`cfm_ipkey`, /64) stay with Lua and the daemon |
| IIS-style decodings | `urlDecodeUni`, `utf8toUnicode`, `normalizePathWin` | none | PHP does not read them, so they are not transforms; a `%u` is an anomaly op at most |
| Importing CRS rules | — | — | Not wholesale: rules are written from evidence, shadow-first, and CRS reads fields as ModSecurity does, not as PHP does |

## Compatibility

| CFM | cfm-edge | Result |
|---|---|---|
| older (no file) | with engine | no directive, nothing loaded, costs nothing |
| with file | older (no `cfm_waf_v1`) | the deploy writes no directive; every rule stays Lua |
| with file | with engine, older `engine_min` | the newer rules are not loaded; their Lua decides |
| rolled back | with engine | the file and directive stay, and the old Lua ignores the variable: harmless |
| any | **downgraded** below the engine | see below |
| any | hot upgrade (USR2) | the new master loads the file at its own config load; old workers keep their set until they drain |

**Downgrade.** On a cfm-edge older than the engine, the directive is unknown
and `-t` fails. Run `cfm edge waf native off` (it removes the directive)
before installing the older package, as with `cfm edge body off` before an
older cfm-edge (`docs/edge-body-facts.md`). `upgrade-restart.sh` already
refuses a binary that fails `-t`, so the running edge stays up.

**Kill switches:** `cfm edge waf native off` removes the directive, and a
single rule goes back with `source = lua` in `cfm_waf_config.lua`.

## Tests and gates (CLAUDE.md, both repos)

**cfm-edge:**
- `make fuzz-waf` for the rules file parser and the matcher, with every input
  the fuzzer ever failed on kept in `fuzz/regressions/`;
- `make package deb test-nginx CFM_EDGE_ASAN=1`;
- `cfm-conf.sh` with the rules file;
- Test::Nginx cases: off costs nothing, a bad file loads nothing and the edge
  starts, `not_loaded=`, `partial=1`, HTTP/2 and HTTP/3 bodies;
- `make test-all`;
- two reviews (the author's and an independent one), then a canary.

**CFM:**
- the shared parity fixture, run by Lua and by the Rust test;
- Lua↔Go↔file parity of id, mode and `source` (extends
  `TestWAFRuleIDs_LuaParity`);
- the Go schema validator, run against the same fixture;
- the deploy test for the rules file (`not_loaded=` fails it), and
  `check_package_proxy_config_deploy.sh`;
- a Lua test that a resumed POST and a rule not loaded run the twin.

## Costs and risks

- **Effort.** Phase 0 is this file. Phase 1 takes one to two weeks with the
  tests and a canary. Phase 2 takes some weeks, rule by rule. Phase 3 is a
  larger project.
- **Parity is the main risk.** The Lua detectors carry years of tuning: 112
  detector functions, 16 k lines, 133 rule ids. A native rule that matches
  differently is a false positive or a bypass. The shadow-and-compare stage
  of each rule pays for that, and it cannot be skipped.
- **A silent off is the second risk.** That is why "not confirmed loaded",
  "not done" and "resumed POST" each fall back to the Lua, and why a rule's
  Lua does not go before those three have a native answer.
- **Two engines for a while.** Until a rule's Lua goes, both exist. The
  `NATIVE:` notes and "In flight" rows keep a session from reading the
  wrong one.
- **Rule velocity** is kept by the data design. A new *kind* still needs a
  cfm-edge release, which is why the schema reserves the kinds above now.

## Open questions for the operator

1. The JSON parser: extend `cfm_certs`' own reader (no new crate), or take
   `serde_json` through a reviewed `Cargo.lock` diff?
2. First rule: 416 (proposed) or 402?
3. The CFG `source` switch: per rule (proposed), or per family?
4. Phase 3 at all, or stop after the body rules and keep the URI / args
   rules in Lua until a reason appears?
5. `past_mode`: default `logonly` with a held ban (proposed), or inherit the
   rule's mode for rules already at `block` with a long clean record?
