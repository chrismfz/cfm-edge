# The native WAF engine: plan of record

Status: **approved by the operator** (2026-12-21), after two independent
reviews; **phase 1 built** (2026-12-21, "Phase 1 as built" below). This
file is the plan of record; each phase updates it in the same change, and
CFM's `docs/ROADMAP.md` §9f points here.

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
   the WAF does not read stays unread, as today: over
   `waf_body_read_max_cl` in a location that does not buffer it, or a
   streaming location. (A buffered location reads it, and runs it through
   the burn-in pass.)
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
`off` value overloading the path. The directive lives in its own drop-in,
`cfm-waf.conf`, which CFM's edge config includes through a glob
(`cfm-waf.con[f]`), as `cfm-body.con[f]`: absent = off.

(The two paragraphs below are the plan; phase 1 took a smaller step: the
file ships in the CFM package and `cfm edge waf on|off` writes the drop-in,
"Phase 1 as built".)

**Who writes it.** CFM's Go renders the rules file from its rule registry
at package build time (it ships in the CFM package, like the Lua), and the
deploy installs it through a render branch of `stage_sidecars`, as it does
`cfm-panel-listeners.conf`, because the plain sidecar path requires a
packaged file in `$CFM_CONFIG_DIR`. `cfm edge waf on|off|default`
writes or removes the drop-in, as `cfm edge body` does, and `default` runs
from the deploy.

**Deploy.** The directive reads a file; it is not an `include`. So `-T` does
not list it, and the deploy's check that the test read the staged copy
(`package-proxy-config-deploy.sh`, the `# configuration file` lines) does
not cover it. Instead:
- CFM's Go validates the file against the same schema before it writes it.
- The deploy stages the file under a new name and runs `-t` (without `-q`)
  with a config that names the staged path. It **fails on a `not_loaded=`
  for a rule whose `engine_min` this binary claims** (`cfm_waf_v1` returns
  the engine version). A rule above that version is expected not to load
  and is not a failure, so a CFM newer than its cfm-edge still deploys.
- The load line goes to stderr at `warn` (nginx copies only warn and above
  to the stderr of `-t`; a line longer than 2048 bytes is cut, and
  `loaded=` comes before `not_loaded=`). It prints the file's sha256, which the
  deploy compares with the staged copy, and the `not_loaded=` list with
  each rule's reason.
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
set through a cheap FFI call, `cfm_waf_loaded_v1(set, id)` (the pattern of
`cfm_certs_lookup_v1`, behind a `pcall` for a binary without it). A `set`
that is not the worker's own reads as not confirmed. A rule Lua cannot confirm loaded is **run by its Lua
twin**, whatever its `source`. Without this, a rule that failed to load
under `source = native` would be silently off.

### A rule (the schema phase 1 fixes)

The schema is reserved now, even where phase 1 implements less. An
unimplemented value means "rule not loaded"; it is never ignored.

```json
{"id": 416, "name": "rule_php_file_body",
 "description": "A POST / PUT / PATCH body that IS a PHP file (or a GIF polyglot)",
 "rev": 2, "tag": "BODY_IS_",
 "tags": ["WAF_PHP_WEBSHELL_BODY"], "engine_min": 1,
 "phase": "body",
 "where": [{"t": "raw_head"}],
 "match": [{"op": "check", "v": "php_file_start"}],
 "when": {"method": ["POST", "PUT", "PATCH"]}}
```

(Rev 1 carried an `all_of` that skipped any `multipart/` Content-Type, as
the Lua did; rev 2 drops it with the Lua's fix, below. `all_of` with a
negated `pm` stays the schema's way to say "unless this header".)

`raw_head` is the first 256 raw bytes of every body, kept before any
decoding. cfm_body decodes an urlencoded body into fields and keeps no raw
part, so a `raw` target could not see 416's `_FORM` case. The check returns
the kind (`PHP_FILE` / `GIF_POLYGLOT`). Lua adds the Content-Type class
(`_NONE`, `_OCTET`, …) from the header it already has, so the recorded
reason stays `WAF_PHP_WEBSHELL_BODY:BODY_IS_PHP_FILE_OCTET` and its
siblings.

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
    file | field | raw | raw_head | json | xml | body_status`.
  - `part` ∈ `value | name`.
  - `key` names one target; `not` lists names or `re:` patterns to skip.
  - **An absent target is the empty string**, so an absent Content-Type is
    `""`. A negated operator on it matches, as Lua's `not has(ct, …)`
    does. This differs from ModSecurity, where a missing variable matches
    nothing.
  - A repeated header is its first value, as nginx and Lua's
    `header_string` give it; the fixture pins it.
  - `not` patterns (`re:`) use the same `rx` engine as `match`.
  - Phase 1 implements `raw_head`, `header` and `body_status`; `file`,
    `field` and `raw` come with 402 (phase 2) and are reserved until then.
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
  - `"negate": true` inverts one operator. `pm` is a substring match on
    the transformed value (Lua's `has`), not a token match.
  - `rx` is `regex::bytes` with `(?-u)`, ASCII case folding to match Lua's
    `lower`, linear time, size-capped.
  - Phase 1 implements `pm`, `pm_all`, `eq`, `check` and `negate`.
  - **Phase 1 also implements:**
    - `all_of`;
    - `when` (`method`, `ct`; `class` / `class_not` are reserved);
    - `engine_min`, at file and at rule level;
    - `head` (below).
  - **Reserved:** `multi`, `rx`, a per-rule `budget` and `weight`. A rule
    that uses any of them is not loaded by a phase-1 engine.
  - `head: <n>` reads only the first `n` bytes of the target. It is not the
    per-request match budget.
- **The current rules are Lua patterns and plain finds, not PCRE.** No
  `cfm_waf*.lua` uses `ngx.re`. The detectors hold about 28 `%f[…]` frontiers
  and 14 `%b` balanced matches (counted 2026-12-21). `%b` has no regex form and `%f` needs a rewrite,
  so those, and every scorer, become **named checks**: Rust functions with a
  name, each fuzzed, each with a Lua twin until its Lua goes. A check may
  return a tag suffix (416's `PHP_FILE_OCTET`), which the hit carries in
  place of the rule's `tag`.
- **`when` only narrows.** The Lua gates in front of a detector stay
  authoritative: `body_inspect_ok`, `legit_archive_upload`, and the method
  and content-type checks. A native hit is recorded only where the Lua would
  have run that detector.
- **`body_status` reads the facts:** it is `ok` / `malformed` only where
  `cfm_body` is on for the request's location, and `unparsed` elsewhere, so
  a `body_status` rule means something only with the body facts on (they
  are on by default since 2026-12-20).
- **`body_status` is a target** (ModSecurity's `REQBODY_ERROR` /
  `MULTIPART_STRICT_ERROR`): `ok | malformed | unparsed | budget`, matched
  with `eq`. A malformed multipart can then be a rule instead of a silent
  "clean".
- **`name` and `description`** (since phase 1, operator 2026-12-21): the
  rule's nickname, CFM's name for it (the CFG key and the registry's
  `Name`, e.g. `rule_php_file_body`; `a-z 0-9 _`, a letter first, at most
  64, one rule per name), and what it catches, for people (at most 512
  bytes). For excludes, searches, the CLI and cfm-admin: never matched on
  and never in the hits line (the id is). Optional for the engine; CFM's
  CI requires both and the registry's name.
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
  the hit line says `budget=1`. (`partial=1` keeps its meaning in the facts:
  the client cut the body short.)
- **The window is configuration, not a constant.** `past` is measured
  against the Lua's `waf_body_max_len` (`CFM_WAF_BODY_MAX_LEN`, 32 KB by
  default), which CFM writes into the rules file (`"window": 32768`).
- **Memory and reload.**
  - The automata are built once in the master at configuration load and
    shared copy-on-write by the workers.
  - A reload holds two sets while the old workers drain.
  - A cleanup on the cycle's pool frees them; without it they leak on every
    reload.
  - Nothing more than 8-aligned goes into an nginx pool (CLAUDE.md).
  - **Off costs nothing:** without the directive there is no body filter
    work. `$cfm_waf_hits` always exists and answers "not found", as
    `$cfm_body_facts` does. Each process says which at info, with
    Test::Nginx cases like `cfm_body.t` 18–21.
- **Output.** `$cfm_waf_hits` is one line per request, written only when the
  scan **completed**:
  `v=1 set=3f2a9c done=1 416:PHP_FILE;t=raw_head;o=0;past=0 402:UPLOAD_PHP_TAG;t=file;k=upload%5B0%5D;o=118;past=0`.
  - `t` / `k` are the target and its name, percent-escaped.
  - `o` is the offset.
  - `past=1` is a match that ended past 32 KB.
  - An empty variable, a missing `done=1`, `budget=1` or the facts'
    `partial=1` means **not reported**, never clean.
  - Evidence bytes go to a separate, opt-in `$cfm_waf_evidence` (≤ 200
    escaped bytes), so they never inflate every log line.
- **Feature probe.** The engine exports a `cfm_waf_v1` symbol (as
  `cfm_certs_blob_v1`). It returns the engine version. `-V` cannot
  serve: every build since 2026-12-15 shows `modules/ngx_cfm` there, with
  or without this engine. CFM's Go reads the symbol with `debug/elf` (the
  nodes have no `nm`).

### The Lua side

`cfm_waf.lua` reads `$cfm_waf_hits` once per request, next to
`$cfm_body_facts`. It turns each hit into the same `record(reason, ttl,
mode, rule_id)` call the Lua detector makes today, **at that detector's
position** (early vs late group), and **only in the pass where that detector
reads the body**: `ctx.body ~= ""` and not `body_deferred`.
- A body read only because its location buffers it runs `waf.check` twice
  (`cfm.lua`, the burn-in pass). Its hits are recorded in the second pass,
  under the burn-in modes (`BURNIN_ENFORCE_IDS`), never at full mode in the
  first.
- The panel ports' `check` (`cfm_panel.lua`, `body_unread`) records none. Excludes, `critical_only`, the push
cooldown and the headline order then apply unchanged, and the daemon, the
notifier, `waf_security` and tenants see no difference.

**The source switch.** Each rule has one in CFG:
- `lua`: today's behaviour;
- `shadow`: both run, Lua decides, disagreements are logged;
- `native`: the hit decides, and the Lua detector is skipped.

Whatever the switch says, the Lua twin runs instead when:
- the variable is absent or not `done=1`: an older cfm-edge, no directive,
  `cfm_body off`, a body not read, `budget=1`, or the facts' `partial=1`;
- the rule is not confirmed loaded (above);
- **the body was put back by a challenge resume** (`cfm_resumed_post`,
  `ngx.req.set_body_data`). That body never passed nginx's body filter, so
  the hits describe nothing. Once a rule's Lua is gone (stage 4), the resume
  path needs a native scan of a Lua buffer (an FFI call). Until that exists,
  a rule whose Lua would go stays at stage 3. Rules 418 / 419 have the same
  gap today with `$cfm_body_facts`, and phase 1 closes it for them too.

**`past=1` keeps the ids and slot of 418 / 419.** Past-32 KB enforcement
already exists:
- 418 blocks PHP context in an uploaded file past the window;
- 419 blocks webshells past it;
- both have their ban held (`HoldAutoblock`, `RULE_418` / `RULE_419 = 0`)
  and run in the late group.

A native hit with `past=1` is therefore recorded **as 418 or 419** (by its
family), in the late group, under their modes, and never under the matching
rule's own id. Under its own id, a past hit of 402 would arm 402's ban,
because `waf_security` holds per `RULE_<id>`.

A family that 418 / 419 do not cover (none today) gets a new held rule id,
logonly first, as CFM CLAUDE.md §6 requires of any new block. When the Lua
of 418 / 419 goes (phase 2), their ids, tags (`FACTS_…`) and holds stay;
only their source changes.

## Phase 1 as built (2026-12-21)

What phase 1 built, and where it differs from the plan above (each
difference is the smaller step, kept for the phase that needs more):

- **cfm-edge:** the `cfm_waf` crate (`modules/cfm_waf`: its own strict JSON
  reader, the schema, the matcher, a SHA-256 for `set=`; its one dependency
  is `aho-corasick` at cfm_body's pin) and `ngx_cfm`'s `cfm_waf_rules`,
  `$cfm_waf_hits`, `cfm_waf_v1` and `cfm_waf_loaded_v1`
  (`modules/ngx_cfm/src/waf.rs`). Engine 1: the targets `raw_head`,
  `header`, `body_status`; the transforms `php`, `lowercase`; the operators
  `pm`, `pm_all`, `eq`, `check` (`php_file_start`), each with `negate`;
  `all_of`, `when` (`method`, `ct`), `engine_min`, `head`. Tests: `cargo
  test`, `make fuzz-waf` (`load`, `eval`), `tests/t/cfm_waf.t`, and
  `tests/cfm-conf.sh` loads CFM's own rules file with the real engine.
- **The load line is at warn, not notice:** nginx copies only warn and above
  to the stderr of `-t`, where CFM reads it.
- **The rules file ships in the CFM package** (`configs/cfm-waf.rules` →
  `/usr/share/cfm/configs/cfm-waf.rules`) and the drop-in names it there. No
  render branch and no copy under `/etc/cfm-edge`: the package's own file,
  tested by CFM's CI (`TestNativeWAFRules_*`: registry ids and families,
  the schema's fields, the Lua's `native_source`) and by cfm-edge's
  `cfm-conf.sh` (every rule loads). A Go writer from the registry comes when
  a rule's shape must follow the registry.
- **On by hand, off by default:** `cfm edge waf on|off|status` (CFM
  `internal/edgecli/waf.go`) writes or removes `cfm-waf.conf`, tests the
  config and reloads; `on` refuses while the running master's binary
  (`/proc/<pid>/exe`) lacks `cfm_waf_v1` (an upgrade the edge was not
  restarted into: that master would refuse the directive at the reload); `on` refuses a `-t` whose load line has `error=`,
  `not_loaded=` or no rule loaded, and puts the old file back. The package
  deploy turns nothing on yet; its `not_loaded=` check comes with a
  `default` once a canary has run.
- **The downgrade guard** is `scripts/cfm-edge-waf-guard.sh` (CFM), run
  before every edge start (`cfm-edge-listen-v6.service`) and by the deploy:
  on a binary without `cfm_waf_v1` it moves the drop-in aside
  (`cfm-waf.conf.disabled`, which the glob does not match).
- **416's multipart gate, fixed on both sides together (cfm#2180,
  2026-12-21):** it skipped any `multipart/` label, while PHP leaves the raw
  body in `php://input` whenever it does not parse multipart itself
  (measured on virgo: `multipart/mixed` / `related` passed every rule; an
  empty first Content-Type line, or no boundary, passed 416 and only 402,
  which reads the body's first 2 KB, caught it). The Lua now reads every body, a `multipart/*`
  media type is its own `_MULTIPART` leg at `logonly` through a burn-in, and
  the rules file's rev 2 drops the gate, so the shadow stays like for
  like.
- **Rule 416 is at stage 1 (shadow):** `cfm_waf.lua` `native_decide`, with
  `CFG.native_source = { [416] = "shadow" }`; a disagreement is a
  `[cfm_waf] kind=waf_parity` line (at most 30 a minute per worker, with
  its `request_id`), and every comparison and every reason the engine could
  not answer is counted in a 5-minute `kind=waf_parity_summary` line per
  worker: zero disagreements with zero `compared` is no evidence. A vhost
  that excludes the rule (or runs `critical_only`) compares nothing. The
  Lua's own fallbacks (no line, not done, not loaded, a resumed POST) are in
  `scripts/tests/cfm_waf_native_test.lua`. Stage 3 (`native`) is a reviewed
  change after a canary's parity log; CFM's CI refuses `native` in phase 1.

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
   - `budget=1` has a native answer.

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
    - the parity log in Lua, the CFG `source` switch, and the past-window
      hits recorded as 418 / 419.
  - The first rule is **416**: a POST / PUT / PATCH body that
    *is* a PHP file (opens with `<?php` / `<?=` after a BOM and whitespace,
    or a GIF header and one; tags `PHP_FILE_<class>` / `GIF_POLYGLOT_<class>`,
    one named check). It reads only the first 256 bytes, so it gains nothing
    from the whole body: it is chosen to prove the plumbing (load, hits,
    `record()` at its position, fallbacks, parity) on the smallest twin, at
    `block` and armed with a clean record. The WebDAV gate stays in Lua.
  - 402 comes next, not first. It has more legs and tags, so its twin is
    larger (its plan: "Phase 2, step 1" below). This plan first said it
    reads the whole 32 KB window; it reads the first 2 KB
    (`max_scan_len`), so its gain is the move, not coverage.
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

## Phase 2, step 1: rule 402 (plan, 2026-12-21)

### What 402 does (`detect_upload_content`, `cfm_waf_detectors.lua`)

The Lua gates stay in the Lua: the rule's mode, `body_inspect_ok`, and
`legit_archive_upload`. Then:

- **The gate.** The lowercased Content-Type must contain
  `multipart/form-data` (a substring, not the media type).
- **The bytes.** `b` is the body's first `max_scan_len` raw bytes (2048),
  lowercased: part headers, field names and text fields included. It is
  not the 32 KB window: a past-2 KB PHP file is rule 415's (files whole)
  and the facts' (418 / 419).
- **The legs.** They run in order, and the first that matches gives the
  tag:
  1. `UPLOAD_PHP_TAG`: `<?php` in `b`, or `has_php_short_echo(b)` (a `<?=`
     followed by a PHP expression: a parser of about 200 lines with memos).
  2. `UPLOAD_JSP_TAG`: `<jsp:` in `b`.
  3. `UPLOAD_PHP_SUPERGLOBAL`: in a file part PHP registers
     (`php_file_parts`), cut at 2048 raw bytes and lowercased, a request
     superglobal (`$_get`, `$_post`, `$_request`, `$_files`, `$_server`,
     `$_cookie`). It also needs a PHP opener: `php_open_tag_loose` (any `<?`
     but an inert XML-style PI) or `<script language=php`.
  4. `UPLOAD_IMAGEMAGICK_MVG`: `push graphic-context` in `b`.
  5. `UPLOAD_IMAGEMAGICK_URL`: `<image` + whitespace, plus `url%(`. **This
     leg never fires.** `has` is a plain find, so it looks for the literal
     `url%(`, never `url(`. Repairing it would block, and ban (402 is armed),
     every SVG with an `<image>` and a `fill="url(#…)"`. CFM drops the leg
     in its own change. The native rule never had it.

### What the engine needs (engine 2: everything phase 2 reads)

Engine 2 carries every capability the phase-2 body rules read, so that
moving 415, 412, 404, 403 and 431–439 later changes the rules file, not
the binary (operator, 2026-12-21: "ετοιμοπόλεμο"). The rules still move
one at a time. A capability no loaded rule uses costs nothing, and each one
is proven before its first rule: it gets a fixture shared with its Lua
twin and a differential fuzz against it.

A rule that uses any of these says `engine_min: 2`. An engine-1 edge
leaves it out (`not_loaded=402:…`), and the Lua decides there, as it does
for any rule that is not loaded.

- **One capture: the body's first bytes, as many as the largest `head` of a
  loaded rule** (at most the window, 32 KB: what the Lua reads now). For
  402 it is 2 KB per request in flight, in place of `raw_head`'s 256. Every
  target below is a view of this capture, so the scanner keeps no content
  of its own: it gives only the boundaries.
- **The scanner runs for the engine.** When a loaded rule reads a part
  target, the body filter runs the `cfm_body` scanner even where `cfm_body`
  is off for the location. Its facts are then not exported
  (`$cfm_body_facts` stays empty there). The line format stays `v=1`, and an
  older CFM Lua reads it. With neither `cfm_body` nor such a rule, nothing
  runs (off costs nothing).
- **Targets:**
  - `raw`, with `head` required: the body's first `head` raw bytes.
  - `file`: the content of each file part PHP registers, as the scanner
    already decides it (`Part::file`, a name PHP keeps, not `no_file`,
    within `max_file_uploads`). `raw_max: <n>` keeps only the bytes that lie
    in the body's first `n` raw bytes (402: 2048). Without it, the part as
    far as the capture goes (415). `k=` is the part's name, escaped.
  - `field`: each text field PHP registers, a multipart part without a
    filename or an urlencoded pair, its value decoded as PHP decodes it.
    `part: name` reads the name. An urlencoded value is a decoded copy, the
    only bytes the engine keeps beyond the capture (bounded by it).
  - File properties, as the scanner already computes them: `file_name` (the
    basename PHP stores), `file_ct` (the declared type), and `when.class`
    and `class_not` on the magic class (`php`, `gif`, `zip`, …; reserved in
    engine 1).
- **Transforms,** each the twin of the Lua function it replaces:
  - `lua_normalize`: `normalize()` of `cfm_waf_util.lua`, which decodes
    `%xx` twice (no `+`) and lowercases. It is not `php`: PHP never decodes
    twice. It exists so that 431, 436 and 439 can be like-for-like twins;
    a rule that moves to `php` later records the difference as expected.
  - `json_unescape_ascii`: the twin of the same function (the printable
    `\u` escapes and `\/` only).
  - `base64`: `ngx.decode_base64`'s reading, for the legs that decode a
    value.
  - `lowercase` and `php` exist already.

  437 and 438 decode nothing: they match the encoded opener itself
  (`\x3c\x3fphp`, `PD9waHA`), so they need `pm`, not a transform.
- **Operators:** `rx` is implemented (`regex::bytes`, `(?-u)`, linear time,
  size-capped; a new crate through a reviewed `Cargo.lock` diff, vendored).
  Many legs are Lua patterns that `rx` can say, so they become data, not
  named checks. `%b` and the `%f` frontiers still need a check.
- **`legs`: an ordered list, the first that matches wins.** Each leg is a
  condition (`where`, `tf`, `match`, `head`, `raw_max`) with its own
  `tag`. This is how one id says 402's five tags; the hits line keeps one
  hit per id, as the Lua's `native_parse` requires.
- **Named checks come with their rule, not now.** A check is the rule's own
  logic (403's and 404's scorers, 402's `has_php_short_echo`). Its Lua can
  still change before the rule's turn, and a twin ported early would go
  stale without anything noticing. Engine 2 carries 402's two checks:
  - `php_short_echo`, the twin of `has_php_short_echo`;
  - `php_opener_loose`, the twin of `php_open_tag_loose` or the `<script
    language=php` pattern.

  A later rule's checks ride a routine cfm-edge release. Until that release
  reaches a node, the rule is `not_loaded` there, and the Lua decides.

### Ready for rules that do not exist yet

Engine 2 also implements what the schema reserved and no current rule reads,
so that a new rule is a line in the rules file (operator, 2026-12-21). What
it is proven against:

- **A transform or operator with a Lua twin** shares a fixture with its twin
  and goes through the differential fuzz.
- **One without a Lua twin** is checked against Coraza's implementation:
  Coraza's own test vectors become the fixture.

Implemented:

- **The body's JSON.** A `json` target: the values of a JSON body, `part:
  name` for the keys, with the bounded reader the rules file already uses
  (depth and size capped; a body over the capture or malformed is
  `body_status = malformed` for that rule, never "clean").
- **The other transforms:** `html_entity`, `remove_nulls`, `compress_ws`,
  `cmdline`, `hex` (`\xNN`), and `remove_sql_comments`. The last is the twin
  of `strip_sql_comments`, linear as the Lua's is.
- **The other operators:** `prefix`, `suffix`, `byte_range`,
  `validate_utf8`, `validate_urlenc`, and `multi` (match before and after
  each transform).
- **The per-request match budget** (`budget=1`, `body_status = budget`): a
  bound the new targets need anyway.

What stays reserved, and why:

- **`uri`, `query`, `args*`, `cookie` and a wider `header`.** They wait for
  phase 3: a field the edge reads differently from PHP is a bypass, so they
  load only once the native reader passes CFM's PHP oracle fixture
  (`php_request_fields_oracle.py`).
- **`sqli` and `xss`.** They are scorers, so they are named checks of phase
  3's rules, not operators.
- **`xml`.** No rule asks for it, and an XML parser on client bytes is
  attack surface nobody needs yet.
- **`weight`.** It is CRS-style scoring, which only Lua may compute, and
  only if that is decided one day.

### The rule (CFM's rules file, rev 1)

```json
{"id": 402, "name": "rule_upload_content", "rev": 1, "engine_min": 2,
 "tags": ["WAF_UPLOAD_CONTENT"], "phase": "body",
 "when": {"ct": ["multipart/form-data"]},
 "legs": [
  {"tag": "UPLOAD_PHP_TAG", "where": [{"t": "raw", "head": 2048}],
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["<?php"]}]},
  {"tag": "UPLOAD_PHP_TAG", "where": [{"t": "raw", "head": 2048}],
   "tf": ["lowercase"], "match": [{"op": "check", "v": "php_short_echo"}]},
  {"tag": "UPLOAD_JSP_TAG", "where": [{"t": "raw", "head": 2048}],
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["<jsp:"]}]},
  {"tag": "UPLOAD_PHP_SUPERGLOBAL", "where": [{"t": "file", "raw_max": 2048}],
   "tf": ["lowercase"],
   "match": [{"op": "pm", "v": ["$_get", "$_post", "$_request", "$_files", "$_server", "$_cookie"]},
             {"op": "check", "v": "php_opener_loose"}]},
  {"tag": "UPLOAD_IMAGEMAGICK_MVG", "where": [{"t": "raw", "head": 2048}],
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["push graphic-context"]}]}]}
```

`when.ct` is the same substring match on the lowercased header as the Lua's
gate. A repeated Content-Type is its first value on both sides. CFM's CI
pins `head` and `raw_max` to the Lua's `max_scan_len` default. An operator
who raises `max_scan_len` in `cfm_waf_config.lua` gets `waf_parity` lines
for that reason, never a native miss that decides: the rule is in shadow.

### Where the twins can disagree, and how that is read

- **The multipart parse.** The Lua's `each_multipart_field` may join
  several readings of a body (it reports more than PHP registers, never
  less). The scanner reads as PHP does. So a superglobal leg can be a Lua
  hit and a native miss. A `waf_parity` line that is this case is expected:
  the scanner is the reference, checked against PHP by its oracle.
- **The checks.** The two checks are the real risk. The Lua and the Rust run
  the same fixture file, and a differential fuzz feeds both the same random
  bytes (LuaJIT in a subprocess, about 10⁵ inputs per run) and fails on any
  difference.
- **Stages.** This step is stage 1 only (`native_source[402] = "shadow"`).
  Rule 402 is block and armed for autoblock, so stage 3 waits for a week of
  fleet parity with `compared` in the thousands. It takes the same reviewed
  change that 416's stage 3 will take.

### Gates

The CLAUDE.md gates in both repos:

- `make fuzz-waf` with a `legs` / `file` target;
- the differential fuzz above;
- Test::Nginx cases for each leg, including a part split across body chunks
  and a part that starts before 2 KB and ends after it;
- ASan;
- `cfm-conf.sh` with the rule loaded;
- the adversarial and independent reviews;
- the shared fixture and the differential fuzz for every target,
  transform and check above, before any rule uses it;
- a canary.

`cfm edge waf on` treats `not_loaded=<id>:engine_min …` as "this edge is
older than the rule": it is not a problem. Any other reason a rule is left
out still refuses `on`.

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
and `-t` fails. Run `cfm edge waf off` (it removes the drop-in)
before installing the older package, as with `cfm edge body off` before an
older cfm-edge (`docs/edge-body-facts.md`).

Forgetting it is not safe:
- `upgrade-restart.sh` refuses the binary at `-t`, so the running edge
  survives the package step;
- but the next reload fails (`ExecReload=` runs `-t`);
- and the next restart or boot fails `ExecStartPre=`. The edge does not
  start, and with the DNAT on, every site is down.

So the edge's start path removes CFM's `cfm-waf.conf` when the binary lacks
`cfm_waf_v1`, and logs it. It runs in the pre-start of
`cfm-edge-listen-v6.sh` or a twin of it, the way `cfm edge body default`
removes its drop-in on a binary without `ngx_cfm`.

**Kill switches:** `cfm edge waf off` removes the drop-in, and a single rule
goes back with `native_source = { [<id>] = "lua" }` in `cfm_waf_config.lua`.

## Tests and gates (CLAUDE.md, both repos)

**cfm-edge:**
- `make fuzz-waf` for the rules file parser and the matcher, with every input
  the fuzzer ever failed on kept in `fuzz/regressions/`;
- `make package deb test-nginx CFM_EDGE_ASAN=1`;
- `cfm-conf.sh` with the rules file;
- Test::Nginx cases: off costs nothing, a bad file loads nothing and the edge
  starts, `not_loaded=` (and the `engine_min` exception), `budget=1`, an
  urlencoded body's `raw_head`, HTTP/2 and HTTP/3 bodies;
- `make test-all`;
- two reviews (the author's and an independent one), then a canary.

**CFM:**
- the shared parity fixture, run by Lua and by the Rust test. It lives in
  CFM (`scripts/tests/fixtures/waf_native_parity.txt`). cfm-edge's test
  reads it from `CFM_DIR` and fails without CFM's checkout, as
  `cfm-conf.sh` does;
- Lua↔Go↔file parity of id, mode and `source` (extends
  `TestWAFRuleIDs_LuaParity`);
- the Go schema validator, run against the same fixture;
- the deploy test for the rules file (`not_loaded=` fails it), and
  `check_package_proxy_config_deploy.sh`;
- Lua tests that the twin runs for a resumed POST, a rule not loaded, a
  foreign `set` and `budget=1`;
- a Lua test that a burn-in body records its hits only in the second pass.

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

## Decisions (operator, 2026-12-21)

1. **The JSON parser:** extend `cfm_certs`' own reader; no new crate. `rx`,
   when it comes, brings `regex`, `regex-automata` and `regex-syntax`
   through a reviewed `Cargo.lock` diff, decided then.
2. **First rule:** 416, to prove the plumbing; 402 next, for the coverage.
3. **The CFG `source` switch:** per rule.
4. **Phase 3:** not now. Stop after the body rules; the URI / args rules
   stay in Lua until a reason appears.
5. **Past-window hits:** they keep 418 / 419's ids, slot and held bans
   (above), replacing the `past_mode` the first draft proposed.
