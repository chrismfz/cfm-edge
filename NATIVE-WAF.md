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
   streaming location. (A buffered location reads it, and since cfm#2195 the
   rules enforce on it as on any other.)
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
    `remove_sql_comments`; engine 2 adds the rest ("As built (PR 4)" maps
    each to the Lua function or the Coraza name it equals).
  - `php` means "as PHP reads it" (CFM's doctrine) and is the default.
  - Phase 1 implements `php` and `lowercase`.
  - `multi` (match before and after each transform, ModSecurity's
    `multiMatch`) is reserved until engine 2.
- **`match`: operators, ANDed.** `all_of` chains a condition over other
  targets (ModSecurity's `chain`).
  - `op` ∈ `pm`, `pm_all`, `rx`, `eq`, `prefix`, `suffix`, `check`,
    `validate_utf8`, `validate_urlenc`, `byte_range`, `sqli`, `xss`.
  - `pm` is "any of the needles", with one Aho-Corasick automaton per target
    and transform list. `check` names a named check.
  - `"negate": true` inverts one operator. `pm` is a substring match on
    the transformed value (Lua's `has`), not a token match.
  - `rx` is the `regex` crate's syntax on bytes, without Unicode: ASCII case
    folding to match Lua's `lower`, linear time, size-capped.
  - Phase 1 implements `pm`, `pm_all`, `eq`, `check` and `negate`.
  - **Phase 1 also implements:**
    - `all_of`;
    - `when` (`method`, `ct`; `class` / `class_not` are reserved);
    - `engine_min`, at file and at rule level;
    - `head` (below).
  - **Reserved** (`multi` and `rx` until engine 2): `multi`, `rx`, a per-rule
    `budget` and `weight`. A rule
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
  decoded as PHP decodes them. This is phase 3. A real PHP defines "as PHP reads it"
  (`cfm_waf/tests/fields.rs`, with what CFM recorded of one): a field the edge
  reads differently from PHP is a bypass.

  The Lua's `normalize()` URL-decodes **twice** (`cfm_waf_util.lua`), which
  PHP never does. A rule moving to `php` therefore reads differently from
  its twin, and the parity stage records that as expected, not as a native
  bug.
- **Bounds.** The existing caps apply (parts kept, line length), plus
  a per-request match budget. Past the budget, the rules left are
  named in `nr=` (engine 2). (`partial=1` keeps its meaning in the facts:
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
  - An empty variable, a missing `done=1`, `nr=` or the facts'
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
position** (early vs late group), where `ctx.body ~= ""`.
- The panel ports' `check` (`cfm_panel.lua`, `body_unread`) records none. Excludes, `critical_only`, the push
cooldown and the headline order then apply unchanged, and the daemon, the
notifier, `waf_security` and tenants see no difference.

**The source switch** (gone with the last rule's Lua, 2026-12-29: "How it ended"). Each rule had one in CFG:
- `lua`: today's behaviour;
- `shadow`: both run, Lua decides, disagreements are logged;
- `native`: the hit decides, and the Lua detector is skipped.

Whatever the switch says, the Lua twin runs instead when:
- the variable is absent or not `done=1`: an older cfm-edge, no directive,
  `cfm_body off`, a body not read, `nr=`, or the facts' `partial=1`;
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

**Changed 2026-12-22:** the rest of this part is the first plan. A past hit
gets a new held id at logonly, not 418 or 419, whose own filters it would
skip ("Phase 2, step 1", `scope: whole`).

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
  media type is its own `_MULTIPART` leg, at `logonly` first and at `block`
  since cfm#2189, and the rules file's rev 2 drops the gate, so the shadow
  stays like for like.
- **Rule 416 is at stage 1 (shadow):** `cfm_waf.lua` `native_decide`, with
  `CFG.native_source = { [416] = "shadow" }`; a disagreement is a
  `[cfm_waf] kind=waf_parity` line (at most 30 a minute per worker, with
  its `request_id`), and every comparison and every reason the engine could
  not answer is counted in a 5-minute `kind=waf_parity_summary` line per
  worker: zero disagreements with zero `compared` is no evidence. A vhost
  that excludes the rule (or runs `critical_only`) compares nothing. The
  Lua's own fallbacks (no line, not done, not loaded, a resumed POST) are in
  `scripts/tests/cfm_waf_native_test.lua`. Stage 3 (`native`) is a reviewed
  change after a canary's parity log; CFM's CI accepts `native` only for a rule
  its `nativeDecides` list names, with the parity it moved on.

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
   the cases listed under "The Lua side". The mechanism is in CFM since
   2026-12-25, with no rule on it yet (`native_says_clean`): the engine is
   asked first, its clean answer spares the Lua, and the Lua still runs on
   every hit and on one clean request in 64, to be compared. One node tries a
   rule with `native_source = { [<id>] = "native" }` in its
   `cfm_waf_config.lua`. Measured in a container (the shipped .deb, 26 rules,
   `waf.check()` alone, median): the shadow costs what it did, and with every
   rule at `native` a login goes from 127 to 101 µs, a 2 KB form from 1.08 to
   0.68 ms, a 200 KB photo from 8.1 to 5.7 ms, 36 KB of PHP code from 14.0 to
   5.8 ms.
4. **The Lua goes.** Three conditions:
   - every node runs a cfm-edge that loads that rule's kind;
   - the resume path has a native answer;
   - `nr=` has a native answer.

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
  CFM's oracle fixture. It is the largest phase. **Its plan is
  `NATIVE-WAF-REQUEST.md`** (2026-12-25): the 116 rules left, the counters
  included, in six steps.
- **Phase 4 (a decision, later):** the decisions themselves.

## Phase 2, step 1: engine 2 and rule 402 (plan, 2026-12-22)

Reviewed twice on 2026-12-22, each time by a new reader against the code;
what they changed is in the text. The second review's rule: "not reported" is
safe only where a Lua twin reads the same bytes, so whole-scope rules and
rules without a twin have conditions of their own.

### What 402 does (`detect_upload_content`, `cfm_waf_detectors.lua`)

The Lua gates stay in the Lua: the rule's mode, `body_inspect_ok` (a POST
with a body), and `legit_archive_upload`. Then:

- **The gate.** The lowercased Content-Type (the first non-empty line) must
  contain `multipart/form-data`: a substring, not the media type.
- **The bytes.** `b` is the body's first `max_scan_len` raw bytes (2048),
  lowercased: part headers, field names and text fields included. It is
  not the 32 KB window: a past-2 KB PHP file is rule 415's (files whole)
  and the facts' (418 / 419).
- **The legs.** They run in order, and the first that matches gives the
  tag:
  1. `UPLOAD_PHP_TAG`: `<?php` in `b`, or `has_php_short_echo(b)` (a `<?=`
     followed by a PHP expression: a parser of about 200 lines with memos).
  2. `UPLOAD_JSP_TAG`: `<jsp:` in `b`.
  3. `UPLOAD_PHP_SUPERGLOBAL`: in one file part (`php_file_parts`), cut at
     2048 raw bytes and lowercased, a request superglobal (`$_get`,
     `$_post`, `$_request`, `$_files`, `$_server`, `$_cookie`) and a PHP
     opener: `php_open_tag_loose` (any `<?` but an inert XML-style PI) or
     `<script language=php`.
  4. `UPLOAD_IMAGEMAGICK_MVG`: `push graphic-context` in `b`.
  5. `UPLOAD_IMAGEMAGICK_URL`: `<image` + whitespace, plus `url%(`. **Dead
     since it was written:** `has` is a plain find, so it matches only the
     literal text `url%(`, never `url(`. Repairing it would block, and ban
     (402 is armed), every SVG with an `<image>` and a `fill="url(#…)"`. CFM
     drops the leg in its own change, before 402 enters shadow.
- **Two other callers.** The simple-file-list and SP Page Builder CVE rules
  call `detect_upload_content` too, so its Lua cannot go with 402 alone.

### First, the scanner (its own PR, before engine 2)

**Done** (cfm-edge#104, #107 and the change after them, 2026-12-23). What the review of #104 left for the second
change, now in: a compact token keeps a marker past the window when its part
has one, and the facts line holds one file rule 418 blocks on next to the ones
of rule 419, which a vhost may exclude; the first file 418 blocks on is listed
also when 419's took every place for files past `max_parts`. These change only
which tokens the line keeps, so an older CFM reads it as before.

- **The Content-Type PHP sees** (done 2026-12-22, in the next build).
  `ngx_cfm` gave the scanner the first Content-Type line as sent. Apache trims
  spaces and tabs around each line and joins repeated lines with `, `, the
  empty ones too (2.4 with mod_php and PHP-FPM, run). A boundary followed by
  one tab, or on a second line, hid the file from the live body facts, so
  from 419 and, but for a log line, from 418. The scanner now gets the
  trimmed, joined value. The Lua trimmed no header either; fixed in CFM the
  same day (cfm#2183). A `header` target must trim too: the engine reads
  nginx's list as sent.
- **`MAX_FILE_SIZE`.** PHP cancels an upload past that field's value and
  resumes reading inside it (at byte 10 238 of the file on PHP 8.3.6), so a
  part hidden there is registered. The Lua over-reads on purpose; the
  scanner misses the part, so 419, which is live, misses a hidden script
  name. **Done** (2026-12-22): the scanner reports the file whole, as before,
  and also the parts PHP finds inside it. 402 is out of its reach (the resume
  point is past 2 KB). `upload_max_filesize` cuts a file the same way at a
  limit the edge does not know: the part PHP finds there is not listed, but
  its bytes are scanned as the outer file's, an archive's too (`Glue`). So is a
  form field glued into a file PHP skips. **Done** (2026-12-23): a body where
  that can happen is marked, `glued=1`, and CFM's rule 420 refuses it
  (`modules/cfm_body/README.md`, "Not mirrored").
- **A field is never skipped as an archive.** The policy skips compressed
  classes by their first bytes, which the sender picks: `BZh` or `PK\x03\x04`
  in front of 40 KB of padding and a shell gives no marker in a text field
  (run, 2026-12-22). **Done:** the skip stays for files without a script's name
  and for raw bodies.
- **The oracle compares bytes.** Today it compares keys, sizes and a
  `<?php` mark, for one Content-Type line. It gets a hash of every uploaded
  file against the scanner's slice, array elements included, and cases for
  a repeated and an empty Content-Type, `MAX_FILE_SIZE`, `filename=""` and
  files past `max_file_uploads`.

### Engine 2

Engine 2 carries the targets, transforms and operators the phase-2 body
rules read, and those the schema reserved for rules that do not exist yet
(operator, 2026-12-21). The rules still move one at a time.

**What this buys, exactly.** A rule made of needles and patterns needs no new
engine: 434, 437, 438, and most new CVE markers. It still needs its id, mode
and family in CFM, like any rule, and a Lua twin until "Rules without a twin"
is met. A rule with logic of its own still needs a named check, so a cfm-edge release: 401, 402,
403, 404, 405, 412, 414, 415, 417, 431 (a backreference), 436 and 439. (415 has its
checks since engine 3; 431 and 436 since engine 4;
403, 404, 405, 412, 417 and 439 since engine 5; 401 and 414 since engine 6.)

- **One capture: the body's first bytes, as many as the largest `head` or
  `raw_max` of a loaded rule** (at most the window, 32 KB: what the Lua
  reads now). For 402 it is 2 KB per request in flight. It grows with the
  body up to that cap, and is freed once the line is computed, or in the log
  phase. nginx's own body buffer is 1 MB, so this is not where a
  slow upload costs memory. Every target below is a view of it.
- **`"scope": "whole"`: needles in the whole body, not 32 KB of it.** This is
  what the streaming parser was built for (operator, 2026-12-22): 32 KB of
  padding must not hide a marker.
  - **What runs:** `pm` and `pm_all` on `raw`, `file` or `field`, matched as
    the bytes stream past. There are two streams: `raw` over the raw bytes,
    and `file` / `field` over each part's decoded bytes. Nothing is kept, so
    a 2 GB upload costs time, not memory, and no number of decoy hits
    exhausts anything: the scan has no hit limit.
  - **What it requires:** `lowercase` as the only transform (the automaton
    ignores ASCII case, and 438 is case-sensitive on purpose), needles of at
    least 5 bytes, and no `negate`. So `<?=` past the window stays with
    418 / 419.
  - **Checks and `rx` do not run past the capture** in engine 2. Reading the
    bytes around a needle there comes with the first rule that needs it. Its
    design must hold against decoys: every needle hit is checked as it
    streams, with a byte budget and no cap on the count.
  - **The automaton is bounded** at load (states and memory): a rule that
    would pass the bound is not loaded ("As built (PR 5)").
  - **An in-window match and a past one are two answers.** The line carries at
    most one token of each for an id: the first leg, in order, that matches
    inside the window, and apart from it the first that matches past it. A
    decoy on either side hides nothing on the other.
  - **A past hit never uses its rule's id** when the rule has a twin: it would
    arm the twin's ban. Nor does it become a plain 418, which blocks only PHP
    context in a file and spares code editors' saves. It gets a new held id,
    logonly first. Today's Lua ignores `past=` and would treat such a hit as
    402's own (run), so CFM learns it before any rule uses this scope.
  - **The limits, written down:**
    - a compressed archive under a name that is not a script's is skipped;
    - a body the WAF does not read stays unread;
    - a body read only because its location buffers it (over 1 MB, or without
      a Content-Length, off the path allowlist) is enforced like any other
      since cfm#2195;
    - a JSON or percent-encoded spelling needs its own needle on `raw`.
- **Ranges, not `Facts.parts`.** The facts keep 256 parts and drop plain
  ones past that; 32 KB can hold about 600 parts, and thousands of
  urlencoded pairs. The scanner emits a separate list, a range for every
  part and field that starts inside the capture, bounded by the capture
  alone.
- **A part target needs `cfm_body on`.** Where it is off, the engine does
  not run the parser: `cfm edge body off` is the parser's kill switch and
  stays one. The rule is then not reported (next point), and `body_status`
  keeps its meaning.
- **`nr=<id>,<id>`: rules not reported on this request.** It follows `done=1`,
  only when there is one, and names each rule whose `when` matched but whose
  input the engine did not have: `cfm_body` off, the budget spent, a target
  that could not be read. The Lua decides those, and only those.
  - Legs keep their order: a match before the first unreadable leg is a hit;
    an unreadable leg before any match is `nr=`. An id is never both, but for
    a match past the window ("As built (PR 5)").
  - It replaces the planned `budget=1`.
  - `native_parse` is strict, so CFM learns the token first, with its own
    count in the parity summary; an older CFM reads such a line as
    `malformed`, and its Lua decides every rule on that request (safe).
- **Targets:**
  - `raw`: the body's first `head` raw bytes (`head` is required, but with
    `scope: whole`).
  - `file`: the content of each file part PHP stores. `raw_max: <n>` keeps
    only the bytes that lie in the body's first `n` raw bytes.
  - `field`: each text field PHP registers, a multipart part without a
    filename or an urlencoded pair, its value as PHP decodes it; `part:
    name` reads the name. A decoded copy is bounded by the capture.
  - `file_name` (the basename PHP stores) and `file_ct` (the declared
    type), and a `class` / `class_not` filter on `file`, per part (the magic
    class). It is not `when.class`: a class belongs to a part, not to the
    request.
  - A leg's operators hold within **one** part: a superglobal in one file
    and a `<?` in another do not match. `o=` is the raw body offset.
- **`legs`: an ordered list, the first that matches wins.** Each leg has its
  own `tag`, `where`, `tf`, `match`, `head` and `raw_max`; a rule with
  `legs` has none of those itself. The line keeps one hit per id, as
  `native_parse` requires. A check inside a leg returns no suffix: the leg's
  tag stands. (Since engine 5 a leg may go without a `tag`, and have a `when`:
  "Rules 403, 404, 405, 412, 417 and 439".)
- **Transforms with a Lua twin:** `lua_normalize` (`normalize()`: `%xx`
  decoded twice, no `+`, lowercased; 404 and 439 use it), `lua_base64`
  (`ngx.decode_base64`, which refuses what PHP's `base64_decode` skips, so
  it is not "as PHP reads it"), `json_unescape_ascii`, `remove_sql_comments`.
- **Transforms with Coraza's meaning:** `html_entity`, `remove_nulls`,
  `compress_ws`, `cmdline`, `escape_seq` (`\xNN` and its kind; Coraza's
  `hexDecode` is something else).
- **Operators:** `rx` (bytes, no Unicode, linear time, with explicit size
  limits: its cache is per pattern and per worker), `prefix`,
  `suffix`, `byte_range`, `validate_utf8`, `validate_urlenc`, `multi`.
- **402's two checks:** `php_short_echo` (`has_php_short_echo(b)`; 415
  calls the same function with `open_tag`, which reads differently: engine 3's
  `php_short_tag`) and `php_opener_loose`.
- **The per-request match budget** bounds the work inside the capture. Rules
  run in the file's order, so CFM puts its block rules first; the ones left
  go into `nr=`.
- **The engine's number goes up by one with each release that adds a target,
  a transform, a check or an operator.** `engine_min` names the release.

**Reserved now, built with the first rule that asks.** The shape is fixed so
that the format does not break later. Until CFM and the engine both read a
field, a rule that uses it is not loaded:

- **`rate`:** `{"hits": 5, "window": 60, "key": "client"}` (or
  `client_host`). The engine only says that the rule matched; the Lua counts,
  with what 501 and 512 use today (`cfm_shdict.incr`, `cfm_selfip.count_key`:
  an IPv6 client is its /64). Shadow counts under keys of its own, or it
  would feed the live counters. No count runs under `critical_only`, as today.
- **`client`:** `country`, `cleared` (it passed a challenge) and `proxied`,
  each with a `not` form; the Lua applies them as a gate on the hit. An
  unknown country matches neither form. `asn` and `goodbot` need a source
  first: at the edge the Lua knows neither (the daemon does; for `asn` the plan
  is `NATIVE-GEO.md`). **No
  fingerprint:** CFM's rule is that only the operator's own policy enforces
  on one (CFM CLAUDE.md §6).
- **The Lua gets both from the loaded set, by FFI,** never by reading the file
  again: a worker that respawns during an upgrade would pair an old set with
  a new file. A gate the Lua cannot read means the hit is not reported, never
  an ungated hit.
- **`file_sha256`:** a target, the hash of each file as PHP stores it,
  computed while the bytes stream, against a list of known malware. The Lua
  cannot: it never holds a large file whole. It costs nothing until a rule
  reads it.

**Not in engine 2:**

- **`json`** is a later engine, a release of its own. The rules file's reader
  cannot serve: it refuses floats and stops at depth 16, where PHP's
  `json_decode` takes 512. It needs a reader with PHP's semantics, tested
  against PHP. A JSON body larger than the capture is `nr=`, never
  `malformed`: a block-editor save is often over 32 KB.
- **`uri`, `query`, `cookie`:** in engine 7, for a rule on a request without its
  body (`NATIVE-WAF-REQUEST.md`). **`args*`, a cookie by name:** in
  engine 23.
- **`sqli`, `xss`:** scorers, so named checks of phase 3's rules.
- **`xml`, `weight`:** no rule asks for them.

### Rules without a twin

A rule written for the native engine alone has nothing behind it when the
engine does not answer: the WAF drop-in off, `cfm_body` off, an older engine,
`nr=`, or a POST put back by a challenge resume, which the sender can choose.
Until all of these hold, every rule in the file has a Lua twin, and CFM's CI
refuses one without:

- CFM has a reader for such rules: mode, family, position, early or late;
- the resumed body is scanned too (an FFI call on the Lua's buffer: `cfm_waf_body_v1`,
  engine 16);
- `nr=` for such a rule is an event of its own, never silence (engine 18: "Engine 18");
- `edge_health` names a node that did not load it.

Then it still starts at logonly, as every CFM rule does.

### What the Lua does today that phases 1 and 2 do not cover

None of the 137 rules is out of a native engine's reach, as long as these
become targets, or gates in the Lua until phase 4:

1. **Requests without a body.** `$cfm_waf_hits` exists only for a body read
   whole, and most URI, argument and header rules fire on a GET. Phase 3's
   rules (`"phase": "request"`) answer a call of the Lua's own.
2. **Counters:** 501, 512 and one check of 502. They move too (operator,
   2026-12-25: nothing is left in a Lua that is on its way out), last among
   the rules. They read no difficult bytes; what they need is a counter the
   module keeps in shared memory, by the same client key as today (an IPv6
   client is its /64), that a reload does not empty (a hot upgrade does, as it
   does the Lua's: `NATIVE-WAF-REQUEST.md`, "Counters"). Built in engine 14 as
   `cfm_waf_rate_v1`, which the Lua calls with its own window; `rate` as data waits
   for a rule that needs it.
3. **A body that was not read, was cut, or is too big.** 10022, 10028, 10034,
   10038, 10039, 10042, 501, 510 and 511 decide on that. They need
   `body_len` and an `unread` status, read in the phase-3 variable after the
   Lua has decided whether to read the body.
4. **A POST put back by a challenge resume** (above): `cfm_waf_body_v1` since engine 16.
5. **Another rule's answer or mode:** 417 runs when 404 did not hit; 512 reads
   511's mode and excludes. The Lua keeps the order.
6. **What only CFM or the host knows:** 337's trusted proxies and peer, the
   Jetpack ranges (501, 510–512), cPanel's own config (302, 415, 416), and
   whether the location streams the body (10022).

**Phase 4's direction** (operator, 2026-12-22; still a later decision): Go
writes the policy (modes, excludes, bans, alerts), the native side applies
it, and the Lua between them goes. It is last: while one rule still decides
in Lua, a split decision is two sources of truth.

What neither side does today stays a separate decision: response
inspection (CFM `docs/ROADMAP.md`, "Outbound response inspection"),
decompressing a request body, and libinjection.

### The rule (CFM's rules file, rev 1)

```json
{"id": 402, "name": "rule_upload_content",
 "description": "PHP, JSP or ImageMagick MVG code in the first 2 KB of a multipart upload",
 "rev": 1, "engine_min": 2, "tags": ["WAF_UPLOAD_CONTENT"], "phase": "body",
 "when": {"method": ["POST"], "ct": ["multipart/form-data"]},
 "legs": [
  {"tag": "UPLOAD_PHP_TAG", "where": [{"t": "raw"}], "head": 2048,
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["<?php"]}]},
  {"tag": "UPLOAD_PHP_TAG", "where": [{"t": "raw"}], "head": 2048,
   "tf": ["lowercase"], "match": [{"op": "check", "v": "php_short_echo"}]},
  {"tag": "UPLOAD_JSP_TAG", "where": [{"t": "raw"}], "head": 2048,
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["<jsp:"]}]},
  {"tag": "UPLOAD_PHP_SUPERGLOBAL", "where": [{"t": "file"}], "raw_max": 2048,
   "tf": ["lowercase"],
   "match": [{"op": "pm", "v": ["$_get", "$_post", "$_request", "$_files", "$_server", "$_cookie"]},
             {"op": "check", "v": "php_opener_loose"}]},
  {"tag": "UPLOAD_IMAGEMAGICK_MVG", "where": [{"t": "raw"}], "head": 2048,
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["push graphic-context"]}]}]}
```

CFM's CI pins `head` and `raw_max` to the Lua's `max_scan_len`, and both to
at most `waf_body_max_len`. An operator who changes either gets parity lines
for that reason.

### Compatibility

- **An engine-1 edge names the wrong reason.** It checks for unknown fields
  before `engine_min`, so 402 is left out as `402:rule%3A%20unknown%20field%20legs`
  (run, 2026-12-22), not as `engine_min`. Nothing breaks at run time (416
  stays loaded, the Lua decides 402), but `cfm edge waf on` would refuse on
  every node that still runs engine 1.
- **So CFM decides from its own file, not from the engine's text.** `waf on`
  reads `engine=N` and each rule's `engine_min`, and accepts a rule left out
  only when its `engine_min` is above `N`: `loaded=` must be the number of the
  file's rules with `engine_min` ≤ `N`, and none of those may be listed. That
  holds when nginx cuts a long line (about 45 rules left out fill it). CFM's
  CI caps `engine_min` at the newest
  released engine, so a typo cannot hide a rule. `cfm-conf.sh` uses the same
  test (`tests/waf-tolerance.sh`, done 2026-12-22), and proves it on the
  binary under test: a rule for a later engine passes, the same rule claiming
  this engine fails, both in a cut line too. A CFM upgrade loads a new file through the deploy's reload, not
  through `waf on`, so `edge_health` runs it too.
- **Engine 2 reads `engine_min` first,** so a later engine's rule names
  itself.
- **Never a new top-level key in the rules file.** Engine 1 loads no rule at
  all then, 416 included.

### Where the twins can disagree

The Lua logs its own reason (`why=`) with a 402 disagreement: a line with
only a host and a URI cannot be judged. The classes:

- **Lua hit, native miss: a part PHP does not store.** `php_file_parts`
  also returns a part with `filename=""`, one whose name PHP skips, files
  past `max_file_uploads`, the joined readings, and parts of a body whose
  media type is not multipart but carries a `boundary=`, or one behind an
  empty first Content-Type line (the Lua drops empty lines). Expected: PHP
  writes no file. Both hit with another tag when a later leg is true too: 402's
  superglobal leg comes before its MVG one.
- **Native hit, Lua miss:** the Lua's loop stops at the first file part past
  2 KB, so it may not reach a joined reading. And a Content-Type past
  `max_header_lines` is absent from the Lua's header table.
- **Anything else is a bug** in a check or in the scanner, and stops the
  promotion.

**How it ended (2026-12-29), before the Lua went.** On the 8 nodes no line of a disagreement of any
rule on a body from 2026-12-25 on. On uploads made badly on purpose the two do differ, and a real
PHP (`php -S`) said who is right, on 80,000 of them: every file that PHP stored was read by the
engine as it stands (`modules/cfm_waf/tests/odd_uploads.rs`, which fails on one that it misses):

| What | Lua | engine | PHP |
|---|---|---|---|
| a part with an empty or refused name, one behind it, a Content-Type that is not `multipart/form-data` (402, 412, 415, 426) | a file | none | stores none: the engine |
| a part with a `filename` and no `name` (415) | passed over | a file | stores it: the engine |
| a file shorter than the 64 bytes that 412 looks at | read on into the next part | its own bytes | the engine |
| code in an archive's bytes (426) | looked at 32 KB of it | does not look into an archive | no code there runs; as designed |

No browser and no HTTP library sends one of these.

Stage 1 only (`native_source[402] = "shadow"`). 402 is block and armed, so
stage 3 waits for a week of fleet parity in which:

- only requests that pass 402's Content-Type gate count as `compared`;
- the summary says `both_hit`, `lua_only` and `native_only`: two misses are no
  evidence that a hit agrees (416's `agree` so far is almost all misses);
- each leg has agreeing hits, from the fleet or from a replay of real samples
  through both engines;
- every disagreement is in an expected class.

### The PRs, in order

1. **cfm-edge:** the scanner ("First, the scanner"), and `cfm-conf.sh`'s
   tolerance test. **Done** (2026-12-22 and 12-23, three changes).
2. **CFM:** the dead leg goes; `native_parse` learns `nr=` and `past=`, and
   the new summary counts; the `waf on` rule and its `edge_health` twin; the
   schema test for `legs`, which refuses `scope: whole` and a rule without a
   twin until their readers exist.
3. **cfm-edge:** capture, ranges, targets, `legs`, `nr=`, the budget. **Done**
   (2026-12-23); "As built" below.
4. **cfm-edge:** transforms, operators, `rx`. **Done** (2026-12-23); "As
   built (PR 4)" below.
5. **cfm-edge:** `scope: whole`. **Done** (2026-12-24); "As built (PR 5)"
   below.
6. **cfm-edge:** 402's two checks; the engine says 2 only here, so one
   release carries it all, and a release cut earlier is still an engine 1.
   **Done** (2026-12-24); "As built (PR 6)" below.
7. **CFM:** rule 402 in the rules file and in shadow, canary first. **Done**
   (2026-12-24, chrismfz/cfm#2214).
   Between 7 and 8, **cfm-edge:** one look at the body for every rule's
   strings; "As built (the shared look)" below.
8. **CFM:** the first whole-scope rule, its held id at logonly. **Done**
   (2026-12-24, chrismfz/cfm#2217: rule 426).

Then 415 ("Rule 415" below) and the others, one at a time; `json` when its
reader is ready.

### As built (PR 3)

What the text above left open:

- **The capture is per request:** as many bytes as the rules read whose `when`
  matches when the body starts. A rule whose `when` matches only later (the Lua
  changed a header) finds too few bytes of a longer body and is `nr=`. When the
  Content-Type is not the one the body was read under, every part and field is
  `nr=`: the origin reads another body than the scanner did.
- **Multipart ranges come from the scanner** (`Scanner::with_ranges`,
  `Facts::ranges`): the parts PHP registers, with whole names, both readings of
  a file cancelled at `MAX_FILE_SIZE`. **An urlencoded body has no list:** the
  engine walks the captured bytes (`cfm_waf/src/form.rs`), one pair at a time,
  only for a rule that reads fields. A test compares it with the scanner. A
  name cut where the bytes read end is no name; a value is read up to there.
- **A part counts from where its content starts:** one whose content starts
  past the bytes a rule reads is past its window with its names, however early
  its header stands. `scope: whole` is for what must not have a window.
- **Parts PHP may read otherwise:** on a `glued=1` body
  (`modules/cfm_body/README.md`) a hit in a part listed counts, and a rule on
  parts without one is in `nr=`. So is one on `body_status` when the
  Content-Type changed after the body was read.
- **Headers are trimmed** (spaces and tabs, as Apache and the Lua do), for
  `when.ct` too; `Content-Length` and `Transfer-Encoding` are read as sent, as
  in the Lua.
- **A target with a list of values and no value matches nothing,** a negated
  operator included: "no file holds X" is not a hit when there is no file. (An
  absent header stays the empty string.)
- **`head`, `raw_max`:** `raw` and `raw_max` past the `window` are refused at
  load, as is a part without `raw_max` when the window is over 1 MB. `raw_max`
  is for the part targets only, `raw` stops at `head`, in one condition too.
  `head` counts bytes of the value.
- **The budget is 4 MB** of bytes read by transforms and operators (rule 402's
  shape: about 10 KB); 300 hostile rules cost 5 to 10 ms, the rest in `nr=`.
  137 rules that each read a whole 32 KB would spend it, since the shared look
  ("As built (the shared look)") only on a body that holds their strings.
  Looking a header up is paid for too. `when.ct` is
  outside it: every rule's strings are
  searched in one pass (0.5 ms for a 64 KB Content-Type and 274 strings).
- **What a file may cost to load:** 1 MB of strings to compare with, and 64 MB
  of automata made of them (16 MB of the fast kind, then the compact one). A
  rule past either is left out. The worst file found takes 60 MB, and one
  of regular expressions 1 to 2 s, so
  none exhausts a `-t`.
- **Every transport:** `smoke.sh` uploads a file whose needle is split over
  packets, over HTTP/1.1, HTTP/2 and (where curl has it) HTTP/3.
- **A name's hit** is `t=field_name`, `file_name` or `file_ct`.

### As built (PR 4)

| Here | Equals | Notes |
|---|---|---|
| `lua_normalize` | `cfm_waf_util.normalize` | `%XX` decoded twice, no `+`, lowercased |
| `lua_base64` | `ngx.decode_base64` | what it refuses is no value (below) |
| `json_unescape_ascii` | `cfm_waf_util.json_unescape_ascii` | |
| `remove_sql_comments` | `cfm_waf_util.strip_sql_comments` | not Coraza's `removeComments` |
| `html_entity` | Coraza's `htmlEntityDecode` | the HTML standard's 2231 names, written by `tools/gen-html-entities.py` |
| `remove_nulls`, `compress_ws` | `removeNulls`, `compressWhitespace` | |
| `cmdline`, `escape_seq` | `cmdLine`, `escapeSeqDecode` | |
| `rx`, `prefix`, `suffix` | `@rx`, `@beginsWith`, `@endsWith` | the last two take a list |
| `byte_range` | `@validateByteRange` | `"v": "9, 10, 13, 32-126"`: matches on a byte that is not in it |
| `validate_utf8`, `validate_urlenc` | `@validateUtf8Encoding`, `@validateUrlEncoding` | no `v`; match on a value that is not valid |

- **`rx` uses `regex-automata` itself, not `regex`.** `regex` does not say what
  a pattern takes in memory, nor when its fast matcher gives up, and both have
  a limit here. It is no new crate: `ngx_cfm`'s `Cargo.lock` had it, and
  `regex-syntax`, at the same versions for the build (bindgen). The syntax is
  `regex`'s, without backreferences and look-around. `.`, `\w`, `\s`, `\b` and
  `(?i)` are ASCII's (in `(?u:…)`, `.` and `[^…]` take a whole UTF-8 character);
  `$` is the end only, not before a last newline as in PCRE.
- **What a pattern may cost.** To load: 4096 bytes, 64 KB for its automaton (a
  larger one is refused); its memory counts in the 64 MB of the file's
  automata, which hold about 200 patterns. The worst file found takes 1 to
  2 s. To run: the matcher computes a transition the first time an input needs
  it and keeps it, up to 128 KB, then starts afresh. An ordinary search over
  32 KB takes 60 to 100 µs, and up to 0.5 ms the first time in a worker. An
  input chosen against a pattern can need a new transition for every byte, so
  the search is our own walk over `regex-automata`'s DFA, which pays for each
  one as it is computed, by the size of the state it starts from.
- **Regular expressions pay from a budget of their own,** as large as the
  request's other one, and one search takes at most a quarter of what is left of
  it (about 3 ms). Past that its rule is `nr=`; the rules after it still run. A
  request that spends everything there is to spend takes 10 to 15 ms, 30 with a
  file of patterns made for it; an ordinary one well under one.
- **What that means for who writes a rule.** Most patterns tried, a list of 90
  words among them, read 32 KB of ordinary text in a new worker within the
  quarter. Two kinds do not:
  - **A common opener and then a long gap** (`=[^&]{0,120}script`,
    `\b(?:the|in)\b[^;]{0,100}\bfrom`): each opener starts another count, and on
    32 KB of a page the rule is `nr=`, every time. Shorten the gap, or start with
    something rare.
  - **A file with many large lists of words**: about eight of 90 words is what a
    new worker's first request pays for on 32 KB, and the next ones are `nr=`
    until it is warm.

  A pattern that takes more than half of its quarter on an ordinary value may
  also be `nr=` on one and read the next: what other requests left in the cache
  can cost a search more than an empty one, about twice at worst.
- **A value that does not decode matches nothing,** a negated operator
  included, as the Lua's `nil`. With `multi` the readings before it count.
- **`multi`** is a field of a condition (a rule's own, a leg's, an `all_of`'s).
  The operators read the value as it is, then after each transform that
  changed it, and all must match the same reading. It is refused with a negated
  operator, which one reading without the needle would satisfy.
- **A value that goes on past the bytes read** (`raw_max`, `window`) is not
  its whole self. A needle found in what was read is a hit and one not found is
  none, as in the Lua. What only the whole value can say is `nr=`: a negated
  operator that is not already false, `suffix`, an `rx` with `$`, one whose
  `\b` or `\B` looks past the cut, and `eq` or `prefix` when the rest decides. After any transform
  but `php` and `lowercase` every negated operator, `eq` and `prefix` is `nr=`,
  because the rest may change how the last bytes read. An operator that is false
  on the bytes read still makes the rule a miss.
- **At the cut** `lua_base64` reads up to the last whole group of four, a form
  value drops half a `%XX`, and the validators pass a sequence the cut falls in.
  A positive operator after a transform speaks of the bytes read: an entity or a
  comment the cut falls in reads as it stands there, and base64 that turns out
  invalid further on is not refused. `suffix` and `$` are refused with `head`
  and on `raw_head`; a `\b` that looks past those is `nr=` there too.
- **`o=`** stays exact through `lowercase`. After any other transform that
  changed the value it says where the value starts. For `rx` it is where
  the match that ends first ends: a DFA does not know where one began, and
  finding out would cost a second search.
- **Transforms are paid for** from the request's budget, by what their worst
  byte takes (`html_entity` 12, the others 1 or 3) and 16 for each value. None is
  quadratic, none makes a value more than a fifth longer.
- **The tests:** `make test-rust` runs the Lua twins against CFM's Lua on
  60 000 made-up values (it needs `luajit` and CFM's checkout, and fails
  without them) and Coraza's vectors, with Coraza's own answers.
  `tests/t/cfm_waf.t` 39 checks `lua_base64` on the edge itself. The fuzz
  target `ops` compares `rx` with the plain matcher, on a value that ends and
  on one that goes on with every kind of byte, and what is said of a
  value cut at every length up to 48 bytes with what is said of the whole one:
  the same, or `nr=`. The fixture in CFM's CI comes with PR 7.

### As built (PR 5)

`cfm_waf/src/whole.rs`; the scanner tells it the values as it reads them
(`cfm_body`'s `Scanner::with_tap`).

- **`scope` is a field of a condition:** a rule's own or a leg's, next to
  `where`. Legs with and without it mix in one rule. In an `all_of` it is
  refused: what stands beside a match is read in the window. So are `multi`,
  `head`, `raw_max`, a field's `part: name`, any transform but `lowercase`
  (which it must have; `php` changes nothing), a needle under 5 bytes and one
  with an upper-case letter, which would find nothing.
- **All of a condition's needles stand in one value,** in any order: one
  file, one field, or the raw body. A value may begin in the window and match
  past it.
- **In the window or past it** is where a match *ends*, by its raw offset:
  `past=0` up to `window` bytes, as far as a rule without a scope reads. **`o=` is
  that offset** (as for `rx`), of the first such match in the body on each side,
  whichever reading or chunk it came from. The first target of `where` that
  has one is named.
- **`nr=` speaks of the window, or of both sides.** It never stands next to a
  `past=0` hit of its id, and may next to a `past=1` one, which counts all the
  same. A hit in the window with nothing known past it is only the hit.
- **What is not known:** a file or a field with `cfm_body` off, under a
  Content-Type changed since, or not found in parts PHP may read otherwise
  (`glued=1`); a rule whose `when` matches only after the body was read. The
  raw bytes are searched with `cfm_body` off too.
- **An archive** under a name that is not a script's is skipped, as the markers
  skip it, so a `class` that names only archives finds next to nothing. The
  `raw` target still reads its bytes.
- **The request's budget does not touch the search,** which is over when it is
  asked. What a rule asks beside it is paid for as always, an `all_of` or a leg
  without a scope before it: with the budget spent that is `nr=`.
- **What a file may ask for:** 16 KB of needles in all (one counts twice when its
  condition reads both `raw` and parts), 1024 targets, 64 needles together in
  one condition, and at most 32 needles that end at one byte (one inside the
  other's end, or the same one for several targets), on `raw` and on parts each.
  A rule past any of them is left out, and takes nothing from the others. The automata are full tables, about 1 KB for a needle's
  byte, taken from the file's 64 MB; a request holds about 130 bytes a target.
- **What it costs** (100 MB, 2026-12-24, one core; the scanner alone, then with
  three needles on the raw bytes or on parts, then with 600 on both):
  - a file of text 0.6 s, 0.65 to 0.8, 1.0; a binary file 0.3, 0.55, 0.75;
  - pairs, `a=&` 1.0, 1.0 to 1.2, 1.2; `a=x&` 1.0, 1.0 to 1.3, 1.4; `a=%61&`
    0.6 to 0.75, 1.0 to 1.1, 1.3;
  - a file of line ends 1.7, 1.7 to 3.0, 3.1: the scanner hands it over in the
    smallest pieces.

  So 1 to 7 ns a byte on top, 14 on a file of line ends. The worst rules file
  (needles like `aaaaa`, `aaaaaa`, … for files and fields, on a file of `a`)
  takes 0.2 us a byte, 0.5 with as many on `raw`: do not write such needles.
- **The tests:** `cfm_waf/tests/whole.rs` and the fuzz target `parts` compare it
  with a plain search of the values on made-up bodies, whole and in chunks; `scan`
  checks that what the scanner tells does not depend on the chunks.
  `tests/t/cfm_waf.t` 40 to 47 are the module's.
- **CFM reads `past=`** and holds the id of each rule that uses it; its schema
  test takes `scope` only from the rules it names (426 is the first).

### As built (PR 6)

- **`php_short_echo`** is `has_php_short_echo(b)`: a `<?=` that a PHP expression
  follows. **`php_opener_loose`** is leg 3's opener: `php_open_tag_loose`, or
  `<script language=php`. Both are in `cfm_waf/src/php.rs`, read a value the
  rule has lowercased, and answer yes or no: the hit has the leg's tag, and
  stands where the value starts.
- **A value that was cut** is read as it stands, as in the Lua: a `<?xml` whose
  attribute is past the 2 KB counts as an opener. So neither answer says
  anything of the rest, and a negated check on a cut value is `nr=`.
- **What it costs:** linear in the value whatever is in it; at worst about 25 ns
  a byte (32 KB of hostile text), so `php_short_echo` pays ten times its bytes from the
  budget: 20 KB of the 4 MB for 402.
- **The engine says 2.** CFM's file still holds only 416, and loads as before.
- **The tests:** `cfm_waf/tests/checks.rs` asks CFM's Lua itself (`make
  test-rust`): 300,000 values for the two checks, and 60,000 multipart bodies
  for the whole rule (`tests/fixtures/rule-402.json`, through `cfm_body`'s
  scanner) against `detect_upload_content`, tag for tag. The bodies hold only
  parts PHP stores (one that may hide a part in another is `nr=`, or a hit); where the two may differ is above ("Where the twins can
  disagree").

### As built (the shared look)

Each rule used to search the bytes it reads on its own, so every rule moved
from the Lua would have cost another pass over the same body. Now
(`cfm_waf/src/present.rs`):

- **One automaton holds the strings of every condition that needs one:** the
  `pm` and `pm_all` lists, and what `php_short_echo` and `php_opener_loose`
  cannot match without; not a negated operator's, nor a string of one byte.
  One pass over the body as it was sent, the first time a rule asks, says which
  are there, whatever the case of their letters. A condition that needs one that
  is not is a miss without a look at its value.
- **It only says "not there".** The string stands somewhere in the bytes: the
  condition runs as before. So an answer is the same with it or without. Only a
  request that would run out of its budget differs: it may get more rules
  answered, never fewer. The tests and two fuzz targets hold the two to that.
- **It speaks of values cut from the body as they are:** `raw`, `raw_head`, a
  part's or a plain form value's bytes, under `php` and `lowercase` only. A
  decoded value, a header, a name or any other transform runs as before.
- **It reads no further than the rules would,** and not at all when they would
  read no more than it does: one rule on its own, or rules on files when the
  body has none of their class.
- **What it costs:** one pass over the bytes the rules read, beside the
  request's budget, so that a string that is there costs no other rule its
  answer; then 16 of the budget for each value it answers. 3 ns a byte, up to 35
  on random letters with 40,000 strings (1 ms for 32 KB). After one match for
  every 8 bytes (a body made of the strings) it gives up, and the rules run as
  before.
- **What it takes to load:** up to 256 KB of strings, tens of times what CFM
  has. A file past that, or past the 64 MB of automata, loads and runs without
  it. At the limit it adds 0.1 s and 15 MB to a `-t`.
- **Measured** (one core at 2.1 GHz, the whole line per request, each rule on
  its own and together; the "more" rules read 32 KB for 12 strings each):

| Body | 402 + 416 | with 10 more | with 40 more |
|---|---|---|---|
| 1 KB photo | 10 → 3 µs | 35 → 4 µs | 107 → 7 µs |
| 300 KB photo | 19 → 5 µs | 705 → 96 µs | 2,706 → 98 µs |
| 300 KB of text | 20 → 5 µs | 693 → 100 µs | 2,752 → 107 µs |
| 40 form fields | 17 → 7 µs | 176 → 31 µs | 656 → 30 µs |
| a PHP shell | 4 → 3 µs | 14 → 4 µs | 42 → 6 µs |

### Rule 415 (engine 3)

415 is 402's openers in the uploaded files, each read from its start, in the
body's first 16 KB (`detect_upload_content_deep`): `<?php`, a `<?=` or `<?` that
code follows, `<jsp:`. Block since 2026-11-24, its ban held. The rule is
`tests/fixtures/rule-415.json` of `cfm_waf`; CFM ships it, in shadow first.

- **Two checks, which the engine did not have:**
  - `php_short_tag` is `has_php_short_echo(b, true)`: a `<?` counts too, where a
    variable, a construct or a call follows.
  - `php_short_tag_code` is the same, but not where only chance put it: the file
    says it is binary (`bf415_binary_magic`) and no `<?` in it opens a statement
    in plain text that runs something (`bf415_shell_like`).
- **Why two.** On two upload endpoints that need a login (Roundcube's
  attachments, WordPress's media) the Lua lets such a chance match go;
  everywhere else it blocks. Whether a request is one of those depends on its
  path, host, cookies and fields: Roundcube's is the Lua's to say, WordPress's this module's when the
  Lua asks for it (`files.rs`, since engine 19; the Lua's before). The engine names what
  it found: `UPLOAD_PHP_TAG_DEEP` and `UPLOAD_JSP_TAG_DEEP` count everywhere,
  `UPLOAD_PHP_TAG_CHANCE` only where the Lua does not let it go. That leg is the
  last one, so chance bytes in one file never hide what the others find in
  another.
- **What stays in the Lua:** Roundcube's endpoint, what is done with a chance match, `legit_archive_upload`.
- **A `_CHANCE` hit names one file, the first.** So on WordPress's endpoint every file of the body has to have a
  media type's extension.
- **Where the twins can disagree,** beside what 402 lists:
  - the tag, when more than one thing is there. The Lua reads file by file and
    names the first; a rule reads leg by leg. Both hit. And a chance `<?` in
    front of a `<jsp:` in one file: the Lua names the opener, the engine the JSP;
  - how far they read. The engine reads 16 KB, always; the Lua's `body_budget`
    is the largest of the types the Content-Type names, and an operator can set
    it. CFM compares only where it is 16 KB.
- **The capture** grows from 2 KB to 16 KB a request once CFM's file has the
  rule.
- **What it costs:** nothing where the 16 KB hold no `<?` and no `<jsp:`. With
  one, about 30 us for each check on 16 KB of random bytes and up to 0.5 ms on
  hostile ones (28 ns a byte at worst, on a busy host); each pays ten times its bytes from the
  budget, as `php_short_echo` does. `bf415_shell_like` reads up to 256 bytes
  behind each of 64 openers; its twin finds each end once.
- **The tests:** `make test-rust` asks CFM's Lua about 300,000 values for the two
  checks, and about 16,000 multipart bodies for the whole rule, each of them on
  an ordinary endpoint and on Roundcube's. `tests/t/cfm_waf.t` 49 is the
  module's.
- **CFM's part, after a release with engine 3:** the rule in its file, in shadow,
  with a `why=` for the cases above.

### Rules 431, 433, 435 and 436 (engine 4)

CFM removed 433 and 435 on 2026-12-27, and their checks left the engine with them; 431
and 436 challenge since. What follows is how the four were built.

PHP that hides the names of the functions it calls, in the first 2 KB of a POST
body, whatever its type. All four are logonly. Each is one Lua function with
logic no pattern can say, so each gets one named check (`src/hidden.rs`), and one
rule of one condition (`tests/fixtures/rule-43*.json`):

| rule | check | its twin in `cfm_waf_detectors.lua` | the value |
|---|---|---|---|
| 431 | `php_char_pool`: `$p[61].$p[7].$p[34]`, the same variable each time | `detect_php_char_pool_obfuscation` | as sent |
| 433 | `php_eval_loader_b64`: an `eval`, `assert` or `call_user_func` fed by a variable, and a quoted literal of 200 bytes or more, nine in ten of them base64's | `detect_php_eval_loader_b64` | lowercased |
| 435 | `php_concat_call`: `$f = "sys"."tem"` and a call of `$f`, not behind a `>` | `detect_php_concat_funcname_eval` | as sent |
| 436 | `php_decode_chain`: three decoders, the first call of each, within 300 bytes | `detect_php_decode_chain` | lowercased |

- **One engine for four rules,** so that the edge is released once. They move one
  by one after that if they have to: each has its own id, source and parity.
- **What stays in the Lua:** `legit_archive_upload` (the known endpoints that take
  an archive), as for 434.
- **Where the twins can disagree:** nowhere known, as long as both read 2 KB. The
  Lua reads `php_webshell_max_scan_len` bytes: an operator who changes it gets
  parity lines for that reason, as for 434, 437 and 438.
- **What they cost:** a clean 2 KB body about 3.5 us for 431 and 435 together,
  which have no word to look for first, and nothing for 433 and 436, whose words
  are in the shared look. A hostile body at most about 28 ns a byte for a check,
  60 us on 2 KB; each pays ten times its bytes from the budget.
- **What they find in a value's first bytes they find in the whole value**
  (`settled`), unlike 402's and 415's.
- **The tests:** `make test-rust` asks CFM's Lua about 600,000 values for the four
  checks and 60,000 whole bodies for the four rules (`tests/hidden.rs`), with a
  floor of hits for each; 1,200 recorded answers run without the Lua.
  `tests/t/cfm_waf.t` 50 is the module's.
- **CFM's part, after a release with engine 4:** the four rules in its file, in
  shadow.

### Rules 403, 404, 405, 412, 417 and 439 (engine 5)

Six rules on a body that is scored, or read by the type it says it is
(`tests/fixtures/rule-4*.json`, one file a rule):

| rule | what | reads | its twin in `cfm_waf_detectors.lua` |
|---|---|---|---|
| 403 | code that hides what it is, in an upload | the first 8 KB, lowercased | `detect_upload_obfuscation` |
| 405 | the same in a form, JSON, XML or text body | the first 8 KB, lowercased | `detect_script_obfuscation` |
| 404 | PHP that reads the request and runs it | the first 2 KB, decoded as the type says | `detect_php_webshell_body` |
| 417 | the same, deeper | the first 32 KB, or each form field | the same, with a longer head |
| 412 | an image upload that opens with PHP or a script | a file's first 64 bytes | `detect_polyglot_upload` |
| 439 | PHP spelled with digits, brackets, `.` and `^` | the first 2 KB, decoded | `detect_php_numeric_xor_obfuscation` |

What engine 5 adds:

- **Three named checks (`src/score.rs`).** `php_webshell_score` returns the
  Lua's own tag (`RAW_EVAL_POST`, ...). `obfuscation_score` returns
  `OBFUSCATED_<4 hex digits>`, a bit a signal, because a tag holds only capitals,
  digits and `_`: CFM's side spells the Lua's `OBFUSCATED:<names>:score=<n>` from
  it (`as_the_lua` in `tests/score.rs` is that mapping). `php_numeric_xor`.
- **`when` picks by media type:** `media` and `media_not`, against the type PHP
  picks its reader by (the first Content-Type up to `;`, `,` or a space,
  lowercased), `*` at either end for "anything". `""` in the list is a request that names no type. A leg may have its own `when`: 404 and 417 decode a
  form's `+`, and JSON's escapes, only where the type says so.
- **`file` picks by `ct`** (a string in the part's Content-Type, up to its first `;`) **and `ext`** (how
  its name ends), whatever the case.
- **Two transforms:** `plus_to_space`, and `json_doc_unescape_ascii`, which is
  `json_unescape_ascii` for a value that opens like a JSON document.
- **A leg without a `tag` takes the rule's.**

**What stays in the Lua:** `legit_archive_upload`; the order of 404 and 417 (417
speaks only where 404 did not, on a body longer than 404 reads or one whose head
it could not); the `DEEP_` before 417's tag. The scores and lengths CFM's config can change are fixed here at their
defaults: an operator who changes one gets parity lines for that reason.

**Where the twins can disagree,** besides that: 412 with several files that hit
may name another leg's tag. It reads a part as the scanner does (what is a file,
its name, its type, where it ends), which follows PHP, and the Lua matches
patterns over the part's header: an unusual header, or very many parts, can give
two answers. Several Content-Type lines of which the first is empty: PHP and the
scanner parse nothing, the Lua reads the next. 417 on a multipart body reads
the scanner's fields, the Lua its own walk's.

**What they cost** (one core of the build host, µs a request, the whole line;
the Lua's numbers are the six detectors alone):

| body | the 18 rules, engine 4 | the 18, engine 5 | with these six | the Lua's six |
|---|---|---|---|---|
| login form | 2.0 | 1.9 | 3.1 | 4.3 |
| 2 KB form | 8.2 | 8.1 | 21 | 182 |
| 36 KB form | 8.2 | 8.2 | 175 | 1,803 |
| 38 KB of JSON | 8.3 | 8.1 | 72 | 704 |
| 200 KB photo | 36 | 36 | 92 | 577 |
| 22 KB of fields | 15 | 15 | 57 | 776 |
| 36 KB of PHP in a form | 8.9 | 8.8 | 143 | 6,936 |

- In shadow both run, so until the native ones decide a node pays the difference
  of columns three and four on top of the Lua's.
- `lua_normalize` of the body's first bytes is kept for the next rule that reads
  as many (404 and 439; since 2026-12-29 for three lengths, so 417's and 444's 32 KB
  too), and a request's `when` is asked once a rule, not once a
  look.
- A hostile body costs a check at most about 5 ns a byte; each pays four times its
  bytes from the budget.

**The tests:** `make test-rust` asks CFM's Lua about 120,000 whole requests for
the six rules (`tests/score.rs`), with a floor of hits for each; 960 recorded
answers run without the Lua. `tests/t/cfm_waf.t` 51 is the module's.

**CFM's part, after a release with engine 5:** the six rules in its file, in
shadow.

### Rules 401 and 414 (engine 6)

What an uploaded file is called (`tests/fixtures/rule-401.json`, `rule-414.json`):

| rule | what | reads | its twin in `cfm_waf_detectors.lua` |
|---|---|---|---|
| 401 | a file name a server may run, or read its settings from | every `filename=` in the first 32 KB, then the name of every file PHP registers | `detect_upload_filename` |
| 414 | a zip that holds such a name | the headers of a zip in the first 32 KB | `detect_upload_archive_php` |

What engine 6 adds is three named checks (`src/names.rs`):

- **`multipart_filenames`** reads a body's bytes the six ways the Lua's patterns
  do (quoted, single-quoted, bare, `filename*=`, and to the line's end), in its
  order; **`upload_filename`** reads one name, for the names only PHP's reader
  puts together (a header folded in the middle of one). Both return
  `UPLOAD_FNAME_<KIND>` (`_PHP`, `_USER_INI`, ...).
- **`zip_php_entry`** returns `ZIP_<KIND>`, the Lua's kinds.

The Lua's tag ends in the file's name, the native one never does (a tag holds
only capitals, digits and `_`): CFM's side compares the kinds, and the name in the
log stays the Lua's.

**What stays in the Lua:** `legit_archive_upload` (401), and the endpoints 414
speaks for (`php_hostile_asset_upload`): the native 414 looks at every upload, so
a zip that holds a plugin has a hit the Lua does not ask about. **Rule 414 can never
decide by its hit alone.**

**Where the twins can disagree:** only over a name that no reading of the bytes
finds and PHP's reader puts together (a header folded in the middle of one). The
native rule knows it from the scanner, as PHP stores it:

- it is what stands behind the last slash, where the Lua reads all of it;
- a part whose headers go on past the first 32 KB is none of the scanner's: the Lua
  has the name, the native rule does not, and says no `nr=`;
- a part whose name is empty, or one PHP refuses, is no file, nor is any behind a
  refused one (402's difference too);
- a type that only mentions `multipart/form-data`: PHP parses no form, nor does the
  scanner;
- a line inside a file that looks like the boundary, or one straight behind empty
  content: the rule is in `nr=` unless the bytes themselves have a hit.

**Rule 440 stays in the Lua.** It reads the URI and the query, mostly of a GET, and
the engine answers only for a body that was read whole. It goes with phase 3.

**What they cost** (one core of the build host, µs a request, the whole line; the
Lua's numbers are the two detectors alone):

| body | the 24 rules, engine 5 | the 24, engine 6 | with these two | the Lua's two |
|---|---|---|---|---|
| login form | 2.9 | 3.0 | 2.9 | 0.3 |
| 36 KB form | 174 | 176 | 175 | 0.3 |
| 38 KB of JSON | 72 | 72 | 72 | 0.2 |
| 200 KB photo | 91 | 91 | 150 | 1,509 |
| 22 KB of fields | 56 | 57 | 55 | 1,047 |
| 60 small photos | 53 | 54 | 107 | 1,283 |
| a zip of 600 files | 72 | 72 | 202 | 1,664 |

Headers in a zip can overlap, thousands of them naming the same bytes: the names
are indexed once, as in the Lua. No body costs `zip_php_entry` or
`upload_filename` more than about 13 ns a byte. `multipart_filenames` reads the
bytes six times, and a body that lays the six over each other costs it 70: 2.1 ms
for its 32 KB, where the Lua takes 27. The budget counts it so (15 a byte).

**The tests:** `make test-rust` asks CFM's Lua about 120,000 whole requests for the
two rules (`tests/names.rs`), with a floor of hits for each of the 30 kinds; 840
recorded answers run without the Lua. `tests/t/cfm_waf.t` 52 is the module's.

**CFM's part, after a release with engine 6:** the two rules in its file, in shadow.

### Gates

The CLAUDE.md gates in both repos, and:

- `make fuzz-body` (the scanner changes), `make fuzz-waf` with `legs` and
  every target, ASan;
- a differential fuzz of each check and Lua-twin transform against LuaJIT.
  Random bytes almost never spell `<?=`, so it builds inputs from a token
  dictionary and fails below a floor of positive answers. It fails, not
  skips, without CFM's checkout;
- the same fixture in CFM's CI, so a change to a twinned Lua function fails
  there and not months later;
- Coraza's own test vectors for the transforms and operators with its
  meaning;
- Test::Nginx: each leg; a part split across chunks and across HTTP/2 and
  HTTP/3 frames (HTTP/3 in `smoke.sh`, where curl has it); a part across the
  2 KB line; a superglobal and an opener in different parts; a repeated and an empty Content-Type; `filename=""`;
  `cfm_body off` with the rule loaded (`nr=402`, 416 still answered);
- `scope: whole`: a needle split across chunks at every offset, one that ends
  exactly at the window, past it, at the body's last byte, and after 1 000
  decoy parts; the same body fed whole and byte by byte gives the same line;
- the scan's cost on 100 MB of a plain file and of `a=&` pairs (35 M fields,
  4.5 s in today's scanner), with and without whole-scope rules;
- Go tests on the exact line an engine-1 binary prints for the new rules
  file, whole and cut;
- the `NATIVE:` note, the doc's stage and the `edge-native/README.md` row;
- the adversarial and independent reviews of each PR;
- a canary, with the scanner's `us=` and the workers' RSS before and after.

## The road to no Lua (operator, 2026-12-28)

Every rule has run at `native` on all 8 nodes since the night of 2026-12-28. What is left
is where a rule's mode is written, who decides a hit, and what happens when the engine does
not answer. In this order:

1. **cfm-edge, engine 16** ("Engine 16" below): the modes in the rules file, and the lines
   of a body the Lua puts back.
2. **CFM: the rules file is the one place for a mode.** Its Lua and its daemon take each
   rule's mode, the modes by tag and the held ban from it, instead of a copy each with a
   test that compares them. A node overrides in `[waf]` of its `detectors.conf` (until 2027-01-02 in `cfm_waf_config.lua`). The changes
   approved in CFM's `docs/waf-rules-ledger.md` come after it, written once.
3. **CFM: native decides a hit too.** The Lua keeps the gates that only the host can answer,
   and a rule that the engine did not report (`nr=`, an error, no engine) has an answer of
   its own.
4. **CFM: the Lua goes, a group of rules at a time**, each with its record in `edge-native/`.

**Step 4 is done (2026-12-29).** No rule has a Lua any more. They went in six groups: those on a
request's path, headers and query, those that read the query with the start of a body (CFM's
`edge-native/0008`, `0010`, `0011`), every rule on a body's bytes with 418 to 420 (`0012`), the 43 CVE rules
(`0013`), and the three that count, 501, 502 and 512 (`0014`), with `native_source` and the comparison.
The phases and "As built" sections in this file and in `NATIVE-WAF-REQUEST.md` tell how each rule came to be: where they say
"its twin", "shadow" or `kind=waf_parity`, that is gone; what they say stays in the Lua (gates, modes, order,
excludes, bans) still holds. The Lua as it was is kept in `modules/cfm_waf/tests/frozen_*.lua`: a change to a check that
is not meant to change what a rule says is compared with it (`make test-rust`).

**The limits** (32 KB of a body, 8 KB of a query) are the Lua's, kept so that the two could
be compared. A rule made of strings can search the whole body today (`"scope": "whole"`):
a match past the window is marked (`past=1`). The rules on a request read what the Lua gives them, so theirs grow once the
Lua no longer reads the same bytes. What is found past the old limit starts at logonly.

### Engine 16

**CFM's fields.** The engine checks their shape at `-t`, and acts on one word of them:

| Field | |
|---|---|
| `mode` | `disabled`, `logonly`, `challenge_v2` or `block`. A `disabled` rule is read and checked like any other, counted in `loaded=`, listed in `disabled=`, and never run: it costs a request nothing. `cfm_waf_loaded_v1` says 2 of it, not 1, so its Lua twin is asked, which is how a node switches such a rule on for itself. Without the twins (step 4) a node cannot |
| `modes` | the mode of a hit by its tag, where it is not the rule's: `{"SEF": "logonly"}`, with what CFM's Lua adds to it behind a `+` or a `:` (`NO_REFERER+IN_APP`). Up to 64, next to a `mode`; none is `disabled`, for the leg that finds the tag would still end the rule in front of the others. Whether a tag is one the rule has is CFM's CI to check |
| `hold` | `true`: a block does not ban |
| `cfm` | an object with what else CFM needs to keep there. Its content means nothing to the engine, so a new key needs no new one; but it is read with the file, whose limits hold in it: whole numbers only, 16 levels deep at most, or no rule of the file loads. CFM keeps there where the rule stands and how its reason reads, for the judge (`NATIVE-WAF-DECIDE.md`), which refuses a key that it does not know |

An older engine leaves out a rule with a field that it does not know. So a rule with one of
these says `engine_min` 16, and cfm-edge is upgraded in front of CFM. Going back to a
cfm-edge before engine 16 leaves such a file without a rule: the twins decide, as long as
there are any, and from step 4 on CFM goes back first.

**`cfm_waf_body_v1`** answers, of a body the Lua holds, what `$cfm_waf_hits` and
`$cfm_body_facts` say of one that came through nginx (`modules/ngx_cfm/src/waf_body.rs`). It
is the same code over one buffer: `tests/t/cfm_waf.t` 53 holds the two to one answer. A panic
costs the answer, not the worker, as for `cfm_waf_request_v1`.

### Engine 17

**`base64` in a search of the whole body.** `"scope": "whole", "tf": ["base64", "lowercase"]`
looks for its needles in what the raw bytes, a field or a file hold in base64, and
`["base64", "base64", "lowercase"]` in what that holds in base64 again (`cfm_waf/src/unwrap.rs`).
Everything else is as "As built (PR 5)" says: needles of 5 bytes or more, nothing kept, the
same limits a file, a layer counted apart.

- **Two decoders read each value,** for nobody says where its base64 stands. One takes every
  run of 16 or more of its characters (either alphabet; a line end behind a whole group does
  not end it): code around it, a `data:` URI, a JSON string. The other reads the value from
  its start as PHP's `base64_decode` does, which skips all else, so a `!` in the middle or a
  hundred in front hide nothing. The second layer reads on from both. Of an uploaded file only
  one that is text is read the second way: a photo is no value of base64.
- **Of the raw bytes a JSON body** (its type says so, or it opens with `{`, `[` or `"`) is read with
  its escapes undone (`\/`, `\n`, `\u002b`), and each `"` begins another value. Any other is one
  value from its first byte.
- **A `pm_all`** needs all of its needles in what one decoder makes of one value; of raw bytes
  the body is that value.
- **`o=`** is the raw offset of the character that gave the match its last byte. In the window
  or past it goes by that.
- **Memory:** what the decoders make is the worker's, for the length of a call. A request in
  flight holds up to 512 bytes of a value that comes in small pieces, and where each ends.
- **What it does not see:** a third layer, another encoding between the two (`gzdeflate`,
  `str_rot13`, a key), a run that begins behind characters that are base64's too
  (`xPD9w…`), junk in base64 that stands in the middle of a value (in code, in XML, in a file
  that is not text), archives.
- A rule that does not say `base64` costs what it did. What one costs: BENCHMARKS.md.
- **The tests** compare it with decoding it all, plainly, on random values
  (`tests/whole.rs`), and with itself however the body is cut (`fuzz-waf`, `parts`).

**`challenge_click`** is a fourth word for `mode` and `modes`: a challenge that ends with the
button's click. CFM acts on it, the engine only checks the word.

A rule with either says `engine_min` 17.

### Engine 18

**`"phase": "unanswered"`: a rule on what the others could not say** (`cfm_waf/src/unanswered.rs`).
A rule the engine does not report is no miss, and until now its Lua twin decided. Without a twin the
request would pass, and some of the reasons are the sender's to bring about. So that is a hit
like any other, with a mode, a tag, an exclude:

```json
{"id": 614, "name": "rule_unanswered", "mode": "challenge_v2", "tags": ["WAF_UNREAD"],
 "engine_min": 18, "phase": "unanswered"}
```

- **The tag is the reason:** `BUDGET` (the request used up the work it may cost), `BODY` (its
  body can be read in more than one way, or not as far as the rule asks), `FAULT` (a rule on the
  request panicked; one on a body that came through nginx ends the worker, and the request
  with it). `modes` may give each its own. Of several, the one with the strongest mode.
- **Not for what is ours:** a body cfm-edge did not read or keep (`cfm_body off`), a header the
  Lua changed since, and a rule that is no longer run in this worker after its third panic.
  Those are named in `nr=` as before, and CFM says so to the operator. A hit there would be one
  on every request.
- **It names the rules** that could not say for what the request is, and CFM decides whether one
  of them acts: a node may set another mode than the file's, a site may exclude a rule.
- It has an `id`, `mode`, `modes`, `hold` and what is for people, and nothing to match with. One a file.
- On a body it stands last in `$cfm_waf_hits`, the rules in `k=` and how many in `o=`
  (`614:BODY;t=rules;k=402.415;o=2;past=0`); on a request it is the last hit of
  `cfm_waf_request_v1`, the rules its value (`402,415`) and how many its number. No more than
  fit in 64 bytes are named, so the count may be higher.
- **On 16.4 million requests and 26 million rules asked about a body** on three nodes
  (2026-12-21 to 28) no rule was in `nr=`: ordinary traffic does not meet it.

**More header lines than the caller reads** were no answer at all (`-3`). A sender chose that.
Now the first `max_headers` lines are read, as the Lua reads them; `header_flood` counts them.

An engine before 18 leaves the rule out, as any that is for a later one.

### Engine 19

For CFM's Lua, which gives up its own reader of a form's fields and files (chrismfz/cfm
`edge-native/0017-php-field-reader`). No rule needs it in its `engine_min`. `cfm_waf_upload_v1` and
`cfm_waf_fields_v1` went on 2026-12-31: since engine 21 `cfm_waf_decide_v1` reads the files itself.

- **Rule 333 lets WP All Import's upload go by itself** (`cfm_waf/src/objects.rs`, `all_import`): a shop's
  product export, whose PHP object stands in the uploaded file and nowhere else, on the plugin's
  own page. It was the Lua's to say.
- **`cfm_waf_upload_v1`** answers, of a request on whose uploaded files a rule has hit, what the
  file is called, for the log, and for rule 415 whether the request is WordPress's own media
  upload (`cfm_waf/src/files.rs`, `modules/ngx_cfm/src/waf_request.rs`). Asked on such a hit only.
- **`cfm_waf_fields_v1`** answers which of some names a form carries: CFM logs that of registrations and
  contact forms (its `log-cfm.lua`), for the daemon's form-abuse counts.
- **Rule 418 says `EARLY_<mark>_FILE`** of PHP that `cfm_body` found in an uploaded file, where none of
  the file's marks is past the window: next to 402 and 415, a second reading of the same files. CFM
  logs the tag and blocks nothing by it. It costs no reading: `cfm_body` has read the file already.

`tests/files.rs`, `fields.rs` and `clients.rs` compare them with the Lua they are from
(`tests/frozen_fields.lua`).

## libinjection in shadow: `cfm_sqli_v1` (plan, 2026-12-22)

SQL tokenizing for query values, per value, **recorded in a log line and
nothing else**. No rule, no mode, no header, no push to the daemon. CFM's
`docs/ROADMAP.md` §1 ("libinjection SQLi tokenizer") holds the case for it.

**Status: [decided] not built** (operator, 2026-12-24). Step 0 (2026-12-22,
below) and the reading at the week's end both came out under the bar. The
plan stays as the record; CFM's `docs/ROADMAP.md` §1 says what would reopen it.

### Engine 20

**`cfm_waf_judge_v1`** says what is done with the hits of the last `cfm_waf_request_v1` (`NATIVE-WAF-DECIDE.md`): every hit that counts, with its action,
its time and its reason, which one heads them, and what is to be logged. It is given the body's line, the vhost's excludes and what the caller's
counts said. It counts nothing, and no rule runs again. CFM's Lua decides by its own `check()` and compares the two. No rule needs this engine. (Gone on 2026-12-31: `cfm_waf_decide_v1` decides.)

### Is there still a gap?

The case rested on 261 attack hits that reached the origin in 2.5 days
(16–19 December). Most were a bareword before `UNION ALL SELECT`, which CFM's
rule 334 has caught since 2026-12-21. **So that number is out of date and
must not decide this.** What is known since then:

| measured 2026-12-22, on a developer's machine | |
|---|---|
| public SQLi samples libinjection flags, sent as `?q=` to today's Lua WAF (6,000 sampled) | 86.6 % challenged or blocked, **803 (13.4 %) pass** |
| what passes, mostly | `foo%') AND 1297=6180#`, `') OR (6368=9774)`, `')); IF((3730=3730),…`, `(SELECT COUNT(*) FROM GENERATE_SERIES(…))` |
| ordinary values libinjection flags (BlazeHTTP's benign requests and libinjection's `false_positives.txt`) | 34 of 27,991 |

The samples are mostly sqlmap's and say nothing about how often such a probe
reaches a CFM node. Step 0 answers that.

### Step 0: measure the gap again (CFM, no code in the edge)

Run CFM's `scripts/waf_corpus/libinjection_scan/` on the 8 nodes, over logs
written after rule 334 reached `challenge_v2` on each node, 3 days at least.
It already separates what reached the origin (`O`) from what the edge
answered (`E`); drop the excludes below, then read every `O` hit.

- **Go on** when what is left is mostly attacks (5 to 1 or better) and comes
  from at least 10 client and path pairs a week.
- **Stop** otherwise: a few shapes go to rule 334, in Lua, in a day, and this
  section gets a `[decided]` line instead of a C dependency.

Both numbers are proposals (open question 1).

**Result (2026-12-22): under the bar, so stop here** (the
operator's decision, 2026-12-24). Instead of waiting for new logs, CFM's `libinjection_scan/replay.sh`
sent every flagged request of the kept logs that had reached the origin through
the Lua WAF the node runs now, rule 334 included. 8 nodes, 3 to 7 days each,
49.4 M requests with a query, 75.7 M values:

| | flagged values |
|---|---|
| all | 12,785 |
| reached the origin when logged | 612 |
| left after the excludes below | 391 |
| today's rules challenge or block | 348 |
| **today's rules let through** | **43** |

The 43 are 20 values of attacks (13 requests, 8 client and path pairs), 10
ordinary values (10 requests: a WooCommerce `_category`, a booking form, a
media link) and 13 from one client that sent the same
`and sleep (…)` query to all 8 node hostnames, most likely a test of rule 334.
So 1.3 attack requests to 1 ordinary one against the 5 asked for, and about 13
pairs a week, just over the 10. What it would add fits a few shapes in rule
334: `<path>' union select '<string>'`, `(select concat(…(case when`,
`order by 9-- `, `(select 9*9)`, `1,concat(0x…`, `'x; or 1=1 and (<'">`.
They were measured for false positives (none), and the operator decided the
same day to leave rule 334 as it is: 9 requests in those logs do not justify it
(CFM `docs/waf.md` "libinjection, replayed against today's rules").

### Why a function, and not a rule of the engine

The schema reserves `sqli` as an operator, but the engine answers only for a
body that was read whole, and these attacks are in a GET's query. Query
targets are phase 3, which decision 4 put off. An exported function that the
Lua calls per value needs none of that:

- CFM's `php_request_fields` (gone since; the engine's `fields.rs` now) already reads a query as PHP does, and has an
  oracle;
- an edge without the symbol answers "not reported", as with
  `cfm_waf_loaded_v1`;
- the same C code sits behind the engine's `sqli` operator later. Nothing here
  is thrown away.

### Step 1: cfm-edge

- **The source.** The original C library, `libinjection/libinjection` v4.0.3,
  commit `40946c5c6a0800a6d6c77d829635e66a6353a934`, BSD-3. The pin goes in
  `versions.env`, the fetch in `fetch-sources.sh`, the update in
  `check-deps.py`. Unmodified: a change would be a file in `patches/`. The
  Rust port was measured and rejected (CFM
  `scripts/waf_corpus/libinjection_bench/README.md`): it misses 1,771 of
  80,891 samples the C code catches and is about 4 times slower.
- **Only `libinjection_sqli.c`.** It builds alone, clean under nginx's
  warnings with `-Werror`. The XSS half stays out: per value it added 3
  attacks in 2.5 days fleet-wide.
- **How it is built.** A small C addon, `modules/cfm_sqli` (`config` and
  `cfm_sqli.c`), so it gets the package's hardening flags and the ASan build
  gets it instrumented. No `cc` crate, no `unsafe` in `cfm_waf`.
- **The ABI.**

  ```c
  /* 1 = SQLi, fp set; 0 = not; -1 = not checked (NULL, empty, too long). */
  int cfm_sqli_v1(const unsigned char *s, size_t len, char fp[8]);
  ```

  `CFM_SQLI_MAX` is 8192 bytes, fixed in the wrapper. The library keeps no
  writable state and does not allocate. `smoke.sh` and `%check` look for the
  symbol and check one attack, one ordinary value and one over the limit.
- **`assert`.** The library has five, and one that fails aborts the worker,
  which any client could then repeat. They stay on in
  the shipped build (no `-DNDEBUG` for this file): two of them guard
  `pos -= 3` on an index the folding then writes through, where an aborted
  worker is better than a write out of bounds. So a reachable `assert` is a
  finding for the fuzzer, and it holds the release.
- **Off costs nothing:** nothing calls the function until CFM's Lua does.

**Gates:** `make fuzz-sqli` (libFuzzer, ASan and UBSan, exact-size buffers so
an over-read shows; seeds from upstream's `data/` and `tests/`; failures kept
in `fuzz/regressions/`); the ASan package through `test-nginx` and
`cfm-conf`; a Test::Nginx case that calls the function through the FFI;
two reviews. One hour of fuzzing without a finding before a canary. (ASan and
UBSan were clean on 1.1 M values on 2026-12-22, which is a corpus, not a
fuzzer.)

### Step 2: CFM's Lua

- **The switch.** `CFG.sqli_token_shadow`, default off, turned on per node.
  Off, or without the symbol, no value is read.
- **What it reads.** Each value of the query, once decoded, through
  `php_request_fields("get", args, "", headers)`. No body, no names, no path.
  (The Lua rules decode twice. A double-encoded payload is therefore theirs
  only, and shows as a difference, not as a bug.)
- **Skipped before the call:**
  - paths `/__cfm_*` and `/cpsess<N>/`;
  - a decoded value made only of `[A-Za-z0-9_.-]`: 65 % of the ordinary values
    measured. Among 80,865 flagged samples it loses 3, two of them the
    excluded `1c`;
  - a value over 8192 bytes: counted as `long`, never cut and checked. Padding
    past the limit is a bypass, to be decided before anything is enforced;
  - past 128 values or 64 KB in one request: counted as `nr`.
- **Fingerprints.** `1c` and `n)on)` are dropped (measured on the fleet: all
  legitimate). `sos`, `s&s` and `1&1` are logged as `weak=1`: 17 of the 34
  ordinary values flagged have one of them, against 13 of the 803 samples
  the rules miss.
- **Where.** At `::done::`, after 334–337, so the line can say what the rules
  answered. It never calls `record()`. **This matters:** in `cfm.lua` a
  logonly hit is not neutral. It keeps the request out of the micro cache and
  sets `X-CFM-Action`, so a burn-in through `record()` would change what
  visitors get.
- **The lines**, limited as `native_decide`'s are (30 a minute per worker):

  ```
  [cfm_waf] kind=waf_sqli_shadow v=1 fp=s)&1o weak=0 param=q answered=- host=… uri=… request_id=…
  [cfm_waf] kind=waf_sqli_shadow_summary v=1 window=300 requests= values= plain= long= nr= hits= weak= unanswered= no_ffi=
  ```

  `answered` is the headline rule and its action, or `-`. `param` is escaped
  as `host` and `uri` are. The value is not logged: the access log has the
  query, under the same `request_id`. `uri` is the path without the query. The
  summary counts every hit, those past the line limit included; zero hits
  with zero `values` is no evidence.

**Gates:** Lua tests with a fake FFI (symbol missing, `-1`, each skip, each
limit, `record()` never called, the response the same with and without a hit),
the corpora with the switch on, a cost test for 1,000 pairs.

**Cost.** The FFI call took 1.2 µs per value on average (Xeon E5-2640 v4,
ordinary values up to 8 KB, all of them checked). Splitting and decoding the
whole query in Lua comes on top and is not measured: today a request splits
it only for a few wanted names. The canary reads it.

### Step 3: canary, then a week on the fleet

1. The new cfm-edge on one node with the switch off, 24 h.
2. The switch on there, 48 h: worker CPU and request time against the two days
   before. Back to off above 2 % more worker CPU (open question 2).
3. All nodes, 7 days. Every unanswered hit is read and marked attack or
   legitimate, weak ones apart. The earlier estimate was about 7 legitimate
   requests a day fleet-wide.

**Rollback:** the switch, at a reload. Going back to an older cfm-edge needs
nothing: the symbol is gone and the Lua reports `no_ffi`.

### After the week (a decision, not part of this plan)

- **A rule:** a free id (338 went to another rule), `rule_sqli_token`, family `WAF_SQLI_TOKEN` of its own,
  with no block rule in it, so `waf_security` arms nothing. At `logonly`
  first, then `challenge_v2` if the week's legitimate hits have excludes that
  hold. Any `block` is a separate decision with its ban held: the scanners
  share Greek home addresses.
- **Body fields**, through `cfm_body`'s fields and the engine's `sqli`
  operator. They carry SQL consoles and code snippets, so they need a burn-in
  of their own.
- **Removal**, if the week shows nothing the rules lack: the switch, the addon
  and the pin go. A C parser nobody uses is attack surface.

No `edge-native/` record and no `NATIVE:` note: no Lua moves.

### The PRs, in order

1. CFM: step 0's measurement in `docs/waf.md` (written 2026-12-22). The rest
   is not built (decided, above).
2. cfm-edge: the pin, the addon, the fuzz target, the tests.
3. CFM: the shadow in Lua, off by default, `docs/waf.md`.
4. CFM: the week's reading, and the decision.

### Open questions (operator), closed with the decision above

1. Step 0's thresholds: 5 to 1, and 10 client and path pairs a week.
2. The canary's CPU limit: 2 %.
3. Which node is the canary.

### Engine 21

**`cfm_waf_decide_v1`** is the WAF of a request in one call: the rules on it, the count of its login, the second look at a longer body, and the
verdict of engine 20's judge, with what that is for a client who has solved a challenge. CFM asked it instead of its own `check()` where
`[webdetector] WAF_JUDGE = native` said so, and has asked nothing else since 2026-12-30. No rule needs this engine.

### Engine 22

**CFM's Lua has no verdict of its own any more** (`NATIVE-WAF-DECIDE.md`, step 5). `cfm_waf_node_v1` tells the engine what a node sets for itself: a rule's mode by its
number, times, limits, Jetpack's networks (`Node::set` in `src/judge.rs` has the names). `cfm_waf_decide_v1` answers with rule 614's hit
(`WAF_UNREAD:ENGINE`) where it said -4. And a panic in what the rules on a request share costs that request, never the next: after three the worker
ran no such rule any more, which was tolerable while the Lua stood behind them. A rule that panics by itself is still given up after three. No rule needs this engine.

### Engine 23

**The arguments one by one, by their names: the targets `args`, `args_get`, `args_post` and `cookies`** (`src/args.rs`), for rules of `phase: request`. A rule about one
field of one plugin is data now, and ships with CFM alone:

```json
{"where": [{"t": "args", "key": ["re:^ppom\\[fields\\]\\[[^\\]]*\\]\\[[^\\]]*\\]\\[org\\]$"]}], "match": [{"op": "rx", "v": "[/\\\\]"}]}
```

- **`key`**: a name, `re:` and a pattern of names, or a list of these (at most 64); none: every argument. **`not`**: the same, of those to leave out.
  **`part`**: `value` (what the operators read unless it says otherwise) or `name`.
- **It is a list, as `field` and `file` are**: the operators must all hold on one argument, and where none has the name nothing matches, a negated operator included.
- **A name is as PHP registers it, with its indexes** (`a[b][0]`; ` a.b` is `a_b`), a value decoded once. `tests/args.rs` holds both to a real PHP.
- **`args_get`** is the query, **`args_post`** the fields of a POSTed form that are no files, and the values of a JSON body whatever the method: its type says `json`, and they
  have the names that a form would give them (`{"a": [{"b": 1}]}` is `a[0][b]`). The reader refuses nothing: of a body cut short, or none that PHP would take, it gives what is there. A name
  has at most 256 bytes and 32 parts; what stands deeper is read under the name of what is around it.
- **`cookies`**: each cookie, by its name; `cookie` stays the header as it was sent.
- What a rule can match at all (`src/gate.rs`) goes by the key alone where it has one, else by the words of its operators.

CFM's rules 105, 340, 341, 451 to 453 and 10046 to 10050 use them.

**Rule 448: a body that no POST sent.** Most rules on a body are for a POST's. The check `other_method` hits where another method has one, and CFM's judge then asks the rules on a
request, and those on a body where all of it is there, as if a POST had sent it (`Asked::as_post`, `Host::as_post`), and records which would have hit: at `logonly`, and for no other
use. CFM's Lua reads the bodies of all methods since; `cfm_waf_decide_v1` keeps that of a method other than POST, PUT and PATCH from every other
rule (`Asked::apart`), which never had one there. So **an engine before 23 must not be given such a body**: its rules would act on it. CFM's package asks for the engine.

### Engine 24

**A rule can do another thing on a site** (`NATIVE-WAF-EXCLUDES.md`, "Another mode"): `cfm_waf_decide_v1` reads above the 16 bits of a rule's number in `skip` what the rule
does there, and says of its hits what they would have done without that (`was`). No rule needs this engine, and an older one is never handed such a number: it leaves the entry out
of the file.

**What it may cost.** The conditions on arguments have a budget of their own (`args::BUDGET`, 2 M), for all rules of a request together: a body or cookies made to cost them the most leave
every other rule its answer. Where it is spent, the rules that still had to ask say nothing (`nr=`), which rule 614 makes a hit of once one of them acts. The other rules' went from 20 to 21 M
(`tests/heads.rs`, `the_budget`: the dearest request made against them needs 16.9 M).

### Engine 25

**`sql_fields`: every field alone, without SQL's comments** (`sql_fields` in `src/texts.rs`, `tests/sql_fields.rs`), for CFM's rule 454. The path, each name, value and file name as PHP decodes it, of the query and of a POSTed
form, multipart or JSON body (one of another type in pieces), and the strings of a value that is JSON; a `&` between them. Each as it was sent, and read in the ways that a server may read its comments: as a blank, as nothing, an executable
one run or skipped, a `#` as one too. A rule asks only whether a shape is anywhere. All that is held of a body is read, whatever `body_budget` says. It is empty where nothing opens a comment.

**A solved challenge lets go only what it is for** (`Judge::cleared`). A challenge of high risk refuses a client who has solved one; behind the headline of a rule that lets such a client go it was let go with it. It refuses there too
now, but for one that the site itself set to a challenge. `tests/judge.rs` (`since`) says where that differs from the Lua that the judge replaced.

The request's budget went from 21 to 24 M; the dearest request made against the rules needs 18.9 M (`tests/heads.rs`, `the_budget`).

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
| libinjection | `@detectSQLi`, `@detectXSS` | none (lexical SQLi rules) | `sqli` / `xss` reserved; a `sqli` shadow was planned and decided against ("libinjection in shadow"); `xss` not planned |
| Encoding validators | `@validateUtf8Encoding`, `@validateUrlEncoding`, `@validateByteRange` | 601 | ops reserved |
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
| older, its file names a check the engine has dropped | with engine | that rule is not loaded, its Lua decides; `edge_health` warns and `cfm edge waf on` refuses until CFM is upgraded. So a rule goes from CFM first, and its check from the engine after that |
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

**Kill switches:** `cfm edge waf off` takes the directive out, and with it the whole WAF; a single rule
is switched off on a node by its mode in `[waf]` of `detectors.conf`, or by an exclude.

## Tests and gates (CLAUDE.md, both repos)

**cfm-edge:**
- `make fuzz-waf` for the rules file parser and the matcher, with every input
  the fuzzer ever failed on kept in `fuzz/regressions/`;
- `make package deb test-nginx CFM_EDGE_ASAN=1`;
- `cfm-conf.sh` with the rules file;
- Test::Nginx cases: off costs nothing, a bad file loads nothing and the edge
  starts, `not_loaded=` (and the `engine_min` exception), `nr=`, an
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
  foreign `set` and `nr=`.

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

1. **The JSON parser:** extend `cfm_certs`' own reader; no new crate. `rx`
   came with `regex-automata` and `regex-syntax`, which `Cargo.lock` had
   already for the build ("As built (PR 4)").
2. **First rule:** 416, to prove the plumbing; 402 next, for the coverage.
3. **The CFG `source` switch:** per rule.
4. **Phase 3:** not now. Stop after the body rules; the URI / args rules
   stay in Lua until a reason appears. **Reopened 2026-12-25:** every rule
   moves, the CVE rules and the counters too (116 of CFM's 142 are still Lua
   only). It starts once stage 3 has worked on rules already in shadow, with a
   plan of its own, reviewed first.
5. **Past-window hits:** they keep 418 / 419's ids, slot and held bans
   (above), replacing the `past_mode` the first draft proposed.
