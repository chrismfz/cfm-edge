# The native WAF engine: plan of record (stage 0)

Status: **proposal, for the operator's approval** (2026-12-21). Nothing here
is built. Once approved, this file is the plan of record; each stage updates
it in the same change, and CFM's `docs/ROADMAP.md` §9f points here.

## Why, and why not

The direction is the operator's (CFM CLAUDE.md §1, 2026-12-16): move the
edge Lua into cfm-edge piece by piece, for **security, stability and
independence from the Lua stack**. Speed counts only when measured, and here
it does not count. The measurements of 2026-12-21 (earth, titan, orion; 72 h):

- **CPU.** Bodies over the 32 KB window the Lua rules read are few: earth saw
  6 333 in 72 h, titan 1 874, orion 956. Their WAF check costs 11–17 ms each,
  which on earth is 107 s in 72 h, ~0.04 % of one core. Moving the scan to
  Rust saves almost nothing (`kind=prof`, CFM `docs/waf.md` "Where a cut
  body's check spends its time").
- **Coverage.** In the same 72 h, 77 bodies had an attack marker past 32 KB
  (`kind=markers`). Almost all were benign: `<?=` by chance in images,
  plugin zips at `update.php`, `base64_decode` in plugin settings at
  `admin.php`. The one real attack (a Joomla JCE profile-import webshell,
  earth, 2026-12-20) was blocked by CVE rule 10002, and its marker was also
  inside the window. Rules 418 / 419 (cfm-edge's body facts) already see PHP
  and webshells in the whole body.

So the gains are the operator's three, and two concrete ones:

1. a rule sees the **whole** body (and every part), not 32 KB, so padding
   (wp2shell, 2026-11-15: 2.7–3.1 MB) stops being a bypass by construction;
2. the WAF's matching leaves LuaJIT (its VM, its FFI, its memory), the part
   of the edge we do not own or fuzz.

**Non-goals.** Not the WAF's *decisions*, not in this plan: modes
(`logonly` / `challenge` / `challenge_v2` / `block`), tenant excludes
(`critical_only`), rule-scoped excludes, the panel ports' gate, the push to
the daemon and autoblock (`waf_security`), the late group and headline order.
They are policy, they change often, and they stay in Lua (stage 4 is a later
decision, not a commitment). Not ClamAV's job either: binaries and archives
stay its backstop.

## The constraint that shapes it: a rule ships in minutes

A CVE rule today is Lua in the CFM package: write it, test it, `make
release`, deploy, minutes. A rule compiled into cfm-edge would need a
cfm-edge build, fuzz, ASan and a canary for every CVE. So:

**Rules are data, the engine is code.** CFM ships the rules as a file;
cfm-edge ships the engine that runs them. A new rule, a changed needle or a
rule turned off is a CFM release, as today. A new *kind* of condition (a
field the engine cannot match yet) is a cfm-edge release, as rarely as
possible.

## Architecture

```
 request ──► nginx ──► ngx_cfm: cfm_body (parse, as PHP does)
                         │        └─ parts, names, classes, PHP-decoded fields
                         └─ cfm_waf (new): rules × parts ──► $cfm_waf_hits
 Lua (cfm_waf.lua) ◄─────────────────────────────────────────┘
   reads the hits, applies modes / excludes / tenants / late group / push,
   exactly as it records a Lua detector's tag today
```

### The rules file

- Path: `/etc/cfm-edge/cfm-waf.rules` (written by CFM's package deploy,
  `package-proxy-config-deploy.sh`, like the other edge sidecars: staged,
  tested with `cfm-edge -t`, then installed; a file that fails the test is
  never installed). Directive: `cfm_waf_rules <path>;` at http level, read
  at configuration load, so `-t` validates it and a reload applies it.
- Format: JSON (serde; CFM's Go writes it from its rule registry, so the
  Lua `RULE_IDS` / Go `waf_rule_ids.go` parity extends to it). One object:
  `{"version": 1, "rules": [ … ]}`.
- **A bad rule never decides and never takes a worker down.** Unknown
  field, unknown kind, a regex over its size cap, a needle list too long:
  that rule is not loaded (logged once at load, `not_loaded=<id>,…` in the
  load line) and its Lua twin keeps deciding. Only a file that is not JSON,
  or a `version` the engine does not know, fails `-t`, so the deploy keeps
  the last good file.
- A rule (first cut; the exact schema is stage 1's work):

  ```json
  {"id": 402, "tag": "UPLOAD_PHP_TAG",
   "where": ["file"],               // file | field | name | raw | uri | args | header:<n>
   "any": ["<?php", "<jsp:"],       // needles, case-folded, Aho-Corasick
   "all": [],                       // needles that must all be there
   "regex": null,                   // optional, `regex` crate, linear time, size-capped
   "when": {"method": ["POST"], "ct": ["multipart/form-data"],
            "class_not": ["zip"], "ext": null, "mm": null, "path": null},
   "verify": "php_echo_expr"}       // a named check the engine knows (see below)
  ```

- **Named checks** are the escape hatch for logic a needle list cannot say
  (`<?=` followed by an expression, the short tag's 40-byte rule, a
  serialized object's verified length): Rust functions with a name, each
  fuzzed, each with a Lua twin until the Lua goes. A rule names one; an
  unknown name = rule not loaded.

### The engine

- **Body:** reuses `cfm_body`'s streaming parser (PHP 8.3's `rfc1867.c` and
  urlencoded decoding, already fuzzed, ASan'd, on the fleet since
  2026-12-16). All rules' needles go into one Aho-Corasick automaton per
  `where`, fed once per part across chunk boundaries, as the markers are
  today. A regex or named check runs only on a part whose needles hit.
- **URI, args, headers:** read after nginx parses the request, decoded as
  PHP decodes them. This is the hard part (stage 3): CFM's
  `php_request_fields` and its PHP oracle (`scripts/tests/php_request_fields_oracle.py`)
  define "as PHP reads it"; the native reader must pass the same fixture,
  or a field the edge reads differently from PHP is a bypass.
- **Bounds:** the existing caps (parts, 1000 files, line length) plus a
  per-request match budget; past it the result is `cut=1` (unknown, never
  clean), as the facts do.
- **Output:** `$cfm_waf_hits`, e.g. `v=1 402:UPLOAD_PHP_TAG 10002:JCE_IMPORT@past`
  (`@past` = the match ended past 32 KB). Empty = no hit; absent variable
  or `cut=1` = not reported, never clean.

### The Lua side

- `cfm_waf.lua` reads `$cfm_waf_hits` once per request, next to
  `$cfm_body_facts`, and turns each hit into the same `record(reason, ttl,
  mode, rule_id)` call the Lua detector makes today: same reason string,
  same mode from `CFG`, same place in the order (early vs late group). The
  daemon, the notifier, `waf_security`, excludes and tenants see no
  difference.
- Per rule, a source switch in CFG: `lua` (today), `shadow` (both run, Lua
  decides, disagreements logged), `native` (the hit decides, the Lua
  detector is skipped), with the Lua as the fallback when the variable is
  absent (an older cfm-edge, `cfm_body off`).

## How a rule moves (CFM CLAUDE.md §1, "Moving edge Lua into cfm-edge")

1. **Shadow.** The rule ships in the rules file; Lua still decides. Every
   disagreement is logged (`kind=waf_parity rule=<id> lua=<tag|-> native=<tag|->`),
   with the request's path and the parts.
2. **Compare.** Both run the same fixture (one file, read by the Lua test
   and the Rust test), the corpora (`make waf-corpus`, GoTestWAF), a replay
   of the fleet's bodies where they exist, and a canary's live parity log.
   Criterion: no hit Lua has and native lacks inside the window; every
   native-only hit past the window read and judged.
3. **Native decides.** `source = native` in CFM's CFG for that rule; the Lua
   detector stays as the fallback for an edge without the engine.
4. **The Lua goes** once every node runs a cfm-edge with that rule's kind,
   with its record in CFM's `edge-native/NNNN-name/` (the removed Lua
   verbatim, what the native rule does, rollback, tests), and the `NATIVE:`
   note / doc source / "In flight" row updated at each stage.

## Stages

- **Stage 1: the engine and one rule.** `cfm_waf_rules`, the loader, the
  body matcher, named checks for what the first rule needs, `$cfm_waf_hits`,
  the parity log in Lua, the CFG `source` switch. First rule: **402's
  openers** (`<?php`, `<?=` with an expression, `<jsp:` in a file part):
  small, high-value, already mirrored by `cfm_body`'s markers, with a known
  false-positive history (FP case 14) to check parity against. Fuzz
  (`make fuzz-waf`, as `fuzz-body`), ASan, Test::Nginx cases for inputs curl
  cannot send, a canary.
- **Stage 2: the body rules.** 415, 416, the webshell / backdoor detectors
  (404 / 417, 431–436, 439), 412's obfuscation scorer if it can be a rule,
  and the CVE rules keyed on a body marker (10002 and its kind). Each one
  through shadow → compare → native. Rules 418 / 419 merge into this engine
  (they already read the facts).
- **Stage 3: URI, args, headers.** SQLi, XSS, traversal, the CVE rules keyed
  on a parameter. Gated on the PHP-request-fields reader passing CFM's
  oracle fixture. The largest stage; scored rules (SQLi, XSS) may stay Lua
  longest.
- **Stage 4 (a decision, later):** the decisions themselves.

## Compatibility

- **cfm-edge older than the engine:** no `cfm_waf_rules` directive. CFM's
  deploy writes the include only when `cfm-edge -V` shows the engine, the
  way `cfm edge body` checks `ngx_cfm`; without it the variable is absent
  and every rule stays Lua.
- **CFM older than the engine:** no rules file, the engine loads nothing,
  costs nothing (as `cfm_body` off).
- **CFM newer than cfm-edge:** a rule using a field or check the engine does
  not know is not loaded; its Lua decides.
- **Kill switch:** `cfm_waf_rules off;` (CFM writes it on `cfm edge waf
  native off`), or a single rule's `source = lua` in `cfm_waf_config.lua`.

## Tests and gates (CLAUDE.md, both repos)

- cfm-edge: `make fuzz-waf` (rules file parser and matcher, every input the
  fuzzer ever failed on kept in `fuzz/regressions/`), `make package deb
  test-nginx CFM_EDGE_ASAN=1`, `cfm-conf.sh` with the rules file, Test::Nginx
  cases, `make test-all`, two reviews (author + independent), a canary.
- CFM: the shared parity fixture run by Lua and by the Rust test; Lua↔Go↔file
  id and mode parity (extends `TestWAFRuleIDs_LuaParity`); the deploy test
  for the rules file; `check_package_proxy_config_deploy.sh`.

## Costs and risks

- **Effort:** stage 0, this file; stage 1, about a week with the tests and a
  canary; stage 2, some weeks, rule by rule; stage 3, a larger project.
- **Parity is the risk.** The Lua detectors carry years of tuning (110
  detector functions, 16 k lines, 133 rule ids). A native rule that matches
  differently is a false positive or a bypass. The shadow-and-compare step
  per rule is what pays for that, and it is not skippable.
- **Two engines for a while.** Until a rule's Lua goes, both exist; the
  `NATIVE:` notes and "In flight" rows keep a session from reading the
  wrong one.
- **Rule velocity** is kept by the data design; a new *kind* of condition
  still needs a cfm-edge release, so the first kinds should be general.

## Open questions for the operator

1. JSON for the rules file (serde, already in `cfm_body`'s lock), or a
   line format?
2. First rule 402 (openers), or 416 (a body that *is* a PHP file: simplest,
   all attacks so far)?
3. Is the CFG `source` switch per rule (`lua` / `shadow` / `native`) the
   right operator surface, or one switch per family?
4. Stage 3 at all, or stop after the body rules and keep the URI / args
   rules in Lua until a reason appears?
