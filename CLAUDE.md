# CLAUDE.md

Guidance for agents and humans working on cfm-edge. Keep it current: when a
rule below changes or a lesson is learnt, update it in the same change.

cfm-edge packages nginx.org's nginx plus CFM's Lua stack as `cfm-edge`
(README.md). It serves every CFM node's traffic once adopted. A bad build
takes WAF, challenge and every site down at once, so **every change is
tested in a container before it ships, and nothing ships fleet-wide without
a canary**.

## Rules

- **Pins live only in `versions.env`.** The Makefile `include`s it, the spec
  gets every pin as a `--define`, and `tools/fetch-sources.sh` and
  `tools/check-deps.py` read it. Never repeat a version anywhere else, and
  never make a build fetch "latest". A pin changes through a reviewed diff
  (usually the check-deps PR).
- **Verify before trust.**
  - nginx: sha256 AND a PGP signature by a key in `keys/nginx/`, the signers
    nginx.org publishes. A new signer key is a reviewed commit.
  - OpenSSL: sha256 from OpenSSL's own `.sha256`.
  - Git components: the tag must resolve to the pinned commit, and a moved
    tag fails the fetch.
  - Rust (every build, for `ngx_cfm`): rust.org's tarball by sha256 AND a
    PGP signature by a key in `keys/rust/`; the crates by `Cargo.lock`'s
    checksums, vendored with `--locked` and built offline. check-deps
    reports a RustSec vulnerability in a `Cargo.lock` crate as SECURITY
    (OSV); the fix is a reviewed `Cargo.lock` update, never automatic, or
    a dated exception in `modules/ngx_cfm/advisories.ignore` saying why it
    does not reach the edge.

  Don't add an input without one of these.

  One exception, for tests only: CI's `rust` job (`make test-rust`, the
  parsers' tests, the scanner against a real PHP, the WAF's transforms
  against CFM's Lua) takes the pinned `RUST_VERSION` from rustup, PHP and
  LuaJIT from the runner. Nothing it builds ships. Run `make test-rust` before a
  `cfm_body` or `cfm_waf` change goes out: `make release` does not (it needs
  the host's cargo, php and luajit).
- **The OpenResty Lua set moves as one.** LuaJIT2, NDK, lua-nginx-module,
  lua-resty-core, lua-resty-lrucache, lua-cjson and lua-resty-string come
  from `openresty/openresty` master's `util/mirror-tarballs`. Never bump one
  of them alone: lua-resty-core refuses a lua-nginx-module it was not
  released with, and OpenResty CI-tests only their combination. A bump
  re-applies `patches/lua-nginx-module/0001` (the shdict incr fix) unless
  upstream has it; `tests/t/shdict_incr.t` fails if it is lost.
- **The OpenSSL pin follows chrismfz/php.** Same 3.5 LTS line, so bump both
  together. It is static, so an OpenSSL CVE means a cfm-edge rebuild:
  check-deps reports it. It carries `patches/openssl/0001` (the raw
  ClientHello extensions for CFM's JA4): a bump re-applies it, and the
  smoke test's raw-hello check fails if it is lost.
- **A module goes in when CFM needs it.** Before adding an nginx module, a
  `--with-*`, or a Lua library, show where CFM uses it (`configs/`, or Go
  that renders edge config). Every module is attack surface nobody audits for
  us. Experiments go on a branch or behind a build flag, never into `stable`.
- **Source changes are patches**, one change each, in
  `patches/<component>/NNNN-name.patch` with a header saying why. The spec
  lists them as `PatchNNN` and the Makefile stages them as
  `<component>-<file>`. No `sed` on sources in the spec.
- **RPM spec comments:** never write a bare percent-macro in a comment.
  EL's redhat macros expand them inside comments (CFM's spec broke on it), so
  escape them with a double percent.
- **`ngx_cfm` (Rust, ngx-rust) is in every build, off by default**
  (`modules/ngx_cfm`; built always since the virgo/titan canary, ROADMAP.md
  §4). There is no build without it: `CFM_EDGE_RUST=0` is a make error, so
  no package can reach a node whose config says `cfm_body on` and refuse it.
  Off must cost nothing: when no location has `cfm_body on`, the module
  installs no body filter and no log handler; each process says which at
  info (`tests/t/cfm_body.t` 18, 20, 21 check that line), and `cfm-conf.sh`
  runs CFM's config both without and with the drop-in. The directive and
  `$cfm_body_facts` always exist. Going back to a package older than this
  rule (no module) needs the drop-in removed and a reload first.
  Turning it on is a config change (the drop-in CFM's config includes as
  `cfm-body.con[f]`, `modules/ngx_cfm/README.md`), canary first; the facts
  stay shadow until a reviewed change makes anything read them. `%check`,
  `smoke.sh`, `test-nginx.sh` and `cfm-conf.sh` fail a binary without the
  module. An old `.rust` canary rpm is still refused by `make sync`, with or
  without `FORCE=1`. The toolchain is pinned in `versions.env` (sha256 +
  `keys/rust/`); crates move only through a reviewed `Cargo.lock` diff and
  are vendored (offline, `--locked`). A `cfm_body` change runs `make
  fuzz-body` before it reaches a canary, and an input the fuzzer ever failed
  on stays in `fuzz/regressions/`; a `cfm_certs` change runs `make
  fuzz-certs` the same way, a `cfm_waf` change `make fuzz-waf`, a
  `cfm_geo` change `make fuzz-geo`, a `cfm_fp` change `make fuzz-fp`, a
  change of `cfm_flow`'s `body.rs`, `answer.rs` or `panel.rs` `make fuzz-flow`, a
  `cfm_tables` change `make fuzz-tables`, a `cfm_log` change `make fuzz-log` and a `cfm_cache` change `make fuzz-cache` (the files in
  their `tests/` are CFM's fixtures too: change them there first), and a `cfm_clear` change `make fuzz-clear` (its `tests/tokens.txt` is also CFM's
  `scripts/tests/fixtures/clearance_tokens.txt`, and `tests/setcookies.txt` its
  `clearance_setcookies.txt`: change both). A
  change to the SYN parser (`patches/nginx/0004`) runs `make fuzz-syn`.
  `cfm_body`'s release profile has the module's `codegen-units = 1`: with cargo's default the
  tests, the fuzzer and two reviews passed a safe line that rustc 1.100.1 miscompiled in the module (a
  worker died on every upload; CI's smoke test caught it, 2026-12-29). Never merge on the crates' tests alone.
  `cfm_fp` (the ClientHello's fingerprints, NATIVE-FP.md) is the one part that is
  ON unless the config says `cfm_fp off;`. Its hook
  (`patches/nginx/0008`, without which `ngx_cfm` does not link) returns nothing,
  so it cannot refuse or hold up a handshake: keep it so. `$cfm_tls_tuple` is what
  CFM's `tls_fp` is made of (NATIVE-FP.md, F6), with no Lua behind it: a byte that
  changes there renames every fingerprint in cfm-web and drops every armed policy,
  so `tests/t/cfm_tls_tuple.t` and `modules/cfm_fp/tests/tls.rs` compare it with a
  frozen copy of the Lua. "Not computed" stays "not found", never an empty value.
  `cfm_waf_rules` (the native WAF engine, `NATIVE-WAF.md`) is off unless
  set, and is the whole WAF where it is: no rule has a Lua behind it (since 2026-12-29), and neither has the verdict on what they hit
  (since 2026-12-30: `modules/cfm_waf/src/judge.rs`, `NATIVE-WAF-DECIDE.md`, `cfm_waf_decide_v1`). What the
  engine does not say, nobody does, so nothing a request brings about may leave it without an answer, nor the next request: that is rule 614's hit. (One rule that panics three times is given up in that worker, alone.) `make test-rust` holds the judge to the Lua
  that it replaced (CFM's `edge-native/0021-waf-verdict`): a rule that is to be judged otherwise from now on goes into `OTHERWISE` of `tests/judge.rs` with a test of its
  own, in the same change as `judge.rs`; its place, mode and reason are data, in CFM's `cfm-waf.rules`. Nothing in
  the rules file may fail `-t` (a downgraded edge must still start): a bad
  file loads no rule, a rule the engine cannot run is left out. The module is
  built to unwind for one reason: a WAF question asked by the Lua (a rule of
  `cfm_waf_request_v1`, the body of `cfm_waf_body_v1`, the verdict of `cfm_waf_decide_v1`, the excludes of `cfm_waf_excluded_v1`) that
  panics costs its own answer, not the worker.
  So does one in the line of a request (`cfm_log`): that request has none.
  `cfm_flow` (a static file's way and a request's first steps, NATIVE-FLOW.md) catches its own too: that request gets CFM's `cfm.lua`.
  Everywhere else a panic still ends the worker, so nothing else may count on
  being caught, and a panic is a bug to fix wherever it is. `cfm_certs_shadow` (the certificate store,
  `NATIVE-CERTS.md`) is off unless set, like `cfm_body`, and answers handshakes
  only with `own=on`, which CFM's config ships: a wrong certificate breaks every
  site of a node at once. Behind it is the server's own certificate and CFM's
  failsafe, which acts on `cfm_certs_own_v1`; so that answer never says "cannot
  serve" for one name. The switches of the phases before it (`serve=`, `parse=`,
  `callback=`, `alone=`) stay accepted and ignored: a node's old drop-in must
  not fail `-t`. No exported name hands out a certificate or a key. `cfm_tables` (CFM's bans, denies, lockdowns, NATIVE-TABLES.md) is off unless set and decides nothing; a list the file does not have is "not reported", never "not listed". What a node sets for its WAF (`cfm_node`'s `w` lines, `waf_settings.rs`; `cfm_flow/src/settings.rs` and the judge's `Node`) has its defaults here and nowhere else: a default that changes reaches every node with the package, and a new setting goes into CFM's `waf_settings.go` and the shared `waf_settings.txt` too. `cfm_waf_excludes` (what CFM excludes from its WAF, NATIVE-WAF-EXCLUDES.md) is off unless set, and says what is excluded with no Lua behind it (since 2026-12-31, CFM's `edge-native/0023-waf-excludes`): without a list every rule runs, on sites that have their WAF off too; in doubt an entry is left out and the rule runs, and how a value is read is CFM's `waf_exclude_match.go` too: change both, with their shared cases. `cfm_http3` and `cfm_alt_svc` (who offers HTTP/3, NATIVE-FLOW.md "Step 6") are off unless set; in doubt the header is not there and the visitor is on HTTP/2. `cfm_cache_policy` (the Site Cache's rules, NATIVE-CACHE.md) is off unless set and stores nothing itself; in doubt its answer is "do not store", for one visitor's page shown to another cannot be taken back. `cfm_stats` (what the edge does now, NATIVE-STATUS.md) is off unless a location has it, and decides nothing; its hook (`patches/nginx/0010`, without which `ngx_cfm` does not link) returns nothing, and no request's query is ever in its answer. `cfm_geo_table` (the country and ASN table, NATIVE-GEO.md) is off
  unless set and decides nothing; "no record" and "not reported" stay two
  answers. Link `-static-libgcc` (the binary itself
  needs no `libgcc_s`). Anything placed in nginx's pool is at most
  8-aligned: `Pool::allocate` does not check, and a 16-aligned type killed
  workers.
- **cPanel's ports: whatever breaks on our side, cPanel's own login answers** (operator, 2027-01-01; NATIVE-PANEL.md). Nothing of that goes to the web's ports. `modules/cfm_tunnel` (C, made after nginx's
  `ngx_http_tunnel_module.c`) carries the account transfers: an nginx bump compares the two again, for it lives on `ignore_input` and `ngx_http_upstream_process_upgraded`, and no transfer may come by for
  weeks to show a mistake. `cfm_flow panel` (`modules/cfm_flow/src/panel.rs`, `modules/ngx_cfm/src/panel.rs`) decides there with no Lua behind it (since 2027-01-02, CFM's `edge-native/0028-panel-ports`): what CFM's Lua did is frozen in `modules/cfm_flow/tests/panel_*.tsv` and `tests/panel.lines`, and what is to be otherwise changes them by hand, with a test of its own. A change runs `tests/panel-conf.sh`; what a visitor can
  bring about (no connection left for a question, a page of his that failed) must not open the front door. A change to the tunnel runs `tests/t/cfm_tunnel.t`, `tests/panel-conf.sh` and the ASan build, and a real transfer before it is on for a port.
- **Never read or set a request's bits through the Rust bindings** (`(*r).discard_body()`, `.keepalive()`, `.internal()`, …).
  bindgen places the bits of `ngx_http_request_s` two off from C's: they begin in the middle of a 32-bit word, behind `port`.
  `discard_body()` answered `keepalive`, and every upload on a kept connection was left out (2026-12-29; found by
  `cfm-conf.sh`, for the module's own cases all closed theirs). Plain fields are right. A new `.t` for a function that
  reads a request has a case on a kept connection.
- **The ASan build is for test containers only** (`CFM_EDGE_ASAN=1`,
  ROADMAP.md §6). AddressSanitizer, statically linked (gcc-toolset-13: EL8's
  gcc has no static libasan), on a nginx without its pool allocator
  (`patches/nginx/0005-no-pool.patch`, openresty's, unchanged). Its Release
  ends in `.asan`; `make sync` refuses it, with or without `FORCE=1`, and it
  never goes on a node, the canary included: the ASan runtime is not
  hardened and kills a worker at its first finding. Only this build patches
  a vendored crate (`patches/ngx-rust/0001`, the `ngx` crate's
  `Pool::resize` without the pool internals no-pool removes); the normal
  build keeps `Cargo.lock`'s crates as they are. `tests/test-nginx.sh`
  and `tests/cfm-conf.sh` fail on any ASan report (`tests/asan.sh`). A
  change to a patch or to `ngx_cfm` runs `make package deb test-nginx
  CFM_EDGE_ASAN=1` and `tools/container-build.sh deb cfm-conf` with the
  same flags before it reaches a canary. An nginx bump takes
  openresty's no-pool patch of the new version; a security bump never waits
  for it (the ASan run follows once they publish it).
- **A change to the WAF's speed is measured, and written down.** `make bench-waf` (after
  `make package deb`; CFM's checkout, and `BASE_DIR=` another one, as it was before the change)
  compares the two: the verdicts, then the CPU of the whole check. Run it when rules, the
  engine or its judge (`BASE_BIN=` the binary before) change. A result worth keeping is a new dated section in `BENCHMARKS.md`, never an edit of an
  old one. No CI job runs it: a shared runner's times say nothing.
- **A rule change has its numbers before the merge.** `make waf-corpus` (after `make package deb`) sends
  BlazeHTTP's and GoTestWAF's labelled requests to a running edge with CFM's WAF: what is caught, and what is
  held up that is no attack; `BASE_DIR=` (CFM as it was) or `BASE_BIN=` names every request whose answer
  changed. The corpora are fetched at pinned commits, never put into this repository (BlazeHTTP is GPL-3.0).
  They do not decide: the fleet's hits do. The numbers stand in cfm's `docs/waf.md`.
- **Keep LTO off** (`_lto_cflags %{nil}` in the spec). LuaJIT's VM does not
  survive it.
- **FFI needs exported symbols.** OpenSSL is static, so every `ffi.C`
  user (`resty.sha256`, and CFM's Lua calling `ngx_cfm`'s own functions) reaches it
  only because nginx links with `-Wl,-E`. The smoke test checks `nm -D` and a
  sha256 vector. `cfm_clear_check_v1` and `cfm_clear_mint_v1` are the only check of
  CFM's clearance cookie since 2026-12-28 (NATIVE-CLEARANCE.md): without them, or with
  their meaning changed, whoever solves the challenge meets it again, on every node.
- **The package never takes the live edge's ports.** The placeholder
  `nginx.conf` listens on 127.0.0.1:9099 only. The unit has no `Conflicts=`
  (a stray start would stop openresty or angie) and is not enabled. Switching
  edges belongs to CFM's install script. An rpm upgrade never restarts it
  blindly (`%systemd_postun`, not `_with_restart`): a plain restart of an
  edge in the path refuses every new connection while it drains, and a new
  binary that refuses the live config would leave the edge down. Instead
  `%posttrans` runs `upgrade-restart.sh`, which restarts only a RUNNING edge,
  only after the new binary passes `-t`, and takes it out of CFM's DNAT first
  when it is in the path (`cfm edge off` → restart → check → `cfm edge on`;
  a failed restart leaves the DNAT off, the origin serving).
  First it tries nginx's hot binary upgrade (USR2, then QUIT to the old
  master; the DNAT never moves), but only while the unit is the one the
  edge started with: the unit's `ExecStartPost` records it
  (`/run/cfm-edge/unit.digest`), because the new master keeps the old one's
  sandbox. A changed unit, a missing record, or any failed step takes the
  out-of-path restart. A new property in the unit therefore reaches a
  running edge only through that restart, which the changed digest forces.
  systemd marks the adopted new master "not our child" until its next
  daemon-reload and then SIGKILLs on stop without waiting, so the unit's
  `ExecStop` (`upgrade-restart.sh --stop`) QUITs the master and waits for
  its drain itself; keep it.
  `tests/upgrade-restart_test.sh` (`make lint`) pins every branch; keep it
  passing when the script changes. `/etc/cfm-edge/no-upgrade-restart` opts a
  node out of both; `/etc/cfm-edge/no-hot-upgrade` out of the hot upgrade
  only.
- **The unit's sandbox is measured, never assumed** (ROADMAP.md §2). A new
  hardening directive, or a new write path in CFM's edge config, goes
  first as a drop-in on a canary, run by the recipe in ROADMAP.md §2:
  - a sandboxed `-t`;
  - the edge **out of the path** before the restart, after checking that the
    off took effect;
  - a write test as `cfm` inside the worker's namespace;
  - a reload and live traffic.

  Only then does it go into `cfm-edge.service`. A missing `ReadWritePaths=`
  entry does not stop the edge: it fails a large upload with "Read-only file
  system" later. `MemoryDenyWriteExecute` stays out while LuaJIT's JIT is on.
  Changes go into `CHANGELOG.md` `[Unreleased]` (a **Hardened** section for
  these).
- **A test that cannot run must fail.** `cfm-conf.sh` (and `panel-conf.sh`, its second half: CFM's panel listeners) fails when CFM's
  checkout is missing. Its only skips are written-down environment limits:
  the resty.openssl mTLS WARN (also present on OpenResty nodes), and the
  `setrlimit` alert only when the hard nofile really is below what CFM asks
  for. `smoke.sh` fails when the checks of the package it was told it tests
  (`CFM_EDGE_PKG`, set by `container-build.sh`) did not run. It skips the
  QUIC handshake only where the system OpenSSL is older than 3.2, the first
  with a QUIC client (EL8's 1.1.1, Debian 12's and Ubuntu 24.04's
  3.0; EL9, EL10 and Debian 13 run it, so every `test-all` does); an
  unreadable openssl version fails it. It also skips the curl HTTP/3 request
  where curl lacks HTTP/3 (every EL curl today; Debian 13's has it).
  `tests/test-nginx.sh` (Test::Nginx, `tests/t`) fails without its pinned
  framework, without the binary, or with a binary without `ngx_cfm`, and
  refuses a `.t` that does not `use CfmEdge;` (`tests/lib`:
  a worker crash or a `[crit]` fails every case). Its cases run side by side,
  a process each, so a case never has a fixed port (`$TEST_NGINX_RAND_PORT_N`)
  or a path outside its servroot, and the run fails unless every case of every
  file ran. Several raw requests in one case are `--- raw_requests` (`tests/lib`):
  Test::Nginx reads a list in `raw_request` as one request in pieces. A new patch's variable
  gets its cases there: the inputs curl cannot send. nginx >= 1.29.7 keeps upstream connections alive by default,
  so a case that needs a new connection per request has to close it.
- **The tests run in containers with no network** (`tools/container-build.sh`:
  the install has the host's, each test only its own loopback), because
  `make test-all` runs every image at once and the tests listen on fixed
  ports. A test that needs an outside host does not belong in them.
- **Every code PR is reviewed adversarially before it opens**, as in CFM
  (its CLAUDE.md §9): a high-effort review of the diff (the `code-review`
  skill, or a skeptical read that tries to break it), with the confirmed
  findings folded into the same PR and noted in its body. A patch, a module
  (`ngx_cfm`, `cfm_body`, `cfm_certs`, `cfm_geo`) or a script that runs on a node also
  gets a second, independent review: a fresh reviewer given the code and the
  consumers it feeds (CFM's Lua for the facts), not the author's
  conclusions. On #62 the author's review found one gap in the docs; the
  independent one found three more (archives, the multipart preamble,
  `max_parts`). Docs-only and comment-only PRs may skip both.

## Before you push

```sh
make release      # = make lint package test-all: build on EL8 (its %check
                  #   enforces the ELF + OpenSSL hardening); smoke + cfm-conf
                  #   of the rpm on EL8/9/10 and of its .deb on Debian 12/13 +
                  #   Ubuntu 24.04 (CFM_DIR=../cfm), and Test::Nginx
                  #   on Debian 13; all passed = both stamped
```

- **Publish only what was tested.** `make sync` uploads the rpm and its .deb
  together, only when `make test-all` stamped both (`dist/el8/.tested`,
  `dist/deb/.tested`), and never one whose filename the repo already has. Release is the build time (UTC), so a new build is
  always a new, newer package; never reuse `BUILD_STAMP=` for a different
  build. Don't make `FORCE=1` the habit.

- **A build keeps its tools, never its output.** `tools/container-build.sh`
  takes the BuildRequires and the Rust toolchain from an image of the host
  (`cfm-edge-builder`, README "The builder image"); what it compiles, it
  compiles from nothing. Don't keep a cargo `target/` or an `objs/` between
  builds: `cfm-edge-modules.tar.gz` has mtime 0, and cargo then takes the old
  code for current without a word (tried, 2027-01-01). Something new that a
  build needs is a `BuildRequires`, never an addition to the image alone.

- **One package, built on the oldest EL.** The shipped rpm is built on EL8
  (glibc 2.28) and tested unchanged on EL8, EL9 and EL10. Never ship a
  per-EL build: built on EL9 it needs GLIBC_2.34 and refuses EL8. When EL8
  leaves the fleet, move the build to the next-oldest EL in one change.
- **Keep the system dependencies at glibc, pcre2 and zlib.** A module that adds a shared library (auth_basic added
  libcrypt.so.1, which EL9+ only has in libxcrypt-compat) needs a reason.
  Private paths stay under `/usr/lib/cfm-edge`, never `%{_libdir}`: they are
  compiled in, and the same binary must fit a Debian layout.

## Environment notes

- Docker Hub rate-limits anonymous pulls: the EL images come from
  `quay.io/almalinuxorg/almalinux`, the Debian / Ubuntu ones (the .deb's
  tests) from `mirror.gcr.io/library`, Google's mirror of Docker Hub's
  library images.
- In a Claude cloud session, outbound traffic is HTTPS-only through a proxy,
  and GitHub's `codeload` (archive tarballs) is blocked while `git` works. That
  is one reason modules are git-pinned. `EDGE_CA` makes the containers trust
  the proxy and use HTTPS baseurls. The sandbox also caps nofile at 20000;
  `EDGE_NOFILE` is opt-in for that reason.
- The CFM side (edge detection, install script, logrotate coverage): see
  HANDOFF.md, "CFM integration".
