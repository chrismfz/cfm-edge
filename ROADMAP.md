# cfm-edge roadmap

What comes after the first build. HANDOFF.md holds the integration steps
(the CFM side and the canary); this file holds what makes the edge harder
to break into, and what must change before it reaches the fleet.

The guiding idea: cfm-edge is ours alone, and it does one job: proxy plus
Lua. It runs no PHP, no FastCGI and no third-party modules. That lets us
lock it down far tighter than a general-purpose nginx package could be. If
someone finds a bug in nginx or our Lua, they should land in a process that
can reach as little as possible.

Every item is tested on the canary before the fleet, and nothing here is
promised as done until the code says so.

## 1. Before the fleet (canary blockers)

Small changes, but each is visible the first time `install-edge.sh` stops
and starts an edge.

- [x] **`TimeoutStopSec=5` → `90`** in `cfm-edge.service` (smoke test
  pins it).
  - `openresty.service` on the fleet has 1min 30s today.
  - With 5 seconds, every `systemctl stop` or `restart` SIGKILLs whatever
    has not finished: large uploads, websockets, cPanel/webmail sessions
    that pass through the edge. `install-edge.sh` stops and starts on
    every switch, so that is where it would show.
- [x] **An upgrade applies itself without refusing connections**:
  `upgrade-restart.sh` from `%posttrans` (CHANGELOG, CLAUDE.md). It restarts
  a running edge out of CFM's DNAT, after `-t`. `tests/upgrade-restart_test.sh`
  pins every branch.
- [decided, not adding] **`worker_shutdown_timeout`** (measured 2026-11-21).
  It caps the drain on a reload as well as on a stop, so every reload would
  cut whatever long request is in flight. The fleet reloads its edge 3-8
  times a day, and has thousands of requests a day over 10 s (5-9k per
  node), hundreds over 60 s, the longest at 300 s (downloads, panel
  transfers).
  - The stop it would have shortened no longer refuses connections:
    `upgrade-restart.sh` takes the edge out of the path first. What a long
    drain costs is only the time without WAF: 17-90 s in the fleet upgrade
    of 2026-11-21.
  - `TimeoutStopSec=90` already bounds a stop.
  - Revisit only if old workers pile up across reloads (none were draining
    when measured). **To measure again:** since 2026-12-30 CFM's config lets
    WebSockets through on 80 / 443, and one that stays open holds its worker
    after a reload, and the old master after a hot upgrade (the next upgrade
    then restarts out of the path). Count the workers "shutting down" on a
    few nodes some days after that CFM is out.
- [x] **`LimitNOFILE=262144`** in the unit, to match `openresty.service`
  (smoke test pins it).
  - CFM's config sets `worker_rlimit_nofile 65535`. The workers apply it
    before they drop privileges, so the workers are covered today.
  - The unit limit means we no longer depend on that line if the config
    ever changes.
- [x] **CFM's cfm-edge config and the unit agree on the pid.** First by
  mapping the `pid` line to `/run/cfm-edge.pid`; since cfm PR #1755
  (2026-11-22) by setting no `pid` at all, so the package's compiled
  `--pid-path` (= its `PIDFile=`) applies and cfm-edge can move it (§2,
  "Narrow `/run`"). With `Type=forking`, a mismatch makes systemd wait for
  a pid file that never appears and kill the edge.
- [x] **qualityweb: h2/h3 back on** (`http2 on`, `http3 on`, QUIC listening, 2026-11-23). That node carries our local
  "http2/http3 off" change. With cfm-edge 1.31.9, `http2 on`, `http3 on`
  and `quic` go back into the template, which was the reason for building
  cfm-edge in the first place.
- [x] **cfm repo, the packaging change that adopts cfm-edge** (cfm PR #1725
  lists them; in place on the fleet, 2026-11-23):
  - the sidecar deploy refreshes `/etc/cfm-edge/` too;
  - `cfm-edge-listen-v6.sh` writes `/etc/cfm-edge/cfm-listen-v6-*.conf`;
  - the panel Lua guard's `-t` probe prefers the active engine.

## 2. Hardened systemd unit

Each line restricts what the edge may touch, and a missing write path does
not stop the edge from starting: it fails a large upload or response later
with "Read-only file system" while every health check is green. So every
step gets a live run on a canary before the unit changes.

### Round 1: done (in `cfm-edge.service`, 2026-11-20)

Measured live on virgo (CloudLinux 8, systemd 239) and rigel (CloudLinux 9,
systemd 252), as a drop-in (`/etc/systemd/system/cfm-edge.service.d/
zz-hardening.conf`) before it went into the unit. `systemd-analyze security`:
**9.2 UNSAFE → 4.4 (EL8) / 4.5 (EL9) OK**.

- [x] `ProtectSystem=strict` + `ReadWritePaths=` (the measured list below)
- [x] `ProtectHome=yes` (on cPanel, `/home` is every customer's site)
- [x] `PrivateTmp`, `PrivateDevices`, `NoNewPrivileges`
- [x] `CapabilityBoundingSet=` 7 capabilities: `CAP_NET_BIND_SERVICE
  CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE CAP_KILL CAP_SYS_RESOURCE`
- [x] `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `RestrictNamespaces`,
  `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`
- [x] `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`
- [x] `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`: EL8's systemd
  239 logs "Unknown lvalue" and ignores them; they apply on EL9/EL10
  (measured on rigel).

What the live run checked: restart and reload; IPv4 and IPv6; a 5 MB POST
(written to `client_body_temp`); Site Cache HIT/MISS and new cache files;
WAF challenge (XSS) and block (traversal); the sslcollector load
(4070 / 682 certs); the panel listeners; the workers run as `cfm` with
`NoNewPrivs=1`; `/etc` and `/usr` read-only and `/home` empty inside the
namespace; 0 "Read-only / Permission denied" in the error log.

**The write paths, measured** (not the config's compiled-in defaults):
- `/var/log/cfm-edge` (logs);
- `/var/cache/nginx` (Site Cache, `proxy_cache_path`);
- `/var/lib/cfm-edge` (compiled-in temp paths);
- `/var/lib/cfm/nginx` (`client_body_temp_path` / `proxy_temp_path` in
  CFM's config; first missed, see below);
- `/var/lib/cfm/scanner` (ClamAV inline scan, `cfm_clamav.lua` pending file);
- `/run` (pid + lock; since round 2 only `/run/cfm-edge`).

Unix sockets (bridge, sslcollector, ingest, clamd) need no write path.

**How to measure** (repeat for any new write path or directive):
1. List what the config and Lua write: `grep -nE 'temp_path|cache_path|
   access_log|error_log|pid' nginx.conf`, `cfm-edge -V` (compiled-in paths),
   `io.open(..., "w")` in `/var/lib/cfm/lua`.
2. Config test inside the sandbox, the live edge untouched:
   `systemd-run --wait --pipe -p <each directive> /usr/sbin/cfm-edge -t`.
   EL8's 239 refuses some directives transiently even when a unit file
   accepts them; test those on EL9.
3. Take the edge **out of the path first** (`cfm edge off`, `cfm edge panel
   off`; on an older cfm `cfm dnat off`, `cfm dnat cpanel off`): a restart
   closes the ports at once and drains for up to 90 s (§1). Check that the
   off took effect before restarting (virgo, 2026-11-20: the command did not
   exist, DNAT stayed on, and new connections were refused for 30 s).
4. Drop-in, `daemon-reload`, restart (on failure: remove it, restart).
5. As the `cfm` user inside the worker's namespace, write to every path:
   `nsenter -t <worker> -m -- setpriv --reuid=cfm --regid=cfm --init-groups
   touch <dir>/.rw`. This catches what the config test cannot: virgo ran
   3 minutes with the temp dirs read-only, and one large proxied response
   failed with EROFS before this check found it.
6. Edge back on, then live traffic, a reload and the error log.

### Round 2: done (rpm 1.31.9-20261123, on the fleet 2026-11-23)

`/run` read-only to the master (`ReadOnlyPaths=/run`, only `/run/cfm-edge`
writable) and `UMask=0027` (logs `0640`), read back on all 8 nodes. Two facts
that would otherwise be relearnt:
- On systemd 252 / 257 (EL9 / EL10), `ProtectSystem=strict` together with
  `ProtectKernelTunables=` or `ProtectControlGroups=` leaves the `/run`
  tmpfs rw; strict alone, and EL8's 239 with all three, make it ro. Hence
  the explicit `ReadOnlyPaths=/run`.
- `nginx -t` opens the pid file, and CFM runs `-t` while the edge is
  stopped, so `/run/cfm-edge` must exist then: tmpfiles.d makes it and
  `RuntimeDirectoryPreserve=yes` keeps it. nginx's `umask(0)` at daemonize
  means `UMask` covers only what it opens first; logrotate's `create 0640`
  keeps rotated logs 0640.

### Next

Ranked 2026-11-22 by win against risk. "Loud" means a mistake fails `-t`,
the start or a test with the path or directive named; "silent" means it
fails later, somewhere else, with nothing pointing back here. Silent risks
are what we avoid.

- [decided] **The master stays root** (2026-11-23), with the sandbox above.
  Not: a non-root master (`User=cfm`, no capabilities), dropping
  `CAP_DAC_OVERRIDE` alone, or `InaccessiblePaths=` for `/var/lib/mysql`,
  `/home2`, backups and the like. Each would protect only against a
  compromised MASTER, which needs a worker RCE and then an escalation: the
  workers, which parse every request and run the Lua, already run as `cfm`.
  Measured, 2026-11-23:
  - A non-root master is feasible: every listener is above 1024, and
    `cfm-edge -t` as `cfm` with no capabilities passes. But the canary on
    virgo failed its start: the pid file left by a root `-t` (CFM runs `-t`
    as root while the edge is stopped: the IPv6 listen check at every boot,
    the install script) is root-owned, and systemd re-owns the
    RuntimeDirectory, not the files in it. Making it work couples the two
    repos at more places (the pid, the log ownership via `LogsDirectory=`,
    the `cfm` user in this rpm, the modes of every file CFM writes into
    `/etc/cfm-edge`), each failing as a start that does not happen.
  - Without `CAP_DAC_OVERRIDE`, root cannot reopen the logs (`cfm:root
    0640`): `upgrade-restart.sh`'s sandboxed `-t` refused it at once.
  - For comparison: Imunify360's WebShield (also nginx, on titan) has no
    sandbox at all (`ProtectSystem=no`, root master with
    `dac_override`/`dac_read_search`, workers as its own user).

  Reopen with a new fact: a master-side RCE class in nginx, or CFM no
  longer running `-t` as root.
- [x] Dropped `CAP_NET_BIND_SERVICE` and set `ProtectProc=invisible`
  (canary on rigel, 2026-11-23; CHANGELOG). Every listener is above 1024 on
  all 8 nodes, and the edge Lua reads only `/proc/self`. On the fleet since
  2026-11-23 (virgo, EL8, first). No guard against a future listen below
  1024, on purpose: it fails loud (the start names the port,
  `upgrade-restart.sh` leaves the origin serving, `edge_health` flags it),
  and every listener is a DNAT target above 1024 by design.

## 3. Compile hardening

**Measure before adding.** The spec already passes `%{optflags}` and
`%{build_ldflags}` (redhat-rpm-config) to nginx and LuaJIT. On EL8 these
already include:
- the stack protector (`-fstack-protector-strong`);
- `-D_FORTIFY_SOURCE=2`;
- `-fstack-clash-protection` and `-fcf-protection`;
- PIE, RELRO and `-z now`.

- [x] **What every shipped ELF is built with** (2026-11-24, rpm
  1.31.9-20261123.015907, the same spec and flags as the fleet's .195237):
  `readelf -n` for the CET property note, and each compile unit's
  `DW_AT_producer` from the debuginfo rpm (EL records `-grecord-gcc-switches`).

  | | `cfm-edge` (nginx, modules, static OpenSSL) | `libluajit-5.1.so.2` | `cjson.so` |
  |---|---|---|---|
  | PIE/PIC, full RELRO, BIND_NOW, NX | yes (`%check` enforces) | yes | yes |
  | stack protector | 225/225 units | **0/70**: `-fno-stack-protector` | 3/3 |
  | stack-clash | 225/225 | 70/70 | 3/3 |
  | CET SHSTK / IBT | both, whole binary | SHSTK only | both |
  | FORTIFY (`__*_chk`) | yes | yes | yes |

  OpenSSL's objects carry no debuginfo, so they are not among the 225 units,
  but the linker sets IBT only when every object has `-fcf-protection`, so
  OpenSSL has it too (and `%check` enforces its flags). LuaJIT's IBT gap is its
  hand-written asm VM (no ENDBR), an upstream exception. `annocheck` 13.28
  hangs on `cfm-edge` (all kernel time; system binaries finish at once), so it
  is not the tool here.
- [decided, 2026-11-24] **LuaJIT stays without the stack protector.** Its
  Makefile appends `-fno-stack-protector` (and `-fomit-frame-pointer`) after
  the distro flags, so it wins: none of its 70 C units has a canary. The hot
  path (the asm VM and JIT'd code) would be untouched either way; the canary
  would cover its C parts (string library, `string.format`, the parser, the
  GC), which handle request data through CFM's Lua.
  - **Why upstream turns it off: no reason given.** `git log -S` on
    LuaJIT's `src/Makefile`: added in 2.0.0-beta1 (2009, `55b16959`) without
    a comment, "Always force" for OSX (2012, `67773165`), applied whenever
    the compiler accepts it (2014, `92475419`, `6fddb9bc`). Nothing about
    correctness.
  - **Measured: a canary would not have stopped LuaJIT's one recent stack
    CVE.** CVE-2024-25176 (LuaJIT #1149, fixed in `343ce0ed`, long before our
    pin) is a 4-byte out-of-bounds READ of `nd[64]` in `lj_strfmt_wfnum`.
    The parent commit, run with Mike Pall's testcase
    `string.format("%7g",0x1.144399609d407p+401)`: the stock build and a
    `-fstack-protector-all` build (canary present in `lj_strfmt_num.o`) both
    print `5.5733e+120` and exit 0, the same as the fixed build; only ASan
    reports `stack-buffer-overflow … READ of size 4`. A canary sees only a
    write over it.
  - **Cost of doing it anyway:** a `patches/luajit2/` patch carried through
    every Lua-set bump, and a build that is no longer the combination
    OpenResty CI-tests (the "Lua set moves as one" rule), plus `test-all`,
    a CPU A/B and a canary. Lua code on the edge is CFM's own; a client
    controls data, not code or format strings.
  - **Reopen** on a LuaJIT stack overflow that WRITES and is reachable with
    request data.
- [x] **`%check` asserts the hardening of every ELF we ship**
  (`packaging/rpm/elf-hardening-check.sh`): every ELF under the buildroot
  (`/usr/sbin/cfm-edge`, `libluajit-5.1.so.2`, `cjson.so`, the luajit CLI,
  anything added later) needs a non-executable `GNU_STACK`, `GNU_RELRO` and
  `BIND_NOW`; the binary also PIE (reported, not enforced, for the luajit
  CLI). The first three must be present, or the build fails.
- [x] **OpenSSL is built by its own `Configure`** (static, through
  `--with-openssl`), so it did not get the distro flags. Measured by the
  `%check` script on 2026-11-22 (OpenSSL 3.5.9, EL8): its Makefile read
  `CFLAGS=-Wall -O3 -fPIC`, and 0 of 1000 `libcrypto.a` / 94 `libssl.a`
  objects had the stack protector or FORTIFY (nginx's own objects: 69% / 6%).
  The C code of every TLS handshake (parsers, ASN.1, X.509) ran unprotected.
  Now passed through `--with-openssl-opt`: `-fstack-protector-strong
  -fstack-clash-protection -fcf-protection -D_FORTIFY_SOURCE=2`, OpenSSL's
  assembly kept on. `%check` enforces the flags and a nonzero share.
  - [x] Handshake CPU before/after on virgo (2026-11-22, live node, RSA-2048
    cert, TLS 1.3 + X25519): worker CPU per new handshake, 3 rounds of 20 s
    with 8 `openssl s_time -new` clients, an idle window of the same length
    subtracted. Before 1.378 / 1.391 / 1.373 ms (mean 1.381), after 1.402 /
    1.427 / 1.355 ms (mean 1.395): +1%, inside the after-rounds' own ±3%
    spread. No measurable cost. Script: `/root/cfm-edge-hardening/hs-bench.sh`
    on virgo.
- [decided, 2026-11-24] **`_FORTIFY_SOURCE=3`, `-fzero-call-used-regs` and
  `-ftrivial-auto-var-init=zero` wait for EL8 to leave the fleet** (about two
  years out). The release is built on EL8 (CLAUDE.md), whose gcc 8 has none
  of them (they need GCC 11-12+); a gcc-toolset compiler only for the
  release is not worth it. When the build moves to the next-oldest EL, measure
  each one's cost against its benefit, in that change.
- **LTO stays off** (LuaJIT, CLAUDE.md).
- [decided] `-O3` / `-march=native` stay out of the release rpm: it keeps the
  EL8 CPU baseline and the distro flags. A host-specific build (an R630) is an
  experiment outside the repo, measured on handshake CPU (§6) with nginx,
  cert, TLS group and client held constant.

## 4. Attack surface: modules

**The native WAF engine** (the WAF's matching moved out of Lua into
`ngx_cfm`, rules as data shipped by CFM, decisions stay in Lua): plan in
`NATIVE-WAF.md`, approved by the operator 2026-12-21; phase 1 built, phase 2
planned there.

**Native country and ASN** (`$cfm_geo_cc`, `$cfm_asn` from one table in shared
memory, built by the CFM daemon): plan in `NATIVE-GEO.md` (2026-12-24). The
daemon's half (G1), the shadow (G2) and letting it decide (G3) are live on all
8 nodes, and so are the first consumers (G4) and the edge without the Lua's
lookup (G5, first step). Left: the Lua is deleted.

**Native client fingerprints** (JA4, its resumption-free form, the QUIC
parameters, the `tls_fp` tuple, kept on the connection instead of in a Lua
LRU): plan in `NATIVE-FP.md` (2026-12-26); F1 to F3 run on all
8 nodes, and so do F4 to F6, which removed CFM's Lua for them and for the `tls_fp`
tuple. The SYN is in CFM's own layout (`$cfm_syn`), and the older one is gone. The
cost is under 2 % of one core fleet-wide, so the reason is Lua out of the
handshake, not speed.

**Native clearance** (the cookie of a visitor who solved the challenge, checked and
made by `ngx_cfm`, and the filter on a site's `Set-Cookie`): done, `NATIVE-CLEARANCE.md`
(2026-12-29). The order of what is left of CFM's Lua, up to an edge without LuaJIT, is in CFM's
`docs/ROADMAP.md` §9f.

**Native tables** (edge bans, client denies, fingerprint policies, vhost lockdown,
clearances taken back, user-agent rules: one file the CFM daemon writes, instead of five
Lua modules with a copy each): done, on all 8 nodes since 2026-12-29, `NATIVE-TABLES.md`.

**Native Site Cache** (what may be stored, for how long, and when a copy goes; nginx keeps storing
it): measured and planned 2026-12-29, `NATIVE-CACHE.md`. Not built.

**Native log line** (the line of each request that CFM's daemon lives on, `log-cfm.lua`): made and sent by `cfm_log`, 2026-12-30,
`NATIVE-LOG.md`.

**Native flow** (what happens to a request: CFM's `cfm.lua`, the question to the daemon, the panel ports; then lua-nginx-module leaves the
build): measured and planned 2026-12-30, `NATIVE-FLOW.md`. Not built.

**One status for the native module** (geo, certificates, WAF, body facts: what
is loaded, memory, errors, fallbacks; an admin-only endpoint, later a card in
cfm-admin): asked for by the operator 2026-12-24, design in `NATIVE-GEO.md`
"The native module's status"; `geo` is built (`cfm_native_status_v1`).

Done (spec `--without-*`):
- auth_basic, fastcgi, uwsgi, scgi, grpc, memcached, ssi, autoindex,
  userid, mirror, empty_gif, split_clients.
- Removing `http_mirror_module` and `http_ssi_module` removes the
  CVE-2026-123634 path entirely.

- [x] Review what remains against "a module goes in when CFM needs it"
  (CLAUDE.md). Read on virgo's live config, 2026-11-22: `auth_request` (2
  uses) and `realip` are used; no `aio`, `thread_pool` or `stub_status`, so
  `--with-threads`, `--with-file-aio` and `stub_status` are dropped (same
  rpm as the `/run` change). `compat` stays while a dynamic module (Brotli, §7) is possible.
  Win: small (less code). Risk: loud, since CFM's real config runs `-t` in
  `make test-all` (cfm-conf). CFM's Go, Lua, confs and scripts use none of
  the three either (grep, 2026-11-22). `stub_status` is back since 2027-01-01: `cfm_stats` reads its counters (NATIVE-STATUS.md).

- [x] **`ngx_cfm` (Rust, ngx-rust) in every build, off by default**
  (`modules/ngx_cfm/README.md`). First job: the whole request body through
  `cfm_body` into `$cfm_body_facts`, shadow. It was a `CFM_EDGE_RUST=1`
  canary build first, both with `cfm_body on`: virgo (EL8) from 2026-12-14
  16:42 Athens, titan (EL9) from 2026-12-15 02:34. Read on 2026-12-15 15:00
  (the operator chose that reading over the week first planned):
  - no worker exit by signal, segfault or `[alert]` of the module in any
    log since the install; the `[crit]` lines are CFM's daemon sockets
    during its restarts;
  - worker RSS at the same age as before (virgo 160–255 MB, titan
    206–306 MB) and as rigel's, a node without it (152–204 MB). CFM
    reloads the edge every few hours, so no worker lived long enough to
    show a slow leak; a longer look follows on the canaries;
  - the module's scan time (its `us=`): titan 209,275 bodies, 317 MB, 6.4 s
    in 12.5 h (about 0.014 % of one core); 1.3 ms/MB for bodies of 256 KB
    and more, ~30 µs for a small one; p50 20 µs, p99 202 µs. The costliest
    shape is many small parts: a 1001-part probe body on virgo took ~31
    ms/MB (36 ms for 1.1 MB), linear in the parts;
  - the module's facts against the Lua shadow scan's (`kind=parts`),
    request by request (2026-12-16, titan and virgo, same client, host,
    path and body length): 140 pairs, every one of the 117 multipart
    bodies alike in parts, classes, sizes, markers and `~mm`; 0 real
    mismatches. Where they differ the module is the one PHP agrees with:
    it keeps a field name's case (the Lua lowercases it; PHP's keys are
    case-sensitive), it reads past the Lua's 1 MiB and 64 parts, and it
    sees JSON (raw) bodies the Lua does not log.

  Then a normal build with the module, by hand on virgo, titan and rigel
  (no drop-in: the off path) on 2026-12-15. All 8 edges reloaded together
  that evening and were sampled hourly for 13 h: every node's worker RSS
  rose for ~3 h and then flattened, with or without the module (titan,
  `cfm_body on`, 0 MB/h over the last 9 h; rigel, off, like the old
  builds). `make sync` on 2026-12-16: every node runs it, off unless the
  drop-in turns it on. Off, it installs nothing (no body filter, no log
  handler).
- [ ] **`cfm_body` into use, step by step** (order agreed 2026-12-16):
  1. the parser's rules from the fleet's `kind=parts` reading
     (2026-12-15, CFM `docs/ROADMAP.md` §9f): a script extension wins over
     benign magic (PHP in a JPEG went unflagged), `~mm` groups (image to
     image, OOXML to zip or OLE) and MPEG frame sync, no text markers in
     binary media (all 27 `php_echo` hits there were chance bytes), field
     names normalised (a scanner sends `%72equests`). A `cfm_body` change:
     `make fuzz-body` and the ASan runs (CLAUDE.md);
  2. `cfm_body` on across the fleet, still shadow: CFM writes the drop-in
     behind a key and reports "not reported" on an edge without the module
     (CFM `docs/ROADMAP.md` §9f), a node or two first;
  3. the facts feeding the WAF (CFM `docs/ROADMAP.md` §9f item 4), in two
     steps:
     - CFM's Lua reads `$cfm_body_facts` (logonly rules 418 / 419 and a
       pre-filter measurement, 2026-12-16): nothing changes here;
     - plan: the body rules become data. CFM writes
       `/etc/cfm-edge/cfm-body.rules` (id, needles or a regex, where: field,
       file name, byte class, extension), `ngx_cfm` loads it at each reload
       and sets a short variable with the ids that matched; Lua keeps the
       decision (modes, excludes, the push). Here that needs a rules parser
       that never lets an unreadable rule decide nor take a worker down, the
       `regex` crate if regexes are needed (new crate: RustSec, vendored,
       fuzzed), and `make fuzz-body` plus the ASan runs. The 32 KB cut goes
       rule by rule, each kept in Lua as shadow until nothing is lost.

- [ ] **The certificate store in shared memory (`cfm_certs`), phase 2:
  shadow canary on titan, virgo, rigel and earth (2026-12-17), nothing
  served from it.** Today every worker of every node fetches the
  daemon's whole certificate list (`/dumpall`), decodes it with cjson and
  holds its own parsed copy (titan, 2026-12-16: a 20 MB dump of 3420 exact
  and 83 wildcard names; 35 full ingests per worker in 6 h, 25 of them
  age-forced before CFM's same-version skip; worker PSS 134–233 MB). The
  aim: the file read once per node, one copy shared by every worker,
  answered by native code. The risk is the reverse of a WAF's: a wrong or
  missing certificate breaks every site of the node at once, so it moves
  only on these terms (agreed 2026-12-16):
  - three layers stay until the last phase: native, then the Lua store,
    then nginx's static default certificate;
  - shadow first, outside the request path: the loader and every check run
    in a worker timer; nothing at handshake time reads the native store
    until phase 3;
  - its own switch (`cfm_certs_shadow`), separate from `cfm_body`, in its
    own drop-in;
  - node by node, canary first, with an `edge_health` check of the served
    certificate's serial against the daemon's index before anything relies
    on it (CFM side);
  - no panic reaches nginx (one that arrives at an `extern "C"` function ends the
    worker, the master starts another), every input fuzzed (`make fuzz-certs`), ASan runs as
    for any `ngx_cfm` change, no new crate (`cfm_certs` has no
    dependency).

  **Phase 1 (shadow loader), in `modules/cfm_certs` + `ngx_cfm/src/certs.rs`:**
  - `cfm_certs` (pure Rust, `#![forbid(unsafe_code)]`) reads the daemon's
    snapshot (`/var/lib/cfm/sslcollector/dump.json`, written by rename,
    0640 root:cfm: the file the Lua seeds from) with the Lua's semantics:
    the `or` chains of field names (`host`/`Host`, `cert_pem`/`cert`/
    `CertPEM`, ...), last entry wins, `complete` only when `true`, the
    name normalised as `normalize_name` (C-locale trim, ASCII lower, one
    trailing dot), the lookup as `set_cert` (exact, then the longest
    wildcard suffix that still holds a dot). The JSON reader is strict and
    bounded (512 MiB, 1M entries, 1 MiB a string, depth 32): anything odd
    refuses the whole file, which keeps what is loaded. A shared fixture
    (`tests/fixtures/lookup.txt`) runs in `cargo test` and through the real
    `sslcollector.lua` `set_cert` (`tools/lookup_parity.lua`): 22 cases,
    same answers.
  - The index becomes one flat blob (offsets, no pointers; names sorted,
    pairs deduplicated). `BlobView::open` checks every range and the sort
    before a lookup, and every read is bounds-checked, so a corrupt blob
    gives a wrong answer or none, never a crash (a test flips every byte).
  - `cfm_certs_shadow <path> [max=96m] [interval=10s] [owner=0];` (http
    block) adds a zone of two halves of `max=`. Each worker's timer lstats
    the file; on a change one worker takes the claim and reads it.
    One lock, the claim (the slab mutex of a small zone of its own,
    `cfm_certs_shadow_claim`), which the master frees when a worker dies
    holding it (`ngx_unlock_mutexes`), so no process ever guesses whether a
    holder is alive: tried, never waited on, held by the one worker that
    reads, parses and writes the idle half, and by a check. A claim held
    5 min is reported, counted over consecutive ticks refused by the same
    holder (`cfm_certs::claim`); a worker wedged in the parse is first met
    at the 10-minute recheck, so after up to ~15 min. A lookup takes no lock (2026-12-21, a phase 4
    prerequisite; `cfm_certs::readers`):
    - the store's state is one word: the generation, the current blob's
      flags and the current half, stored once at the flip, so a lookup
      reads the three of one publish in one load;
    - each worker process has a slot in the header (256: old workers
      draining after a reload included), named by its pid and start time.
      A lookup stores the word it read in its slot, reads the word again,
      and enters the half only if it has not changed (else it tries again,
      4 times, then BUSY: a publish storm). Dekker's order, all `SeqCst`:
      the lookup stores its slot then loads the state, the loader stores
      the state then loads the slots, so at least one sees the other;
    - the loader neither writes nor zeroes a half a slot names: before it
      writes the idle half, and before it zeroes the old one after the
      flip, it waits for the slots in that half (microseconds) for up to
      100 ms. Then it clears the slots of processes that are gone and never
      a live one's. Gone is `kill(pid, 0)` answering ESRCH, a zombie, or a
      pid given again (its `/proc` start time differs); a process that
      exists but whose `/proc` entry it cannot read counts as alive (the
      unit's `ProtectProc=invisible` hides another user's workers, after a
      reload that changed `user`). A
      live reader still in the idle half makes it give up the publish
      (said once, then hourly; the backoff doubles up to 5 min, as before);
      one still in the old half puts the zeroing off (said): the timer
      zeroes it once it is left (an idle half with a length), and the next
      write into that half zeroes it whole anyway. A worker gives its slot
      back at exit; one with no slot (all 256 a live process's, said at its
      start) answers BUSY and asks again once a minute.

    A lookup therefore never meets another worker's lookup or a publish:
    under the data lock this replaced, both were BUSY, which the Lua
    answered (1 lookup in ~400 windows on earth, 2026-12-21); in phase 4
    nothing is left to answer it. The protocol is tested under threads in
    `cfm_certs` (`tests/readers.rs`: a reader that sees a word of a half
    under another generation fails; it fails if the writer ignores the
    slots or the reader skips its second read), and as a whole in
    `cfm_certs.t` TEST 87 (lookups while the store is published again and
    again stay whole and in order, never BUSY), which by itself would also
    pass a lock: the interleavings are the thread test's. Not tested: a
    reader killed mid-lookup, slot exhaustion, a zeroing put off (each
    needs a reader held inside a lookup). The file is opened without following a
    symlink or blocking on a FIFO, must be the file stat saw, a regular
    file owned by `owner=` (root, as the daemon writes it) and writable by
    its owner only, of at most 256 MiB. The loader checks the blob answers
    every name as the index does, writes the idle half (its length held at
    the larger of old and new while written, then the rest zeroed: no old
    key stays behind, even after a write that died half way) and makes it
    current. Every worker then checks the current half (its checksum and
    every name set_cert can reach) at each change and every 10 min, through
    the halves of its own mapping (checked apart from each other and from
    the header), never an address the zone's header holds; a failed check
    forgets the file, so the next tick rebuilds the half from it. A file
    refused for what it is (syntax, not a regular file, the wrong owner,
    over the limits) is said once and not read again until it changes; an
    I/O error (EACCES, EMFILE, a symlink in the way) is tried again each
    tick, said hourly. The same content renamed in again is not parsed
    again (length, then FNV-1a). A dump with no usable entry keeps what is
    loaded (the Lua's `mode=none`); an incomplete one is merged into what
    is loaded (`mode=merge`, the Lua's `merge_incomplete`), except after a
    reload or a failed check, and never from a half that fails its
    checksum: then it replaces, as the Lua's new workers seed from the
    file. Content a parse started on and did not publish (refused, or the
    worker died in it) is not parsed again when the daemon only re-stamps
    the file's time. The file's identity includes its ctime, so a chmod or
    chown that fixes a refused file is seen. An SNI over 255
    bytes answers nothing (OpenSSL refuses a longer host_name), which also
    bounds the work on a name of any length (a 200 KB dotted SAN cost
    gigabytes before). Both halves are kept out of core dumps
    (`MADV_DONTDUMP`), and the half that stops being current is zeroed (a
    site the new blob dropped leaves no key behind). A reload with the same
    zone keeps the blob, and reads the file again only when it has to:
    the blob is kept, without reading, only when it came from a complete
    file that was published and the (new) path still names that very file
    (lstat); anything else (a merged blob or one from an incomplete dump,
    a refused file, a file that changed since the last tick, another path)
    makes the next load replace,
    as the Lua's new workers seed from the file (`reason=reload`; the same
    content renamed in is still skipped by its hash) (on earth, 2026-12-17, every reload had
    re-parsed 60 MB, ~0.55 s in one worker, 18 reloads a day); a binary
    upgrade starts a new zone and loads again (both zones exist until the
    old master quits). Workers only: with `master_process off` nothing
    starts (a reload would leave the timer on the old cycle).
    Lines: `loaded ver= complete= mode= exact= wild= ok= fail= pairs= bytes=
    gen= ms= reason=` (`file`, `reload` or `check`) at warn (the Lua's `ingest` line is warn too: the canary
    compares the two), `worker N checked gen= ... bad=` at info, `check
    FAILED` at error.
  - Cost, measured on a generated dump of titan's shape at twice its size
    (41 MB): load 165 ms and self-check 7 ms, in ONE worker, once per
    version. The Lua, measured on earth's real file (2026-12-16, 60 MB,
    7241 exact + 291 wildcard names): `cjson.decode` alone 160 ms, in EACH
    of the 6 workers, then an OpenSSL parse of every pair in each worker
    (not measured). On the canaries (2026-12-17) the native load of the real
    file costs more than the container's figure: earth 418–547 ms for
    60 MB (~7–9 ms per MB, about 3 times the Lua's decode), titan 69–89 ms,
    virgo 258–441 ms, rigel 29–32 ms. The gain is once per node instead of
    once per worker, and one copy in memory instead of one per worker. The timer blocks its worker for that
    time (no thread pool: `--with-threads` is out, above).
  - Sizes. `max=` bounds the blob (names, and each certificate + key once),
    not the JSON: earth's 60 MB JSON is ~7.9 MB of distinct PEM, since each
    name entry repeats its pair's PEM. A pair is ~7.5–8 KB in the blob
    (earth: 1053 pairs, 8.2 MB; mostly RSA with its chain), so the default
    96m holds roughly 12 thousand distinct certificates (more with ECDSA). The zone is 2 x `max=` of address space;
    only the pages written are memory (~2 x 8 MB on earth). Strict
    overcommit (`vm.overcommit_memory=2`) counts all of it. A blob over
    `max=` is refused with `raise max=` and the Lua serves as before: no
    site goes down. With many thousands of certificates (a standalone
    reverse proxy), `max=` is not the first limit:
    1. the load blocks one worker for ~7–9 ms per MB of JSON (earth: 60 MB
       ~0.5 s; 250 MB ~2 s), once per version (the Lua does it in every
       worker);
    2. the loader refuses a file over 256 MiB (`INPUT_MAX`, before the JSON
       reader's own 512 MiB), ~32 thousand names at earth's ~8 KB a name.
    The blob from the daemon (below) removes the first (the parse); the
    second goes with the edge's JSON read (phase 4).
  - Known differences, by design: the shadow checks a PEM's shape, not its
    parse (the Lua parses with OpenSSL; 3b turns each pair into
    certificate objects, a pair that does not parse falling back to the
    Lua), and it replaces on each complete file where the Lua keeps a
    pair whose new copy fails to parse (`keep_old`) and holds back a shrink
    (`merge_shrink`). Neither blocks 3b (decided 2026-12-18): 3b serves
    natively only when both stores are clean (below), and a worker whose
    Lua kept an old pair or held a shrink is not clean, so the Lua serves
    there. Mirroring the shrink hold would not have been enough on its own:
    the Lua takes a held shrink at its next forced `/dumpall`, up to an hour
    after the hold ends, and the native store from the file; the two would
    differ under one version for that time (a dropped exact name that a
    wildcard still covers: the wildcard natively, the held exact pair from
    the Lua). Both must be native before phase 4, where the native store
    decides alone (its own shrink guard: a scan that lost a mount must not
    strip the edge). The shrink guard is native since 2026-12-20
    (`mode=merge_shrink`, `shrink_hold=`, the Lua's rule and baseline; the
    hold is kept with the zone, so unlike the Lua's new workers a reload
    does not end it; an incomplete dump that is not a shrink ends a hold,
    as in the Lua); `keep_old` is native since 2026-12-20 for what the
    native store refuses (a missing PEM or a wrong shape; a complete dump
    with refused entries is parsed under `blob=on`, the blob not naming
    them). Still open: the Lua refuses a pair OpenSSL cannot parse, the
    native store only one of the wrong shape, so a pair of the right shape
    that does not parse is neither refused nor kept natively; phase 4 needs
    a parse check at load (the pairs once, cached by content) feeding the
    same `keep_old`, on the blob path too: built 2026-12-20 behind
    `parse=on` (off by default; `cfm_certs_parse_v1`, the package guard),
    to be turned on by a CFM change (`cfm edge certs parse on`, its guard,
    `edge_health` K), canary first. A reload that turns it on during a shrink hold
    merges the current half's pairs unparsed (a pair loaded under
    `parse=off` rides along until the next file; narrow, shadow only). A real case: an encrypted private
    key has the right shape, the daemon's scan never parses keys, and the
    Lua's `parse_pem_priv_key` refuses it and keeps the old pair (under 3b
    the Lua serves that name, `unclean`). Also open, from keep_old's
    reviews (2026-12-20):
    - the daemon's blob does not name the refused entries, so a complete
      dump with any is parsed under `blob=on`; the plan "after phase 4: the
      edge follows the blob" needs the manifest to list them (or the daemon
      to drop shape-failing entries itself: a key file with no PRIVATE KEY
      block reaches today's dump as it is);
    - a kept pair lives only in the zone: a new zone (a boot, a restart, a
      hot upgrade, a `max=` change), a failed check and an untrusted half
      lose it, and the refused name then goes to nginx's default
      certificate until the daemon sends a good entry;
    - across a reload the native store keeps the pair (the generation is
      MERGED, so the reload re-reads the file and keeps it again), where
      the Lua's new workers keep nothing; under 3b the generation is not
      served natively (flags), in phase 4 keeping is the better choice. Open before phase 4, from its
    adversarial review (2026-12-20):
    - after a failed check (`RESEED_CHECK`), or with a current half whose
      checksum fails, a shrunk dump replaces (there is nothing trusted to
      merge into): one corrupt half during a lost mount would strip what the
      scan lost. Phase 4 must decide (keep serving the old generation, or
      refuse the dump). **[decided 2026-12-22, operator]:** the dump is
      taken (a trusted shrunk store beats one that failed its check: refusing
      would leave a half lookups answer BAD_BLOB for, every name of the node
      on nginx's default certificate in phase 4), the baseline and the hold
      are kept for the next dump, and it is said at error once published
      (`the blob before it failed its check`), whether an earlier check had
      failed or the checksum fails at the load;
    - a new zone (a boot, an edge restart or hot upgrade, a `max=` change)
      has no baseline, so its first load takes any dump, as the Lua's fresh
      workers do; a boot is when a lost mount is likeliest. A baseline that
      outlives the zone (on disk) is phase 4's. **[decided 2026-12-22,
      operator]:** the edge keeps none of its own; the daemon's `dump.json`
      is the baseline across zones. A write that would lose more than
      a third of the names keeps the lost ones' previous pairs in the file,
      each until the daemon has missed it for an hour, next to everything
      the scan found (CFM `snapshot_hold.go`), so a new zone reads a lost
      mount's sites too, and their renewals are never held up by it. What it
      does not cover: a loss of a third or less is written at once (with no
      hold running), and so is any loss when the file is missing or
      unreadable; a name another source still covers with a worse pair is
      not missing; a mount away for longer than the hold is dropped. Not chosen: a last-good
      blob kept by the edge (more code, and a second on-disk copy of every
      private key, written by the worker user);
    - a merge the zone cannot take (over `max=`, a failed self-check) leaves
      the hold unended until the daemon writes a new file;
    - a reload that points `path=` at another file is still measured against
      the old file's baseline (rare; the operator's own change).
    - the daemon keeps the lost names in `dump.json` itself for about one to
      two hours (above), while `/dumpall` serves its live index: the Lua sees
      a shrink at once, the native store when the daemon drops the names,
      then holds them `shrink_hold=` more. Phase 4 takes a lasting shrink
      after 2 to 3 h; the operator's override is
      `CFM_SSLCOLLECTOR_FORCE_SNAPSHOT=1` for the daemon, and a short
      `shrink_hold=` and a reload for the edge. A dump with held names has
      a version of its own (`held-…`), never the index's, so 3b serves from
      it only to a worker whose Lua store was seeded from the same file.
    A failed check's replace keeps the baseline and the hold (the shrunk
    file never becomes the baseline); a reload during a hold merges an
    incomplete file too (independent review, 2026-12-20). A JSON `null` or a number where the Lua reads a string is
    absent here; lua-cjson makes `null` a truthy value and the Lua takes a
    number with `tostring` (the daemon writes neither).
  - **Trust boundary (security review, 2026-12-16; closed by CFM #2123).**
    The snapshot's directory was `rwxrwx--- root:cfm` (earth, read
    2026-12-16): the edge's own user could rename any file in. Phase 1
    reads only a regular file of `owner=` (root) that only its owner can
    write, so a file the edge's user made is refused; what that user could
    still do was rename an OLDER root-owned dump back in (a replay, which
    the Lua shared). Since CFM #2123 (on the fleet 2026-12-17, all 8 nodes
    read `0750 root:cfm`) the daemon makes the directory `0750` at start, so
    only root can rename into it. Done 2026-12-18 (all 8 nodes read `0750
    root:cfm` again, none a symlink): the loader opens the directory
    (`O_PATH`), checks on that descriptor that it is owned by root or
    `owner=` and that only its owner can write it, and opens the file from
    it (`openat`); a directory that fails is an I/O error (logged hourly,
    tried each tick, what is loaded kept), so a node whose daemon has not
    restarted on that CFM loads nothing natively until it does. Only the
    file's own directory is checked: a directory above it that the edge's
    user could write would let it rename a whole root-owned directory with
    an old dump into place (CFM's `/var/lib/cfm` is `0701 root`). A dump
    planted while the directory was writable loads once it is fixed, until
    the daemon writes the next one, as it does for the Lua. A signed
    manifest (3c) would also stop a replay by root.
  - Also open for later: a load holds the parsed index and the blob at
    once (about 2 x the JSON at its peak, in one worker; the input is
    dropped after the parse and the index takes the dump's strings); freed
    heap holding PEM is not zeroed; a merge rebuilds the index from the
    blob with one copy of a pair per name (shared pairs would bound it by
    the blob; not needed at the fleet's name counts). The lookup parity runner
    (`tools/lookup_parity.lua`) runs by hand against a CFM checkout; it
    pins set_cert's lookup, not the ingest (or-chains, fail counts). No
    test yet covers a worker killed mid-load (the master's unlock), a
    reload that fails after the zone's init, or a reload committed during
    an old worker's load (`settle`'s stale branch: a race no Test::Nginx
    case can time; its info line on a canary is the evidence); all are for
    the canary's reading too.
  - **Open from the fourth review (2026-12-16), none blocking phase 1:**
    - done 2026-12-17 (after the canaries): `reason=` on the `loaded`
      line, and a reload re-reads only a merged blob, one from an
      incomplete dump (2026-12-18) or a refused file;
    - done 2026-12-17 and 2026-12-18: a reload while an OLD worker still ticks
      (until its QUIT) or is mid-load could undo what the master decided for
      the new configuration. The decision now runs at `init_module`, after
      nginx commits the new cycle (a reload that fails earlier changes
      nothing), and the header's epoch, raised by the master at that commit
      and again by the new configuration's workers when they start, stops
      an older worker from writing anything there and from publishing a
      load it started before. The last check now
      runs once the data lock is held, right before the flip (2026-12-17),
      the master raises the epoch itself once the reload is committed
      (`on_commit`, so the old workers are stale from then, not only once a
      new worker has started), and the header's bookkeeping follows the flip
      with the old half zeroed last (2026-12-17). Closed 2026-12-18: a
      worker that wrote to the header after a `stale` check fences and
      checks again before it lets the claim go (`settle`), and the master
      fences between raising the epoch and reading the header (Dekker's
      order: at least one sees the other); a worker that finds itself stale
      then applies the reload's "not kept" itself (the file is judged
      again: a merged blob is replaced, a complete file's blob is kept by
      the same-content check, one more parse at most). The flip itself can
      still land for an old worker past its check;
      what it publishes is that worker's file, judged again the same way.
      Loads only: `verify`'s `forget` runs outside it and needs no fence
      (it clears more than the reload's decision; the next load says
      `reason=check`);
    - content is marked tried before the parse, so a failure that depends
      on the store (a merged blob over `max=`) skips that content until it
      changes or a reload: retry such a merge once as a replace. Not a 3b
      blocker (2026-12-18): the failed merge publishes nothing, so the
      native store keeps its previous version while the Lua takes the new
      one (or merged the same incomplete payload and is not clean): the
      version or the clean condition of 3b sends the handshake to the Lua
      until the content changes;
    - a refusal never evicts what is loaded, also after a reload with a
      stricter `owner=`. Decided 2026-12-18: it stays so; 3b's freshness
      gate stops an old blob from serving (the Lua has moved on), and
      emptying it would gain nothing;
    - the old half is zeroed right after the flip, which is safe only while
      every reader holds the data lock: a lock-free reader (phase 4) needs a
      grace period before a half is reused or zeroed. Done 2026-12-21: the
      reader slots above (the loader waits for the slots in a half before
      it writes or zeroes it).
  - Tests: `cargo test` (index, blob, JSON, lookup fixture), `make
    fuzz-certs` (the loader path on any bytes; a corrupt blob),
    `tests/t/cfm_certs.t` (two workers: one load, two checks; refusals: bad
    JSON, over `max=`, missing, a symlink, a FIFO, the wrong owner; a file
    renamed in; the same content again; an empty dump; an incomplete one
    merged; a one-label wildcard; directive errors; a chmod that fixes a
    refused file (ctime); a reload that keeps the blob, one that re-reads a
    merged blob, and a file renamed in just before a reload).

  **Phase 2 (canary, shadow):** the drop-in on one node, then a few. Read:
  the `loaded` version and counts against the Lua's `ingest` lines on
  every version change; no `check FAILED`, no `[alert]`; worker RSS and the
  zone's size. CFM side: `edge_health` compares the served serial with
  the daemon's index (worth having on its own).
  **Phase 3 (native serves, Lua the fallback), design agreed 2026-12-17.**
  One SSL_CTX has ONE certificate callback (`SSL_CTX_set_cert_cb`): nginx
  sets it for `ssl_certificate $variable` (ngx_http_ssl_module.c:818),
  lua-nginx-module sets it again for `ssl_certificate_by_lua`
  (ngx_http_lua_module.c:1420), and the last one set wins. So nginx's own
  `ssl_certificate $cfm_cert` with `data:` cannot sit in front of the Lua
  with the Lua behind it (the earlier idea here): the fallback has to live
  inside ONE callback. Two steps, each its own decision, canary first:
  - **3a, both read at handshake time, the Lua serves.** `ngx_cfm` exports
    a lookup for Lua's FFI (cfm-edge side built 2026-12-17; the CFM side is
    next): `cfm_certs_lookup_v1(sni, len, buf, cap, opts, *answer)` -> `1`
    a hit, `0` a miss, or "not asked": `-1` not configured, `-2` the data
    lock busy (a publish, or another worker's lookup), `-3` nothing loaded,
    `-4` `buf` too small (the lengths say what it needs), `-5` a blob that
    does not open, `-6` bad arguments (also an unknown `opts` bit). Into
    `buf` it copies, in order, the store's version (also on a miss), the
    matched entry's name as stored (the exact name, or a wildcard's suffix),
    the certificate PEM, and the key PEM only with `opts` bit 1; the
    32-byte answer (`CfmCertsAnswerV1`) holds their lengths, the store's
    generation, `kind` (0 none, 1 exact, 2 wildcard) and `flags`, bits
    where the Lua may legitimately differ, on any of which it skips (1: the
    blob came from a merge; 2: from a dump that said `complete: false`, also
    when it replaced, after a reload or on the first load; 4: an entry of
    the dump was refused, by the shape check or for an empty name or a
    missing PEM, which the Lua refuses too: conservative, such a node only
    skips; 2 and 4 from 2026-12-18, both reviews of CFM's side, no new
    symbol needed). The ABI is versioned by the symbol's name: a change to the
    struct or the call is `_v2`, and a Lua that resolves `_v1` by name never
    meets another layout. The caller passes the RAW SNI
    (`ssl.server_name()`): the lookup normalises it once, as set_cert does,
    and normalising twice is not the same (`"a.."`). `-1` is also the answer
    inside `init_worker_by_lua`, which runs before ngx_cfm's init_process:
    the Lua resolves the symbol there but asks only from handshakes or
    timers. Each call opens the current half with BlobView's
    full check (every range, the sort: tens of microseconds for earth's
    7.5 k names), which suits a sample of handshakes; 3b, which asks on
    every handshake, keeps the opened view per generation. It is a
    `#[unsafe(no_mangle)] pub extern "C"` function in `ngx_cfm` (not in
    `cfm_certs`, which forbids unsafe code), next to the module struct nginx
    already references, so it is linked; `-Wl,-E` (lua-nginx-module's
    `config`) then exports it, and `smoke.sh`'s `nm -D` loop and `%check`
    check it like `ngx_http_cfm_module`. The reader:
    - took the data lock with a try-lock; a busy lock was a miss (the Lua
      answers, counted). Done 2026-12-17: the loader held the data lock
      only to make a half current and zero the old one (milliseconds),
      never for the parse (earth: ~0.5 s per version), which runs under the
      separate claim. Since 2026-12-21 there is no data lock: the lookup
      pins the half it reads (above), and BUSY is only a worker without a
      slot or a publish storm;
    - copies what it returns (the Lua takes the PEMs with `ffi.string`
      before the lock is released) and never hands out a pointer into the
      zone that outlives the call;
    - answers "not configured" without the directive, so turning the drop-in
      off (3a's rollback) turns the comparison off.

    On the CFM side `sslcollector.lua` resolves the symbol once per worker,
    under `pcall` (an older cfm-edge has none, and an error in
    `ssl_certificate_by_lua` fails the handshake: absent means not asked),
    then `set_cert` asks it next to its own store and, on a sample of
    handshakes, logs when the two disagree for a real SNI: another pair, a
    miss on one side, or another version. "Another pair" needs one identity
    on both sides: the native pair id is an index into the blob and the
    Lua's store keeps only parsed objects, so the Lua's ingest keeps a
    per-pair hash of the PEMs (or the dump's `fingerprint`) and the native
    lookup returns the same. Chosen 2026-12-17 (two reviews): a digest of
    the `cert_pem` string itself, the same bytes on both sides (the dump's
    PEM, leaf and chain): the Lua takes it at ingest (once per distinct PEM,
    `ngx.md5`, kept per name, carried by a merge like the pair) and, on a
    sampled handshake, of the certificate bytes the lookup copied. Not the
    dump's `fingerprint`: it is the leaf's sha256 at scan time, while
    `cert_pem` is read again at dump time (a renewal between the two
    differs), it cannot see a chain-only change, and `cert_pem_to_der`
    returns the whole chain's DER, not the leaf's. A disagreement counts
    only when the native answer is a hit or a miss, its version equals the
    worker's `_worker_version`, the Lua's store is clean, and the native
    answer's `flags` is 0; the whole comparison runs under `pcall` after the
    Lua's own `set_cert` (the hook has none, and an error there fails the
    handshake), from a per-worker buffer (16 KB, grown once on `-4`), with
    `opts` 0 (no key copied), and its log lines are rate-limited and the SNI
    sanitised (a miss is reachable with any SNI). The Lua still serves. This moves the
    comparison from equal counts per version to the same answer per name
    in live traffic.
  - **3b, the native store serves, from inside the Lua's callback.** The
    same `set_cert`, native first, under four conditions; otherwise the
    Lua's store serves, in the SAME handshake, then nginx's default
    certificate:
    - **only while both stores are clean** (decided 2026-12-18), the same
      terms as 3a's comparison: the native answer's `flags` is 0 (not
      merged, not from an incomplete dump, no pair refused) and the Lua's
      store is clean (`_worker_clean`: its last ingest replaced, with no
      failure). While they coexist they must give the same answer, and
      each decides on its own when to take a held shrink, an incomplete
      dump or a kept pair: the Lua at its next `/dumpall`, the native store
      at its next file. A worker where either side is not clean is served
      by the Lua, as today. 3a measured how often: outside the seconds
      around a version change, `skipped` was 0 on all four canaries
      (2026-12-18). Clean on both sides and one version is the same set
      of names, not yet the same bytes: the daemon reads the PEMs again for
      each payload and for the file, so around a renewal one version can
      carry the old pair in one and the new in the other. Harmless for 3a's
      comparison, not for serving (the native store could serve the old,
      maybe self-signed, pair while the Lua serves the new one): the content
      digest in the daemon's payload (below) closes it, and is a 3b
      blocker. The version compared is the worker's own
      (`_worker_version`), never the shared `meta:version`, which any
      worker's ingest writes, a merge's too;
    - **only while the native store is as fresh as the Lua's**: its loaded
      version equals the version the Lua's store holds. A native hit can be
      old (a refused file, a merge over `max=`, an I/O error, a stuck
      lock: the native store keeps its version and its hits serve old,
      maybe expired, pairs while the Lua has the new one), and versions are
      hashes with no order, so equal is the only test. A mismatch that
      lasts (minutes) is logged and counted;
    - a hit whose pair parses into certificate and key objects; a miss, an
      error, a pair that does not parse, or a store that is not ready goes
      to the Lua;
    - both objects ready before `ssl.clear_certs()`: after the clear a
      failure leaves the handshake with no certificate at all, so the
      fallback must be decided before it.

    A per-node switch in CFM's config turns it on and off with a reload, no
    new binary. The native PEMs are turned into certificate and key objects
    once per worker and pair, as the Lua does today (`cert_der`), never per
    handshake. The cache is keyed by the pair's content (the same hash as
    3a), not the pair id, which every encode renumbers; on a version change
    the entries the new version no longer holds are freed explicitly
    (LuaJIT's GC does not see OpenSSL's memory, `sslcollector.lua` says
    so).

    **3b design (decided 2026-12-18; revised the same day after an
    adversarial and an independent review of the plan, which found two
    paths to a handshake with no certificate, a rollback that leaves the
    edge down, and a cache that never hits).** Per handshake the Lua is
    cheap today because the work is up front: `set_cert` is a Lua table
    lookup and sets objects parsed at ingest, every pair in every worker
    on every version (earth: ~1050 pairs x 6 workers). The 3a lookup is the
    opposite: each call took the data lock (a pin since 2026-12-21) and opens the blob with its
    full check (every range, the sort: O(names), tens of µs on earth's
    7.5k), then copies PEMs; fine for 1 handshake in 64, not for every one.
    The operator's three decisions: (1) the switch in the drop-in, not in
    CFM's config; (2) 3b serves natively only what the Lua would serve
    (the same entry, the same certificate and key digests); (3) the object
    cache is dropped whole, not per changed pair.
    - **A generation the process found good is opened without the full
      check** (cfm-edge). `good_gen` is set only when `verify` succeeds
      (sum and every name) or when this process's own lookup opened the
      generation with the full check, and cleared on any failure, the
      10-minute recheck included; `checked_gen` is set before the check
      and must not be used for this. A generation this process found bad
      answers `-5`. The open without the full check (`open_trusted`)
      keeps the header, `total_len` and table-bounds checks, O(1), and
      skips only the per-entry loops; every accessor stays bounds-checked,
      so a damaged blob gives a wrong answer at worst, never a panic. A
      fuzz target pins it: no panic on any bytes, and the same answers as
      `open` wherever `open` succeeds. Same symbol (`_v1`), same answers.
      The first lookup of a new generation in each process takes the full
      check, then trusts it (not until that process's next `verify`: a
      reload rotates ticket keys and brings a burst of full handshakes).
      A generation number restarts at 1 only in a new zone (a hot upgrade,
      a new `max=`), which only new worker processes see.
    - **The flip stores the generation first** (cfm-edge, needed by phase
      4): today `active` is stored and the generation raised after it, so
      a loader killed between the two leaves the new half current under
      the old generation. The generation goes first, or both go in one
      atomic word.
    - **A lookup without the PEMs** (cfm-edge): `opts` bit 2 answers the
      version, generation, kind, matched name and flags and copies no
      PEM. The blob holds no digests (`CFMCERT1`: names, a pair table,
      PEMs) and stays unchanged; an older cfm-edge answers `-6` (an
      unknown bit), a reason for the Lua to serve.
    - **Objects once per pair, lazily** (CFM Lua). Two maps per worker,
      both for ONE native generation, held as a scalar `cache_gen =
      tonumber(generation)` (a `uint64_t` cdata as a table key never
      matches: every handshake would miss and add an entry): the Lua's
      matched key (`e:`/`w:` and the name) to the pair's certificate and
      key digests, and the digests to the parsed objects (earth: ~7 names
      a pair; per name it would be ~7 times the objects). A hit costs one
      lookup without PEMs. A miss takes the lookup with the PEMs and the
      key (`opts` 1); its answer's generation, version, kind, name and
      flags must equal the first answer's and the Lua's, or the Lua
      serves; the digests are taken from the copied bytes as 3a does, and
      the objects parsed from the buffer pointer
      (`ngx_http_lua_ffi_parse_pem_cert` / `_priv_key`, so the key never
      becomes a Lua string), wrapped in `ffi.gc`, and the buffer zeroed.
      The maps are dropped whole when the answer's generation or the
      worker's version changes: in `set_cert` they are only detached, the
      objects are freed (`ffi.gc(x, nil)` before an explicit free, or a
      double free) and the GC stepped in a timer, never in the handshake
      (a full collect took 85-300 ms on titan). A cap on the objects (over
      it, the Lua serves; no eviction, which an SNI sweep would turn into
      a parse per handshake).
    - **The order in `set_cert`:** the Lua's own lookup first, as today;
      on a Lua miss the native store is never asked to serve. Then, when
      the switch is on and the 3a terms hold, per name as 3a has them
      since CFM #2137 (the worker's own `_worker_version`, flags 0,
      `_worker_replaced`, no unclean candidate), the native answer, its
      digests compared with the Lua's entry (decision 2: different, the
      Lua serves and it is logged). The whole native branch runs under
      `pcall`, and only with both objects ready does it `clear_certs` and
      set them; any failure after the clear (`set_cert` or
      `set_priv_key` returning nil, OpenSSL refusing a key that does not
      match, an error thrown) clears again and sets the Lua's objects in
      the same handshake (`set_fail`), and an error turns native serving
      off in that worker, as 3a does after one.
    - **Shadow before serving:** the 3a sample calls the new paths
      (`open_trusted`, the lookup without PEMs, the cache fill) and
      compares them with the full answer before any node turns `serve=on`.
      A panic or a fault in the Rust path kills the worker on every
      handshake and no `pcall` catches it; this is what the shadow and the
      fuzz target are for. The sampled handshake keeps its own full lookup
      on purpose: it is the only check of the cache against fresh bytes.
    - **The switch:** a `serve=on` parameter of `cfm_certs_shadow` in the
      drop-in, off when absent. ngx_cfm exports `cfm_certs_serve_v1()`
      (1 on; 0 off, not configured, or before ngx_cfm's init in that
      worker), read from the worker's own configuration; asked once per
      worker on its first handshake (a reload makes new workers). An
      older cfm-edge refuses the parameter (`has an unknown parameter`),
      which makes the switch unsafe around binaries:
      - CFM's CLI (`cfm edge certs serve on|off`) checks the symbol in the
        RUNNING master's binary (`/proc/<master>/exe`), not only the file
        on disk (`no-upgrade-restart`, or a refused upgrade restart, leaves
        an older master running: `-t` on disk passes, the master's reload
        refuses, and every later reload fails), runs `-t`, reloads, and
        confirms the new workers log the switch on;
      - a cfm-edge downgrade below the 3b build needs `serve` off and a
        reload first (`upgrade-restart.sh` refuses a restart whose `-t`
        fails, and the next cold start would leave the edge down); CFM's
        package deploy removes `serve=on` when the binary lacks the
        symbol, and `edge_health` warns while the drop-in and the binary
        disagree. Done 2026-12-18: CFM #2142 (`cfm edge certs serve
        on|off`, its guard before every edge start and on CFM's deploy,
        `edge_health` check K), and this package's own step on a
        downgrade (`certs-serve-guard-<version>.sh`, gone since step C, a path per build so
        the replaced package runs its own copy, from the rpm's preun and
        the .deb's postrm `upgrade`, which run after the older package's
        files are in place and before this one's are removed: measured
        on EL8/9/10 and Debian 12, and a real downgrade verified), so a
        downgrade FROM a build carrying it is covered whatever CFM's
        version. Before any `serve=on`, every node runs such a build
        (20261218.150211 does not carry it), and CFM's `serve on` checks
        for it.
    - **Reading:** `set_cert` times itself on a sample (the monotonic
      clock, µs) per path; the 10-minute summary gives `served_native=`,
      `served_lua=` with every reason (off, version, flags, unclean, miss,
      disagree, parse, busy, short, empty, bad, not configured or `-6`,
      error, `set_fail`, cap), and their p50/p99. Not `$cfm_tls_rtt`:
      patch 0003 starts its clock after the server's flight, so the
      certificate callback is outside it, and it is empty on QUIC.
      Resumed handshakes do not run the callback and are left out.
      `edge_health` J keeps checking the served certificate against the
      daemon's index, whichever store served it.
    - **Rollout:** titan, then virgo, rigel, earth, a day each, each with
      at least one version change and one reload while serving. Passing:
      `disagree` 0 with the key, `set_fail` 0, no worker exited on a
      signal, the worker RSS within a stated margin of the day before, the
      `busy` share small, `served_native` the large share, J ok, the
      sampled `set_cert` µs within a stated margin of the Lua's. Rollback:
      `serve` off and a reload (the Lua's objects stay ready in every
      worker throughout); this covers Lua-level failures, while a crash in
      the Rust path is what the shadow above must rule out first.
    - **What 3b proves, and what it does not:** under decision 2 it
      serves objects parsed by the same OpenSSL calls from the same bytes;
      what it proves is the native plumbing (the trusted generation, the
      lookup without PEMs, the cache, the set and its fallback) in live
      traffic. Phase 4 parses natively and stands alone; it is judged on
      its own measurements.
    - **Timings, measured (2026-12-18), the record phase 4 is compared
      with.** What `set_cert` µs measure: from the end of the Lua's own
      lookup (its table probe, a few µs, is outside both) to the
      certificate and key set. `us_lua` is then the Lua's `clear_certs` +
      `set_cert` + `set_priv_key` with the DER objects it parsed at
      ingest. `us_native` is the native lookup through FFI (the data
      lock, the binary search, the version and name copied), the 3a terms
      and decision 2's compares in Lua, the per-worker object cache (a
      parse of the chain and key on a miss), then the same three calls:
      "Lua and native", not "native". Per node, the median over the
      10-minute summaries of each worker's p50 and p99 (ranges in
      brackets), from the error log of 2026-12-18:

      | node (CPU) | Lua only, `serve` off (17:54-21:04) | Lua + native, `serve=on` (first 30-40 min) |
      |---|---|---|
      | titan (Ryzen 9 7950X3D) | p50 15 (13-17), p99 27 (24-32), 108 windows | p50 31 (30-36), p99 63 (52-366), 24 windows |
      | rigel (EPYC 4545P) | p50 14 (12-16), p99 29 (24-35), 102 | p50 30 (29-34), p99 151 (52-370), 18 |
      | virgo (Xeon E5-2695 v4) | p50 16 (13-27), p99 89 (42-239), 102 | p50 56 (48-71), p99 913 (798-1390), 18 |
      | earth (Xeon E5-2697 v3) | p50 11 (9-17), p99 81 (28-106), 126 | still shadow |

      The first windows after `serve=on` carry the cache's fills (on
      virgo ~150 parses in ~770 handshakes per worker): titan's second
      window already read p99 56-87 µs on 4 of its 6 workers.

      Steady state, read 2026-12-19 11:50 after ~15 h of `serve=on` (all
      windows since the switch; the cfm-edge 20261218.230349 and CFM
      234831 upgrade at ~01:50 restarted the workers and kept serving):

      | node | windows | p50 / p99 (median) | p99 max | native per worker | Lua's share | worker RSS |
      |---|---|---|---|---|---|---|
      | titan | 516 | 30 / 56 | 411 | ~148,700 | 0.07% (busy, version) | 358-453 MB |
      | rigel | 504 | 29 / 60 | 432 | ~86,700 | 0.1-0.3% (mostly version) | 322-375 MB |
      | virgo | 489 | 59 / 244 | 1407 | ~40,200 | 0.04% | 314-400 MB |

      `disagree` 0, `set_fail` 0, no worker exited on a signal, J and K
      ok on all three. "Lua + native" costs ~15 µs (titan, rigel) to
      ~40 µs (virgo) more than "Lua only" at p50. The Lua's share is
      `busy` (a load holding the lock) and `version` (the native store
      takes a new version seconds before the Lua's workers ingest it, an
      AutoSSL renewal on rigel), both by design.

      All 8 nodes serve since 2026-12-19: earth at 12:32; orion, mars,
      qualityweb and speedhost from 15:12 after a shadow of 20 min to
      1.5 h each (disagree 0, shadow ok). Read 17:50 the same day, the
      last ~3 h of 10-minute windows, through a hot upgrade (cfm-edge
      20261219.151347, CFM 151200) at 17:46 that kept serving:

      | node (CPU) | Lua only (shadow) p50 / p99 | Lua + native p50 / p99 | p99 max | windows |
      |---|---|---|---|---|
      | titan | 15 / 27 | 31 / 55 | 76 | 108 |
      | rigel | 14 / 29 | 32 / 65 | 399 | 102 |
      | earth | 11 / 81 | 34 / 103 | 388 | 102 |
      | virgo | 16 / 89 | 58 / 195 | 902 | 100 |
      | orion (Ryzen 9 5950X) | 6 / 11 | 25 / 57 | 408 | 90 |
      | mars | 9 / ~56 | 31 / 78 | 519 | 85 |
      | qualityweb | 11 / ~50 | 42 / 82 | 833 | 84 |
      | speedhost | 7 / 17 | 24 / 214 | 308 | 77 |

      `disagree` 0, `set_fail` 0, no worker exited on a signal, J and K
      ok on all eight. The new four's Lua column is their first 20 min
      to 1.5 h of shadow (one to nine windows), so it is rougher than
      the canaries'. earth's p99 fell from 564 µs in its first window to
      103 µs once its cache (~550 pairs per worker) filled. earth's
      worker RSS after a version change (~610 MB) is the Lua's two 60 MB
      dumpall ingests (its own gc lines: rss 515-675 MB), not the native
      cache: phase 4 (no Lua store) and the dump without repetition are
      what lower it. Against a full handshake's
      CPU (~0.3-0.4 ms, §7) the difference does not show to a visitor.
      Phase 4 must time the WHOLE callback (from its first line: the
      native lookup is then the only one) on these same nodes, next to
      this table; a native-only path does one lookup, no Lua compares and
      no second store, so it is expected under the "Lua + native" column,
      not proven to beat "Lua only" until measured.
    - **Not changed by 3b:** no-SNI returns before any lookup (the
      default certificate, as today); session resumption skips the
      callback and serves the same bytes either way, so `serve` off needs
      no ticket rotation; CFM's edge config has no OCSP stapling; QUIC
      uses the same callback, and the native path neither yields nor does
      I/O (`cfm-conf` with the switch on runs the QUIC handshake on EL9+).
    - **Tests:** cfm-edge: Test::Nginx for the trusted generation (a
      generation found bad answers `-5`), the lookup without PEMs, the
      switch and its symbol, a reload that changes it; the `open_trusted`
      fuzz target; ASan; `cfm-conf` with the switch on and off. CFM: fault
      injection for every fallback (FFI stand-ins in `make test-lua`:
      each result code, a failure after the clear, an error thrown, the
      generation moving between the two calls, the cap), and `cfm-conf`
      with the switch on comparing the served certificate per SNI with the
      Lua's.
    - **Work:** a cfm-edge PR (the good generation, `open_trusted` and
      its fuzz target, the generation-first flip, `opts` bit 2, the switch
      and its symbol), then a CFM PR (the shadow on the 3a sample, the Lua
      path, the cache, the counters and timings, the CLI with its checks,
      the deploy and `edge_health` guards); each with its two reviews;
      both ship with the switch off, and the shadow runs on the canaries
      before any `serve=on`.
  - **Before 3b (all in this section above):** the publish window closed
    (fence and re-check, done 2026-12-18); the directory checked by the
    loader (done 2026-12-18, trust boundary, above);
    CFM's `edge_health` comparing the served serial with the daemon's
    index (done: check J, `served-cert`, CFM #2129, ok on all 8 nodes
    2026-12-17); done 2026-12-18 in CFM #2137, from the reviews of 3a's
    CFM side: compare the key too (3a compares the certificate only: in Lua the key would be
    a string nothing wipes), a content digest of the PEMs in the daemon's
    payload (its version hashes the scan's metadata, and each payload build
    reads the files again, so around a renewal one version can carry two
    PEM byte strings: benign for 3a's comparison, a blocker for serving,
    see the clean condition of 3b above), and skip per name, not
    per worker, after a pair the Lua could not parse (then the clean
    condition of 3b holds per name, and the names it skips must include
    every name `keep_old` kept: a pair that did not parse, or a missing
    PEM). No longer blockers
    (2026-12-18, the "both clean" condition of 3b): `merge_shrink` and
    `keep_old` mirrored (both before phase 4 instead), the retry of a tried
    merge, and evicting on a refusal (decided: no).
  - **Rollback at every step:** the switch off (3b), or the drop-in off
    (3a); the Lua's store is never emptied while it is the fallback.
  **Phase 3c (the daemon writes the blob), after 3b, before phase 4**
  (order agreed 2026-12-17; #64 called it 3b; plan agreed 2026-12-19).
  CFM's Go writes the blob layout next to `dump.json`; the edge checks it
  (`BlobView::open`, milliseconds even for 96 MB) and copies it, with no
  JSON parser in nginx. This is the step that pays: the parse leaves the
  worker (earth, 2026-12-17: 418–547 ms per load, ~3 loads a day since a
  reload no longer re-reads); the worker still reads and hashes the JSON
  to bind the manifest (~0.1-0.2 s on earth) until phase 4 decides
  otherwise. Not
  earlier, on purpose: through phases 2 and 3 the native store reads the
  SAME JSON as the Lua, so the canary measures the native store's parity
  with the Lua, not a second encoder; a blob from Go moves that question to
  the Go writer, which is why 3c compares before it trusts.

  **The blob Go writes is the blob the edge would write from the same
  JSON, byte for byte:** `encode(Index::build(parse_dump(dump.json)))`.
  The layout stays `CFMCERT1` (the zone's header is `CFMCERT5`, which Go
  never writes); if Go ever needs fields the layout lacks, that is a new
  layout (`CFMCERT2`), read next to the old one during the change. So Go
  reproduces, from the entries it streams into the JSON and in the JSON's
  order (sorted raw keys, exact then wild):
  - the strings as the JSON carries them (`writeJSONString` turns each
    invalid UTF-8 byte into U+FFFD; the blob holds the same bytes, and
    every rule below runs on them);
  - `normalize_name` on bytes: the six C-locale whitespace bytes trimmed
    at both ends, ASCII A-Z lowered and nothing else (not Go's Unicode
    `TrimSpace` / `ToLower`), ONE trailing dot removed; two raw keys can
    normalise to one name (`x`, `x.`);
  - per entry, in order: an empty normalised name or a pair failing
    `pem_shape_ok` (a `-----BEGIN CERTIFICATE-----` in the certificate, a
    `-----BEGIN ` and a `PRIVATE KEY-----` in the key) is skipped and
    counted as `fail`; otherwise it replaces the name's earlier pair and
    counts as `ok`. So a later failing entry never removes an earlier good
    one. Exact and wild are two maps;
  - ONE pair table for both: pairs deduplicated by their bytes, ids given
    in the order of the sorted exact names, then the sorted wild names
    (a pair used by both has one id); the data area holds the version,
    the names, then each pair's certificate and key;
  - the JSON reader's limits exactly: no string over 1 MiB once decoded
    (U+FFFD included; exactly 1 MiB passes), every string counted (a
    fingerprint, a skipped entry's name), and no more than a million
    entries counting every array element, skipped ones too. Past one the
    edge refuses the JSON, so Go writes no blob (no real pair comes near
    them). Not the file's size limit (`INPUT_MAX`, 256 MiB): the edge
    still reads the JSON to bind the manifest, so through 3c a JSON over
    it loads nothing either way (the blob goes through the same cap);
    lifting it is phase 4's, with the edge's JSON read.

  Go holds the blob whole while it writes it: the names come before the
  pairs' data, and the blob is deduplicated (earth's ~1050 pairs are
  ~8-10 MB, against its 60 MB JSON); the PEM strings are the ones
  `pemByFiles` already holds, not copies.

  **When the edge may read the blob is decided by a manifest bound to one
  `dump.json`'s content, never by times or by guessing.** What triggers a load stays
  what it is today: `dump.json`'s identity changed (the loader's
  `tried_id`, the reload's re-read, the stale-claim handling, all keyed on
  the configured path, unchanged). `dump.manifest` only says which blob
  goes with THAT `dump.json`. A few lines of text (no JSON parser): a
  format line; `version`, `complete`, `ok` and `fail` (the counts the
  edge's `loaded` line prints, which a blob cannot carry); `json` with the
  dump's device, inode (both the raw `st_dev` / `st_ino`), size and
  sha256; `blob` with its size and sha256; the time it was made (log only). The file names are fixed
  (`dump.blob`, `dump.manifest` next to the configured path), never read
  from the manifest.
  - **The daemon** writes all three only when it commits a new
    `dump.json`, under the JSON's own guards (no empty write, the
    regression guard): the blob renamed in first, then the manifest, which
    names the JSON's temp file (a rename keeps its device and inode), then
    the JSON; a directory fsync after the last rename. So when the edge
    sees the new JSON, its manifest is already there. A crash in between
    leaves a manifest naming a file that is not `dump.json`: not bound,
    harmless. Same owner and mode as the dump (0640, root and CFM's group,
    `commitSnapshotTmp`). Skip-if-unchanged also requires the manifest to
    be bound to the current `dump.json` (its device, inode, size and
    version) and the blob to be there with its size and sha256; otherwise
    one full write makes them (the first write after the daemon's
    upgrade). A blob Go could not make (a limit) is written as a manifest
    without a `blob` line, so the edge reads the JSON, and the older blob
    is removed (keys of pairs that may be gone). A blob Go could not
    WRITE (ENOSPC, a blocked path) leaves no manifest and no blob, so the
    next Refresh tries again: while the failure lasts each Refresh
    rebuilds the snapshot (every 15 min or on a change), a trade-off kept
    on purpose and logged each time.
  - **The edge**, when `dump.json` changed: reads it as today (the same
    fd `read_file` checked), then the manifest (opened after it, through
    the same checks: the checked directory descriptor, O_NOFOLLOW, a
    regular file of `owner=`, not group- or world-writable). It is bound
    only if `dump.json`'s size and sha256 are the manifest's `json` ones.
    The device and inode are NOT enough for the edge (review,
    2026-12-19): ext4 reuses a freed inode, and a downgraded daemon's or
    a crash's next file of the same size could then pass. They are the
    daemon's own cheap check (skip-if-unchanged, below), where a wrong
    "bound" only costs the edge a JSON parse. The sha256 of earth's 60 MB
    is ~0.1-0.2 s, which the load already reads; the parse it saves is
    ~0.5 s and the JSON's index and blob building with it. Not bound, missing,
    unreadable or without a `blob` line: the JSON, exactly as today. So an
    older daemon (a downgrade) that keeps writing `dump.json` under a
    manifest it does not know about only ever leaves an unbound manifest.
  - Bound: the edge reads `dump.blob` through the same checks and takes it
    only if its size and sha256 match the manifest, it opens
    (`BlobView::open`, every range checked), its header carries the
    manifest's version, it fits `max=`, and `ok` is not 0 (the JSON path
    keeps what is loaded on a dump with no usable entry; the blob path
    does the same, counting the blob's own names, not the manifest's
    `ok`). Any other outcome: the JSON, as today, said once in the log; a
    blob whose sha256 changed since the manifest was read is logged as
    "replaced meanwhile" (the daemon writes the next blob first), not as a
    mismatch. Never a loop: the trigger is still the JSON's identity, and
    its tried-content memo still applies.
  - The same-content and tried-content skips key on the source and its
    sha256 (the blob's from the manifest, the JSON's as today): a source
    that changes between two loads is a new content, never a silent skip.
  - An incomplete dump (`complete 0`) is merged into what is loaded, as
    today, whichever file it came from; a reload re-reads it the same way.
  - The Lua is not touched: it reads the JSON as always.
  - The hourly re-stamp of an unchanged `dump.json` changes its time,
    not its content: the edge reads and hashes it, the manifest is still
    bound, and the same-content skip (on the blob's sha256) ends it.
  - The sha256 of a 10 MB blob is ~25 ms, against ~0.5 s for parsing the
    JSON. A manifest signed by the daemon would later stop even root's
    replay; not part of 3c.

  Timestamps were considered and rejected: a file's mtime does not say it
  is complete, two files can share a second, and the JSON's `generated_at`
  is a string with a local offset (a DST change breaks a comparison) that
  sits inside the JSON. A sequence number was considered and rejected
  (review, 2026-12-19): a downgraded daemon leaves the last one in place
  and the edge would never load again; the binding to the JSON's content
  cannot outlive the JSON it names. Phase 4 may drop the edge's JSON read
  for an inode binding only with a check that closes inode reuse.

  **Steps, each its own PR with its two reviews:**
  1. **The format, pinned on both sides** (done 2026-12-19: cfm-edge
     #86, CFM #2156). cfm-edge: a golden fixture
     (`modules/cfm_certs/tests/fixtures/blob_parity.json` and the `.blob`
     `encode` writes for it, every rule above in it), and a test that the
     encoder still writes those bytes. CFM: the Go writer (`dump.blob`,
     `dump.manifest`), its test against a verbatim copy of the fixture
     (byte for byte), the lookup fixture (`lookup.txt`) run on Go's blob
     by a test-only Go reader, and unit tests for the U+FFFD and limit
     rules. The edge reads neither file yet.
  2. **Compare (shadow), automatic.** Where a manifest is present, the
     edge loads from the JSON as today and also checks the blob the
     manifest names against `encode(Index::build(json))`, the JSON's own
     index before any merge (not the zone's blob, which is merged for an
     incomplete dump), and the manifest's `ok`, `fail`, `complete` and
     JSON sha256 against what it read. The `loaded` line says
     `blob=same|differs|mismatch|unbound|replaced|noblob|none|bad` and
     `blob_ms=` (the manifest, the JSON's sha256, the blob's read, sha256
     and open: the part of step 3 that replaces the parse, a lower bound;
     the JSON's own read stays, and an incomplete dump's merge). `differs`
     (the bytes, or the manifest's `version`, `complete`, `ok`, `fail`, or
     a blob not at the manifest's version) and `mismatch` (a blob that is
     not the manifest's and older than its unchanged manifest: a writer's
     bug, not a write in progress; a blob absent or newer than the
     manifest is the daemon's next write, blob first, and reads
     `replaced`) are logged at error;
     `bad` (a trust check, the format, SHA-256 failing) at warn with why.
     A JSON the reader refuses with a bound manifest naming a blob is said
     at error too (`blob=differs`): the one case step 3 must never meet
     unseen. A complete dump is compared with the blob the load publishes
     (no second encode), an incomplete one with its own encoding before
     the merge; the daemon's blob is read only after the JSON is dropped.
     The step opens the directory again by path for the manifest and the
     blob (the binding is by content, so step 2 needs no more); step 3
     reads them through the descriptor the JSON's read checked.
     **On a canary:** `same` on every load; `differs`, `mismatch` or a
     refused JSON with a bound manifest is a failure; a `replaced` or
     `unbound` not followed by `same` at the next load is one too. The
     same-content skip comes first, so after the daemon's upgrade (whose
     first write keeps the JSON's content) a verdict needs a certificate
     change or an edge restart. The manifest's format is pinned by
     a golden manifest both sides test (`blob_parity.manifest`) and the
     `manifest` fuzz target. SHA-256 is OpenSSL's one-shot `SHA256`, from
     the static libcrypto already in the binary. It reads nothing new
     into the store; canaries first, then the fleet.
  3. **Use, behind a switch.** `blob=on` in the drop-in (its own exported
     symbol, the CFM guard and package guard as for `serve=`, `cfm edge
     certs blob on|off`, `edge_health` K): the edge loads from the blob
     the manifest names, the JSON as the fallback. Canary first; once the
     fleet runs it clean, on by default in a later reviewed change.
     Step 2 read `same` on all 8 nodes on its deploy (2026-12-19 22:00)
     and on 10 forced version changes on the canaries the same evening
     (self-signed then AutoSSL on the operator's own sites), blob_ms 3-294
     against 20-821 ms for the whole load. As built: the manifest and the
     blob are read through the directory the file's read checked; a bound
     blob that opens (full check) at the manifest's version and holds a
     name is published as it is (`blob=used`), the counts and `complete`
     the manifest's; an incomplete one is merged into the current half
     (checked first) and the merge checked against its index. No manifest,
     no name: the file is parsed; no manifest, no blob line and any
     failure (also a blob over `max=`, and one whose names do not answer
     as its own tables say, `self_check` before it is published) are said
     at warn (`blob=on: the daemon's blob not used (...)`) and the file
     parsed and compared. Only a load for a new file (`reason=file`) takes
     the blob: a reseed (a reload over a merged store, a failed check)
     parses the file and compares, so a blob the workers' check found bad
     is never published twice (independent review, 2026-12-19). Before it
     is published the blob passes the workers' own check (every name
     answers as its tables say, `probe_bad`, no copy). A reload over a
     store loaded from a complete dump keeps it and compares nothing; so
     on a `blob=on` node the edge compares only when it parses (a
     fallback, a reseed), and the evidence that the daemon's blob is the
     parse's comes from step 2 (before `blob=on`) and from `blob off`,
     which turns the compare back on at once. The counts, `complete` and
     the PARTIAL flag of a blob load are the manifest's. The JSON is still
     read and hashed, so the load still reads it whole. `blob on` takes
     effect at the next change of dump.json: a reload keeps the loaded
     store. After a CFM upgrade the canary also reads the Lua's 3b summary
     (`why=` version, disagree, miss): a writer regression would show
     there first (adversarial review, 2026-12-19).

  Both files are written for good: the blob for the native store, the JSON
  for the Lua (while it is the fallback) and, after phase 4, as the native
  store's own fallback. **Rollback at every step:** step 1 adds files
  nobody reads; step 2 only logs; step 3's switch off loads the JSON.
  **Phase 4: the native store is the callback.** The plan, and where it
  differs from this first text (a stage with the Lua still behind it), is
  `NATIVE-CERTS.md` (2026-12-22). `ngx_cfm` installs its
  own certificate callback and `ssl_certificate_by_lua` goes from CFM's
  config; nginx's default certificate is the last resort, as today
  (QUIC handshakes take the same callback). `ngx_cfm` runs after
  lua-nginx-module, so its callback would silently replace the Lua's: it
  refuses a configuration that has both. Before it: a reader that takes no
  lock (done 2026-12-21: one word for the current half, its generation and
  flags; a reader slot per process, and the loader writes or zeroes no
  half a slot names, so the reader reads in place and needs no re-check),
  `keep_old` native (done 2026-12-20; the load-time parse check behind
  `parse=on`, CFM's switch for it still to come), the shrink guard native (done 2026-12-20), and the
  freshness check of 3b kept as an `edge_health` alert (no Lua left to fall
  back to; done 2026-12-21, CFM edge_health check L `certs-native-fresh`).
  The two decisions above (a shrink with nothing trusted to merge into, the
  baseline across zones) were made on 2026-12-22. With it the edge stops asking the
  daemon's socket for certificates: today every worker polls `/stats`
  every 10 s and fetches the whole `/dumpall` on each new version (earth:
  6 x 60 MB). The Lua store goes once every node runs a cfm-edge that
  carries this (CFM `edge-native/`, CLAUDE.md). The JSON stays, as the
  native store's fallback when the blob does not match the manifest; the
  daemon's socket stays for its own tools.

  **After phase 4: the edge follows the blob, not the JSON (operator,
  2026-12-20).** Under `blob=on` the load is mostly the JSON's, not the
  blob's: the edge reads `dump.json` whole, hashes it twice (`fnv64` for
  the same-content skip, SHA-256 to bind the manifest) and only then reads
  the blob. Measured with `blob=used` on 2026-12-20 (E5-2697 v3 / E5-2695
  v4, no SHA extensions):

  | node | dump.json | dump.blob | load `ms` | `blob_ms` |
  |---|---|---|---|---|
  | earth | 60 MB | 8.2 MB | 351–413 | 199–260 |
  | virgo | 33 MB | 4.2 MB | 225–433 | 128–254 |

  With the parse, the same loads took ~600 (earth) and 677–821 ms (virgo).
  The binding to the JSON is there for one reason: while the Lua serves
  from the JSON, the native store must hold that JSON's version, never a
  blob from another. Once no Lua store is left, that reason goes. The
  manifest already names the blob by size and SHA-256, and the daemon
  writes blob → manifest → JSON. So the edge can watch the manifest
  instead of `dump.json`: a new manifest whose blob passes its size, its
  SHA-256, `BlobView::open` and `probe_bad` is loaded, and the JSON is
  read only on the fallback path (no manifest, or a blob that fails).
  On earth that is ~8 MB read and hashed instead of ~68 MB; estimated at
  30–60 ms a load, to be measured on a canary. `INPUT_MAX` then applies
  only to the fallback. The same-content skip moves to the blob's SHA-256
  (it is already the manifest's). What stays from 3c:
  - no sequence number (a downgraded daemon would freeze the edge);
  - the trust checks on the directory and both files, as for the JSON;
  - a manifest whose blob does not match it is a write in progress, or a
    writer's bug: the JSON is loaded and the case logged, as in step 3.

  Whether the daemon still writes the 60 MB JSON at all (only for the
  fallback and its own tools) is a later, separate decision; it would
  also end the hourly re-stamp of an unchanged `dump.json`. Its own PRs,
  with their two reviews, after the Lua store is gone on every node;
  `blob=on` by default comes first.

  **Later, each its own decision (2026-12-16):**
  - **A dump without repetition (2026-12-17, from the canaries), any time,
    independent of the phases.** The JSON is mostly repetition: earth's
    60 MB holds 7532 names but 1053 pairs, each name carrying its pair's
    whole PEM (plus fingerprints and metadata). A pair table that names
    point into would cut it to ~10 MB for the Lua's `/dumpall` and decode
    in every worker too, long before the Lua goes. It changes the daemon,
    the Lua and `cfm_certs` together, with both old and new shapes read
    during the change.
  - **DER instead of PEM.** About 25% smaller and no base64 decode: the
    Lua (`parse_der_cert`, `parse_der_priv_key`) and a native callback
    (phase 4) both take DER, so it fits the blob from the daemon (3c); the
    JSON keeps its PEMs for the Lua's own store.
  - **Deltas instead of the whole dump.** The largest I/O gain and the
    riskiest: a lost or misapplied delta is a wrong certificate. Last, if
    ever, and only with a full-dump check that catches any drift; with the
    blob from the daemon (3c) a version costs milliseconds, so most likely
    never.
- [ ] **`nginx-acme` (nginx.org's ACME module), when CFM needs it** — the
  certificates for CFM's Proxied VHosts and a standalone edge (CFM
  `docs/ROADMAP.md` §9g). Nothing is built; read in its source, v0.4.2
  (2026-12-15):
  - Rust on ngx-rust, the same `ngx = 0.5.1` as `ngx_cfm`, so the toolchain,
    vendoring and RustSec watch already exist. Its lock file has 77 crates
    against `ngx_cfm`'s 39 (hyper, serde_json, the `openssl` crates); each
    is a build input under "Verify before trust".
  - It links OpenSSL through the `openssl` / `openssl-sys` crates, and its
    README warns that a second copy of the library crashes. Build it static
    (`--add-module`) against our patched static OpenSSL (`OPENSSL_DIR`,
    `OPENSSL_STATIC`), and make `smoke.sh` prove one copy (and the raw
    ClientHello check still passing).
  - Its HTTP-01 handler is http-wide at `POST_READ` (before Lua) and answers
    only tokens it issued; anything else is `NGX_DECLINED`, so every other
    site's AutoSSL / certbot is untouched.
  - What to issue lives in the config (`acme_certificate` per `server`): CFM
    renders one block per host on an internal listener, so a new host is a
    reload. Needs `resolver`, `acme_shared_zone` sized for the hosts (256k ≈
    50 ECDSA keys), and a `state_path` the workers write: a new
    `ReadWritePaths=` entry, measured on a canary first (§2).
  - Off by default like `ngx_cfm`: no `acme_*` directive, no cost.

## 5. Runtime

- [x] Workers run as `cfm` (`/sbin/nologin`, home `/var/lib/cfm`); the config
  is `root:root 0644` and the Lua token files `root:cfm 0640`; CFM's config
  keeps `worker_rlimit_nofile 65535` (read on virgo, 2026-11-23).
- [x] **A hot binary upgrade, so an update needs no time out of the path**
  (2026-12-13, `upgrade-restart.sh`). Before it, the script took the edge
  out of the path and restarted it: the graceful stop waits for every
  in-flight request (CFM's config allows requests up to an hour long, no
  `worker_shutdown_timeout`), so it often ran to `TimeoutStopSec=90` and a
  SIGKILL; the 2026-11-23 rollout measured 27 to 129 s out of the path, the
  origin serving without WAF or challenge.
  - **Now:** nginx's own USR2, then QUIT to the old master (no WINCH). The
    new binary inherits the listening sockets, the old workers drain in the
    background, the DNAT never moves. A `systemctl reload` right after the
    QUIT makes systemd read the pid file again, so the reloads CFM sends
    during the drain reach the new master (without it, systemd HUPs the
    quitting one and the reload is lost: measured).
  - **Only for the unit the edge started with:** the new master is forked
    from the old one and keeps its sandbox, limits and environment. The
    unit's `ExecStartPost` records, at every start, the master's pid and a
    digest of the unit, its drop-ins and systemd's version
    (`/run/cfm-edge/unit.digest`, rewritten for the new master after a hot
    upgrade). A different digest, no record (an edge started by an older
    package: the first upgrade to this version) or a record of another
    master means the out-of-path restart.
  - **Every failed step falls back to that restart:** an edge that does not
    answer on 127.0.0.1:9043 before the USR2 (so the check after it means
    something), no new master within 10 s (one still starting is stopped), a
    new master without workers (stopped; the old one serves), an edge that
    does not serve after the QUIT (restarted after 2 x the usual wait, 60 s,
    so a busy edge is not restarted on a false alarm; in place if CFM cannot
    say where the DNAT is, since it serves nothing anyway).
    `/etc/cfm-edge/no-hot-upgrade` turns it off.
  - **Measured:** ngm-debian (Debian 13, systemd 257), 2026-12-13: 4 hot
    upgrades under load (new connections every 50 ms through the DNAT, a
    200 MB download), 0 of 7057 requests failed, every download finished.
  - **On the fleet (EL8 and EL9):** canaries virgo (CloudLinux 8, systemd
    239) and titan (CloudLinux 9, 252) took hot upgrades from 2026-12-14
    with the DNAT untouched. On 2026-12-16 all 8 edge nodes took two in a
    row: cfm-edge 20261216.114927 (14:10–14:30 Athens), then
    20261216.154625 (18:16–18:31, patch 0006). Each new master logged
    `using inherited sockets`, and there were no crashes. External HTTP/3
    worked on all 8 afterwards.
  - **Open:**
    - a `kill -9` of the new master during the drain (not systemd's child):
      on 257 it was noticed and restarted in 2.5 s; on 239 and 252 it is
      still unmeasured (the fleet's upgrades never hit it);
    - about one HTTP/3 handshake per worker swap is lost, the same as on any
      reload. `quic_bpf on` would fix both; it needs CAP_BPF, a hardening
      decision of its own. Before anyone turns it on, its per-worker sockets
      (`ngx_quic_bpf_add_worker_socket`) need the same treatment as patch
      0006: they still set `SO_REUSEADDR`, which would let a tenant co-bind
      udp 9043 again (CFM `docs/ROADMAP.md` §9c);
    - the shared dicts start empty in the new master, as after a restart,
      and two sets coexist while the old workers drain (memory on the large
      nodes);
    - an upgrade while the previous one's old workers still drain (their
      master alive in `cfm-edge.pid.oldbin`) takes the restart, which ends
      them; a `.oldbin` whose master is gone is removed;
    - log files the new master creates are 0644 (nginx's umask(0)), as after
      any HUP; the pid file is set back to 0640.
  - **Not** `worker_shutdown_timeout`: it would also cut long requests (an
    account transfer) on every reload, and CFM reloads the edge often.

- [x] **`shdict:incr` with init on a crc32 collision** (2026-12-14,
  `patches/lua-nginx-module/0001`). lua-nginx-module put the new node into
  the dict's rbtree before copying its key, so a colliding key landed where
  no lookup finds it: measured on the unpatched build, both keys stop
  counting (`2: 2 1`, `3: 1 2`) and the dict holds 4 nodes for 2 keys.
  Upstream master has the same code (no issue or PR names it). CFM's
  `cfm_shdict.incr` (incr without init, then add) avoided it and stays until
  every node runs this build. `tests/t/shdict_incr.t`.

## 6. Tests

- [x] **The smoke test's forced log rotation runs on a copy** (2026-11-21).
  - **The bug:** `logrotate -f` on the packaged `/etc/logrotate.d/cfm-edge`
    rotated every live `/var/log/cfm-edge/*.log` and sent USR1 to the master
    in `/run/cfm-edge.pid`, on a host with a live edge (which the script
    promises it is safe next to).
  - **Now:** the two forced runs use a copy whose glob and pid file point into
    the scratch dir, and the test fails if the copy still names a live path.
    `logrotate -d` still parses the packaged file.
- [x] **The QUIC path in every test run** (2026-11-24). No EL curl has
  HTTP/3, so the smoke test's HTTP/3 request was always skipped and QUIC was
  never exercised. `smoke.sh` now does a real QUIC handshake with `openssl
  s_client -quic -alpn h3` on EL9 and EL10 (OpenSSL 3.5): ALPN h3, and the
  cert picked by `ssl_certificate_by_lua` (sslcollector's path) or the default
  one. Skipped on EL8 only (OpenSSL 1.1.1 has no QUIC client), so every
  `test-all` runs it; a missing `-quic` on EL9/EL10 fails. It is the handshake,
  not an HTTP/3 request: a full request still needs a curl with HTTP/3.
  HTTP/3 is off by default in CFM's config (an open nginx bug,
  nginx/nginx#1407), on per knob, so the binary must keep it working.
- [x] **libFuzzer + ASan on the `cfm_body` parser** (2026-12-14, `make
  fuzz-body`, `modules/cfm_body/README.md` "Fuzzing"). Two targets: the
  scanner (no panic, chunk-split invariance, a well-formed summary) and the C
  ABI as `ngx_cfm` calls it. Built by the pinned toolchain, outside every
  package. It found the part's Content-Type reaching the summary unfiltered
  (fixed the same day). Run it before a `cfm_body` change reaches the
  canary. The module's nginx side runs under ASan too (the no-pool item
  below).
- [x] **Test::Nginx for the patches** (2026-12-14, `tests/t`, `make
  test-nginx`, in `test-all` and CI). One case per input that curl cannot
  send: HTTP/2 prefaces written byte by byte for `$cfm_h2fp`, a PROXY
  protocol listener and a UNIX socket for `$cfm_syn`, nginx's own
  proxy_ssl (full and resumed, TLS 1.3 and 1.2) for `$cfm_tls_rtt`.
  smoke.sh keeps the shapes, the Server header and the raw ClientHello.
  - **It runs on Debian 13 only.** EL has no `perl-Test-Base` without EPEL,
    and Debian's archive has every module.
  - **Two lessons:**
    - nginx refuses a request at its first repeated pseudo-header, so the
      PSEUDO field's cap of 8 is only a guard.
    - Since 1.29.7, nginx keeps upstream connections alive by default: a
      test that wants a new handshake per request closes them
      (`keepalive_timeout 0`).
  - **`ngx_cfm`'s cases** (2026-12-14, `tests/t/cfm_body.t`, every build
    since the module is in all of them): the same body sent as
    Content-Length, chunked, in delayed pieces, as HTTP/2 DATA frames,
    unbuffered, and after an `error_page` redirect and an `ngx.exec` gives
    the same facts line; a cut body gives `partial=1` (also behind
    `proxy_pass`); `past=1`, urlencoded, and `-` for off, a GET, a 403 and a
    413. They found that `log_by_lua` read a cut body's line empty: lua's
    log handler ran before the module's. `ngx_cfm` is now an
    `HTTP_AUX_FILTER` module, as lua is, so its handler goes in front.
- [x] **AddressSanitizer on a nginx without its pool** (2026-12-14,
  `CFM_EDGE_ASAN=1`, CFM `docs/ROADMAP.md` §9f). nginx's pool hides an
  overrun inside its block and a use after free until the block's reuse;
  openresty's no-pool patch for our very version (1.31.11, no port needed)
  gives each allocation its own malloc. The normal spec builds it on EL8
  with gcc-toolset-13 (EL8's gcc has no static libasan) and
  `-static-libasan`, so the `.deb` runs in the Debian 13 container; LuaJIT
  allocates through the system malloc. The `ngx`
  crate gets one patch (`Pool::resize` read the pool's block, which no-pool
  removes), in this build only. The Test::Nginx suite (162 cases, `ngx_cfm`
  included) passes with no report; a deliberate heap overflow fails both its
  case and the run (the report file). Containers only: Release `.asan`,
  never synced, never on a node, the canary included (the ASan runtime is
  not hardened). CFM's real config and Lua run under it too (`cfm-conf`,
  2026-12-14): `-t`, start, every Lua module, ngx_cfm on both listeners, and
  a traffic mix that `cfm-conf.sh` now sends on every build (WAF payloads,
  a 6 KB URI and cookie, 60 headers, the challenge and cache locations,
  chunked and multipart uploads, odd methods, on HTTP/1.1 and h2, plus no
  Host, a bad Host and an upload cut halfway): every request answered, no
  ASan report.

## 7. Performance (measure first)

The goal is less CPU per connection and fewer bytes. Each item is measured
before and after on the same traffic; nothing ships on reasoning alone.

- [x] **TLS handshakes: full vs resumed, per connection** (2026-11-26).
  Baseline: `ssl_session_cache shared:cfm_ssl:20m`, `ssl_session_timeout 4h`
  (CFM's conf), session tickets on (TLS 1.3, 4 h lifetime).
  - **Counted per connection**: the access log carries `conn=` / `creq=`
    since cfm PR #1799; one `creq=1` line per handshake, HTTPS over HTTP/1.x
    and HTTP/2. Per line, `sslr="r"` overstated resumption 2-4x.
  - **Measured, 27-36 h of logs on 7 nodes** (speedhost was being rebuilt):

    | Node | Connections/day | Full/day | Resumed | Never-resume clients (>=20 conns, 0 resumed) |
    |---|---|---|---|---|
    | orion | 4.15 M | 4.09 M | 1.5% | 15,792 IPs, 71% of full |
    | titan | 2.26 M | 2.15 M | 5.3% | 8,731 IPs, 64% |
    | qualityweb | 1.93 M | 1.68 M | 13.4% | 8,175 IPs, 54% |
    | earth | 1.28 M | 1.24 M | 3.0% | 8,648 IPs, 72% |
    | rigel | 1.27 M | 1.24 M | 2.7% | 7,987 IPs, 57% |
    | mars | 1.16 M | 1.11 M | 3.9% | 6,265 IPs, 79% |
    | virgo | 0.53 M | 0.51 M | 3.9% | 3,676 IPs, 72% |

  - **Resumption works.** `openssl s_client` resumes over TLS 1.3 (ticket)
    and TLS 1.2 (session cache), and a real Chrome, revisiting after the idle
    connection closed, resumed (`sslr="r"` on the new `conn=`). An edge
    reload does not explain the low ratio either: it stayed flat for 40 min
    after one.
  - **The low ratio is the traffic.** 54-79% of the full handshakes come from
    clients that open dozens to thousands of connections and never resume:
    on orion an image bot, a farm on 162.128.0.0/16 (~3,200 connections per
    IP, rotating old browser UAs) and CFM's own `127.0.0.1 Go-http-client`.
  - **The CPU is small.** At ~0.3-0.4 ms per full handshake (the rigel
    measurement below), orion's ~47 handshakes/s cost ~2% of one core; the
    7 nodes together, ~12 M a day, ~6% of one core.
  - [decided] **No TLS change** (session timeout, persistent ticket keys,
    and the like): none of them makes a client that never resumes resume.
    What would cut these handshakes is stopping the farms earlier, which is
    CFM's abuse defense, not TLS.
  - **RSA-2048 → ECDSA P-256, rigel, 2026-11-23** (233 of 253 certs
    converted by AutoSSL; recipe and raw numbers in `/root/p256bench/` on
    rigel). Full handshakes on loopback, medians:
    - edge CPU per handshake ~405 → ~290 µs (−28%); LiteSpeed (the 443
      origin hop, a full handshake per request) ~560 → ~160 µs (−70%);
    - 30 min of live traffic: edge + LiteSpeed CPU per request 3.37 →
      3.09 ms (−8%), edge alone 1.20 → 1.29 ms (51 vs 73 req/s, not the
      same mix);
    - **the client pays ~+0.8 ms per full handshake** (A/B, same run: 0.80
      → 1.56 ms, client CPU 0.55 → 1.46 ms): Let's Encrypt's ECDSA chain
      (YE2 → Root YE → ISRG Root X2) is P-384-signed at every link, and a
      P-384 verify costs ~0.27 ms. The edge pays it too as the origin hop's
      client.
  - [decided, 2026-11-24] **Let's Encrypt's default chain stays.** What the
    fleet serves (cPanel's `combined`, the same bytes the edge sends,
    ~3.8 KB per full handshake): an EC-256 leaf → YE1/YE2 → Root YE
    (cross-signed by X2) → ISRG Root X2 (cross-signed by X1), on rigel and
    titan; RSA-2048 → YR1/YR2 → Root YR (cross-signed by X1) on orion and
    virgo. LE's Chains of Trust page (updated 2026-11-11) offers two shorter
    ECDSA chains:
    - **ending at ISRG Root X2** (no X1 cross-sign): ~0.9 KB less and one
      RSA verify less, but only Android 14+, iOS 16+, macOS 13+ and
      Chrome 105+ trust X2 as a root, so Android 7-13 would fail;
    - **ending at Root YE**: not in any major trust store yet ("not expected
      to work", per LE).

    Neither removes the cost that matters: every Gen-Y ECDSA link is
    P-384, so the three P-384 verifies (the measured +0.8 ms on the client)
    stay either way. Reopen when Root YE is in the major trust stores or LE
    changes its default chain.
- [x] **Compression today** (2026-11-24, orion and titan, read-only). The
  150 URLs with the most bytes of each node's day (pages, css/js/json/xml/
  svg, no query string, no admin/login/cart/ajax/cron paths), fetched once
  through the edge with a browser's Accept-Encoding; the bytes weighted by the
  access log:
  - **The origin already compresses.** Everything that came from LiteSpeed
    was br: 47% of orion's sample bytes, 87% of titan's; titan's other 7% was
    gzip (html/xml), worth 0.7% of its sample as br.
  - **The rest was a Site Cache bug, not missing compression:** 53% of
    orion's sample bytes were Tier A HITs served uncompressed (a 485 KB css
    the origin sends as 42 KB of br). LiteSpeed answers a request without
    Accept-Encoding with the identity body and no `Vary`, and the cache kept
    that copy for everyone. Fixed in cfm PR #1796 (the `$cfm_cache_no_ae`
    rail; after the upgrade, reload the edge, then purge once).
  - **The rest of the fleet** (same read, 2026-11-24): earth 99% br, rigel
    98% br, speedhost 78% br + 22% gzip, mars 87% br + 7.5% gzip (its 5.6%
    identity were Site Cache HITs, the #1796 bug), virgo 96% gzip (Apache
    `mod_deflate`; one JSON identity, 3.5%). **qualityweb compressed
    nothing**: 100% identity on its 117 GB of compressible bytes that day, 82%
    of its sample saved by gzip-6. Apache had `deflate_module` loaded and no
    `AddOutputFilterByType` anywhere.
  - **qualityweb fixed at the origin** (2026-11-24): the types in WHM's
    "Pre Main Include" (`/etc/apache2/conf.d/includes/pre_main_global.conf`,
    backup in `/root/deflate-20261124/`), config test, graceful restart. Its
    20 heaviest URLs went from 4.89 MB to 0.92 MB (−81%), all 200, valid
    gzip, `Vary: Accept-Encoding`; a client without Accept-Encoding still
    gets identity. Origin bytes in the same 47 s window before and after:
    85.6 → 19.5 MB (−77%), same requests, same 5xx rate (0.09%).
  - **virgo: `application/json` added** to its existing `mod_deflate` block
    (`pre_virtualhost_global.conf`, with `application/manifest+json`; backup
    in `/root/deflate-20261124/`): the JSON with the most bytes went 9,459 →
    3,894 bytes (gzip, `Vary`). Its 508s around the change were a CloudLinux
    LVE burst that started at 18:31, before it, and was gone at 18:40.
- [decided, 2026-11-24] **The edge does not compress; compression belongs to
  the origin.** The edge passes through whatever the origin sends.
  - nginx's `gzip` runs after the cache, so every Site Cache HIT would be
    compressed again; `mod_deflate` / LiteSpeed compress once and the cache
    keeps the compressed copy.
  - The origin's choices stay its own (a site that leaves compression off on
    purpose, e.g. for BREACH, or on already-compressed files).
  - Traffic that bypasses the edge (DNAT off) is compressed too.
  - An origin that does not compress is fixed there, as on qualityweb. The
    check is this read (or the 150-URL script), per node.
  - **Not tested, open to measurement (2026-12-13):** this was decided on
    the cache argument above; zstd was never measured (no module, no
    browser-share or byte read). Reopen with a byte read like the Brotli one
    below, never on reasoning alone.
- [decided, 2026-11-24] **No Brotli module.** The origin already sends br and
  the edge passes it through; what was left (gzip → br on titan) is under 1%
  of the bytes. A module is attack surface ("a module goes in when CFM needs
  it", CLAUDE.md). Reopen on an origin that does not compress, measured the
  same way.
- [decided, 2026-11-24] **No `pcre_jit`.** It speeds up only the regexes of
  the nginx config (about 6 `location ~` and 40 regex `map` / `if`); CFM's Lua
  makes no `ngx.re` call (its ~1,000 searches are Lua patterns, run by
  LuaJIT). Measured on titan with `perf` on all 6 workers under live traffic:
  `pcre2_match` was 0.15% (30 s) and 0.60% (60 s, 4,533 requests) of the
  workers' CPU, so even an infinitely fast match gains under 1%, below what an
  A/B on live traffic can tell from noise. Reopen if PCRE grows past 2-3% of
  worker CPU (for example once CFM's Lua uses `ngx.re`).
- [ ] **`quic_gso on;`: the package cannot do it yet, and it waits for real
  HTTP/3 traffic** (checked 2026-11-26).
  - **The EL8 build compiles it out.** nginx builds its GSO path only when
    `<netinet/udp.h>` defines `UDP_SEGMENT` (`auto/os/linux`); EL8's
    glibc-headers 2.28 defines it only in `<linux/udp.h>`. The directive is
    still accepted, so `quic_gso on` would pass `-t` and change nothing. The
    kernel and NIC can do it (EL8 4.18, `tx-udp-segmentation: on` on virgo).
    To confirm, the `checking for UDP_SEGMENT` line of an EL8 build.
  - **Enabling it means a patch** (`patches/nginx/NNNN-…`: define
    `UDP_SEGMENT 103` when the libc header lacks it), a new rpm and the usual
    EL8/9/10 tests and canary.
  - **Why not now.** It saves worker CPU on bulk QUIC sends, and HTTP/3
    carries almost nothing: Alt-Svc is per-vhost opt-in, and only infected.gr
    on virgo has it (enabled 2026-11-26 for the nginx/nginx#1407 test). It
    also sends in bursts of up to 64 KB, which may hurt on the lossy mobile
    paths of #1407; nginx keeps it off by default.
  - **Reopen** when HTTP/3 is on for enough vhosts to show in worker CPU.
    Judge it by worker CPU per GiB and throughput on the same download, with
    and without, and watch the `bytes=65536` / `bytes=262144` with `rt=60`
    stalls on `proto="HTTP/3.0"` lines.
- [decided, 2026-11-24] **No `proxy_cache_revalidate` on Site Cache's static
  tier.** Measured from the day's access logs, static tier only
  (`up=cfm_apache_static`): with `proxy_cache_background_update on` each
  expired object is refreshed once (a STALE line), and the refreshes were
  small:

  | Node | Log hours | Static-tier requests | HIT | STALE (refreshes) | Their bytes |
  |---|---|---|---|---|---|
  | earth | 19 | 748 k | 3.9% | 10,831 (1.4%) | 0.35 GB |
  | virgo | 19 | 223 k | 3.2% | 6,358 (2.9%) | 0.18 GB |
  | titan | 6 | 1,050 k | 23% | 515 | 0.01 GB |
  | rigel | 4 | 558 k | 1.7% | 322 | 0.01 GB |
  | mars | 19 | 886 k | 2.8% | 219 | 0.02 GB |
  | orion | 1 | 125 k | 32% | 0 | 0 |

  (BYPASS, 72-98%, is assets of vhosts without the static tier armed.)
  - **The ceiling is under 1 GB a day fleet-wide** (earth ~0.45 GB), even if
    every refresh were a 304. The origins would allow it (ETag or
    Last-Modified on 119 of the 120 most-refreshed URLs; most send no
    Cache-Control, so the 1 h fallback applies).
  - **Those bytes never leave the box:** the edge → origin hop is loopback.
    The client sees nothing; the gain is a little origin CPU.
  - **The cost is a Site Cache change** (guards, mutation and parity tests, a
    canary; cfm CLAUDE.md §6) for a gain no one can see.
  - **Reopen** if the static tier is armed on many more vhosts and refreshes
    pass 5-10 GB a day on a node. Then a longer fallback TTL than 1 h is
    probably the better lever than revalidation (not measured).

## 8. The .deb (last: no node runs CFM's edge on Debian yet)

- [x] **`make deb` (2026-11-27):** `tools/build-deb.sh` repacks the shipped
  rpm, with the seeding, the trigger and the shared list described below.
  Checked by hand in containers: install, `-t` and the placeholder serving
  (200) on Debian 12 / 13 and Ubuntu 22.04 / 24.04; on Debian 13 a reinstall,
  an upgrade with changed defaults (an edited file kept with its
  `.dpkg-dist`, an untouched one replaced) and a purge.
- [x] **`test-all` and CI test the .deb (2026-11-27):** smoke + cfm-conf on
  Debian 12 / 13 and Ubuntu 22.04 / 24.04. `make sync` uploads it with the
  rpm, and CFM's `install-edge.sh` installs either.
- [ ] **The first Debian node** (the canary planned on ngm-debian, Debian 13):
  none of the fleet's 8 edges runs on Debian (cfm-web, 2026-12-15).
## Decided

- [decided, 2026-11-22] **No seccomp syscall filter (`SystemCallFilter=`).**
  - **Why:** the win is small on top of what the unit already has
    (`NoNewPrivileges`, 7 capabilities, `ProtectKernel*`,
    `RestrictNamespaces`, `RestrictAddressFamilies`: most dangerous calls,
    such as mount, module loading, reboot or the clock, already fail for lack
    of a capability). The failure mode is silent: a call outside the list
    returns EPERM, which systemd does not audit, so a CFM change months later
    (a new FFI call, a module, an nginx feature) breaks in one code path with
    "Operation not permitted" and nothing points at the unit. Half the fleet
    (EL8, systemd 239) cannot measure in log mode, so it would be enforced
    blind there, and the list needs re-measuring at every glibc, kernel or
    nginx change.
  - **How it was tried:** a measurement-only drop-in
    (`SystemCallLog=~@system-service`) on the four EL9/EL10 nodes; logging
    confirmed working on rigel (audit `type=SECCOMP`, `code=0x7ffc0000`;
    `ausearch` does not show these, `grep` the audit log). Removed the same
    day, before it took effect. Reopen only with a concrete exploit class it
    would stop that the capabilities do not.
  - **Not tested, open to measurement (2026-12-13):** the log-mode run was
    removed before it collected anything, so no syscall list was ever read.
    A measurement on an EL9/EL10 canary (ROADMAP §2 recipe) can reopen it.
- [decided, 2026-11-22] **No `MemoryDenyWriteExecute=`.** It needs LuaJIT's JIT
  (and PCRE's) off, a CPU cost on every request of the WAF/challenge logic,
  to stop W+X memory, while the JIT itself needs exactly that. Reopen only
  with a measurement that the JIT gains nothing on CFM's Lua. **Not tested,
  open to measurement (2026-12-13):** the JIT's gain on CFM's Lua was never
  measured (`perf` on a canary with `jit.off()` would answer it).
- Hardening is a canary-first change, never a fleet-wide flip: one unit
  directive too many takes every site on a node down at once.
- [decided, 2026-11-21] No `buffer=`/`flush=` on the access logs.
  - The busiest node writes about 30 requests/s (2.7M a day), so the
    `write()` calls it would save are negligible.
  - A buffer delays the lines CFM's webdetector reacts to, and loses the last
    buffer on a crash.
- [decided, 2026-11-21] No `brotli_static`: the edge serves no local assets of
  its own (only the challenge page). Customer files come through
  `proxy_pass`, where the origin pass-through and dynamic Brotli (§7) apply.
