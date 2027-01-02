# cfm-edge

CFM's own in-path hardened edge


## A hardened edge


## What is built

| Component | Source | Pin |
|---|---|---|
| nginx | nginx.org release tarball | sha256 + PGP (`keys/nginx/`) |
| OpenSSL 3.5 LTS (static, QUIC) | GitHub release tarball | sha256 (same pin as `chrismfz/php`) |
| LuaJIT2, NDK, lua-nginx-module, lua-resty-core, lua-resty-lrucache, lua-cjson, lua-resty-string | the OpenResty set, as `openresty/openresty` master pins it | tag + commit |
| lua-resty-http | upstream tag | tag + commit |
| Rust toolchain (builds `ngx_cfm`, never shipped) | rust.org standalone tarball | sha256 + PGP (`keys/rust/`) |
| `ngx_cfm`'s crates (ngx-rust, `cfm_body`'s dependencies) | crates.io, vendored | `modules/ngx_cfm/Cargo.lock` checksums, offline `--locked` |

What the native code costs against the Lua it replaces, measured: `BENCHMARKS.md`.

All pins live in **`versions.env`**, and nothing else repeats a version.


**Our patches:**

- `patches/nginx/0001`: the edge answers as **`Server: cfm-edge`** (no
  version with `server_tokens off`) on HTTP/1, HTTP/2 and HTTP/3 and in the
  default error pages, so a curl shows at once that the edge, not the origin,
  answered. `-v` still prints `nginx/X` for tools that parse it.
- `patches/nginx/0002`: `$cfm_h2fp`, the client's HTTP/2 fingerprint
  (SETTINGS, WINDOW_UPDATE, PRIORITY, pseudo-header order) for CFM's
  stack-consistency readings.
- `patches/nginx/0003`: `$cfm_tls_rtt`, the handshake's round trip through
  TLS (to the client's Finished) against the kernel's TCP RTT: a relay that
  carries TCP but not TLS shows its client leg as the gap.
- `patches/nginx/0004`: `$cfm_syn`, the client's SYN: its options, window, TTL
  and DF / ECN flags (TCP_SAVE_SYN), the operating system's own stack.
- `patches/nginx/0007`: `$cfm_hdr_names`, the request's header names in
  arrival order, lower-cased (at most 100, joined by `:`). CFM's header-order
  reading gets the same names today through lua-nginx-module's internal FFI,
  which is not a public API: CFM compares the two in shadow first, then moves
  to the variable. CFM's Lua keeps the hash and the names it skips.
- `patches/nginx/0010`: a hook where the TLS of a client's connection ends, for `cfm_stats`
  (NATIVE-STATUS.md).
- `patches/nginx/0009`: an expired copy with a stale-while-revalidate of its own is given at once and
  fetched again behind, where `proxy_cache_background_update` is off (CFM's page cache).
- `patches/nginx/0008`: a hook with each TLS ClientHello, for `ngx_cfm`'s
  `$cfm_ja4`, `$cfm_ja4n` and `$cfm_qtp` (NATIVE-FP.md). It returns nothing: no
  handshake depends on it.
- `patches/lua-nginx-module/0001`: `shdict:incr(key, n, init)` on a new key
  put its node into the dict's tree before copying the key in, so a key
  whose crc32 equals another's was filed where no lookup finds it: both
  counters stop counting and the dict fills with orphans. The key is now
  copied first. CFM's `cfm_shdict.incr` (no init) never took that path and
  stays, for nodes on an older build.
- `patches/openssl/0001`: `cfm_SSL_client_hello_get0_extensions_raw`, the
  ClientHello's extensions block as sent, for the JA4 (`ngx_cfm`'s `cfm_fp`).
  OpenSSL's own accessors hide the extensions it does not know, which are the
  ones that tell browsers apart. On an OpenSSL bump, re-apply it (the
  smoke test's raw-hello check fails without it).

## Layout on a node

| Path | What |
|---|---|
| `/usr/sbin/cfm-edge` | the binary |
| `/etc/cfm-edge/nginx.conf` | config; the package ships a **loopback-only placeholder** (127.0.0.1:9099) |
| `/usr/lib/cfm-edge/luajit/` | private LuaJIT (lib, `bin/luajit` for Lua selftests) |
| `/usr/lib/cfm-edge/lualib/` | C Lua modules (`cjson.so`) |
| `/usr/share/cfm-edge/lualib/` | pure-Lua libs (`resty/*`, `ngx/*`); compiled-in default `package.path` |
| `/usr/share/cfm-edge/site/lualib/` | operator-added Lua, searched first |
| `/var/log/cfm-edge/` | logs (rotated by the package's own `/etc/logrotate.d/cfm-edge`) |
| `/var/lib/cfm-edge/` | temp paths |
| `cfm-edge.service` | systemd unit: **not** enabled, **no** `Conflicts=` with openresty/angie; an rpm upgrade restarts it only when it is running, out of the path (`upgrade-restart.sh`) |

Installing the rpm never takes the live edge's ports. Switching a node over
is the job of CFM's `install-edge.sh`.



## Build

**One rpm for every EL.** It is built on EL8, the oldest glibc we serve
(2.28; glibc is backward compatible), and the same rpm is installed and tested
on EL8, EL9 and EL10. It needs only glibc, pcre2 and zlib from the system;
OpenSSL is static and LuaJIT is private. The same
binary also runs on Debian and Ubuntu, which is why private files live under
`/usr/lib/cfm-edge` and not `/usr/lib64`. **`make deb`** repacks that rpm as
`dist/deb/cfm-edge_<v>-<r>_amd64.deb` for Debian 12+ / Ubuntu 24.04+ (the
unit's `ProtectProc=` needs systemd 247, so 22.04 should do too, but is not
tested): the same files, with no dpkg
conffile (`/etc` is seeded by postinst from `/usr/share/cfm-edge/defaults/`,
`packaging/config-files.list`) and the upgrade restart as a dpkg trigger;
`tools/build-deb.sh` lists every difference. A *fully* static nginx is not an option: `cjson.so` is
dlopen'ed and `user cfm;` needs
NSS. Both break in a static binary.

**What a build host needs.** Any Linux works, as long as it can run
containers. Everything that compiles (gcc, rpm-build, perl, the pcre2/zlib
headers) lives inside the AlmaLinux 8/9/10 containers. The host only fetches
and verifies sources and drives those containers:

- `podman` or `docker`: `ENGINE=podman` on the devbox, docker is the default.
- `make`, `git`, `curl`, `gpg` + `gpgv` (nginx PGP check), `gzip`,
  `sha256sum`, `python3` (check-deps).
- A cfm checkout next to this repo (`../cfm`) or `CFM_DIR=`, for `test-all`.
- Network to nginx.org, github.com (git over HTTPS + release downloads),
  quay.io and the AlmaLinux mirrors.
- `shellcheck` (`make lint`, which `make release` runs first; EL: `dnf
  install ShellCheck` from EPEL).
- `rpm2cpio`, `cpio` and `dpkg-deb` for `make deb` (EL: `dnf install cpio
  dpkg`, dpkg from EPEL).
- Optional: `ssh` + `rsync` and a key for repo.nixpal.com (`make sync`).
- About 12 GB of free disk: some 5 GB stay (the images and the build tree), the
  rest is used while the week's builder image is made.

On a new VM, `make doctor` checks all of this and names what is missing.

```sh
make help               # every target, one line each
make doctor             # does this host have what a build needs?
make package            # THE rpm: built in AlmaLinux 8 -> dist/el8/cfm-edge-<nginx>-<YYYYMMDD.HHMMSS>.x86_64.rpm
make deb                # that rpm repacked as a .deb -> dist/deb/
make test-all           # smoke + cfm-conf: the rpm on EL8/9/10, its .deb on Debian 12/13, Ubuntu 24.04; + Test::Nginx
make test-nginx         # the Test::Nginx suite (tests/t) on the .deb, Debian 13
make sources            # fetch + verify everything into SOURCES/
make rpm-el9            # build in a clean AlmaLinux 9 container -> dist/el9/
make smoke-el9          # install it in a fresh container, run tests/smoke.sh
make cfm-conf-el9       # run CFM's real edge config + Lua on it (CFM_DIR=../cfm)
make rpms               # a native build per EL (diagnostics only)
make rpm                # on an EL host with rpm-build, no container
make package deb test-nginx CFM_EDGE_ASAN=1   # TEST ONLY: ASan + no pool (below)
```

**`CFM_EDGE_ASAN=1`: AddressSanitizer on a nginx without its pool.** nginx's
pool hands out pieces of large blocks, so an overrun lands in the next piece
and a use after free waits for the block's reuse: ASan sees neither.
openresty's no-pool patch (`patches/nginx/0005-no-pool.patch`) makes each
allocation its own malloc. The build is the normal spec with ASan linked
statically (gcc-toolset-13 on EL8), LuaJIT on the system malloc, and
`ngx_cfm` too (`patches/ngx-rust/0001`). The Test::Nginx
suite and `cfm-conf` run on it and fail on any ASan report. Its Release ends in `.asan`,
`make sync` refuses it, and it never goes on a node.

**The builder image.** Every build compiles everything from the sources, in a
fresh container. What it builds *with* (gcc, clang, the headers, the Rust
toolchain) is kept in an image of the build host,
`localhost/cfm-edge-builder`, because installing it took longer than the
compiling. It is made again by itself when the `BuildRequires`, the pinned
Rust or the base image is another, and each week for EL's updates; the earlier
weeks' images are removed. `make package EDGE_BUILDER=0` builds without it, as
CI does. No compiled file is kept between builds, on purpose: the modules are
packed with mtime 0, and cargo, which goes by mtimes, would take yesterday's
`target/` for current and ship the old code without a word.

Containers are `quay.io/almalinuxorg/almalinux:<8|9|10>` (Docker Hub
rate-limits anonymous pulls). Behind an HTTPS-only egress proxy, set
`EDGE_CA=/path/to/proxy-ca.pem`; see `tools/container-build.sh`.

## Tests

- **`tests/smoke.sh`** (installed rpm, scratch prefix) checks:
  - the binary: linkage (private LuaJIT, no system libssl) and the exported
    OpenSSL symbols that FFI users need;
  - Lua: every non-CFM module CFM requires, `resty.sha256`, the shared dict;
  - TLS + HTTP/2, the QUIC listener, `ssl_certificate_by_lua` cert swap by
    SNI (sslcollector's path), and `balancer_by_lua`.
- **`tests/cfm-conf.sh CFM_DIR`** is the contract with CFM. It runs
  `configs/cfm-edge.conf` (the config adopted nodes run; `openresty.conf` on
  an older cfm checkout), changing only its paths, and:
  - `-t`s it;
  - starts it and sends HTTP and HTTPS/h2 requests through `cfm.lua`,
    including a traffic mix (WAF-shaped requests, huge headers, odd methods,
    a chunked upload, a request without Host, a body cut halfway) that must
    all be answered;
  - `require`s every `configs/lua` module inside a real nginx.

  When CFM adds something the edge lacks, this test fails rather than a node.
- **`tests/panel-conf.sh CFM_DIR`** (run with `cfm-conf`, or alone as `panel-conf`): CFM's real listeners of cPanel's
  ports, between a visitor and a stand-in for cPanel: every end a request has there, what cPanel gets of it, a terminal, an
  account transfer, and CFM's daemon away. All of it twice: with CFM's `cfm_panel.lua` deciding and cfm-edge compared, and with
  cfm-edge deciding.
- **`tests/t/*.t`** (Test::Nginx, `make test-nginx`) checks each patch's
  variable case by case, with the inputs curl cannot send. Examples: an
  HTTP/2 preface written byte by byte, a PROXY protocol listener, nginx's own
  proxy_ssl as the TLS client. It runs on Debian 13, whose archive has the
  framework's Perl modules; the framework is pinned in `versions.env`. The
  cases run side by side, 4 per CPU (`TEST_NGINX_JOBS=`; 1 = one after the
  other), because nearly all of their time is waiting.

`make test-all` runs smoke, cfm-conf and panel-conf on every image side by
side (`tools/test-images.sh`, 2 images per CPU, `TEST_IMAGES_JOBS=`), and
Test::Nginx beside them on a host with 16 CPUs or more, after them on a
smaller one. A pass is one line per run; the whole logs are in
`build/test-logs`.

On every PR, CI runs lint, builds the rpm once on EL8, then runs smoke and
cfm-conf on that same rpm on EL8, EL9 and EL10, the same two on its .deb on
Debian and Ubuntu, and Test::Nginx on Debian 13. The packages are kept as
artifacts.

## The watcher

`tools/check-deps.py` reports what is behind; `--bump` rewrites
`versions.env`. The `check-deps` workflow runs it **every 2 hours** and opens
or updates one PR (`deps/auto-update`). An nginx release whose CHANGES has a
`Security:` entry exits 4 and puts **SECURITY** in the PR title. The Lua set
moves only as OpenResty's master moves it. nginx is PGP-verified before its
sha256 is recorded. It also reports a newer stable Rust (the toolchain that
builds `ngx_cfm`; a note, never bumped by it) and asks OSV about every
crates.io package in `modules/ngx_cfm/Cargo.lock`: a RustSec vulnerability
or an `unsound` advisory exits 4 (**SECURITY**), an `unmaintained` or
`notice` one is a note. Build-time crates (bindgen) count too. The job stays
red for such a finding, also next to a bump PR (whose title says SECURITY
only for an nginx fix), until a reviewed `Cargo.lock` update or a dated
exception in `modules/ngx_cfm/advisories.ignore`. A failed check is red too,
even when another pin is behind: never "no advisory".
`tests/check-deps_test.py` (`make lint`, Python 3.7+) pins it. Known
limit: a Rust point release that fixes a std or toolchain CVE is only the
`newer (manual)` note (OSV has no crates.io entry for std): read its notes.




**Versioning, like cfm's packages:** Version is the nginx version and
Release is the build time in UTC, e.g. `cfm-edge-1.31.9-20261119.182233`.
Every build sorts newer than the last, so a fixed or experimental rebuild is
an update `dnf` sees, with nothing to bump by hand. `rpm -q cfm-edge` still
shows the nginx version first. There is no dist tag: the same file installs
on every EL. `BUILD_STAMP=` pins it to rebuild an exact release.
