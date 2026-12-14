# ngx_cfm: cfm-edge's own nginx module, in Rust

**Experimental.** Built only by `make package CFM_EDGE_RUST=1`, whose rpm has
a Release ending in `.rust`. `make sync` refuses that rpm (even with
`FORCE=1`): it is installed by hand, on a canary, never published. The
normal build has no Rust in it, and its `%check` fails if `ngx_cfm` shows up
in `-V`.

## What it does

`cfm_body on;` (http, server or location; default off) reads each request
body through the [`cfm_body`](../cfm_body/README.md) scanner as nginx
receives it: a request body filter, so every chunk, any size, HTTP/1.1
chunked, HTTP/2 and HTTP/3, before the body is buffered or written to a temp
file. Its summary line is `$cfm_body_facts`. It decides nothing: the
variable is for an access log (shadow) until the facts are trusted.

- A body nothing reads (a request refused before its body) is never seen:
  `$cfm_body_facts` is empty, `-` in a log.
- A body cut short (the client went away, an unbuffered upstream answered
  early) is finished at the log phase, marked `partial=1`. The module's log
  handler runs before the access log's for that reason.
- Every line ends with `us=<n>`, the scanner's own time for that body. A
  summary over 4 KB is cut and marked `cut=1`.

## Build

- nginx's official Rust bindings (crates.io `ngx` / `nginx-sys`, pinned in
  `Cargo.lock`). bindgen runs against the configured nginx tree, so the build
  needs libclang (`clang-devel`, in EL8's AppStream).
- `auto/rust` is ngx-rust's `examples/auto/rust` at commit ebbcd51
  (2026-11-03), unchanged: it adds the `cargo rustc` step to nginx's
  Makefile. nginx's own `nginx-acme` ships the same file.
- The toolchain is rust.org's `rust-<RUST_VERSION>` tarball, pinned in
  `versions.env` (sha256 and a signature by the Rust release key in
  `keys/rust/`). The crates are vendored by `tools/fetch-sources.sh`
  (`cargo vendor --locked`) into `SOURCES/ngx_cfm-vendor.tar.gz`; rpmbuild
  builds offline with `--locked`. A crate changes only through a reviewed
  `Cargo.lock` diff.
- The module is static (`--add-module`). The binary links `-static-libgcc`,
  so it needs nothing beyond glibc; `%check` fails on a `libgcc_s` NEEDED.
- Rust's prebuilt std objects are not CET-marked, so the binary is not IBT /
  SHSTK marked either. The hardening check does not measure CET; the other
  flags (PIE, full RELRO, BIND_NOW, non-exec stack) hold.

## Lessons

- **The nginx pool aligns to 8.** `ngx::core::Pool::allocate` does not check
  the type's alignment: a `u128` in the request context made it 16-aligned
  and the worker died with SIGSEGV on the first large body (an aligned SSE
  store). `Ctx` carries a compile-time assert; keep it.
- **Log-phase order.** Handlers run in insertion order, and the access log
  is already there, so the module moves its handler to the front.

## Tested

On a host build (nginx 1.31.11): multipart and urlencoded, Content-Length,
chunked and HTTP/2 prior knowledge, 5 MB bodies (~2 ms/MB), aborts
(`partial=1`), unbuffered proxying with a reading and a non-reading backend,
`cfm_body off`, GETs. A stress run of 8000 requests (random bodies,
chunked, aborts, 32 threads): no crash, worker RSS flat at ~4.9 MB.
`tests/smoke.sh` checks a CFM_EDGE_RUST package for a 4 MB upload with a
webshell at its end, Content-Length and chunked.

## Canary

1. Build: `make package test-all CFM_EDGE_RUST=1 CFM_DIR=../cfm`. Copy
   `dist/el8/cfm-edge-*.rust.x86_64.rpm` to the canary and install it by
   hand.
2. Turn it on with a file CFM's config includes when present
   (`include /etc/cfm-edge/cfm-body.con[f];` at http level), e.g.:

   ```nginx
   cfm_body on;
   log_format cfm_body '$time_iso8601 $remote_addr $host $request_method $request_uri $cfm_body_facts';
   map $cfm_body_facts $cfm_body_log { "" 0; default 1; }
   access_log /var/log/cfm-edge/body_facts.log cfm_body if=$cfm_body_log;
   ```

3. Roll back by **removing that file first**: a binary without the module
   refuses `cfm_body` and `$cfm_body_facts`, and its `-t` fails.
