# cfm_body: streaming request-body facts

**Experimental. Not built into the package and not wired into nginx.** It
lives on its own branch until the operator decides how Rust enters the build
(CFM `docs/ROADMAP.md` §9f, "Rust in the cfm-edge build"). Nothing in
`versions.env`, the spec or the Makefile refers to it.

## Why

The WAF's Lua rules read the first `waf_body_max_len` (32 KB) of a body, and
the shadow scan (`cfm_body_facts.lua`) reads 1 MB. A webshell past 32 KB in a
theme-editor save went through. The fleet's `kind=parts` reading
(2026-12-14) shows what a cut body is made of. This crate reads the whole
body, chunk by chunk as nginx receives it, without buffering it. Per part it
reports:

- **multipart**: each part (file or field, name, the key PHP registers,
  filename basename, extension, declared type, the class of its first 512
  bytes, size, a binary extension or type that its bytes do not match), read
  the way PHP 8.3's `rfc1867.c` reads it;
- **urlencoded**: each field, `%`/`+` decoded the way PHP decodes it, so a
  marker split by escapes is still one marker;
- **any other body**: one raw part;
- **markers**: the same needles as the Lua shadow scan, found by one
  Aho-Corasick pass per part whose state carries across chunk boundaries,
  plus the verified `O:<n>:"` / `C:<n>:"`. Each marker gets its first offset,
  its raw offset and a count, and is flagged "past" when it ends beyond the
  32 KB window.

Which classes are scanned and which go to ClamAV is `Policy`, a table: the
default is a placeholder until the `kind=parts` reading decides it.

## What PHP does that this mirrors

A differential test (`tests/php_diff.rs`) found these. Each one is pinned by
a test in `tests/behaviour.rs`:

- A part starts only after a line that **equals** `--boundary`. One CR before
  the LF is dropped, and the line is cut at a NUL. `--boundary--` and
  `--boundaryX` lines are skipped.
- A part's content ends at the first `\n--boundary`, which is a prefix match,
  or at the end of the body when its last bytes are the start of one. The CR
  before it is not content.
- Headers:
  - a line with a `:` and no leading white space starts a header;
  - any other line continues the previous header, or is ignored if there is
    none;
  - an unfinished last line at the end of the body becomes the content.
- The first Content-Disposition decides:
  - with no Content-Disposition, the part is skipped unread;
  - with neither name nor filename, PHP calls the headers "garbled" and
    registers nothing further (`Facts::garbled`; the rest of the body is one
    nameless part, still scanned);
  - parameters are split with PHP's quote-aware `getword`. Keys are compared
    whole, so `name ` with a trailing space is not `name`.
- Files:
  - a file with no name gets an anonymous index (`0`, `1`, …);
  - a name whose brackets do not close is not uploaded, and PHP never resets
    that flag, so no file after it is uploaded either;
  - a file whose filename is empty is not read (`no_file`).
- Keys (`php_key`, from `php_register_variable_ex`):
  - the name is cut at a NUL and leading spaces are dropped;
  - ` ` and `.` become `_` before the first `[`;
  - a first `[` with no `]` after it becomes `_`, and so do ` `, `.` and `[`
    after it.

Not mirrored: PHP's 5120-byte line buffer (longer header lines are cut at
`Limits::max_header` here), `max_input_vars` and `max_file_uploads`, and
`enable_post_data_reading`.

## Tests

```sh
cargo test                       # behaviour, chunk invariance, robustness
CFM_BODY_PHP=1 cargo test --release --test php_diff
CFM_BODY_PHP=1 CFM_BODY_PHP_N=60000 CFM_BODY_PHP_SEED=11 cargo test --release --test php_diff
cargo run --release --example bench
cargo run --example facts -- 'multipart/form-data; boundary=b' body.bin
```

- **Chunk invariance**: the facts are identical for every split point of the
  corpus, byte-at-a-time feeding, and random splits.
- **Robustness**: random bytes under every content type never panic. Hostile
  shapes stay linear: near-delimiters on every line, an endless header,
  `%`-escapes everywhere, repeated marker prefixes.
- **PHP differential**: hand-written cases plus random mutations, sent to
  `php -S` (the same `rfc1867.c` / `php_variables.c` as php-fpm). It compares
  the keys of `$_POST` / `$_FILES` and the sizes of single values. With
  `CFM_BODY_PHP=1` set, a missing `php` fails the test; it never skips.
  Measured against PHP 8.3.6 on 2026-12-14: 180,000 mutations over three
  seeds, zero differences.

## Speed

Release build, one core, 8 KB chunks, per 1 MB body:

| Body | Time |
| --- | --- |
| text upload, scanned | ~3.3 ms |
| JPEG upload, not scanned | ~1.0 ms |
| urlencoded | ~1.9 ms |

The parser walks content LF by LF, which is the obvious place to make it
faster. For scale, the Lua WAF averages 14 ms per cut body today. Speed is
not the reason for this crate; reading the whole body is.

## Rules it keeps

- `#![forbid(unsafe_code)]`.
- No panic on input. Every index is checked, and the random tests feed
  arbitrary bytes.
- No allocation per byte, and bounded state per part. The kept part list is
  capped (`Limits::max_parts`), but every part is still read and counted.
- Dependencies are pinned exactly (`aho-corasick`, `memchr`; `serde_json`
  for tests only). They move into `versions.env` and a vendored tree only if
  the operator takes the proposal.
