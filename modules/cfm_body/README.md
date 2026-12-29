# cfm_body: streaming request-body facts

Built into every cfm-edge through the [`ngx_cfm`](../ngx_cfm/README.md)
module (`cfm_body on;`, `$cfm_body_facts`), off until a config turns it on.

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
  plus the verified `O:<n>:"` / `C:<n>:"`, and (2026-12-16) the request
  superglobals (`sg_get` … `sg_globals`: `$_GET`, `$_POST`, `$_REQUEST`,
  `$_COOKIE`, `$_SERVER`, `$_FILES`, `$GLOBALS`) and (2026-12-17) `b64_php`
  (`PD9waHA`, base64 of `<?php`, what CFM's rule 438 looks for), which the Lua
  list does not have, and the short open tag followed by PHP, `php_short` (`<?`, then white
  space, then within 40 bytes `$`, a backtick, `(`, a name then `(`, or a
  statement such as `echo` / `eval` / `include`; never `<?php`, `<?=` or
  `<?xml`). A shell with no function name (`$f = $_GET[1]; $f($_POST[2]);`)
  or opened with `<?` was otherwise unseen. Each marker gets its first offset,
  its raw offset and a count, and is flagged "past" when any occurrence of it
  ends beyond the 32 KB window. The line says which: `+past_<marker>` after
  the part's markers (`!php_tag+system+past_system`: the tag within the
  first 32 KB, a `system(` beyond), and `pm=1` after `past=1` in the head,
  so a part with no `past_` entry has nothing past (2026-12-20). The
  body-wide `past=1` alone let CFM's rule 418 block a post whose `<?php` the
  Lua rules had read and passed, once any later marker ended past 32 KB.
  What it does not say: whether an EARLIER occurrence of the same marker was
  within the window. A long article with one `<?php` code block in its first
  32 KB and another after them gets `past_php_tag` (the late block is still
  invisible to the Lua rules), so a reader must not take `past_` for "no
  such marker before the window". A name marker (`!name:`) is never marked.
  A `past_` entry speaks for the listed parts only: with `drop=` or
  `hidden=` on the line, a part left out may hold one, so `past=1` with no
  `past_` on the kept parts is unknown, not clean. A reader older than this
  takes `past_*` for unknown markers and reads the rest as before; a compact
  token keeps at most three, for the markers it kept, and keeps a past one
  of each kind (PHP context, call, superglobal) before an earlier one, and
  always one when the part has any: rule 418 blocks on a file only with one;
- **`ws_b374k` in content is a word** (2026-12-29, `markers::WS_B374K_V`): no
  base64 character (`[A-Za-z0-9+/_-]`) on either side. Its five characters
  stand by chance once in 270 MB of base64 (3.7 % of 10 MB files), and rule
  418 blocks a file on one. The other needles that base64 can hold are longer;
  their chance in 10 MB: `weevely` 0.03 %, `pd9waha` (`b64_php`, no PHP
  context) 0.015 %, every other one under 0.001 %. In the part's **names** the
  name counts anywhere;
- **names**: a part's field name, filename and Content-Type, and an
  urlencoded key, are scanned for the same markers (`name_hits`, `!name:` in
  the summary line). PHP stores them, and keys reach `$_POST` / `$_FILES`.

Which classes are scanned and which go to ClamAV is `Policy`, a table. It
scans every class but compressed archives (zip, gzip, bzip2, xz, rar, 7z),
whose bytes hide nothing readable. A form field is always scanned: its first
bytes are the sender's, and `BZh` in front of a shell must not skip it. So is
an archive from the point where the body's own delimiter stands inside it, and
from there a bare `<?=` counts in an image too. Images are scanned: a PNG or GIF with PHP
after its header is a known webshell shape.

Four rules, three of them from the fleet's `kind=parts` reading (2026-12-15, 8
nodes), sit on top:

- **A script's name outranks the magic.** A `.php` (`.phtml`, `.php5`,
  `.phar`, `.inc`, `.shtml`, `.cgi`, `.pl`, `.asp`, `.jsp`, `.htaccess`, ...),
  a script extension inside the name (`shell.php.jpg`, `x.cgi.png`: Apache
  runs either through an `AddHandler` mapping, so `logo.pl.png` counts too;
  the uploads of three nodes held no such name), PHP's per-directory ini (`.user.ini`,
  `php.ini`: `auto_prepend_file`) or a declared `application/x-php` is
  always scanned and sent to ClamAV, whatever its bytes are, and bytes of
  another group under a script extension are `~mm`. A restore plugin's
  upload of a JPEG named `.php` (a PHP payload in an image) raised no flag
  before. A script name over script bytes is `~mm` too when its declared
  type promises a binary (`shell.php` sent as `image/jpeg`).
- **In a known binary format** (image, audio/video, PDF, archive, Office,
  ELF, EXE) with no script name, **`php_echo` (`<?=`, three bytes) counts
  only when PHP follows it**: `$`, a backtick, `(`, or a name then `(`,
  spaces, `@` and `\` allowed in front (`markers::PHP_ECHO_V`, still reported as `php_echo`). All 27 of
  the reading's `php_echo` hits in such files were chance bytes in
  compressed data, while `<?=`$_GET[c]`?>` behind a PNG header has no other
  marker at all. The strong markers (`<?php`, `system(`, ...) count as they
  are. The Lua shadow scan counts
  the bare needle there on purpose.
- **PostScript (`%!PS`; `.eps`, `.ps`, an old `.ai`) and a uuencoded file
  (`begin 644 name`; `.uu`, `.uue`)** are classes of their own, `ps` and `uu`,
  not `text`: the alphabet of ASCII85 and of uuencode has `<`, `?` and `=`, so
  each MB of ASCII85 holds 1.6 `<?=` by chance, 0.10 that PHP follows and 0.11
  `php_short` (uuencode: 3.7, 0.23 and up to 0.38). The marks stay on the line;
  rule 418 counts these two only next to a call or a superglobal (`ENCODED`).
  By chance it still blocks about one such file of 1 MB in 200 (it was four in
  five), and one of 20 MB in ten. Only an uploaded file whose first line and
  last extension agree has the class, with no script extension in its name
  (`magic::encoded_name`); a field, a raw body and any other name are `text`.
- **A raw MPEG audio frame** (an mp3 with no ID3 tag, Layer III or II) is
  `mp3`, not `bin`: the reading's one false `~mm`. Layer I is left out, as
  `FF FE` is also a UTF-16LE byte-order mark.

Field names are kept as sent: PHP does not percent-decode a multipart name,
so `requests[1][body][%72equests]` stays what PHP sees.

## What PHP does that this mirrors

A differential test (`tests/php_diff.rs`) found these. Each one is pinned by
a test in `tests/behaviour.rs`:

- The handler is chosen on the Content-Type cut at its first `;`, `,` or
  space, lowercased (`multipart/form-data,boundary=b` is multipart). The
  boundary is the first case-sensitive `boundary`, then any case; then the
  first `=`. A quoted value needs its closing quote; otherwise it ends at `,`
  or `;`. It may be empty (the delimiter is then `--`).
- Lines are read in PHP's buffer: a line ends at an LF within
  `max(5120, len(boundary) + 6)` bytes of its start. With no LF there, those
  bytes are a line of their own, so a delimiter can sit right after 5120
  bytes of preamble or header with no LF before it.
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
  - an unfinished last line at the end of the body becomes the content;
  - PHP caps neither their number nor their size, and nor does this.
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
  - a file whose filename is empty is not read (`no_file`);
  - after `max_file_uploads` (PHP's default 20, `Limits::php_max_file_uploads`)
    files, every later file is skipped unread: its content is not a part, and
    a delimiter inside it starts the next one;
  - a file over the form's `MAX_FILE_SIZE` field is cancelled in the middle.
    PHP reads files 5119 bytes at a time; it takes one more read, then looks
    for a delimiter line from there. So `--boundary` glued to the file's
    bytes, with no line end before it, starts a part if it stands exactly
    there. Both readings are reported: the file whole, as another origin
    would keep it, and the parts PHP finds inside it (`Facts::cancelled`
    counts such files; it is not on the summary line). They are read side by
    side until one delimiter line starts a part to both.
- Keys (`php_key`, from `php_register_variable_ex`):
  - the name is cut at a NUL and leading spaces are dropped;
  - ` ` and `.` become `_` before the first `[`;
  - a first `[` with no `]` after it becomes `_`, and so do ` `, `.` and `[`
    after it.

Not mirrored: `max_input_vars` and `enable_post_data_reading`.
`max_file_uploads` is a parameter (`Limits::php_max_file_uploads`); the edge
does not know the host's and reads every file. `upload_max_filesize` cancels a file the same
way as `MAX_FILE_SIZE`, at a limit only the host's PHP knows: a part hidden
at that offset is not listed (its name and extension are unknown to the
rules), but its bytes are scanned as part of the file around it, an archive
included: the body's own delimiter inside one ends the skip. The same goes
for a file past PHP's own `max_file_uploads` (20 unless raised, where the edge
reads every one). So a body where such a part can be is marked: `glued=1` in the
head (`Facts::glued`, 2026-12-23) says the body's own delimiter stands inside a
file (a skipped one too) as the line PHP looks for, but not at a line's start.
There the parts listed may not be the ones PHP reads, whatever its limits, and
CFM's rule 420 refuses the body. Unmarked, every part PHP registers is listed
(`tests/php_diff.rs`, against PHP at several limits), unless
`cfm_body_max_uploads` is set below what that PHP takes. PHP 8.3.6 refuses a boundary over 5116 bytes
("Boundary too large"; older PHP reads it, with a buffer that no longer holds
a whole delimiter). This reads it as one that does, and looks for no parts in
cancelled files past 5114 bytes: CFM's rule 10033 refuses such a boundary.

## Tests

```sh
cargo test                       # behaviour, chunk invariance, robustness
                                 # (this and the next: make test-rust, and CI)
CFM_BODY_PHP=1 cargo test --release --test php_diff
CFM_BODY_PHP=1 CFM_BODY_PHP_N=60000 CFM_BODY_PHP_SEED=11 cargo test --release --test php_diff
cargo run --release --example bench
cargo build --release && gcc -Iinclude tests/c/ffi_smoke.c target/release/libcfm_body.a \
    -Wl,-E -static-libgcc -lpthread -ldl -lm -o target/ffi_smoke && target/ffi_smoke
cargo run --example facts -- 'multipart/form-data; boundary=b' body.bin
```

- **Chunk invariance**: the facts are identical for every split point of the
  corpus, byte-at-a-time feeding, and random splits.
- **Robustness**: random bytes under every content type never panic. Hostile
  shapes stay linear: near-delimiters on every line, an endless header,
  `%`-escapes everywhere, repeated marker prefixes.
- **PHP differential**: hand-written cases plus random mutations, sent to
  `php -S` (the same `rfc1867.c` / `php_variables.c` as php-fpm). It compares
  the keys of `$_POST` / `$_FILES` and the sizes of single values, and every
  key whose name, value or uploaded file PHP sees `<?php` in must carry
  `php_tag` here (more is allowed). The cases include the shapes an adversarial review found:
  lines around 5120 bytes, 70 headers, 9 KB of headers, 21 files, the
  Content-Type and boundary variants. With `CFM_BODY_PHP=1` set, a missing
  `php` fails the test; it never skips. In a body with a `MAX_FILE_SIZE`
  field every part PHP registers must be one of ours (more is allowed: the
  cancelled file). Measured against PHP 8.3.6 on
  2026-12-14: 180,000 mutations over six seeds, zero differences.

## Fuzzing

```sh
make fuzz-body                   # from the repo root; FUZZ_SECONDS=3600 for a long run
```

libFuzzer with AddressSanitizer and debug assertions (`fuzz/`,
`tools/fuzz-body.sh`), built by the pinned Rust toolchain from `SOURCES/`
(`make sources` verifies it) with `libfuzzer-sys` from `fuzz/Cargo.lock`. It
needs a C++ compiler. Two targets, each fed a Content-Type (one of a table,
or any bytes), up to seven cut points and the body:

- **`scan`**: never a panic; every byte counted; the same facts for the
  whole body, for the cut chunks and, up to 512 bytes, byte by byte; and the
  summary line is one log field: printable ASCII, the five head keys (and
  `pm=1` after `past=1`, only there, then `glued=1`), and each part as
  `F|f:name:ext:ct:class:size…` with no `:` inside a field. Each `past_`
  entry follows every marker, names one the part lists, and matches the scan
  (`Hit::past`), also under a 16- and a 200-byte window, where short bodies
  reach past it, whatever the chunking. The
  line within a budget (`summary_max`, 0 / 120 / 600 / 4096 bytes): whole
  part tokens (a compact one at rank 0 only) in body order, `drop=` and
  `hidden=` that add up, and no part with evidence dropped while it would
  still fit after the kept parts of its rank or a lower one. At most 20
  parts at rank 0, and the kept parts within the caps. What a listener is told
  of the values (`with_tap`): the same whatever the chunking, each byte once and
  where it stands in the body, also for the pairs past `max_parts`.
- **`ffi`**: the C ABI as `ngx_cfm` calls it: feeds per chunk and a NULL
  feed, then `cfm_body_finish` into a buffer of any size up to 4 KB (the
  whole line's length returned, nothing written past `cap`, the bytes equal
  to a full-size finish), or `cfm_body_free` instead.

`fuzz/seeds/` starts the corpus, which grows under `build/fuzz/corpus` and
is kept between runs. `fuzz/regressions/` holds every input that once failed;
each one runs first, and each one has a test in `tests/behaviour.rs`. The
package build excludes `fuzz/`.

What it found: the part's declared Content-Type went into the summary as
sent (2026-12-14, in the first minute): a `:` split its field and non-ASCII
bytes reached the log line. It is now cleaned the way the Lua line cleans it
(the same characters, 60 bytes), so the two compare field for field
(`declared_type_is_one_summary_field`); `Part::ct` keeps the value as sent.

## The C ABI

`include/cfm_body.h` declares the C ABI (implemented in `src/ffi.rs`):
- `cfm_body_new(ct, len)` starts a scan;
- `cfm_body_feed(h, data, len)` takes each chunk;
- `cfm_body_finish(h, out, cap)` writes the summary line and frees the
  handle;
- `cfm_body_free(h)` frees a request that ended early.

A NULL handle or buffer is a no-op. `tests/c/ffi_smoke.c` links the
staticlib the way nginx would (`-Wl,-E`).

**EL8 check (2026-12-14), in `quay.io/almalinuxorg/almalinux:8` with gcc
8.5 and glibc 2.28:**
- Toolchain: rust.org's `rust-1.100.1-x86_64-unknown-linux-gnu.tar.xz`,
  sha256 OK and signed by the Rust release key `108F 6620 5EAE B0AA A8DD
  5E1C 85AB 96E6 FA1B E5FE`.
- Build: crates vendored, `--network none`, `cargo test --offline --frozen
  --release`. All tests pass, and `ffi_smoke` passes.
- Symbols: the binary needs at most GLIBC_2.28, and the four `cfm_body_*`
  symbols are in its dynamic table.
- Size: about 1.5 MB stripped over an empty program.
- `-static-libgcc` is required: without it the binary also needs
  `libgcc_s.so.1`, through Rust's unwinder. That library is not on the
  package's glibc / pcre2 / zlib list.

## Speed

Release build, one core, 8 KB chunks, per 1 MB body:

| Body | Time |
| --- | --- |
| text upload, scanned | ~3.1 ms |
| JPEG upload, scanned | ~3.1 ms |
| zip upload, not scanned | ~0.9 ms |
| urlencoded, one value | ~6.7 ms |
| urlencoded, one 1 MB key (worst case) | ~7.8 ms |

The cost of a hostile body, per byte against plain bytes (~5 ns; 2026-12-22):
`&&&...` 22 ns (it was 98), `a&a&...` 17 (86), `a=<?=&...` 25 (50), a
multipart value of CRLFs 17 to 30 (52 to 104), the same read twice
(`MAX_FILE_SIZE`, above) twice that, an image of CRLFs 25 to 40. An urlencoded pair past `max_parts` that
will not be listed is only counted (`only_counted`).

`Scanner::with_tap` hands the decoded bytes of each value PHP registers to a
listener as they are read, but for the archives it skips (the native WAF's
whole-body rules, `cfm_waf/src/whole.rs`). Without one it costs a test per run of bytes.

Urlencoded decodes byte by byte; that is the obvious place to make it
faster. For scale, the Lua WAF averages 14 ms per cut body today. Speed is
not the reason for this crate; reading the whole body is.

## Rules it keeps

- `#![deny(unsafe_code)]`, allowed only in `src/ffi.rs` (the C ABI), whose
  functions are `unsafe extern "C"` with their contract written down.
- No panic on input. Every index is checked, and the random tests feed
  arbitrary bytes.
- What one body makes it hold is bounded and small (`tests/memory.rs`: at
  most ~12 MB for the worst body known, which fills every place kept for
  parts at once, ~2 MB with 64 KB names, 80 KB for
  millions of tiny pairs): a client can hold a request open for minutes, and
  many at once. Everything a part keeps from the sender is cut (`max_name`).
- No allocation per byte, and bounded state per part. The kept part list is
  capped (`Limits::max_parts`), but every part is still read and counted.
  Past the cap a part is kept by its rank (`Part::rank`, what CFM's rules
  read first): 0, a file PHP reads on which CFM's rule 419 blocks the
  request (`cfm_body::rule419`, a copy of `cfm_waf`'s, both run against
  `tests/fixtures/rule419.txt`); 1, any other file PHP reads with evidence
  (a marker, a name marker, `~mm`); up to `Limits::max_evidence_files`
  (500) in each of their places (`Part::place`), and the first
  file rule 418 blocks on even when files only 419 blocks on took the places
  of rank 0; 2, PHP in the content (an opening tag, the short
  tag, a webshell's name, or a call next to a superglobal), up to
  `Limits::max_evidence_parts` (32); 3, other evidence, up to 16. Past those it is counted (`Facts::unkept_evidence`).
  Within rank 1 the files CFM's rule 418 blocks on come first
  (`cfm_body::rule418`, run against `tests/fixtures/rule418.txt`, which CFM's
  Lua wrote): 19 odd-looking files with long tokens once pushed a shell off
  the line, and its block became a log line. A part found only inside a
  cancelled file (`Part::inside`) is counted apart and written after the
  others of its place, so it displaces none.
  Padding a body with hundreds of plain fields, or with cheap evidence the
  rules ignore (`a=$_SERVER`), must not hide a shell after them.
- `Facts::summary_max` fits the summary line into a budget (ngx_cfm's 4 KB)
  by dropping whole parts, highest rank first (plain fields, then plain
  files, then the evidence the rules ignore), rank 0 last; the tokens of
  the files PHP reads (ranks 0 and 1) become compact ones
  (`Part::token_compact`: name cut to 16 bytes, no declared type, 8
  markers at most, ~190 bytes) when they do not all fit whole, so the 20
  files of PHP's default always fit; with more (a host that raised
  `max_file_uploads`), one file of rank 0 goes first, then one that rule 418
  blocks on, then the rest by rank. One is all each rule needs, and a vhost
  that excludes 419 still has 418's (the fuzz target checks that one of each
  is always kept when its compact token fits). The kept parts stay in body
  order, and the line ends with `drop=<kept parts left out of the line>
  hidden=<parts with evidence not in the line: those dropped plus
  Facts::unkept_evidence>`. Cutting the line at 4 KB instead let ~100
  padding fields push a shell out of the facts CFM's rules read
  (`tests/summary_budget.rs`).
- `Limits::php_max_file_uploads` is PHP's default, 20, in the crate;
  ngx_cfm passes `Limits::ALL_FILES` (no file is skipped by its number)
  unless `cfm_body_max_uploads` is set (`modules/ngx_cfm/README.md`). A host that raises `max_file_uploads`
  (earth's ea-php82 has 50, 2026-12-17; a directory's `.user.ini` or
  `.htaccess` can too) reads files a scanner at 20 takes for skipped,
  unread: a shell sent as the 21st file had no markers and no `~mm` in the
  facts.
- Dependencies are pinned exactly (`aho-corasick`, `memchr`; `serde_json`
  for tests only). In the package build they come from `ngx_cfm`'s
  `Cargo.lock`, vendored by `tools/fetch-sources.sh`.
