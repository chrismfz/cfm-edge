//! Streaming request-body facts for cfm-edge.
//!
//! A request body arrives in chunks of any size. [`Scanner`] reads them one at
//! a time, keeps its state across chunk boundaries and, at [`Scanner::finish`],
//! returns [`Facts`] about the WHOLE body:
//!
//! * multipart: every part (file or field, name, extension, declared type, the
//!   class of its first bytes, its size, a declared binary class its bytes are
//!   not), read the way PHP's rfc1867 parser reads it;
//! * urlencoded: every field (name, decoded size, class), decoded the way PHP
//!   decodes it, so a marker split by `%`-escapes is still one marker;
//! * any other body: one part, the raw bytes;
//! * the attack markers ([`markers`]) found in each part / field that the
//!   policy scans, by one Aho-Corasick pass per part whose state survives the
//!   chunk boundaries.
//!
//! What to scan and what to hand to ClamAV is [`Policy`]: a table, filled from
//! the fleet's `kind=parts` reading, not a decision of the parser.
//!
//! Nothing here allocates per byte, nothing panics on input (every index is
//! checked; the property tests feed random bytes), and the work is linear in
//! the body: one pass, bounded state per part, the part list capped.
//!
//! Not wired into nginx yet (`docs/ROADMAP.md` §9f in CFM: shadow beside the
//! Lua `kind=parts` / `kind=markers` lines first).

#![deny(unsafe_code)]

#[allow(unsafe_code)]
pub mod ffi;
pub mod magic;
pub mod markers;

use magic::{Class, MAGIC_LEN};
use markers::{Matcher, Needles};
use std::fmt::Write as _;

/// Limits; each one is a bound on memory or on the facts kept, never on the
/// bytes read (the whole body is always read).
#[derive(Clone, Debug)]
pub struct Limits {
    /// Parts / fields whose facts are kept; past it they are counted only,
    /// but for a part with evidence (`Part::evidence`), kept up to
    /// `max_evidence_parts` more.
    pub max_parts: usize,
    /// Parts with evidence kept past `max_parts` (`Part::rank`): a file PHP
    /// reads with evidence (ranks 0 and 1, at most `php_max_file_uploads`)
    /// always; a part with PHP in it (rank 2) up to this many; other evidence
    /// (rank 3) up to half of it. Padding a body with hundreds of plain fields, or
    /// with evidence the rules do not act on, must not hide a shell after
    /// them. Past their caps they are counted (`Facts::unkept_evidence`).
    pub max_evidence_parts: usize,
    /// PHP's max_file_uploads (default 20): past it PHP uploads no file, and
    /// reads none. A php.ini, a pool or a directory's `.user.ini` /
    /// `.htaccess` raises it (PHP_INI_PERDIR; earth's ea-php82: 50), and
    /// then PHP reads files the scanner would skip: ngx_cfm sets it from
    /// `cfm_body_max_uploads`, default 1000, the most it takes.
    pub php_max_file_uploads: u32,
    /// Bytes of a field name kept.
    pub max_name: usize,
    /// The raw offset the WAF's rules read up to (`waf_body_max_len`): a marker
    /// ending past it is "past".
    pub window: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_parts: 256,
            max_evidence_parts: 32,
            php_max_file_uploads: 20,
            max_name: 256,
            window: 32768,
        }
    }
}

/// What the scanner does with a part of a class: scan it for markers, and / or
/// mark it for ClamAV. Every class is scanned but compressed archives (their
/// bytes hide nothing readable), since an image magic in front of PHP code is
/// a classic polyglot and the class is the sender's to choose; a hit in an
/// image is reported with its class, for a rule to weigh. Archives,
/// executables and documents go to ClamAV. Two rules from the fleet's
/// `kind=parts` reading (2026-12-15) sit on top, in `decide`: a script's name
/// or declared type (`.php`, `application/x-php`, ..., `shell.php.jpg`,
/// `.user.ini`) is always scanned and sent to ClamAV, whatever the magic; and
/// in a known binary format `php_echo` (`<?=`, a chance match in compressed
/// bytes) counts only when PHP follows it (`markers::PHP_ECHO_V`).
#[derive(Clone, Debug)]
pub struct Policy {
    pub scan: Vec<Class>,
    pub clamav: Vec<Class>,
}

impl Default for Policy {
    fn default() -> Self {
        use Class::*;
        Policy {
            scan: Class::ALL
                .iter()
                .copied()
                .filter(|c| !matches!(c, Zip | Gzip | Bzip2 | Xz | Rar | SevenZ))
                .collect(),
            clamav: vec![
                Zip, Gzip, Bzip2, Xz, Rar, SevenZ, Pdf, Ole, Rtf, Elf, Exe, Php, Bin,
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Multipart,
    Urlencoded,
    Raw,
}

/// One marker in one part: its first end offset in the part's decoded bytes,
/// the raw body offset of that end (exact for multipart and raw, the escape's
/// position for urlencoded), how many times it occurred, and whether any
/// occurrence ended past `Limits::window` in the raw body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: u16,
    pub first_end: u64,
    pub raw_end: u64,
    pub count: u32,
    /// Some occurrence of this marker in this part ended past the window:
    /// what the rules that read the first `window` bytes cannot see. The
    /// summary writes it as `+past_<marker>` after the markers (`pm=1`).
    pub past: bool,
}

impl Hit {
    pub fn name(&self) -> &'static str {
        markers::name(self.id)
    }
}

/// One multipart part or urlencoded field (or the whole raw body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// A multipart part with a `filename` parameter.
    pub file: bool,
    /// The field name as sent (decoded for urlencoded), cut at `max_name`.
    pub name: Vec<u8>,
    /// The name PHP registers at the top level (`$_POST` / `$_FILES` key);
    /// None when PHP registers nothing (an empty name).
    pub php_key: Option<Vec<u8>>,
    /// PHP registers it as an array (`a[]`, `a[x]`): read from the whole
    /// name, not the cut `name`.
    pub php_array: bool,
    /// The file name's basename as PHP stores it (`$_FILES[..]['name']`).
    pub filename: Option<Vec<u8>>,
    /// The filename parameter was sent empty: PHP's UPLOAD_ERR_NO_FILE, the
    /// content is not read (size 0).
    pub no_file: bool,
    /// Its extension, lowercased.
    pub ext: Option<String>,
    /// The declared Content-Type of the part, lowercased, no parameters.
    pub ct: Option<String>,
    pub class: Class,
    /// Decoded bytes.
    pub size: u64,
    /// Raw body offset of the first content byte.
    pub raw_start: u64,
    /// The scan ended inside it (no closing delimiter).
    pub open: bool,
    /// The extension (first) or declared type promises a group its bytes are
    /// not: a binary one (a `.jpg` that is a zip), or a script's (a `.php`
    /// that is a JPEG).
    pub mismatch: bool,
    pub scanned: bool,
    pub clamav: bool,
    pub hits: Vec<Hit>,
    /// Markers in the part's names: the field name (urlencoded: the decoded
    /// key), the filename, the declared Content-Type, as PHP stores them.
    pub name_hits: Vec<Hit>,
}

impl Part {
    /// What a rule reads in a part: a marker in its content or its names, or
    /// bytes that are not what its name or declared type says. A part with
    /// evidence is kept past `max_parts` and is the last a summary drops.
    pub fn evidence(&self) -> bool {
        !self.hits.is_empty() || !self.name_hits.is_empty() || self.mismatch
    }

    /// Which parts a long body keeps first, and a summary drops last (0
    /// first). 0: a file PHP reads on which CFM's rule 419 blocks the
    /// request (`rule419`): one such part in the facts is enough, and a
    /// decoy that also qualifies blocks the request itself. 1: any other
    /// file PHP reads (`php_key`, not empty) with evidence. PHP reads at
    /// most `php_max_file_uploads` files, so ranks 0 and 1 are bounded
    /// whatever the sender does. 2: PHP context in the content (an opening
    /// tag, the short tag, a webshell's name) or a call next to a request
    /// superglobal, what rule 418 reads. 3: other evidence (a lone
    /// `$_SERVER`, `base64_decode`, a name marker, `~mm` on a non-script).
    /// 4: a plain file, or a part sent to ClamAV or left open. 5: a plain
    /// field. Ranking by what the rules read keeps a sender's cheap decoys
    /// (2026-12-17 review: 200 `a=$_SERVER` fields; 63 long-token files on a
    /// host whose PHP reads 64) from crowding out a shell.
    pub fn rank(&self) -> u8 {
        if self.evidence() {
            // a file PHP reads: stored (php_key), not empty (no_file is not
            // read and not counted against max_file_uploads, so it would
            // leave these ranks unbounded: found by the fuzzer)
            if self.file && self.php_key.is_some() && !self.no_file {
                if self.rule419() {
                    0
                } else {
                    1
                }
            } else if self.php_evidence() {
                2
            } else {
                3
            }
        } else if self.file || self.clamav || self.open {
            4
        } else {
            5
        }
    }

    /// CFM's rule 419 on this part (`rule419`), a file part only.
    pub fn rule419(&self) -> bool {
        if !self.file {
            return false;
        }
        let hits: Vec<&str> = self.hits.iter().map(|h| h.name()).collect();
        rule419(self.class.name(), self.ext.as_deref(), self.mismatch, &hits)
    }

    fn php_evidence(&self) -> bool {
        let names = || self.hits.iter().map(|h| h.name());
        names().any(php_context) || (names().any(php_call) && names().any(|n| n.starts_with("sg_")))
    }

    /// The part's summary token.
    pub fn token(&self) -> String {
        part_tok(self)
    }

    /// A shorter token for a file PHP reads (ranks 0 and 1) when the full
    /// ones do not fit:
    /// the name cut to 16 bytes, no declared type (the rules read `~mm`,
    /// not the type), no name markers, and at most 8 content markers, PHP
    /// context first, then calls, then superglobals, and at most three
    /// `past_` entries for the markers kept. Bounded (~250 bytes); with more
    /// files than fit in 4 KB, rank 0 (the files rule 419 blocks on) goes
    /// first, and one of them is all the rule needs.
    pub fn token_compact(&self) -> String {
        let names: Vec<&'static str> = self.hits.iter().map(|h| h.name()).collect();
        let mut hits: Vec<&'static str> = Vec::new();
        let mut take = |n: &'static str| {
            if hits.len() < 8 && !hits.contains(&n) {
                hits.push(n);
            }
        };
        // first what rule 419 decides on (rule419): one context marker that
        // counts alone (not the short tag; `<?=` only next to a call or a
        // superglobal), one call, one superglobal. Filled in plain order
        // (context, calls, superglobals) the eight slots could go to the short
        // tag and seven calls and drop the superglobal a call+superglobal
        // POLYGLOT needs (independent review, 2026-12-18).
        let call = names.iter().any(|n| php_call(n));
        let sg = names.iter().any(|n| n.starts_with("sg_"));
        // of each kind, one that ended past the window first: a part whose
        // `<?php` comes after 32 KB of webshell names must keep its
        // `past_php_tag` (independent review, 2026-12-20)
        let past = |n: &str| self.hits.iter().any(|h| h.past && h.name() == n);
        let pick = |ok: &dyn Fn(&str) -> bool| -> Option<&'static str> {
            names
                .iter()
                .find(|n| ok(n) && past(n))
                .or_else(|| names.iter().find(|n| ok(n)))
                .copied()
        };
        if let Some(n) = pick(&|n: &str| {
            let echo = matches!(n, "php_echo" | "php_echo_pct");
            n != "php_short" && php_context(n) && (!echo || call || sg)
        }) {
            take(n);
        }
        if let Some(n) = pick(&|n: &str| php_call(n)) {
            take(n);
        }
        if let Some(n) = pick(&|n: &str| n.starts_with("sg_")) {
            take(n);
        }
        for pass in 0..4 {
            for &n in &names {
                let ok = match pass {
                    0 => php_context(n),
                    1 => php_call(n),
                    2 => n.starts_with("sg_"),
                    _ => !(php_context(n) || php_call(n) || n.starts_with("sg_")),
                };
                if ok {
                    take(n);
                }
            }
        }
        let mut s = format!(
            "{}:{}:{}:-:{}:{}{}{}{}",
            if self.file { 'F' } else { 'f' },
            tok_n(&self.name, 16),
            self.ext
                .as_deref()
                .map(|e| format!(".{e}"))
                .unwrap_or("-".into()),
            self.class.name(),
            self.size,
            if self.open { "+" } else { "" },
            if self.mismatch { "~mm" } else { "" },
            if self.clamav { "~av" } else { "" },
        );
        if !hits.is_empty() {
            s.push('!');
            s.push_str(&hits.join("+"));
            // which of the kept markers ended past the window: at most three,
            // in the order kept (what rule 419 decides on first)
            for n in hits
                .iter()
                .filter(|n| self.hits.iter().any(|h| h.past && h.name() == **n))
                .take(3)
            {
                s.push_str("+past_");
                s.push_str(n);
            }
        }
        s
    }

    fn new(raw_start: u64) -> Part {
        Part {
            file: false,
            name: Vec::new(),
            php_key: None,
            php_array: false,
            filename: None,
            no_file: false,
            ext: None,
            ct: None,
            class: Class::Empty,
            size: 0,
            raw_start,
            open: false,
            mismatch: false,
            scanned: false,
            clamav: false,
            hits: Vec::new(),
            name_hits: Vec::new(),
        }
    }
}

/// The facts about a whole body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub enc: Encoding,
    /// Raw bytes read.
    pub bytes: u64,
    /// Parts / fields seen (kept ones are in `parts`, the rest only counted).
    pub n_parts: u64,
    pub parts: Vec<Part>,
    /// A multipart body whose header gives no boundary (the body's own first
    /// line is not used: PHP refuses such a body).
    pub no_boundary: bool,
    /// The last delimiter-like line seen was a closing one (`--b--`).
    pub closed: bool,
    /// A part's Content-Disposition had neither name nor filename: PHP calls
    /// the headers garbled and registers nothing from there on; the rest of
    /// the body is one nameless part.
    pub garbled: bool,
    /// Parts with no Content-Disposition (PHP skips them unread).
    pub skipped: u64,
    /// Markers in kept parts, counted per id over the whole body (parts past
    /// `max_parts` are scanned too, counted here only).
    pub totals: Vec<(u16, u32)>,
    /// Some marker ended past `Limits::window` in the raw body.
    pub past: bool,
    /// Parts with evidence past both `max_parts` and `max_evidence_parts`:
    /// counted, not kept (a summary reports them in `hidden=`).
    pub unkept_evidence: u64,
}

impl Facts {
    /// One line, the shape of the Lua `kind=parts_req` line, for logs and tests.
    pub fn summary(&self) -> String {
        let mut s = self.head();
        for p in &self.parts {
            s.push(' ');
            s.push_str(&part_tok(p));
        }
        s
    }

    /// The summary in at most `max` bytes (the head alone may be longer), for
    /// a log line with a size limit (ngx_cfm's `$cfm_body_facts`, 4 KB).
    /// Whole parts are dropped, never cut: plain fields first, then plain
    /// files, and parts with evidence (`Part::evidence`) last; the kept ones
    /// stay in body order. When anything is left out, ` drop=<parts left out>
    /// hidden=<of those, with evidence, plus Facts::unkept_evidence>` ends the
    /// line. A line that fits, with nothing unkept, is `summary()`.
    ///
    /// Cutting the line at the limit instead let ~100 padding fields push a
    /// `shell.php` sent as an image out of the line, where CFM's rules, which
    /// read only the parts the line lists, never saw it.
    pub fn summary_max(&self, max: usize) -> String {
        let toks: Vec<String> = self.parts.iter().map(part_tok).collect();
        let head = self.head();
        let full = head.len() + toks.iter().map(|t| t.len() + 1).sum::<usize>();
        if full <= max && self.unkept_evidence == 0 {
            let mut s = head;
            for t in &toks {
                s.push(' ');
                s.push_str(t);
            }
            return s;
        }
        // room for " drop=<u64> hidden=<u64>"
        const RESERVE: usize = " drop= hidden=".len() + 2 * 20;
        let room = max.saturating_sub(head.len() + RESERVE);
        let ranks: Vec<u8> = self.parts.iter().map(Part::rank).collect();
        // ranks 0 and 1 (the files PHP reads, php_max_file_uploads at most):
        // whole tokens when they all fit, compact ones otherwise, rank 0 (the
        // files rule 419 blocks on) first, so a sender's long decoy tokens
        // cannot push a shell out: the first compact token always fits
        let r0_full: usize = toks
            .iter()
            .zip(&ranks)
            .filter(|(_, &r)| r <= 1)
            .map(|(t, _)| t.len() + 1)
            .sum();
        let mut out: Vec<Option<String>> = vec![None; toks.len()];
        let mut used = 0usize;
        for r in 0..6u8 {
            for (i, p) in self.parts.iter().enumerate() {
                if ranks[i] != r {
                    continue;
                }
                let t = if r <= 1 && r0_full >= room {
                    p.token_compact()
                } else {
                    toks[i].clone()
                };
                if used + t.len() < room {
                    used += t.len() + 1;
                    out[i] = Some(t);
                }
            }
        }
        let mut s = head;
        let (mut drop, mut hidden) = (0u64, self.unkept_evidence);
        for (i, t) in out.iter().enumerate() {
            match t {
                Some(t) => {
                    s.push(' ');
                    s.push_str(t);
                }
                None => {
                    drop += 1;
                    if self.parts[i].evidence() {
                        hidden += 1;
                    }
                }
            }
        }
        let _ = write!(s, " drop={drop} hidden={hidden}");
        s
    }

    fn head(&self) -> String {
        let enc = match self.enc {
            Encoding::Multipart => "mp",
            Encoding::Urlencoded => "ue",
            Encoding::Raw => "raw",
        };
        // pm=1: the parts mark the markers that ended past the window
        // (`+past_<marker>`); a part without one has none past (2026-12-20).
        // Only on past=1 lines: the others have nothing to mark.
        format!(
            "enc={} bytes={} n={} closed={} past={}{}",
            enc,
            self.bytes,
            self.n_parts,
            self.closed as u8,
            self.past as u8,
            if self.past { " pm=1" } else { "" }
        )
    }
}

/// One part's summary token.
fn part_tok(p: &Part) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "{}:{}:{}:{}:{}:{}{}{}{}{}",
        if p.file { 'F' } else { 'f' },
        tok(&p.name),
        p.ext
            .as_deref()
            .map(|e| format!(".{e}"))
            .unwrap_or("-".into()),
        p.ct.as_deref().map(ct_tok).unwrap_or("-".into()),
        p.class.name(),
        p.size,
        if p.open { "+" } else { "" },
        if p.mismatch { "~mm" } else { "" },
        if p.clamav { "~av" } else { "" },
        if p.hits.is_empty() {
            String::new()
        } else {
            // the markers, then `past_<marker>` for each that ended past the
            // window: an older reader takes those for unknown markers and
            // reads the rest as before
            format!(
                "!{}",
                p.hits
                    .iter()
                    .map(|h| h.name().to_string())
                    .chain(
                        p.hits
                            .iter()
                            .filter(|h| h.past)
                            .map(|h| format!("past_{}", h.name()))
                    )
                    .collect::<Vec<_>>()
                    .join("+")
            )
        }
    );
    if !p.name_hits.is_empty() {
        let _ = write!(
            s,
            "!name:{}",
            p.name_hits
                .iter()
                .map(|h| h.name())
                .collect::<Vec<_>>()
                .join("+")
        );
    }
    s
}

/// A part's declared Content-Type as one summary field, cleaned as the Lua
/// line cleans it (`cfm_body_facts.lua`, `tok(p.ct, 60)`) so the two compare
/// field for field: the sender writes it, so anything but `[A-Za-z0-9._-[]/+]`
/// becomes `_` (a `:` would split the field, a space the line), cut at 60
/// bytes. `Part::ct` keeps the value as sent.
fn ct_tok(ct: &str) -> String {
    tok_n(ct.as_bytes(), 60)
}

/// CFM's rule 419 (`cfm_waf_detectors.lua` `detect_body_facts_disguise`) on
/// one file part, given what its facts token says: DISGUISE, `~mm` on a
/// script extension; POLYGLOT, a binary format (CFM `BF_BINARY_CLASS`)
/// carrying PHP context (not the short tag; `<?=` only next to a call or a
/// superglobal) or a call next to a superglobal. A copy of the Lua: both
/// run `tests/fixtures/rule419.txt` (CFM keeps the same file), so a change
/// to one fails the other's test until both agree.
pub fn rule419(class: &str, ext: Option<&str>, mismatch: bool, hits: &[&str]) -> bool {
    if mismatch && ext.and_then(magic::ext_group) == Some(magic::Group::Script) {
        return true;
    }
    const BINARY: &[&str] = &[
        "jpeg", "png", "gif", "webp", "tiff", "ico", "pdf", "heif_mp4", "riff", "mkv", "mp3",
        "ogg", "flac", "ole", "rtf",
    ];
    if !BINARY.contains(&class) {
        return false;
    }
    let call = hits.iter().any(|n| php_call(n));
    let sg = hits.iter().any(|n| n.starts_with("sg_"));
    let echo_ok = call || sg;
    let context = hits.iter().any(|n| {
        let echo = matches!(*n, "php_echo" | "php_echo_pct");
        *n != "php_short" && php_context(n) && (!echo || echo_ok)
    });
    context || (call && sg)
}

/// Rule 418's PHP context markers (CFM `BF_PHP_CONTEXT`), listed as the Lua
/// lists them: a new `ws_*` marker counts only once both sides name it.
pub fn php_context(n: &str) -> bool {
    matches!(
        n,
        "php_tag"
            | "php_echo"
            | "php_tag_pct"
            | "php_echo_pct"
            | "php_tag_json"
            | "php_tag_json2"
            | "php_short"
            | "ws_b374k"
            | "ws_c99"
            | "ws_r57"
            | "ws_indoxploit"
            | "ws_0byt3m1n1"
            | "ws_weevely"
    )
}

/// The calls a shell runs (CFM `BF_PHP_CALLS`).
pub fn php_call(n: &str) -> bool {
    matches!(
        n,
        "eval"
            | "assert"
            | "create_func"
            | "shell_exec"
            | "passthru"
            | "system"
            | "proc_open"
            | "fput_contents"
            | "move_upload"
            | "gzinflate"
            | "str_rot13"
            | "php_wrapper"
            | "phar"
            | "expect"
    )
}

fn tok(b: &[u8]) -> String {
    tok_n(b, 40)
}

/// One summary token: `[A-Za-z0-9._-[]/+]`, anything else `_`, at most `max` bytes.
fn tok_n(b: &[u8], max: usize) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter()
        .take(max)
        .map(|&c| {
            if c.is_ascii_alphanumeric() || b"._-[]/+".contains(&c) {
                c as char
            } else {
                '_'
            }
        })
        .collect()
}

// ── the content sink: class, markers, size of the part being read ──────────

struct Sink {
    part: Part,
    head: Vec<u8>,
    head_raw: Vec<u64>, // the raw offset of each head byte (urlencoded: of its last raw byte)
    decided: bool,
    matcher: Option<Matcher>,
    /// A binary part with no script name: a bare `<?=` is chance bytes here.
    weak_off: bool,
}

impl Sink {
    fn new(raw_start: u64) -> Sink {
        Sink {
            part: Part::new(raw_start),
            head: Vec::new(),
            head_raw: Vec::new(),
            decided: false,
            matcher: None,
            weak_off: false,
        }
    }
}

/// The streaming scanner. Feed it the body's chunks in order, then `finish`.
pub struct Scanner<'a> {
    needles: &'a Needles,
    limits: Limits,
    policy: Policy,
    facts: Facts,
    raw_pos: u64,
    sink: Option<Sink>,
    totals: [u32; markers::COUNT],
    st: State,
    /// Parts kept past `max_parts` at rank 1 and 2.
    extra: [usize; 2],
}

enum State {
    Raw,
    Mp(Box<Mp>),
    Ue(Ue),
}

impl<'a> Scanner<'a> {
    /// `content_type` is the request's Content-Type header (any case).
    pub fn new(
        needles: &'a Needles,
        content_type: &[u8],
        limits: Limits,
        policy: Policy,
    ) -> Scanner<'a> {
        let ct = sapi_media_type(content_type);
        let (enc, st) = if ct == b"multipart/form-data" {
            match boundary_of(content_type) {
                Some(b) => (Encoding::Multipart, State::Mp(Box::new(Mp::new(b)))),
                None => (Encoding::Multipart, State::Raw),
            }
        } else if ct == b"application/x-www-form-urlencoded" {
            (Encoding::Urlencoded, State::Ue(Ue::new()))
        } else {
            (Encoding::Raw, State::Raw)
        };
        let mut sc = Scanner {
            needles,
            limits,
            policy,
            facts: Facts {
                enc,
                bytes: 0,
                n_parts: 0,
                parts: Vec::new(),
                no_boundary: false,
                closed: false,
                garbled: false,
                skipped: 0,
                totals: Vec::new(),
                past: false,
                unkept_evidence: 0,
            },
            raw_pos: 0,
            sink: None,
            totals: [0; markers::COUNT],
            st,
            extra: [0; 2],
        };
        if matches!(sc.st, State::Raw) {
            if enc == Encoding::Multipart {
                sc.facts.no_boundary = true;
            }
            sc.open_part(0);
        }
        sc
    }

    /// Feed the next chunk.
    pub fn feed(&mut self, chunk: &[u8]) {
        let base = self.raw_pos;
        self.raw_pos += chunk.len() as u64;
        self.facts.bytes = self.raw_pos;
        let mut st = std::mem::replace(&mut self.st, State::Raw);
        match &mut st {
            State::Raw => self.content(chunk, base),
            State::Mp(mp) => mp.feed(self, chunk, base),
            State::Ue(ue) => ue.feed(self, chunk, base),
        }
        self.st = st;
    }

    /// The facts about everything fed.
    pub fn finish(mut self) -> Facts {
        let mut st = std::mem::replace(&mut self.st, State::Raw);
        match &mut st {
            State::Raw => {}
            State::Mp(mp) => mp.finish(&mut self),
            State::Ue(ue) => ue.finish(&mut self),
        }
        if let Some(s) = self.sink.take() {
            let open = matches!(&st, State::Mp(m) if matches!(m.st, MpState::Content { .. }));
            self.close_part(s, open);
        }
        self.facts.totals = self
            .totals
            .iter()
            .enumerate()
            .filter(|(_, &n)| n > 0)
            .map(|(i, &n)| (i as u16, n))
            .collect();
        self.facts
    }

    // A new part / field whose content starts at raw offset `raw_start`.
    fn open_part(&mut self, raw_start: u64) -> &mut Part {
        if let Some(s) = self.sink.take() {
            self.close_part(s, false);
        }
        self.facts.n_parts += 1;
        self.sink = Some(Sink::new(raw_start));
        &mut self.sink.as_mut().unwrap().part
    }

    fn close_part(&mut self, mut s: Sink, open: bool) {
        if !s.decided {
            self.decide(&mut s);
        }
        let p = &mut s.part;
        p.open = open;
        let by_ext = p.ext.as_deref().and_then(magic::ext_group);
        let by_ct = p.ct.as_deref().and_then(magic::ct_group);
        if let Some(w) = by_ext.or(by_ct) {
            if p.size > 0 && p.class.group() != Some(w) {
                p.mismatch = true;
            }
        }
        // A script name over script bytes agrees with itself, but a binary
        // type declared for it is the classic disguise (`shell.php` sent as
        // `image/jpeg` to pass a type check): that promise is broken too.
        if p.size > 0
            && by_ext == Some(magic::Group::Script)
            && p.class.group() == Some(magic::Group::Script)
            && by_ct.is_some_and(magic::Group::binary)
        {
            p.mismatch = true;
        }
        if self.facts.parts.len() < self.limits.max_parts {
            self.facts.parts.push(s.part);
            return;
        }
        // past the cap: what the rules read first, decoys last (Part::rank)
        let keep = match s.part.rank() {
            0 | 1 => true,
            2 => self.extra[0] < self.limits.max_evidence_parts,
            3 => self.extra[1] < self.limits.max_evidence_parts / 2,
            _ => false,
        };
        if keep {
            match s.part.rank() {
                2 => self.extra[0] += 1,
                3 => self.extra[1] += 1,
                _ => {}
            }
            self.facts.parts.push(s.part);
        } else if s.part.evidence() {
            self.facts.unkept_evidence += 1;
        }
    }

    // The class is known (MAGIC_LEN bytes, or the part ended): decide the
    // policy and replay the head through the matcher.
    fn decide(&mut self, s: &mut Sink) {
        s.decided = true;
        s.part.class = magic::classify(&s.head);
        s.part.scanned = self.policy.scan.contains(&s.part.class);
        s.part.clamav = self.policy.clamav.contains(&s.part.class);
        // A script's name or declared type is what a web server runs, so it
        // outranks any magic: an image's bytes under a `.php` name (a PHP
        // payload in a JPEG) are scanned and go to ClamAV like PHP.
        let script = s.part.ext.as_deref().and_then(magic::ext_group) == Some(magic::Group::Script)
            || s.part.ct.as_deref().and_then(magic::ct_group) == Some(magic::Group::Script)
            || s.part.filename.as_deref().is_some_and(magic::script_name);
        if script {
            s.part.scanned = true;
            s.part.clamav = true;
        }
        // In a known binary format a bare `<?=` is a chance match: there it
        // counts only verified (PHP follows it); the strong markers
        // (`<?php`, `system(`, ...) still count as they are, an image magic
        // in front of PHP being a classic polyglot.
        s.weak_off = !script
            && (s.part.class.group().is_some_and(magic::Group::binary)
                || matches!(s.part.class, Class::Ole | Class::Elf | Class::Exe));
        if s.part.scanned {
            s.matcher = Some(Matcher::new(self.needles));
            let head = std::mem::take(&mut s.head);
            let raw = std::mem::take(&mut s.head_raw);
            for (j, &b) in head.iter().enumerate() {
                self.match_bytes(
                    s,
                    &[b],
                    j as u64,
                    raw.get(j).copied().unwrap_or(s.part.raw_start),
                );
            }
        }
        s.head = Vec::new();
        s.head_raw = Vec::new();
    }

    fn match_bytes(&mut self, s: &mut Sink, bytes: &[u8], dec_base: u64, raw_base: u64) {
        let window = self.limits.window;
        let needles = self.needles;
        let totals = &mut self.totals;
        let mut past = false;
        let weak_off = s.weak_off;
        if let Some(m) = s.matcher.as_mut() {
            let hits = &mut s.part.hits;
            m.feed(needles, bytes, |id, i| {
                // one of the two forms of `<?=` counts: in a known binary
                // format only the verified one, elsewhere only the bare one
                let skip = if weak_off {
                    id == markers::PHP_ECHO
                } else {
                    id == markers::PHP_ECHO_V
                };
                if skip {
                    return;
                }
                let end = dec_base + i as u64 + 1;
                let raw_end = raw_base + i as u64 + 1;
                let beyond = raw_end > window;
                if beyond {
                    past = true;
                }
                if let Some(t) = totals.get_mut(id as usize) {
                    *t = t.saturating_add(1);
                }
                match hits.iter_mut().find(|h| h.id == id) {
                    Some(h) => {
                        h.count = h.count.saturating_add(1);
                        h.past |= beyond;
                    }
                    None => hits.push(Hit {
                        id,
                        first_end: end,
                        raw_end,
                        count: 1,
                        past: beyond,
                    }),
                }
            });
        }
        if past {
            self.facts.past = true;
        }
    }

    /// Content bytes of the current part: `raw_base` is the raw offset of
    /// `bytes[0]` (contiguous: multipart and raw bodies).
    fn content(&mut self, bytes: &[u8], raw_base: u64) {
        let Some(mut s) = self.sink.take() else {
            return;
        };
        let mut bytes = bytes;
        let mut raw_base = raw_base;
        if !s.decided {
            let need = MAGIC_LEN - s.head.len();
            let take = need.min(bytes.len());
            s.head.extend_from_slice(&bytes[..take]);
            s.head_raw.extend((0..take as u64).map(|j| raw_base + j));
            s.part.size += take as u64;
            bytes = &bytes[take..];
            raw_base += take as u64;
            if s.head.len() >= MAGIC_LEN {
                self.decide(&mut s);
            }
        }
        if !bytes.is_empty() {
            let dec_base = s.part.size;
            s.part.size += bytes.len() as u64;
            if s.matcher.is_some() {
                self.match_bytes(&mut s, bytes, dec_base, raw_base);
            }
        }
        self.sink = Some(s);
    }
}

// ── media type, boundary ───────────────────────────────────────────────────

fn media_type(ct: &[u8]) -> String {
    let s = String::from_utf8_lossy(ct).to_ascii_lowercase();
    s.trim_start()
        .split(|c: char| c == ';' || c.is_ascii_whitespace())
        .next()
        .unwrap_or("")
        .to_string()
}

/// The media type as PHP's SAPI picks the POST handler: the Content-Type cut
/// at its first ';', ',' or space, lowercased, compared exactly (a tab or a
/// leading space is part of it).
fn sapi_media_type(ct: &[u8]) -> Vec<u8> {
    // an HTTP server hands PHP the value without its leading white space
    // (nginx, php -S): drop it here too
    let skip = ct
        .iter()
        .position(|&c| c != b' ' && c != b'\t')
        .unwrap_or(ct.len());
    let ct = &ct[skip..];
    let end = ct
        .iter()
        .position(|&c| matches!(c, b';' | b',' | b' '))
        .unwrap_or(ct.len());
    let t = &ct[..end];
    let t = match memchr::memchr(0, t) {
        Some(p) => &t[..p],
        None => t,
    };
    t.to_ascii_lowercase()
}

/// The boundary of a multipart Content-Type, as rfc1867_post_handler reads it:
/// the first "boundary" (case-sensitive; only if there is none, any case),
/// then the first '=' after it; a quoted value up to its closing quote (none:
/// invalid), else up to ',' or ';'. It may be empty (the delimiter is then
/// "--"). Case is kept: PHP matches the boundary byte for byte. None also for
/// a boundary holding an LF, or over 64 KB (no HTTP header carries either).
pub fn boundary_of(ct: &[u8]) -> Option<Vec<u8>> {
    let ct = match memchr::memchr(0, ct) {
        Some(p) => &ct[..p],
        None => ct,
    };
    let at = memchr::memmem::find(ct, b"boundary")
        .or_else(|| memchr::memmem::find(&ct.to_ascii_lowercase(), b"boundary"))?;
    let eq = memchr::memchr(b'=', &ct[at..])?;
    let rest = &ct[at + eq + 1..];
    let v: &[u8] = if rest.first() == Some(&b'"') {
        let r = &rest[1..];
        &r[..memchr::memchr(b'"', r)?]
    } else {
        let end = rest
            .iter()
            .position(|&c| c == b',' || c == b';')
            .unwrap_or(rest.len());
        &rest[..end]
    };
    if v.len() > 65536 || v.contains(&b'\n') {
        return None;
    }
    Some(v.to_vec())
}

// ── multipart ──────────────────────────────────────────────────────────────
//
// PHP 8.3 main/rfc1867.c, as this mirrors it:
// * lines are read from a buffer of `bufsize` bytes (5120, or the boundary's
//   length + 6 if more): a line ends at an LF within `bufsize` bytes of its
//   start (one CR right before the LF dropped), else the first `bufsize` bytes
//   are a line of their own; a line is a C string (cut at its first NUL);
// * before each part's headers PHP skips lines until one EQUALS "--boundary"
//   (find_boundary: strcmp, so "--boundary--" and "--boundaryX" are skipped);
// * a header line with a ':' (and no white space in front) starts a header;
//   any other line continues the header before it, or is ignored when there
//   is none; an empty line ends the block; PHP keeps every header, whole;
// * the first Content-Disposition decides: none, the part is skipped; a name
//   and no filename is a field; else a file: past max_file_uploads, or after
//   a name whose brackets do not close, no file is uploaded (the flag is
//   never reset); neither name nor filename, PHP calls the headers garbled
//   and reads no further; a missing name is an anonymous index; an empty
//   filename is not read (UPLOAD_ERR_NO_FILE);
// * the content ends at the first "\n--boundary" (a prefix: "\n--boundaryX"
//   ends it too), or at the end of the body when its last bytes are the start
//   of one; the CR before it is not content.

enum MpState {
    /// Lines until one equals the delimiter.
    Seek,
    Headers,
    /// Content; `m` bytes of "\n--boundary" matched, `cr` a held-back CR.
    Content {
        m: usize,
        cr: bool,
    },
    /// After garbled headers: PHP reads no further; the rest is one raw part
    /// PHP never registers (no name), still classified and scanned.
    Tail,
}

/// Which header the last header line opened (continuation lines go to it).
#[derive(Clone, Copy, PartialEq)]
enum Cur {
    None,
    Cd,
    Ct,
    Other,
}

struct Mp {
    delim: Vec<u8>,    // "--" + boundary
    nl_delim: Vec<u8>, // "\n--" + boundary
    bufsize: usize,
    st: MpState,
    line: Vec<u8>, // the current line, raw, at most `bufsize` bytes
    cur: Cur,
    cd_seen: bool,
    ct_seen: bool,
    cd: Cd,
    ct: Vec<u8>,
    anon: u32,
    skip: bool,
    uploads: u32,
}

impl Mp {
    fn new(b: Vec<u8>) -> Mp {
        let mut delim = b"--".to_vec();
        delim.extend_from_slice(&b);
        let mut nl_delim = b"\n".to_vec();
        nl_delim.extend_from_slice(&delim);
        Mp {
            bufsize: (b.len() + 6).max(5120),
            delim,
            nl_delim,
            st: MpState::Seek,
            line: Vec::new(),
            cur: Cur::None,
            cd_seen: false,
            ct_seen: false,
            cd: Cd::default(),
            ct: Vec::new(),
            anon: 0,
            skip: false,
            uploads: 0,
        }
    }

    /// Take bytes of the current line from `rest`: Some(lf) when the line is
    /// complete (`lf`: it ended at an LF, which was consumed), with the bytes
    /// consumed.
    fn take_line(&mut self, rest: &[u8]) -> (usize, Option<bool>) {
        let room = self.bufsize.saturating_sub(self.line.len());
        let look = &rest[..room.min(rest.len())];
        if let Some(p) = memchr::memchr(b'\n', look) {
            self.line.extend_from_slice(&look[..p]);
            return (p + 1, Some(true));
        }
        self.line.extend_from_slice(look);
        let done = self.line.len() >= self.bufsize;
        (look.len(), if done { Some(false) } else { None })
    }

    fn feed(&mut self, sc: &mut Scanner, chunk: &[u8], base: u64) {
        let mut i = 0;
        while i < chunk.len() {
            match &mut self.st {
                MpState::Seek => {
                    let (n, done) = self.take_line(&chunk[i..]);
                    i += n;
                    if let Some(lf) = done {
                        let line = std::mem::take(&mut self.line);
                        self.seek_line(sc, c_line(&line, lf));
                        self.line = line;
                        self.line.clear();
                    }
                }
                MpState::Headers => {
                    let (n, done) = self.take_line(&chunk[i..]);
                    i += n;
                    if let Some(lf) = done {
                        let line = std::mem::take(&mut self.line);
                        self.header_line(sc, c_line(&line, lf), base + i as u64);
                        self.line = line;
                        self.line.clear();
                    }
                }
                MpState::Tail => {
                    sc.content(&chunk[i..], base + i as u64);
                    i = chunk.len();
                }
                MpState::Content { m, cr } => {
                    if *m == 0 {
                        // fast path: everything up to the next LF is content
                        let rest = &chunk[i..];
                        match memchr::memchr(b'\n', rest) {
                            None => {
                                Mp::emit(sc, rest, base + i as u64, cr);
                                i = chunk.len();
                            }
                            Some(p) => {
                                Mp::emit(sc, &rest[..p], base + i as u64, cr);
                                i += p + 1;
                                *m = 1;
                            }
                        }
                        continue;
                    }
                    let b = chunk[i];
                    let k = *m;
                    if self.nl_delim.get(k) == Some(&b) {
                        i += 1;
                        if k + 1 == self.nl_delim.len() {
                            // the part ended; the held CR was the line end's.
                            // The rest of this line is find_boundary's.
                            sc.end_part();
                            self.line.clear();
                            self.line.extend_from_slice(&self.delim);
                            self.st = MpState::Seek;
                        } else {
                            *m = k + 1;
                        }
                    } else {
                        // not a delimiter: the held CR, the LF and the matched
                        // prefix were content; this byte is looked at again
                        // ('\n' is not in the boundary, so a new match can only
                        // start at one)
                        let pos = base + i as u64 - k as u64;
                        Mp::emit(sc, &self.nl_delim[..k], pos, cr);
                        *m = 0;
                    }
                }
            }
        }
    }

    fn seek_line(&mut self, sc: &mut Scanner, line: &[u8]) {
        if line == &self.delim[..] {
            sc.facts.closed = false;
            self.cur = Cur::None;
            self.cd_seen = false;
            self.ct_seen = false;
            self.cd = Cd::default();
            self.ct.clear();
            self.st = MpState::Headers;
        } else if line.len() >= self.delim.len() + 2
            && line.starts_with(&self.delim)
            && &line[self.delim.len()..self.delim.len() + 2] == b"--"
        {
            sc.facts.closed = true;
        }
    }

    // One header line (as PHP sees it); `next` is the raw offset after it.
    fn header_line(&mut self, sc: &mut Scanner, line: &[u8], next: u64) {
        if line.is_empty() {
            self.end_headers(sc, next);
            return;
        }
        let colon = if is_space(line[0]) {
            None
        } else {
            memchr::memchr(b':', line)
        };
        match colon {
            Some(c) => {
                let key = &line[..c];
                let mut v = &line[c + 1..];
                while v.first().is_some_and(|&b| is_space(b)) {
                    v = &v[1..];
                }
                self.end_value(sc);
                self.cur = if key.eq_ignore_ascii_case(b"content-disposition") && !self.cd_seen {
                    self.cd_seen = true;
                    Cur::Cd
                } else if key.eq_ignore_ascii_case(b"content-type") && !self.ct_seen {
                    self.ct_seen = true;
                    self.cd.names.reset(sc.needles);
                    Cur::Ct
                } else {
                    Cur::Other
                };
                self.value(sc, v);
            }
            None => self.value(sc, line), // a continuation (or nothing, with no header yet)
        }
    }

    // Bytes of the current header's value.
    fn value(&mut self, sc: &mut Scanner, v: &[u8]) {
        match self.cur {
            Cur::Cd => self.cd.feed(sc.needles, v),
            Cur::Ct => {
                // PHP keeps it whole ($_FILES[..]['type']): its start for the
                // facts, every byte for the markers
                let room = 256usize.saturating_sub(self.ct.len());
                self.ct.extend_from_slice(&v[..room.min(v.len())]);
                self.cd.names.feed(sc.needles, v);
            }
            Cur::None | Cur::Other => {}
        }
    }

    // The current header's value is complete.
    fn end_value(&mut self, sc: &mut Scanner) {
        if self.cur == Cur::Cd {
            self.cd.end(sc.needles);
        }
        if self.cur == Cur::Ct {
            self.cd.names.reset(sc.needles);
        }
    }

    // The header block ended (content starts at raw offset `raw_start`).
    fn end_headers(&mut self, sc: &mut Scanner, raw_start: u64) {
        self.end_value(sc);
        self.cur = Cur::None;
        if !self.cd_seen {
            sc.facts.skipped += 1;
            self.st = MpState::Seek;
            return;
        }
        let cd = std::mem::take(&mut self.cd);
        let max_name = sc.limits.max_name;
        let max_uploads = sc.limits.php_max_file_uploads;
        let ct = Some(media_type(&self.ct)).filter(|t| !t.is_empty());
        if cd.filename.is_none() && cd.name.is_some() {
            let name = cd.name.unwrap_or_default();
            let p = sc.open_part(raw_start);
            p.ct = ct;
            p.php_key = php_key(&name);
            p.php_array = php_is_array(&name);
            p.name = name[..name.len().min(max_name)].to_vec();
            p.name_hits = cd.names.hits;
            self.st = MpState::Content { m: 0, cr: false };
            return;
        }
        if self.uploads >= max_uploads {
            self.skip = true;
        }
        let Some(f) = cd.filename else {
            sc.facts.garbled = true;
            sc.open_part(raw_start).name_hits = cd.names.hits;
            self.st = MpState::Tail;
            return;
        };
        let (name, brackets_ok) = match cd.name {
            Some(n) => (n, cd.brackets_ok),
            None => {
                let n = self.anon.to_string().into_bytes();
                self.anon += 1;
                (n, true)
            }
        };
        if !self.skip && !brackets_ok {
            self.skip = true;
        }
        let p = sc.open_part(raw_start);
        p.file = true;
        p.ct = ct;
        p.php_key = if self.skip { None } else { php_key(&name) };
        p.php_array = php_is_array(&name);
        p.name = name[..name.len().min(max_name)].to_vec();
        p.no_file = f.is_empty();
        let base = php_basename(&f);
        p.ext = ext_of(&base);
        p.filename = Some(base[base.len().saturating_sub(max_name)..].to_vec());
        p.name_hits = cd.names.hits;
        // a skipped upload, or one with an empty filename, is not read: PHP
        // looks for the next delimiter line right away
        if self.skip || f.is_empty() {
            self.st = MpState::Seek;
        } else {
            self.uploads += 1;
            self.st = MpState::Content { m: 0, cr: false };
        }
    }

    // Content bytes, a CR at their end held back (it may be the delimiter
    // line's); `cr` says one is held from before.
    fn emit(sc: &mut Scanner, bytes: &[u8], raw: u64, cr: &mut bool) {
        if bytes.is_empty() {
            return;
        }
        if *cr {
            sc.content(b"\r", raw.saturating_sub(1));
            *cr = false;
        }
        let (body, held) = match bytes.last() {
            Some(b'\r') => (&bytes[..bytes.len() - 1], true),
            _ => (bytes, false),
        };
        sc.content(body, raw);
        *cr = held;
    }

    fn finish(&mut self, sc: &mut Scanner) {
        match &mut self.st {
            // PHP: the trailing start of a delimiter ends the content, and the
            // CR before it goes with it; a lone CR at the very end is content
            MpState::Content { m, cr } => {
                if *m == 0 && *cr {
                    sc.content(b"\r", sc.raw_pos - 1);
                }
            }
            // the complete header lines PHP read still make a part, and an
            // unfinished last line (no LF) is its content when PHP reads it
            MpState::Headers => {
                let line = std::mem::take(&mut self.line);
                let start = sc.raw_pos - line.len() as u64;
                self.end_headers(sc, start);
                if !line.is_empty() && matches!(self.st, MpState::Content { .. } | MpState::Tail) {
                    sc.content(&line, start);
                }
            }
            MpState::Seek => {
                let line = std::mem::take(&mut self.line);
                let l = c_line(&line, false);
                if l.len() >= self.delim.len() + 2
                    && l.starts_with(&self.delim)
                    && &l[self.delim.len()..self.delim.len() + 2] == b"--"
                {
                    sc.facts.closed = true;
                }
            }
            MpState::Tail => {}
        }
    }
}

/// The markers in a part's names (name, filename, the Content-Type PHP
/// stores): one matcher per value, its hits kept.
#[derive(Default)]
struct Names {
    m: Option<Matcher>,
    hits: Vec<Hit>,
    pos: u64,
}

impl Names {
    fn feed(&mut self, n: &Needles, bytes: &[u8]) {
        let m = self.m.get_or_insert_with(|| Matcher::new(n));
        let (hits, pos) = (&mut self.hits, self.pos);
        m.feed(n, bytes, |id, i| {
            // a name is no binary format: the bare `<?=` counts, so its
            // verified form would count it twice
            if id == markers::PHP_ECHO_V {
                return;
            }
            let end = pos + i as u64 + 1;
            match hits.iter_mut().find(|h| h.id == id) {
                Some(h) => h.count = h.count.saturating_add(1),
                None => hits.push(Hit {
                    id,
                    first_end: end,
                    raw_end: end,
                    count: 1,
                    past: false,
                }),
            }
        });
        self.pos += bytes.len() as u64;
    }
    fn reset(&mut self, n: &Needles) {
        self.m = Some(Matcher::new(n));
    }
}

/// A Content-Disposition value read as it streams in, the way
/// rfc1867_post_handler reads it: pairs split at ';' outside quotes
/// (php_ap_getword: '…' or "…", a backslash escaping the quote), white space
/// skipped after each run of ';'; a pair's key is up to its first '=' outside
/// quotes (the '='s after it skipped), compared whole and case-insensitive;
/// its value is php_ap_getword_conf of the rest. The last name and filename win.
struct Cd {
    // the pair splitter
    lead: bool, // skipping white space before a pair
    quote: Option<u8>,
    bs: bool,     // a backslash inside quotes, its effect pending
    key: Vec<u8>, // up to 9 bytes of the key
    key_long: bool,
    in_value: bool, // past the key's '='
    eqs: bool,      // still skipping the '='s after the key
    which: u8,      // 0 neither, 1 name, 2 filename
    // getword_conf of the value
    vstate: u8, // 0 leading white space, 1 quoted, 2 bare, 3 done
    vquote: u8,
    vbs: bool,
    val: Vec<u8>,
    val_long: bool,
    // brackets of the name being read (rfc1867's "never repair" check)
    br_depth: i64,
    br_bad: bool,
    br_close: bool,
    // the results
    name: Option<Vec<u8>>,
    brackets_ok: bool,
    filename: Option<Vec<u8>>,
    names: Names,
}

impl Default for Cd {
    fn default() -> Cd {
        Cd {
            lead: true,
            quote: None,
            bs: false,
            key: Vec::new(),
            key_long: false,
            in_value: false,
            eqs: false,
            which: 0,
            vstate: 0,
            vquote: 0,
            vbs: false,
            val: Vec::new(),
            val_long: false,
            br_depth: 0,
            br_bad: false,
            br_close: false,
            name: None,
            brackets_ok: true,
            filename: None,
            names: Names::default(),
        }
    }
}

const VAL_MAX: usize = 65536;

impl Cd {
    fn feed(&mut self, n: &Needles, bytes: &[u8]) {
        for &b in bytes {
            self.byte(n, b);
        }
    }

    fn byte(&mut self, n: &Needles, b: u8) {
        if self.lead {
            if is_space(b) {
                return;
            }
            self.lead = false;
        }
        // the pair splitter's view of `b` (getword ';')
        let mut ends_pair = false;
        let mut quoted = self.quote.is_some();
        match self.quote {
            Some(q) => {
                if self.bs {
                    self.bs = false;
                    if b != q && b == b'\\' {
                        self.bs = true;
                    }
                } else if b == b'\\' {
                    self.bs = true;
                } else if b == q {
                    self.quote = None;
                }
            }
            None => {
                if b == b';' {
                    ends_pair = true;
                } else if b == b'"' || b == b'\'' {
                    self.quote = Some(b);
                    quoted = true;
                }
            }
        }
        if ends_pair {
            self.end_pair(n);
            self.lead = true;
            return;
        }
        if !self.in_value {
            if b == b'=' && !quoted {
                self.in_value = true;
                self.eqs = true;
                self.which = if self.key_long {
                    0
                } else if self.key.eq_ignore_ascii_case(b"name") {
                    1
                } else if self.key.eq_ignore_ascii_case(b"filename") {
                    2
                } else {
                    0
                };
                if self.which == 1 {
                    self.br_depth = 0;
                    self.br_bad = false;
                    self.br_close = false;
                }
                if self.which != 0 {
                    self.names.reset(n);
                }
                return;
            }
            if self.key.len() < 9 {
                self.key.push(b);
            } else {
                self.key_long = true;
            }
            return;
        }
        if self.eqs {
            if b == b'=' {
                return;
            }
            self.eqs = false;
        }
        if self.which != 0 {
            self.conf_byte(n, b);
        }
    }

    // getword_conf, one byte of the value at a time
    fn conf_byte(&mut self, n: &Needles, b: u8) {
        match self.vstate {
            0 => {
                if is_space(b) {
                    return;
                }
                if b == b'"' || b == b'\'' {
                    self.vstate = 1;
                    self.vquote = b;
                    return;
                }
                self.vstate = 2;
                self.conf_byte(n, b);
            }
            1 => {
                if self.vbs {
                    self.vbs = false;
                    if b == b'\\' || b == self.vquote {
                        self.out(n, b);
                        return;
                    }
                    self.out(n, b'\\');
                }
                if b == self.vquote {
                    self.vstate = 3;
                } else if b == b'\\' {
                    self.vbs = true;
                } else {
                    self.out(n, b);
                }
            }
            2 => {
                if self.vbs {
                    self.vbs = false;
                    if b == b'\\' {
                        self.out(n, b);
                        return;
                    }
                    self.out(n, b'\\');
                }
                if is_space(b) {
                    self.vstate = 3;
                } else if b == b'\\' {
                    self.vbs = true;
                } else {
                    self.out(n, b);
                }
            }
            _ => {}
        }
    }

    fn out(&mut self, n: &Needles, b: u8) {
        self.names.feed(n, &[b]);
        if self.which == 1 {
            // every ']' closes a '[' and is followed by '[' or the end
            if self.br_close && b != b'[' {
                self.br_bad = true;
            }
            self.br_close = false;
            if b == b'[' {
                self.br_depth += 1;
            } else if b == b']' {
                self.br_depth -= 1;
                self.br_close = true;
            }
            if self.br_depth < 0 {
                self.br_bad = true;
            }
        }
        if self.val.len() < VAL_MAX {
            self.val.push(b);
        } else if self.which == 2 {
            // a filename's end matters (basename, extension): keep the last bytes
            self.val.drain(..VAL_MAX / 2);
            self.val.push(b);
        } else {
            self.val_long = true;
        }
    }

    fn end_pair(&mut self, n: &Needles) {
        if self.in_value {
            if self.vbs {
                // a backslash at the end of the string is itself
                self.vbs = false;
                self.out(n, b'\\');
            }
            let v = std::mem::take(&mut self.val);
            match self.which {
                1 => {
                    self.brackets_ok = !self.br_bad && self.br_depth == 0;
                    self.name = Some(v);
                }
                2 => self.filename = Some(v),
                _ => {}
            }
        }
        self.key.clear();
        self.key_long = false;
        self.in_value = false;
        self.eqs = false;
        self.which = 0;
        self.vstate = 0;
        self.vbs = false;
        self.val.clear();
        self.val_long = false;
        self.quote = None;
        self.bs = false;
    }

    // The value is complete (the C string ends).
    fn end(&mut self, n: &Needles) {
        self.end_pair(n);
        self.lead = true;
    }
}

impl<'a> Scanner<'a> {
    fn end_part(&mut self) {
        if let Some(s) = self.sink.take() {
            self.close_part(s, false);
        }
    }
}

// A line as PHP compares it (next_line): with `lf`, a CR right before the LF
// dropped; then cut at a NUL (a C string).
fn c_line(line: &[u8], lf: bool) -> &[u8] {
    let line = if lf {
        line.strip_suffix(b"\r").unwrap_or(line)
    } else {
        line
    };
    match memchr::memchr(0, line) {
        Some(p) => &line[..p],
        None => line,
    }
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// The basename PHP keeps: after the last `/` or `\`.
fn php_basename(v: &[u8]) -> Vec<u8> {
    match v.iter().rposition(|&c| c == b'/' || c == b'\\') {
        Some(p) => v[p + 1..].to_vec(),
        None => v.to_vec(),
    }
}

fn ext_of(name: &[u8]) -> Option<String> {
    let dot = name.iter().rposition(|&c| c == b'.')?;
    let e = name[dot + 1..].trim_ascii_end();
    if e.is_empty() || e.len() > 16 || !e.iter().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(String::from_utf8_lossy(e).to_ascii_lowercase())
}

/// The top-level key PHP registers for a variable name (main/php_variables.c
/// php_register_variable_ex): cut at a NUL, leading spaces dropped, ' ' and
/// '.' before the first '[' become '_'; a first '[' with no ']' after it
/// becomes '_' and so do ' ', '.' and '[' after it; None for an empty key.
pub fn php_key(name: &[u8]) -> Option<Vec<u8>> {
    let name = match memchr::memchr(0, name) {
        Some(p) => &name[..p],
        None => name,
    };
    let start = name.iter().position(|&c| c != b' ').unwrap_or(name.len());
    let name = &name[start..];
    let mut out = Vec::with_capacity(name.len());
    for (i, &c) in name.iter().enumerate() {
        if c == b'[' {
            if out.is_empty() {
                return None; // an empty name before the index
            }
            if name[i + 1..].contains(&b']') {
                break;
            }
            out.push(b'_');
            out.extend(name[i + 1..].iter().map(|&c| {
                if matches!(c, b' ' | b'.' | b'[') {
                    b'_'
                } else {
                    c
                }
            }));
            break;
        }
        out.push(if c == b' ' || c == b'.' { b'_' } else { c });
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Whether PHP registers the name as an array (its first '[' has a ']' after it).
pub fn php_is_array(name: &[u8]) -> bool {
    let name = match memchr::memchr(0, name) {
        Some(p) => &name[..p],
        None => name,
    };
    match memchr::memchr(b'[', name) {
        Some(p) => name[p + 1..].contains(&b']'),
        None => false,
    }
}

// ── urlencoded ─────────────────────────────────────────────────────────────
//
// PHP (main/php_variables.c php_default_treat_data + php_url_decode): split
// at '&'; a pair is name '=' value (the first '='), no '=' = an empty value;
// both decoded: '+' is a space, %XX (two hex digits) a byte, any other '%'
// stays; an empty name registers nothing.

#[derive(PartialEq)]
enum UeAt {
    Name,
    Value,
}

struct Ue {
    at: UeAt,
    pct: u8, // 0 none, 1 saw '%', 2 saw '%X'
    hi: u8,  // the first hex digit, as sent
    pct_raw: u64,
    name: Vec<u8>,
    names: Names,
    started: bool,
    // decoded value bytes at consecutive raw offsets from run_raw, handed to
    // the scanner together (one call per byte moved the whole part each time)
    run: Vec<u8>,
    run_raw: u64,
}

impl Ue {
    fn new() -> Ue {
        Ue {
            at: UeAt::Name,
            pct: 0,
            hi: 0,
            pct_raw: 0,
            name: Vec::new(),
            names: Names::default(),
            started: false,
            run: Vec::new(),
            run_raw: 0,
        }
    }

    fn feed(&mut self, sc: &mut Scanner, chunk: &[u8], base: u64) {
        for (i, &b) in chunk.iter().enumerate() {
            let raw = base + i as u64;
            if !self.started {
                self.started = true;
                self.begin(sc, raw);
            }
            if self.pct > 0 {
                if b.is_ascii_hexdigit() {
                    if self.pct == 1 {
                        self.hi = b;
                        self.pct = 2;
                        continue;
                    }
                    self.pct = 0;
                    let v = hexval(self.hi) << 4 | hexval(b);
                    self.out(sc, v, raw); // the escape's last raw byte
                    continue;
                }
                // not an escape: the '%' (and its one hex digit) stay as sent
                let held = self.pct;
                self.pct = 0;
                self.out(sc, b'%', self.pct_raw);
                if held == 2 {
                    self.out(sc, self.hi, self.pct_raw + 1);
                }
            }
            match b {
                b'&' => {
                    self.end_field(sc);
                    self.begin(sc, raw + 1);
                }
                b'=' if self.at == UeAt::Name => {
                    self.at = UeAt::Value;
                    let max_name = sc.limits.max_name;
                    let name = std::mem::take(&mut self.name);
                    let hits = std::mem::take(&mut self.names.hits);
                    if let Some(s) = sc.sink.as_mut() {
                        s.part.php_key = php_key(&name);
                        s.part.php_array = php_is_array(&name);
                        s.part.name = name[..name.len().min(max_name)].to_vec();
                        s.part.name_hits = hits;
                        s.part.raw_start = raw + 1;
                    }
                }
                b'%' => {
                    self.pct = 1;
                    self.pct_raw = raw;
                }
                b'+' => self.out(sc, b' ', raw),
                _ => self.out(sc, b, raw),
            }
        }
        self.flush(sc);
    }

    fn flush(&mut self, sc: &mut Scanner) {
        if !self.run.is_empty() {
            sc.content(&self.run, self.run_raw);
            self.run.clear();
        }
    }

    fn begin(&mut self, sc: &mut Scanner, raw: u64) {
        self.at = UeAt::Name;
        self.name.clear();
        self.names = Names::default();
        sc.open_part(raw);
    }

    fn out(&mut self, sc: &mut Scanner, b: u8, raw: u64) {
        match self.at {
            UeAt::Name => {
                // php_key needs the name: kept up to 64 KB to bound memory;
                // its markers are found over all of it
                self.names.feed(sc.needles, &[b]);
                if self.name.len() < 65536 {
                    self.name.push(b);
                }
            }
            UeAt::Value => {
                // a decoded escape sits at its last raw byte: the run before
                // it is not contiguous with it
                if !self.run.is_empty() && raw != self.run_raw + self.run.len() as u64 {
                    self.flush(sc);
                }
                if self.run.is_empty() {
                    self.run_raw = raw;
                }
                self.run.push(b);
                if self.run.len() >= 4096 {
                    self.flush(sc);
                }
            }
        }
    }

    fn end_field(&mut self, sc: &mut Scanner) {
        if self.pct > 0 {
            let held = self.pct;
            self.pct = 0;
            self.out(sc, b'%', self.pct_raw);
            if held == 2 {
                self.out(sc, self.hi, self.pct_raw + 1);
            }
        }
        self.flush(sc);
        if self.at == UeAt::Name {
            let max_name = sc.limits.max_name;
            let name = std::mem::take(&mut self.name);
            let hits = std::mem::take(&mut self.names.hits);
            if let Some(s) = sc.sink.as_mut() {
                s.part.php_key = php_key(&name);
                s.part.php_array = php_is_array(&name);
                s.part.name = name[..name.len().min(max_name)].to_vec();
                s.part.name_hits = hits;
            }
        }
    }

    fn finish(&mut self, sc: &mut Scanner) {
        if self.started {
            self.end_field(sc);
        }
    }
}

fn hexval(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Convenience: scan a whole body at once.
pub fn scan(needles: &Needles, content_type: &[u8], body: &[u8]) -> Facts {
    let mut s = Scanner::new(needles, content_type, Limits::default(), Policy::default());
    s.feed(body);
    s.finish()
}
