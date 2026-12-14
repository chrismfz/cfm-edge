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

#![forbid(unsafe_code)]

pub mod magic;
pub mod markers;

use magic::{Class, MAGIC_LEN};
use markers::{Matcher, Needles};
use std::fmt::Write as _;

/// Limits; each one is a bound on memory or on the facts kept, never on the
/// bytes read (the whole body is always read).
#[derive(Clone, Debug)]
pub struct Limits {
    /// Parts / fields whose facts are kept; past it they are counted only.
    pub max_parts: usize,
    /// Bytes of a part's header block kept (PHP reads lines of up to 5120 bytes).
    pub max_header: usize,
    /// Bytes of a field name kept.
    pub max_name: usize,
    /// The raw offset the WAF's rules read up to (`waf_body_max_len`): a marker
    /// ending past it is "past".
    pub window: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_parts: 256, max_header: 8192, max_name: 256, window: 32768 }
    }
}

/// What the scanner does with a part of a class: scan it for markers, and / or
/// mark it for ClamAV. The default is a placeholder until the fleet reading
/// decides it: text-like parts are scanned, archives / executables / documents
/// go to ClamAV, images and media are neither (their markers are noise:
/// `<?=` turns up in binary data).
#[derive(Clone, Debug)]
pub struct Policy {
    pub scan: Vec<Class>,
    pub clamav: Vec<Class>,
}

impl Default for Policy {
    fn default() -> Self {
        use Class::*;
        Policy {
            scan: vec![Text, Php, Html, Xml, Svg, Bin, Empty, Rtf],
            clamav: vec![Zip, Gzip, Bzip2, Xz, Rar, SevenZ, Pdf, Ole, Rtf, Elf, Exe, Php, Bin],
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
/// position for urlencoded), and how many times it occurred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: u16,
    pub first_end: u64,
    pub raw_end: u64,
    pub count: u32,
}

impl Hit {
    pub fn name(&self) -> &'static str { markers::name(self.id) }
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
    /// The extension (first) or declared type promises a binary group its bytes are not.
    pub mismatch: bool,
    pub scanned: bool,
    pub clamav: bool,
    pub hits: Vec<Hit>,
}

impl Part {
    fn new(raw_start: u64) -> Part {
        Part {
            file: false, name: Vec::new(), php_key: None, filename: None, no_file: false, ext: None, ct: None,
            class: Class::Empty, size: 0, raw_start, open: false, mismatch: false,
            scanned: false, clamav: false, hits: Vec::new(),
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
    /// A header block longer than `max_header` (kept cut).
    pub long_header: bool,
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
}

impl Facts {
    /// One line, the shape of the Lua `kind=parts_req` line, for logs and tests.
    pub fn summary(&self) -> String {
        let mut s = String::new();
        let enc = match self.enc { Encoding::Multipart => "mp", Encoding::Urlencoded => "ue", Encoding::Raw => "raw" };
        let _ = write!(s, "enc={} bytes={} n={} closed={} past={}", enc, self.bytes, self.n_parts,
                       self.closed as u8, self.past as u8);
        for p in &self.parts {
            let _ = write!(s, " {}:{}:{}:{}:{}:{}{}{}{}{}", if p.file { 'F' } else { 'f' },
                           tok(&p.name), p.ext.as_deref().map(|e| format!(".{e}")).unwrap_or("-".into()),
                           p.ct.as_deref().unwrap_or("-"), p.class.name(), p.size,
                           if p.open { "+" } else { "" }, if p.mismatch { "~mm" } else { "" },
                           if p.clamav { "~av" } else { "" },
                           if p.hits.is_empty() { String::new() } else {
                               format!("!{}", p.hits.iter().map(|h| h.name()).collect::<Vec<_>>().join("+"))
                           });
        }
        s
    }
}

fn tok(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().take(40).map(|&c| if c.is_ascii_alphanumeric() || b"._-[]/+".contains(&c) { c as char } else { '_' }).collect()
}

// ── the content sink: class, markers, size of the part being read ──────────

struct Sink {
    part: Part,
    head: Vec<u8>,
    decided: bool,
    matcher: Option<Matcher>,
}

impl Sink {
    fn new(raw_start: u64) -> Sink {
        Sink { part: Part::new(raw_start), head: Vec::new(), decided: false, matcher: None }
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
}

enum State {
    Raw,
    Mp(Mp),
    Ue(Ue),
}

impl<'a> Scanner<'a> {
    /// `content_type` is the request's Content-Type header (any case).
    pub fn new(needles: &'a Needles, content_type: &[u8], limits: Limits, policy: Policy) -> Scanner<'a> {
        let ct = media_type(content_type);
        let (enc, st) = if ct == "multipart/form-data" {
            match boundary_of(content_type) {
                Some(b) => (Encoding::Multipart, State::Mp(Mp::new(b))),
                None => (Encoding::Multipart, State::Raw),
            }
        } else if ct == "application/x-www-form-urlencoded" {
            (Encoding::Urlencoded, State::Ue(Ue::new()))
        } else {
            (Encoding::Raw, State::Raw)
        };
        let mut sc = Scanner {
            needles, limits, policy,
            facts: Facts {
                enc, bytes: 0, n_parts: 0, parts: Vec::new(), no_boundary: false, closed: false,
                long_header: false, garbled: false, skipped: 0, totals: Vec::new(), past: false,
            },
            raw_pos: 0, sink: None, totals: [0; markers::COUNT], st,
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
        let want = p.ext.as_deref().and_then(magic::ext_group).or_else(|| p.ct.as_deref().and_then(magic::ct_group));
        if let Some(w) = want {
            if p.size > 0 && p.class.group() != Some(w) {
                p.mismatch = true;
            }
        }
        if self.facts.parts.len() < self.limits.max_parts {
            self.facts.parts.push(s.part);
        }
    }

    // The class is known (MAGIC_LEN bytes, or the part ended): decide the
    // policy and replay the head through the matcher.
    fn decide(&mut self, s: &mut Sink) {
        s.decided = true;
        s.part.class = magic::classify(&s.head);
        s.part.scanned = self.policy.scan.contains(&s.part.class);
        s.part.clamav = self.policy.clamav.contains(&s.part.class);
        if s.part.scanned {
            s.matcher = Some(Matcher::new(self.needles));
            let head = std::mem::take(&mut s.head);
            // the head's raw offsets: contiguous from raw_start for multipart /
            // raw; for urlencoded the head was decoded, offsets are approximate
            let start = s.part.raw_start;
            self.match_bytes(s, &head, 0, start);
        }
        s.head = Vec::new();
    }

    fn match_bytes(&mut self, s: &mut Sink, bytes: &[u8], dec_base: u64, raw_base: u64) {
        let window = self.limits.window;
        let needles = self.needles;
        let totals = &mut self.totals;
        let mut past = false;
        if let Some(m) = s.matcher.as_mut() {
            let hits = &mut s.part.hits;
            m.feed(needles, bytes, |id, i| {
                let end = dec_base + i as u64 + 1;
                let raw_end = raw_base + i as u64 + 1;
                if raw_end > window {
                    past = true;
                }
                if let Some(t) = totals.get_mut(id as usize) {
                    *t = t.saturating_add(1);
                }
                match hits.iter_mut().find(|h| h.id == id) {
                    Some(h) => h.count = h.count.saturating_add(1),
                    None => hits.push(Hit { id, first_end: end, raw_end, count: 1 }),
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
        let Some(mut s) = self.sink.take() else { return };
        let mut bytes = bytes;
        let mut raw_base = raw_base;
        if !s.decided {
            let need = MAGIC_LEN - s.head.len();
            let take = need.min(bytes.len());
            s.head.extend_from_slice(&bytes[..take]);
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

    /// One decoded byte of an urlencoded value at raw offset `raw`.
    fn content_byte(&mut self, b: u8, raw: u64) {
        self.content(&[b], raw);
    }
}

// ── media type, boundary ───────────────────────────────────────────────────

fn media_type(ct: &[u8]) -> String {
    let s = String::from_utf8_lossy(ct).to_ascii_lowercase();
    s.trim_start().split(|c: char| c == ';' || c.is_ascii_whitespace()).next().unwrap_or("").to_string()
}

/// The boundary parameter of a multipart Content-Type, as PHP reads it
/// (`boundary=` anywhere in the header, case-insensitive name; a quoted value
/// without its quotes; a bare one up to `,` / `;`). Case is kept: PHP matches
/// the boundary byte for byte.
pub fn boundary_of(ct: &[u8]) -> Option<Vec<u8>> {
    let lower = ct.to_ascii_lowercase();
    let at = memchr::memmem::find(&lower, b"boundary")?;
    let mut i = at + 8;
    // PHP: strstr(content_type, "boundary"), then strchr('=')
    let eq = ct[i..].iter().position(|&c| c == b'=')?;
    i += eq + 1;
    let rest = &ct[i..];
    let v: &[u8] = if rest.first() == Some(&b'"') {
        let r = &rest[1..];
        let end = r.iter().position(|&c| c == b'"')?;
        &r[..end]
    } else {
        let end = rest.iter().position(|&c| c == b',' || c == b';').unwrap_or(rest.len());
        &rest[..end]
    };
    if v.is_empty() || v.len() > 1024 {
        return None;
    }
    Some(v.to_vec())
}

// ── multipart ──────────────────────────────────────────────────────────────
//
// PHP 8.3 main/rfc1867.c, as this mirrors it:
// * lines end at LF; one CR right before it is dropped; a line is a C string
//   (cut at its first NUL);
// * before each part's headers PHP skips lines until one EQUALS "--boundary"
//   (find_boundary: strcmp, so "--boundary--" and "--boundaryX" are skipped);
// * a header line with a ':' (and no white space in front) starts a header;
//   any other line continues the header before it, or is ignored when there
//   is none; an empty line ends the block;
// * the first Content-Disposition header decides: none, the part is skipped;
//   neither name nor filename, PHP calls the headers garbled and reads no
//   further; a filename makes it a file (a missing name is an anonymous index;
//   a name with unbalanced brackets is not uploaded);
// * the content ends at the first "\n--boundary" (a prefix: "\n--boundaryX"
//   ends it too), or at the end of the body when its last bytes are the start
//   of one; the CR before it is not content.

enum MpState {
    /// A line that may be a delimiter: its first bytes (up to the
    /// delimiter's length + 2), `over` when it was longer.
    Seek { over: bool },
    Headers,
    /// Content; `m` bytes of "\n--boundary" matched, `cr` a held-back CR.
    Content { m: usize, cr: bool },
    /// After garbled headers: PHP reads no further; the rest is one raw part
    /// PHP never registers (no name), still classified and scanned.
    Tail,
}

struct Mp {
    delim: Vec<u8>,    // "--" + boundary
    nl_delim: Vec<u8>, // "\n--" + boundary
    st: MpState,
    line: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    header_bytes: usize,
    anon: u32,
    skip: bool,
}

impl Mp {
    fn new(b: Vec<u8>) -> Mp {
        let mut delim = b"--".to_vec();
        delim.extend_from_slice(&b);
        let mut nl_delim = b"\n".to_vec();
        nl_delim.extend_from_slice(&delim);
        Mp {
            delim, nl_delim, st: MpState::Seek { over: false }, line: Vec::new(),
            headers: Vec::new(), header_bytes: 0, anon: 0, skip: false,
        }
    }

    fn feed(&mut self, sc: &mut Scanner, chunk: &[u8], base: u64) {
        let mut i = 0;
        while i < chunk.len() {
            match &mut self.st {
                MpState::Seek { over } => {
                    let rest = &chunk[i..];
                    let (take, eol) = match memchr::memchr(b'\n', rest) {
                        Some(p) => (p, true),
                        None => (rest.len(), false),
                    };
                    let room = (self.delim.len() + 2).saturating_sub(self.line.len());
                    self.line.extend_from_slice(&rest[..take.min(room)]);
                    if take > room {
                        *over = true;
                    }
                    i += take;
                    if eol {
                        i += 1;
                        let line = c_line(&self.line, !*over);
                        if line == &self.delim[..] {
                            sc.facts.closed = false;
                            self.headers.clear();
                            self.header_bytes = 0;
                            self.st = MpState::Headers;
                        } else {
                            if line.len() >= self.delim.len() + 2 && line.starts_with(&self.delim)
                                && &line[self.delim.len()..self.delim.len() + 2] == b"--" {
                                sc.facts.closed = true;
                            }
                            self.st = MpState::Seek { over: false };
                        }
                        self.line.clear();
                    }
                }
                MpState::Headers => {
                    let rest = &chunk[i..];
                    let (take, eol) = match memchr::memchr(b'\n', rest) {
                        Some(p) => (p, true),
                        None => (rest.len(), false),
                    };
                    let room = sc.limits.max_header.saturating_sub(self.header_bytes);
                    let keep = take.min(room);
                    self.line.extend_from_slice(&rest[..keep]);
                    self.header_bytes += keep;
                    if keep < take {
                        sc.facts.long_header = true;
                    }
                    i += take;
                    if eol {
                        i += 1;
                        let line = std::mem::take(&mut self.line);
                        let line = c_line(&line, true);
                        if line.is_empty() {
                            self.end_headers(sc, base + i as u64);
                        } else if !is_space(line[0]) && line.contains(&b':') {
                            if self.headers.len() < 64 {
                                let c = memchr::memchr(b':', line).unwrap_or(0);
                                let mut v = &line[c + 1..];
                                while v.first().is_some_and(|&b| is_space(b)) {
                                    v = &v[1..];
                                }
                                self.headers.push((line[..c].to_vec(), v.to_vec()));
                            }
                        } else if let Some(h) = self.headers.last_mut() {
                            h.1.extend_from_slice(line);
                        }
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
                            self.st = MpState::Seek { over: false };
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

    // The header block ended (content starts at raw offset `raw_start`).
    fn end_headers(&mut self, sc: &mut Scanner, raw_start: u64) {
        let cd = self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(b"content-disposition"));
        let Some(cd) = cd else {
            sc.facts.skipped += 1;
            self.st = MpState::Seek { over: false };
            return;
        };
        let (name, filename) = disposition(&cd.1);
        if name.is_none() && filename.is_none() {
            sc.facts.garbled = true;
            sc.open_part(raw_start);
            self.st = MpState::Tail;
            return;
        }
        let ct = self
            .headers
            .iter()
            .find(|h| h.0.eq_ignore_ascii_case(b"content-type"))
            .map(|h| media_type(&h.1))
            .filter(|t| !t.is_empty());
        let max_name = sc.limits.max_name;
        let anon = &mut self.anon;
        let p = sc.open_part(raw_start);
        p.ct = ct;
        let mut reads = true;
        match filename {
            None => {
                let name = name.unwrap_or_default();
                p.php_key = php_key(&name);
                p.name = name[..name.len().min(max_name)].to_vec();
            }
            Some(f) => {
                p.file = true;
                let name = name.unwrap_or_else(|| {
                    let n = anon.to_string().into_bytes();
                    *anon += 1;
                    n
                });
                // PHP uploads nothing for a name whose brackets do not close,
                // and (its skip flag is never reset) no file after it either
                if !self.skip && !brackets_ok(&name) {
                    self.skip = true;
                }
                p.php_key = if self.skip { None } else { php_key(&name) };
                p.name = name[..name.len().min(max_name)].to_vec();
                p.no_file = f.is_empty();
                let base = php_basename(&f);
                p.ext = ext_of(&base);
                p.filename = Some(base[..base.len().min(max_name)].to_vec());
                // a skipped upload, or one with an empty filename, is not read:
                // PHP looks for the next delimiter line right away
                reads = !self.skip && !f.is_empty();
            }
        }
        self.st = if reads { MpState::Content { m: 0, cr: false } } else { MpState::Seek { over: false } };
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
            // unfinished last line (no LF) is its content
            MpState::Headers => {
                let line = std::mem::take(&mut self.line);
                let start = sc.raw_pos - line.len() as u64;
                self.end_headers(sc, start);
                if !line.is_empty() {
                    sc.content(&line, start);
                }
            }
            MpState::Seek { over } => {
                let line = c_line(&self.line, !*over);
                if line.len() >= self.delim.len() + 2 && line.starts_with(&self.delim)
                    && &line[self.delim.len()..self.delim.len() + 2] == b"--" {
                    sc.facts.closed = true;
                }
            }
            MpState::Tail => {}
        }
    }
}

impl<'a> Scanner<'a> {
    fn end_part(&mut self) {
        if let Some(s) = self.sink.take() {
            self.close_part(s, false);
        }
    }
}

// A line as PHP compares it (next_line): a CR right before the LF dropped,
// then cut at a NUL (a C string). `whole` says `line` is the whole line
// (else only its start was kept, and its last byte is not the line's).
fn c_line(line: &[u8], whole: bool) -> &[u8] {
    let line = if whole { line.strip_suffix(b"\r").unwrap_or(line) } else { line };
    match memchr::memchr(0, line) {
        Some(p) => &line[..p],
        None => line,
    }
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// php_ap_getword: up to `stop` outside quotes ('…' or "…", a backslash
/// escaping the quote), the stops after it skipped.
fn getword<'s>(line: &mut &'s [u8], stop: u8) -> &'s [u8] {
    let v = *line;
    let mut pos = 0;
    while pos < v.len() && v[pos] != stop {
        let q = v[pos];
        if q == b'"' || q == b'\'' {
            pos += 1;
            while pos < v.len() && v[pos] != q {
                if v[pos] == b'\\' && v.get(pos + 1) == Some(&q) {
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            if pos < v.len() {
                pos += 1;
            }
        } else {
            pos += 1;
        }
    }
    let pos = pos.min(v.len());
    let res = &v[..pos];
    let mut rest = pos;
    while rest < v.len() && v[rest] == stop {
        rest += 1;
    }
    *line = &v[rest..];
    res
}

/// php_ap_getword_conf: leading white space skipped; a quoted value up to its
/// quote (`\\` and `\<quote>` unescaped), else up to white space (`\\`
/// unescaped).
fn getword_conf(v: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i < v.len() && is_space(v[i]) {
        i += 1;
    }
    let (s, quote) = match v.get(i) {
        Some(&q) if q == b'"' || q == b'\'' => (&v[i + 1..], Some(q)),
        _ => {
            let e = v[i..].iter().position(|&c| is_space(c)).map(|p| i + p).unwrap_or(v.len());
            (&v[i..e], None)
        }
    };
    let mut out = Vec::with_capacity(s.len());
    let mut j = 0;
    while j < s.len() && Some(s[j]) != quote {
        if s[j] == b'\\' && (s.get(j + 1) == Some(&b'\\') || (quote.is_some() && s.get(j + 1).copied() == quote)) {
            j += 1;
        }
        out.push(s[j]);
        j += 1;
    }
    out
}

/// name and filename from a Content-Disposition value, as rfc1867_post_handler
/// reads them (the last of each wins; a key is compared whole, case-insensitive).
fn disposition(cd: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let (mut name, mut filename) = (None, None);
    let mut cd = cd;
    while cd.first().is_some_and(|&b| is_space(b)) {
        cd = &cd[1..];
    }
    while !cd.is_empty() {
        let mut pair = getword(&mut cd, b';');
        while cd.first().is_some_and(|&b| is_space(b)) {
            cd = &cd[1..];
        }
        if pair.contains(&b'=') {
            let key = getword(&mut pair, b'=');
            if key.eq_ignore_ascii_case(b"name") {
                name = Some(getword_conf(pair));
            } else if key.eq_ignore_ascii_case(b"filename") {
                filename = Some(getword_conf(pair));
            }
        }
    }
    (name, filename)
}

/// rfc1867's "never repair potential malicious user input": every ']' closes
/// a '[' and is followed by '[' or the end.
fn brackets_ok(name: &[u8]) -> bool {
    let mut c: i64 = 0;
    for (i, &b) in name.iter().enumerate() {
        if b == 0 {
            break;
        }
        if b == b'[' {
            c += 1;
        } else if b == b']' {
            c -= 1;
            if name.get(i + 1).is_some_and(|&n| n != b'[' && n != 0) {
                return false;
            }
        }
        if c < 0 {
            return false;
        }
    }
    c == 0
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
            out.extend(name[i + 1..].iter().map(|&c| if matches!(c, b' ' | b'.' | b'[') { b'_' } else { c }));
            break;
        }
        out.push(if c == b' ' || c == b'.' { b'_' } else { c });
    }
    if out.is_empty() { None } else { Some(out) }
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
enum UeAt { Name, Value }

struct Ue {
    at: UeAt,
    pct: u8, // 0 none, 1 saw '%', 2 saw '%X'
    hi: u8, // the first hex digit, as sent
    pct_raw: u64,
    name: Vec<u8>,
    started: bool,
}

impl Ue {
    fn new() -> Ue {
        Ue { at: UeAt::Name, pct: 0, hi: 0, pct_raw: 0, name: Vec::new(), started: false }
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
                    self.out(sc, v, self.pct_raw);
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
                    if let Some(s) = sc.sink.as_mut() {
                        s.part.php_key = php_key(&name);
                        s.part.name = name[..name.len().min(max_name)].to_vec();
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
    }

    fn begin(&mut self, sc: &mut Scanner, raw: u64) {
        self.at = UeAt::Name;
        self.name.clear();
        sc.open_part(raw);
    }

    fn out(&mut self, sc: &mut Scanner, b: u8, raw: u64) {
        match self.at {
            UeAt::Name => {
                // the whole name is needed for php_key; bounded by the field
                // itself, cut at 64 KB to bound memory
                if self.name.len() < 65536 {
                    self.name.push(b);
                }
            }
            UeAt::Value => sc.content_byte(b, raw),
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
        if self.at == UeAt::Name {
            let max_name = sc.limits.max_name;
            let name = std::mem::take(&mut self.name);
            if let Some(s) = sc.sink.as_mut() {
                s.part.php_key = php_key(&name);
                s.part.name = name[..name.len().min(max_name)].to_vec();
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

