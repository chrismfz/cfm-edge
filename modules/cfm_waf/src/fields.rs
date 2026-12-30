//! The fields of a request as PHP registers them ($_GET, and $_POST of a POST), read from
//! the bytes the engine was given: CFM's `php_request_fields`
//! (`cfm_waf_detectors.lua`), whose rules read a request by its fields' names.
//!
//! A field the edge reads otherwise than PHP is a way past the rule, so this reads at
//! least what a PHP with its limits as they ship does, with PHP's value, and may read more:
//! every value of a name sent twice, a part PHP's limits may or may not have skipped. (Two
//! things it leaves out, as the Lua does: [`parts`], [`RESCUE_LINES`].) Each step is that of the C it
//! names. `tests/fields.rs` compares it with what a real PHP registered, with CFM's Lua
//! and with `cfm_body`'s scanner. That one follows `rfc1867.c` too, but over a stream,
//! looking at every byte of the content on the way, and it follows one PHP where a file
//! was cut short; this gives what the Lua gives, in its order, and copies no value.
//!
//! Every step is linear in what it reads, and [`READS`] bounds how often that is. (The
//! bytes of files are not read here, and may lie over one another.)

use std::borrow::Cow;
use std::ops::Range;

use memchr::memmem::Finder;

use crate::form;
use crate::request::Asked;
use crate::tf::lua_space;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum From {
    Query,
    Body,
}

/// One field, under the name it was sent with ([`php_name`]: the one PHP gives it).
#[derive(Clone, Debug)]
pub struct Field<'a> {
    pub name: Cow<'a, [u8]>,
    /// where it stands in the query or in the body
    pub at: Range<usize>,
    raw: &'a [u8],
    encoded: bool,
    pub from: From,
}

impl<'a> Field<'a> {
    pub fn value(&self) -> Cow<'a, [u8]> {
        match self.encoded {
            true => form::decode(self.raw),
            false => Cow::Borrowed(self.raw),
        }
    }
}

/// A part of a multipart body PHP registers.
#[derive(Clone, Debug)]
pub struct Part {
    /// `None`: a field
    pub filename: Option<Vec<u8>>,
    /// `None`: a file without one
    pub name: Option<Vec<u8>>,
    /// Its content in the body. Of a file with the CR before the boundary.
    pub at: Range<usize>,
}

/// The parts of a multipart body.
#[derive(Clone, Debug, Default)]
pub struct Parts {
    pub parts: Vec<Part>,
    /// It was read more than once, and the reads are one behind the other: a part may be
    /// there twice, or be one PHP never saw.
    pub again: bool,
    /// The last of the reads stopped at its limit: parts inside one another.
    pub over: bool,
    /// Where the first of the reads ended in front of the body's end: behind the headers of
    /// a part with neither a name nor a file name ("Mime headers garbled"), after which PHP
    /// reads no more of it.
    pub garbled: Option<usize>,
}

/// How PHP reads the body of a request.
#[derive(Clone, Debug)]
pub enum Posted {
    /// not at all
    Nothing,
    Form,
    Multipart(Parts),
}

/// How many times over a body is read at most, but for some KB: once, once more as if PHP
/// had no limit of files, and three times its length by [`Reader::rescue`]; and once to cut
/// the fields' values.
pub const READS: usize = 6;

impl Posted {
    pub fn of(q: &Asked) -> Posted {
        let body = q.body.unwrap_or(b"");
        if !q.method.eq_ignore_ascii_case(b"post") || body.is_empty() {
            return Posted::Nothing;
        }
        let ct = content_type(q.headers);
        match &media(&ct)[..] {
            b"multipart/form-data" => Posted::Multipart(parts(body, &ct)),
            b"application/x-www-form-urlencoded" => Posted::Form,
            _ => Posted::Nothing,
        }
    }

    /// Every field, the query's first, in the order they were sent.
    pub fn each<'a>(&'a self, q: &Asked<'a>) -> impl Iterator<Item = Field<'a>> + 'a {
        let body = q.body.unwrap_or(b"");
        let (form, parts): (&[u8], &[Part]) = match self {
            Posted::Nothing => (b"", &[]),
            Posted::Form => (body, &[]),
            Posted::Multipart(p) => (b"", &p.parts),
        };
        let part = move |p: &'a Part| match (&p.filename, &p.name) {
            (None, Some(name)) => Some(Field {
                name: Cow::Borrowed(name),
                at: p.at.clone(),
                raw: &body[p.at.clone()],
                encoded: false,
                from: From::Body,
            }),
            _ => None,
        };
        let sent = pairs(q.query.unwrap_or(b""), From::Query).chain(pairs(form, From::Body));
        sent.chain(parts.iter().filter_map(part))
    }
}

/// Which of these names (lowercase) the body carries as a field, a bit each, and the value of the
/// first of them if every one it was sent with is the same. The names are read in lowercase,
/// where to PHP they are other fields. For CFM's log (`cfm_waf_fields_v1`): no rule asks it.
pub fn named(q: &Asked, names: &[&[u8]]) -> (u64, Option<Vec<u8>>) {
    let posted = Posted::of(q);
    let (mut found, mut value, mut same) = (0u64, None, true);
    for f in posted.each(&Asked { query: None, ..*q }) {
        let name = php_name(&f.name).to_ascii_lowercase();
        let Some(i) = names.iter().take(64).position(|n| *n == &name[..]) else {
            continue;
        };
        found |= 1 << i;
        if i == 0 {
            let v = f.value().into_owned();
            same &= value.as_ref().is_none_or(|w| *w == v);
            value = Some(v);
        }
    }
    (found, value.filter(|_| same))
}

/// `add_post_var`: an empty pair is none.
fn pairs(s: &[u8], from: From) -> impl Iterator<Item = Field<'_>> {
    let all = form::pairs(s).filter(|p| !p.name.is_empty() || p.value_at > p.name_at);
    all.map(move |p| Field {
        name: form::decode(p.name),
        at: p.value_at..p.value_at + p.value.len(),
        raw: p.value,
        encoded: true,
        from,
    })
}

/// The name PHP registers a variable under (`php_register_variable_ex`): up to a NUL,
/// without the spaces in front, a space and a `.` a `_`, up to its first `[`; one no `]`
/// follows is a `_` too, and so is every space, `.` and `[` behind it. Where PHP
/// registers none this gives what the Lua does (`""`, and `_x` of `[x`).
pub fn php_name(name: &[u8]) -> Cow<'_, [u8]> {
    if !name.iter().any(|c| b"\0 .[".contains(c)) {
        return Cow::Borrowed(name);
    }
    let name = &name[..memchr::memchr(0, name).unwrap_or(name.len())];
    let name = &name[name.iter().take_while(|&&c| c == b' ').count()..];
    let open = memchr::memchr(b'[', name);
    let index = open.filter(|&i| memchr::memchr(b']', &name[i..]).is_some());
    let last = |i| open.is_some_and(|o| i >= o);
    let one = |(i, &c): (usize, &u8)| match c {
        b' ' | b'.' => b'_',
        b'[' if last(i) => b'_',
        c => c,
    };
    Cow::Owned(name[..index.unwrap_or(name.len())].iter().enumerate().map(one).collect())
}

/// The Content-Type PHP is given: Apache trims each line of a header sent more than once
/// and joins them.
pub(crate) fn content_type<'a>(headers: &[(&[u8], &'a [u8])]) -> Cow<'a, [u8]> {
    let mut lines = headers
        .iter()
        .filter(|h| h.0.eq_ignore_ascii_case(b"content-type"))
        .map(|h| trimmed(h.1))
        .filter(|v| !v.is_empty());
    let Some(first) = lines.next() else {
        return Cow::Borrowed(b"");
    };
    lines.fold(Cow::Borrowed(first), |ct, line| Cow::Owned([&ct, line].join(&b", "[..])))
}

/// `php_media_type`: what of it PHP picks the body's parser by.
pub(crate) fn media(ct: &[u8]) -> Vec<u8> {
    ct.split(|c| b";, ".contains(c)).next().unwrap_or(b"").to_ascii_lowercase()
}

/// Without the spaces and tabs around it.
fn trimmed(s: &[u8]) -> &[u8] {
    let blank = |c: &&u8| matches!(c, b' ' | b'\t');
    let s = &s[s.iter().take_while(blank).count()..];
    &s[..s.len() - s.iter().rev().take_while(blank).count()]
}

/// As `rfc1867_post_handler` finds it: the first `boundary`, in any case if there is none
/// in lowercase, the first `=` behind it, then up to the closing quote or to a `,` or `;`.
/// It may be empty.
pub(crate) fn boundary(ct: &[u8]) -> Option<&[u8]> {
    let word = |s: &[u8]| memchr::memmem::find(s, b"boundary");
    let at = word(ct).or_else(|| word(&ct.to_ascii_lowercase()))?;
    let v = &ct[at + memchr::memchr(b'=', &ct[at..])? + 1..];
    match v {
        [b'"', v @ ..] => Some(&v[..memchr::memchr(b'"', v)?]),
        _ => Some(&v[..memchr::memchr2(b',', b';', v).unwrap_or(v.len())]),
    }
}

/// How many files PHP takes: `max_file_uploads` as it ships, and cPanel's.
const FILES: usize = 20;
/// `FILLUNIT`: PHP reads the body's lines out of a buffer of so many bytes, or of the
/// boundary's and 6 where that is more. (A PHP of today refuses a body whose boundary is
/// longer than 5116; its parts are read here all the same.)
const LINE: usize = 5120;
/// How many lines of a part's headers [`Reader::rescue`] reads. A part with more is not found
/// behind a file that was cut short: it is rule 10021's (`PART_HEADERS`).
const RESCUE_LINES: usize = 17;

struct Reader<'a> {
    b: &'a [u8],
    /// its buffer's size
    size: usize,
    /// `--<boundary>`
    line: Vec<u8>,
    /// the same with the LF in front: where a part's content ends
    next: Finder<'static>,
    /// the body's last LF
    last_lf: Option<usize>,
}

/// One part's headers.
#[derive(Default)]
struct Head {
    /// It has a Content-Disposition.
    disposed: bool,
    name: Option<Vec<u8>>,
    filename: Option<Vec<u8>>,
    /// how many lines were read, but for the blank one behind them
    lines: usize,
}

/// The parts PHP registers, file or field, in order.
///
/// Where PHP goes on behind a part is where it stopped reading it: at the next boundary,
/// or, of a file it does not read (one without a file name, one past its limit of files,
/// any behind one whose name it refuses), right behind its headers, line by line. The
/// limit is each host's own: a body with more files than PHP's default is read once more
/// as if all of them were taken. And a field `MAX_FILE_SIZE` cuts the files behind it
/// short, where PHP goes on in the middle of one: then each part any line of the body
/// opens is read as well ([`Reader::rescue`]). Not followed, as in the Lua, which says more
/// of them: a host that takes no files at all, or fewer than PHP's default, and one whose
/// `upload_max_filesize` cuts a file short.
pub fn parts(body: &[u8], ct: &[u8]) -> Parts {
    let Some(boundary) = boundary(ct) else {
        return Parts::default();
    };
    let r = Reader::new(body, boundary);
    let mut parts = Vec::new();
    let (files, mut cut, garbled) = r.read(FILES, &mut parts);
    let mut again = files > FILES;
    if again {
        cut |= r.read(usize::MAX, &mut parts).1;
    }
    again |= cut;
    let over = cut && r.rescue(&mut parts);
    Parts { parts, again, over, garbled }
}

/// The parts of a body that cost PHP far more memory than they are long (rule 10021,
/// CVE-2026-109618): more lines of headers than this, ...
const MANY_LINES: usize = 16;
/// ... so many files without a file name, ...
const MANY_EMPTY: usize = 128;
/// ... a file's name, or a field's, with more brackets than this.
const DEEP_FILE: usize = 16;
const DEEP_FIELD: usize = 32;

/// `mp_oom_structure`: whether a body has such parts. Every line of it that is the boundary
/// opens one here, wherever PHP goes on behind a part.
pub fn costly(body: &[u8], ct: &[u8]) -> Option<&'static str> {
    let r = Reader::new(body, boundary(ct)?);
    let (mut left, mut empty) = (2 * body.len() as i64 + 8192, 0);
    for at in r.openings() {
        let (head, p) = r.head(at, MANY_LINES + 1);
        left -= (p - at) as i64;
        let depth = || head.name.iter().flatten().filter(|&&c| c == b'[').count();
        let nameless = head.filename.as_ref().is_some_and(Vec::is_empty);
        empty += usize::from(nameless);
        match () {
            _ if head.lines > MANY_LINES => return Some("PART_HEADERS"),
            _ if left < 0 => return Some("OVERLAP"),
            _ if depth() > if head.filename.is_some() { DEEP_FILE } else { DEEP_FIELD } => return Some("NESTING"),
            _ if nameless && empty >= MANY_EMPTY => return Some("EMPTY_FILES"),
            _ => {}
        }
    }
    None
}

/// The longest boundary every reader of a multipart body reads alike: PHP refuses one of
/// more than 5116 bytes, and reads the two below that unlike the rest.
pub const BOUNDARY: usize = LINE - 6;
/// How much more PHP may have read of a body than it needed.
pub const AHEAD: usize = LINE;

impl<'a> Reader<'a> {
    fn new(b: &'a [u8], boundary: &[u8]) -> Reader<'a> {
        Reader {
            b,
            size: LINE.max(boundary.len() + 6),
            line: [b"--", boundary].concat(),
            next: Finder::new(&[b"\n--", boundary].concat()).into_owned(),
            last_lf: memchr::memrchr(b'\n', b),
        }
    }

    /// `next_line`: the line at `p` and where the one behind it starts. It ends at an LF,
    /// a CR in front of that dropped, or where the buffer does, and for PHP at a NUL. The
    /// last one, if it ends in neither, is none.
    fn line(&self, p: usize) -> Option<(&'a [u8], usize)> {
        let s = &self.b[p..self.b.len().min(p + self.size)];
        let (line, next) = match memchr::memchr(b'\n', s) {
            Some(lf) => (s[..lf].strip_suffix(b"\r").unwrap_or(&s[..lf]), p + lf + 1),
            None if s.len() == self.size => (s, p + s.len()),
            None => return None,
        };
        Some((&line[..memchr::memchr(0, line).unwrap_or(line.len())], next))
    }

    /// `multipart_buffer_headers`, and of the first Content-Disposition what
    /// `rfc1867_post_handler` takes: the last `name=` and `filename=`. Also where the
    /// content starts. A line that starts with a blank or has no `:` goes on with the one
    /// before it.
    fn head(&self, mut p: usize, most: usize) -> (Head, usize) {
        let mut disposition: Option<Vec<u8>> = None;
        let (mut in_it, mut lines) = (false, 0);
        while let Some((line, next)) = self.line(p) {
            p = next;
            if line.is_empty() {
                break;
            }
            lines += 1;
            if lines > most {
                break;
            }
            match memchr::memchr(b':', line).filter(|_| !lua_space(line[0])) {
                Some(colon) => {
                    in_it = disposition.is_none() && line[..colon].eq_ignore_ascii_case(b"content-disposition");
                    if in_it {
                        disposition = Some(skip(&line[colon + 1..]).to_vec());
                    }
                }
                None if in_it => disposition.iter_mut().for_each(|d| d.extend_from_slice(line)),
                None => {}
            }
        }
        let Some(d) = disposition else {
            return (Head { lines, ..Head::default() }, p);
        };
        let mut head = Head { disposed: true, lines, ..Head::default() };
        let mut rest = skip(&d);
        while !rest.is_empty() {
            let (pair, behind) = word(rest, b';');
            rest = skip(behind);
            if pair.contains(&b'=') {
                let (key, value) = word(pair, b'=');
                if key.eq_ignore_ascii_case(b"name") {
                    head.name = Some(unquoted(value));
                } else if key.eq_ignore_ascii_case(b"filename") {
                    head.filename = Some(unquoted(value));
                }
            }
        }
        (head, p)
    }

    /// A field's content from `p`, up to the next boundary, if there is one: its bytes
    /// without the CR in front of that. `php_ap_memstr` also takes the start of one that
    /// runs to the body's end for one.
    fn value(&self, p: usize, bound: Option<usize>) -> Range<usize> {
        let start = |&lf: &usize| lf >= p && self.next.needle().starts_with(&self.b[lf..]);
        match bound.or_else(|| self.last_lf.filter(start)) {
            Some(end) => p..end - usize::from(self.b[p..end].ends_with(b"\r")),
            None => p..self.b.len(),
        }
    }

    /// The part with this head and its content at `p`; a field without a name is none.
    fn part(&self, head: Head, p: usize, bound: Option<usize>) -> Option<Part> {
        let at = match (&head.filename, &head.name) {
            (Some(_), _) => p..bound.unwrap_or(self.b.len()),
            (None, Some(name)) if !name.is_empty() => self.value(p, bound),
            _ => return None,
        };
        Some(Part { filename: head.filename, name: head.name, at })
    }

    /// Reads the body as a PHP that takes `most` files does. How many files with a name
    /// it has, whether PHP may have cut one of them short, and [`Parts::garbled`].
    fn read(&self, most: usize, parts: &mut Vec<Part>) -> (usize, bool, Option<usize>) {
        let (mut p, mut files, mut max_size) = (0, 0, 0);
        let (mut cut, mut refused) = (false, false);
        // the next boundary, and from where on it is that: behind a file that is not read
        // PHP goes on in front of it
        let (mut from, mut bound) = (usize::MAX, None);
        while let Some((line, next)) = self.line(p) {
            p = next;
            if line != self.line {
                continue;
            }
            let (head, content) = self.head(p, usize::MAX);
            p = content;
            if !head.disposed {
                continue;
            }
            if head.name.is_none() && head.filename.is_none() {
                return (files, cut, Some(p));
            }
            if p < from || bound.is_some_and(|b| b < p) {
                (from, bound) = (p, self.next.find(&self.b[p..]).map(|i| p + i));
            }
            let end = bound.unwrap_or(self.b.len());
            let mut taken = true;
            match &head.filename {
                Some(f) => {
                    refused |= !head.name.as_deref().is_none_or(brackets_close);
                    taken = !refused && !f.is_empty();
                    if taken {
                        files += 1;
                        taken = files <= most;
                        cut |= taken && max_size != 0 && (end - p) as i64 > max_size;
                    }
                }
                None if head.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(b"max_file_size")) => {
                    max_size = number(&self.b[self.value(p, bound)]);
                }
                None => {}
            }
            parts.extend(self.part(head, p, bound));
            if taken {
                p = end;
            }
        }
        (files, cut, None)
    }

    /// Where the line behind each one that is the boundary starts, whichever byte PHP
    /// reads that line from.
    fn openings(&self) -> impl Iterator<Item = usize> + '_ {
        let (mut from, mut lf, mut was) = (0, 0, 0);
        std::iter::from_fn(move || loop {
            // a boundary has none of the bytes that end its line
            let end = from + memchr::memchr3(b'\n', b'\r', 0, &self.b[from..])?;
            from = end + 1;
            if !self.b[..end].ends_with(&self.line) {
                continue;
            }
            let at = end - self.line.len();
            let next = match self.b[end] {
                b'\n' => end + 1,
                b'\r' if self.b.get(end + 1) == Some(&b'\n') => end + 2,
                0 => {
                    // the next LF, looked for once however many of these stand before it
                    if lf < end {
                        lf = memchr::memchr(b'\n', &self.b[end..]).map_or(usize::MAX, |i| end + i);
                    }
                    match at + self.size {
                        full if lf < full => lf + 1,
                        full if full <= self.b.len() => full,
                        _ => continue,
                    }
                }
                _ => continue,
            };
            if std::mem::replace(&mut was, next) != next {
                return Some(next);
            }
        })
    }

    /// Every part that a line of the body opens, on its own: at most ones PHP never saw.
    /// What it reads is bounded, for parts can stand inside one another; whether it
    /// stopped there.
    fn rescue(&self, parts: &mut Vec<Part>) -> bool {
        let n = self.b.len();
        let mut left = 3 * n as i64 + 8192;
        // the next boundary, and from where on it is that: looked for once
        let (mut from, mut bound) = (usize::MAX, None);
        for at in self.openings() {
            let (head, p) = self.head(at, RESCUE_LINES);
            left -= (p - at) as i64;
            if left >= 0 && head.name.is_none() && head.filename.is_none() {
                continue;
            }
            if p < from || bound.is_some_and(|b| b < p) {
                (from, bound) = (p, self.next.find(&self.b[p..]).map(|i| p + i));
            }
            left -= (bound.unwrap_or(n) - p) as i64 + 32;
            if left < 0 {
                return true;
            }
            parts.extend(self.part(head, p, bound));
        }
        false
    }
}

fn skip(s: &[u8]) -> &[u8] {
    &s[s.iter().take_while(|&&c| lua_space(c)).count()..]
}

/// `php_ap_getword`: up to the first `stop` outside of quotes, and what stands behind all
/// of the `stop`s there. A `\` in front of the quote skips both.
fn word(s: &[u8], stop: u8) -> (&[u8], &[u8]) {
    let mut from = 0;
    while let Some(i) = memchr::memchr3(stop, b'"', b'\'', &s[from..]) {
        let at = from + i;
        if s[at] == stop {
            let stops = s[at..].iter().take_while(|&&c| c == stop).count();
            return (&s[..at], &s[at + stops..]);
        }
        from = at + 1;
        loop {
            let Some(i) = memchr::memchr(s[at], &s[from..]) else {
                return (s, b"");
            };
            from += i + 1;
            if s[from - 2] != b'\\' {
                break;
            }
        }
    }
    (s, b"")
}

/// `php_ap_getword_conf`: to the first quote no `\` stands in front of, or to a blank; `\\`
/// is a `\`, and inside of quotes a quote behind one is itself.
fn unquoted(s: &[u8]) -> Vec<u8> {
    let s = skip(s);
    let (s, quote) = match s {
        [q @ (b'"' | b'\''), s @ ..] => (s, Some(*q)),
        _ => (&s[..s.iter().take_while(|&&c| !lua_space(c)).count()], None),
    };
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() && Some(s[i]) != quote {
        let escapes = |&c: &u8| c == b'\\' || Some(c) == quote;
        i += usize::from(s[i] == b'\\' && s.get(i + 1).is_some_and(escapes));
        out.push(s[i]);
        i += 1;
    }
    out
}

/// Whether PHP takes a file of this name: its brackets close, and only a `[` stands behind
/// a `]`.
fn brackets_close(name: &[u8]) -> bool {
    let mut open = 0;
    for (i, c) in name.iter().enumerate() {
        match c {
            b'[' => open += 1,
            b']' if open == 0 || name.get(i + 1).is_some_and(|&c| c != b'[') => return false,
            b']' => open -= 1,
            _ => {}
        }
    }
    open == 0
}

/// `strtoll`.
fn number(s: &[u8]) -> i64 {
    let s = skip(s);
    let (digits, minus) = match s {
        [b'-', s @ ..] => (s, true),
        [b'+', s @ ..] => (s, false),
        s => (s, false),
    };
    let digits = digits.iter().take_while(|c| c.is_ascii_digit());
    let n = digits.fold(0i64, |n, c| n.saturating_mul(10).saturating_add(i64::from(c - b'0')));
    if minus { -n } else { n }
}
