//! A request's arguments one by one, by their names (the targets `args`, `args_get`, `args_post` and
//! `cookies`, engine 23): the fields that PHP registers, and the values of a JSON body under the names
//! a form would give them (`{"a": [{"b": 1}]}` is `a[0][b]`), so that one key reads both.
//!
//! What PHP reads of a form is [`crate::fields`]'s. JSON is read by whoever sends a type that says
//! so, whatever the method: WordPress's REST API does. The reader here refuses nothing: of a body
//! that `json_decode` would not take, or that was cut, it gives the values up to there. It may so
//! read more than PHP, never less.

use std::borrow::Cow;

use crate::fields::{php_name, From};
use crate::form;
use crate::request::Asked;
use crate::rules::first_header;
use crate::rx::Rx;

/// The most bytes of a name that is made of a JSON body's keys: no field that a rule names has
/// so long a one.
const NAME: usize = 256;
/// Nor one of so many parts: what stands deeper has the name of what is around it.
const PARTS: u8 = 32;

/// One argument, decoded once, as PHP does.
#[derive(Debug)]
pub struct Arg {
    pub from: From,
    name: Name,
    pub value: Vec<u8>,
}

#[derive(Debug)]
enum Name {
    Whole(Vec<u8>),
    /// of a JSON body's value: one of [`List::keys`]
    At(u32),
}

/// A key of a JSON body, or a value's number in its list.
#[derive(Debug)]
struct Step {
    /// the one around it, from 1; 0: none
    parent: u32,
    /// where it stands in [`List::text`]
    from: usize,
    to: usize,
    /// the whole name's length, with those around it, and how many parts it has
    len: usize,
    parts: u8,
    /// the outermost one, itself where it has none around it
    root: u32,
}

/// Arguments. The values of a JSON body share what their names begin with: written out for each,
/// a long list deep in a body would be many times as long as the body.
#[derive(Debug, Default)]
pub struct List {
    pub all: Vec<Arg>,
    keys: Vec<Step>,
    text: Vec<u8>,
}

impl List {
    fn push(&mut self, from: From, name: Vec<u8>, value: Vec<u8>) {
        self.all.push(Arg { from, name: Name::Whole(name), value });
    }

    pub fn name_len(&self, a: &Arg) -> usize {
        match &a.name {
            Name::Whole(n) => n.len(),
            Name::At(0) => 0,
            Name::At(i) => self.keys[*i as usize - 1].len,
        }
    }

    /// What its name begins with, up to the first `[`.
    fn root<'a>(&'a self, a: &'a Arg) -> &'a [u8] {
        let whole = match &a.name {
            Name::Whole(n) => &n[..],
            Name::At(0) => b"",
            Name::At(i) => {
                let first = &self.keys[self.keys[*i as usize - 1].root as usize - 1];
                &self.text[first.from..first.to]
            }
        };
        root_of(whole)
    }

    /// The whole of its name.
    pub fn name<'a>(&'a self, a: &'a Arg) -> Cow<'a, [u8]> {
        let mut at = match &a.name {
            Name::Whole(n) => return Cow::Borrowed(n),
            Name::At(i) => *i,
        };
        // from its end
        let mut out = vec![0; self.name_len(a)];
        let mut end = out.len();
        while at > 0 {
            let s = &self.keys[at as usize - 1];
            let key = &self.text[s.from..s.to];
            if s.parent > 0 {
                out[end - 1] = b']';
                end -= 1;
            }
            out[end - key.len()..end].copy_from_slice(key);
            end -= key.len();
            if s.parent > 0 {
                out[end - 1] = b'[';
                end -= 1;
            }
            at = s.parent;
        }
        Cow::Owned(out)
    }

    /// Each name and value: for the tests.
    pub fn told(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.all.iter().map(|a| (self.name(a).into_owned(), a.value.clone())).collect()
    }
}

/// The whole name of a variable as PHP registers it: [`php_name`] and its indexes, as they were sent;
/// what stands behind the last `]` is dropped, as PHP does.
pub fn full_name(name: &[u8]) -> Vec<u8> {
    let sent = &name[..memchr::memchr(0, name).unwrap_or(name.len())];
    let mut out = php_name(name).into_owned();
    let mut rest = match memchr::memchr(b'[', sent) {
        Some(i) => &sent[i..],
        None => return out,
    };
    while let Some(inside) = rest.strip_prefix(b"[") {
        // a blank one is as `[]`: the next number
        let from = usize::from(inside.first().is_some_and(|c| crate::tf::lua_space(*c)));
        let Some(end) = memchr::memchr(b']', &inside[from..]).map(|i| i + from) else {
            break;
        };
        out.push(b'[');
        out.extend(&inside[..if end == from { 0 } else { end }]);
        out.push(b']');
        rest = &inside[end + 1..];
    }
    out
}

/// The cookies PHP registers: at each `;`, without the white space in front, the value's `%XX` decoded
/// and a `+` left as it is.
pub fn cookies(header: &[u8]) -> List {
    let mut out = List::default();
    for c in header.split(|c| *c == b';') {
        let c = &c[c.iter().take_while(|c| crate::tf::lua_space(**c)).count()..];
        let at = memchr::memchr(b'=', c);
        let (name, value) = at.map_or((c, &b""[..]), |i| (&c[..i], &c[i + 1..]));
        if !name.is_empty() {
            out.push(From::Query, full_name(name), percent(value).into_owned());
        }
    }
    out
}

/// `php_raw_url_decode`.
fn percent(s: &[u8]) -> Cow<'_, [u8]> {
    if !s.contains(&b'%') {
        return Cow::Borrowed(s);
    }
    let digit = |i: usize| s.get(i).and_then(|c| char::from(*c).to_digit(16));
    let (mut out, mut i) = (Vec::with_capacity(s.len()), 0);
    while i < s.len() {
        match (s[i], digit(i + 1), digit(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

/// The type of the body says JSON: as the texts know it ([`crate::texts`]).
pub fn is_json(q: &Asked) -> bool {
    let ct = first_header(q.headers, b"content-type");
    ct.windows(4).any(|w| w.eq_ignore_ascii_case(b"json"))
}

/// What a request's arguments may cost it, by [`crate::request::BUDGET`]'s measure and beside it: a request made to
/// cost these targets the most leaves every other rule its own.
pub const BUDGET: usize = 2 << 20;
/// What one costs to make, but for its bytes.
const ONE: usize = 40;

/// What making them costs.
pub(crate) fn work(q: &Asked) -> usize {
    let of = |s: &[u8], between: &[u8]| 3 * s.len() + ONE * (1 + s.iter().filter(|c| between.contains(c)).count());
    let body = q.body.unwrap_or(b"");
    of(q.query.unwrap_or(b""), b"&") + if is_json(q) { of(body, b",:[{") } else { of(body, b"&") }
}

pub(crate) fn cookie_work(header: &[u8]) -> usize {
    3 * header.len() + ONE * (1 + memchr::memchr_iter(b';', header).count())
}

struct Json<'a> {
    s: &'a [u8],
    i: usize,
    out: List,
}

/// A container on the way down: its name, and for a list the next number.
struct Open {
    name: u32,
    next: Option<usize>,
}

/// The values of a JSON body and their names, in the order they were sent, however deep they stand (PHP's
/// `json_decode` gives nothing of one deeper than 512, others do).
pub fn json(s: &[u8]) -> List {
    json_into(s, List::default())
}

/// Every string in it, names too, wherever a `"` opens one: of what is no JSON as well.
pub(crate) fn strings(s: &[u8]) -> Vec<Vec<u8>> {
    let (mut j, mut all) = (Json { s, i: 0, out: List::default() }, Vec::new());
    while let Some(n) = s.get(j.i..).and_then(|s| memchr::memchr(b'"', s)) {
        j.i += n;
        all.push(j.string());
    }
    all
}

fn json_into(s: &[u8], out: List) -> List {
    let mut j = Json { s, i: 0, out };
    j.read();
    j.out
}

impl Json<'_> {
    fn blank(&mut self) {
        // a BOM, too: some readers take it off
        while self.s.get(self.i).is_some_and(|c| c.is_ascii_whitespace() || matches!(c, 0xEF | 0xBB | 0xBF | 0)) {
            self.i += 1;
        }
    }

    /// The name of what stands under `key` in `parent`.
    fn step(&mut self, parent: u32, key: &[u8]) -> u32 {
        let list = &mut self.out;
        let (before, parts) = if parent == 0 { (0, 0) } else { (list.keys[parent as usize - 1].len, list.keys[parent as usize - 1].parts) };
        let around = if parent == 0 { 0 } else { 2 };
        let room = NAME.saturating_sub(before + around);
        if room == 0 || parts == PARTS {
            return parent;
        }
        let key = &key[..key.len().min(room)];
        let from = list.text.len();
        list.text.extend(key);
        let root = if parent == 0 { list.keys.len() as u32 + 1 } else { list.keys[parent as usize - 1].root };
        list.keys.push(Step { root, parent, from, to: list.text.len(), len: before + around + key.len(), parts: parts + 1 });
        list.keys.len() as u32
    }

    fn read(&mut self) {
        let mut open: Vec<Open> = Vec::new();
        // the name that was read, whose value comes
        let mut name = None;
        loop {
            self.blank();
            let Some(&c) = self.s.get(self.i) else {
                return;
            };
            match c {
                b'}' | b']' => {
                    self.i += 1;
                    open.pop();
                    name = None;
                }
                b',' | b':' => self.i += 1,
                b'{' | b'[' => {
                    self.i += 1;
                    let name = self.next(&mut open, name.take());
                    open.push(Open { name, next: (c == b'[').then_some(0) });
                }
                b'"' => {
                    let text = self.string();
                    self.blank();
                    let key = open.last().filter(|o| o.next.is_none() && self.s.get(self.i) == Some(&b':')).map(|o| o.name);
                    match key {
                        Some(parent) => {
                            name = Some(self.step(parent, &text));
                            self.i += 1;
                        }
                        None => self.put(&mut open, name.take(), text),
                    }
                }
                _ => {
                    // a number or a word, and whatever else stands where a value does
                    let n = self.s[self.i..].iter().take_while(|c| !b",:{}[]\"".contains(c) && !c.is_ascii_whitespace()).count();
                    let word = self.s[self.i..self.i + n].to_vec();
                    self.i += n.max(1);
                    self.put(&mut open, name.take(), word);
                }
            }
        }
    }

    fn put(&mut self, open: &mut [Open], name: Option<u32>, value: Vec<u8>) {
        let name = Name::At(self.next(open, name));
        self.out.all.push(Arg { from: From::Body, name, value });
    }

    /// What the next value is called: in a list by its number.
    fn next(&mut self, open: &mut [Open], name: Option<u32>) -> u32 {
        match (name, open.last_mut()) {
            (Some(name), _) => name,
            (None, None) => 0,
            (None, Some(Open { name, next: None })) => *name,
            (None, Some(Open { name, next: Some(n) })) => {
                let (parent, key) = (*name, n.to_string());
                *n += 1;
                self.step(parent, key.as_bytes())
            }
        }
    }

    /// The string that opens here, its escapes undone; one without its end goes to the body's.
    fn string(&mut self) -> Vec<u8> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let rest = &self.s[self.i.min(self.s.len())..];
            let Some(n) = memchr::memchr2(b'"', b'\\', rest) else {
                out.extend(rest);
                self.i = self.s.len();
                return out;
            };
            out.extend(&rest[..n]);
            self.i += n + 1;
            if rest[n] == b'"' {
                return out;
            }
            let Some(&c) = self.s.get(self.i) else {
                return out;
            };
            self.i += 1;
            match c {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'b' => out.push(8),
                b'f' => out.push(12),
                b'u' => {
                    let Some(first) = self.four() else {
                        out.extend(b"\\u");
                        continue;
                    };
                    let mut code = first;
                    if (0xD800..0xDC00).contains(&first) && self.s[self.i..].starts_with(b"\\u") {
                        let at = self.i;
                        self.i += 2;
                        match self.four() {
                            Some(low @ 0xDC00..=0xDFFF) => code = 0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00),
                            _ => self.i = at,
                        }
                    }
                    let c = char::from_u32(code).unwrap_or('\u{FFFD}');
                    out.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
                }
                b'"' | b'\\' | b'/' => out.push(c),
                // none of JSON's: PHP takes no such body, and the texts leave it as it is
                c => out.extend([b'\\', c]),
            }
        }
    }

    fn four(&mut self) -> Option<u32> {
        let v = self.s.get(self.i..self.i + 4)?;
        let v = v.iter().try_fold(0, |n, c| Some(n * 16 + char::from(*c).to_digit(16)?))?;
        self.i += 4;
        Some(v)
    }
}

/// Which arguments a target reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    All,
    Get,
    Post,
    Cookies,
}

/// A name, or a pattern of names (`re:`).
pub(crate) enum Key {
    Is(Vec<u8>),
    /// what is behind the `re:`, and what each of its names begins with, up to the first `[`, if that is known
    Like(String, Option<Vec<u8>>, Box<Rx>),
}

fn root_of(name: &[u8]) -> &[u8] {
    &name[..memchr::memchr(b'[', name).unwrap_or(name.len())]
}

/// `^<letters>\[` or `^<letters>$`, and no other way to match.
fn root_of_pattern(p: &str) -> Option<Vec<u8>> {
    let rest = p.strip_prefix('^').filter(|_| !p.contains('|'))?;
    let n = rest.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
    let (root, behind) = rest.split_at(n);
    let bracket = behind.strip_prefix("\\[").is_some_and(|b| !b.starts_with(['?', '*', '{']));
    (n > 0 && (bracket || behind == "$")).then(|| root.into())
}

impl Key {
    pub(crate) fn like(p: String, r: Rx) -> Key {
        Key::Like(p.clone(), root_of_pattern(&p), Box::new(r))
    }

    /// It cannot be this argument's name: its length says so, or what it begins with.
    pub(crate) fn cannot_be(&self, list: &List, a: &Arg) -> bool {
        match self {
            Key::Is(n) => n.len() != list.name_len(a) || root_of(n) != list.root(a),
            Key::Like(_, root, _) => root.as_ref().is_some_and(|r| r != list.root(a)),
        }
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Key::Is(n) => write!(f, "{}", String::from_utf8_lossy(n)),
            Key::Like(p, ..) => write!(f, "re:{p}"),
        }
    }
}

impl PartialEq for Key {
    fn eq(&self, o: &Key) -> bool {
        match (self, o) {
            (Key::Is(a), Key::Is(b)) => a == b,
            (Key::Like(a, ..), Key::Like(b, ..)) => a == b,
            _ => false,
        }
    }
}

/// `{"t": "args", "key": …, "not": …, "part": …}`
#[derive(Debug, PartialEq)]
pub(crate) struct Args {
    pub of: Of,
    /// the names are looked through, not the values
    pub names: bool,
    /// one of these; empty: any
    pub key: Vec<Key>,
    pub not: Vec<Key>,
}

impl Args {
    pub(crate) fn name(&self) -> &'static str {
        match self.of {
            Of::All => "args",
            Of::Get => "args_get",
            Of::Post => "args_post",
            Of::Cookies => "cookies",
        }
    }

    pub(crate) fn from(&self, a: &Arg) -> bool {
        match self.of {
            Of::Get => a.from == From::Query,
            Of::Post => a.from == From::Body,
            _ => true,
        }
    }
}

/// Bytes that stand in the request as in the value, whatever it was encoded in: not where a second
/// decoding, which the texts do, or a JSON string's escapes may have changed them, nor a space, which
/// may be sent as a `+`.
fn plain(c: u8) -> bool {
    (b'!'..=b'~').contains(&c) && !b"\"\\%+".contains(&c)
}

/// Of a string that a value must hold, the longest part to look for in the texts ([`crate::gate`]); none:
/// nothing to look for.
pub(crate) fn telling(s: &[u8]) -> Option<Vec<u8>> {
    let run = s.split(|c| !plain(*c)).map(|r| {
        // two digits behind a `%` in front of it are its own to the second decoding, and two behind a `%25`
        let hex = r.iter().take(4).take_while(|c| c.is_ascii_hexdigit()).count();
        &r[if r.starts_with(b"25") { hex } else { hex.min(2) }..]
    });
    run.max_by_key(|r| r.len()).filter(|r| r.len() > 1).map(<[u8]>::to_ascii_lowercase)
}

/// The same of a name: only letters and digits, for PHP turns some others into a `_`, and an index has
/// brackets that JSON has not.
pub(crate) fn telling_name(s: &[u8]) -> Option<Vec<u8>> {
    // a number may be a place in a list, which nobody wrote
    let words = s.split(|c| !c.is_ascii_alphanumeric()).filter_map(telling);
    words.filter(|w| !w.iter().all(u8::is_ascii_digit)).max_by_key(Vec::len)
}

/// Every way a byte of these strings may be encoded in a cookie: one of them stands there where a
/// string itself does not.
pub(crate) fn encoded(l: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut all: Vec<u8> = l.iter().flatten().flat_map(|c| [c.to_ascii_lowercase(), c.to_ascii_uppercase()]).collect();
    all.sort_unstable();
    all.dedup();
    all.into_iter().map(|c| format!("%{c:02x}").into_bytes()).collect()
}

/// The query's and the body's.
pub(crate) fn of(q: &Asked, posted: &crate::fields::Posted) -> List {
    let mut out = List::default();
    for f in posted.each(q) {
        out.push(f.from, full_name(&f.name), f.value().into_owned());
    }
    match q.body.filter(|b| !b.is_empty() && is_json(q)) {
        Some(body) => json_into(body, out),
        None => out,
    }
}

/// A form's pairs hold no name in another case than PHP has it: for the tests.
#[doc(hidden)]
pub fn of_form(s: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    form::pairs(s).filter(|p| !p.name.is_empty()).map(|p| (full_name(&form::decode(p.name)), form::decode(p.value).into_owned())).collect()
}
