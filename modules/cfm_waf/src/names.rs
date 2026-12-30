//! The names of uploaded files: rule 401 (`detect_upload_filename`), and rule
//! 414 (`detect_upload_archive_php`), which reads the names inside a zip, in
//! CFM's `cfm_waf_detectors.lua`. What each name is refused for, and why some
//! are not, is said there: CFM has it in `edge-native/0012-waf-body-rules` since that Lua went
//! (2026-12-29), and `tests/names.rs` runs the frozen copy beside this.
//!
//! No name is copied into a tag: it says the kind, and CFM's side has the body.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;

use crate::php::{run, space};

type Suffix = Option<Cow<'static, str>>;

/// Where the first of `s` that `f` holds for stands.
fn at(s: &[u8], f: impl Fn(u8) -> bool) -> Option<usize> {
    s.iter().position(|&b| f(b))
}

/// Every `.` of a name: where it stands, and the letters and digits behind it.
fn extensions(s: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let dots = s.iter().enumerate().filter(|(_, &b)| b == b'.');
    dots.map(|(i, _)| (i, &s[i + 1..run(s, i + 1, |b| b.is_ascii_alphanumeric())]))
}

/// `php`, with digits behind it or not: how long that is.
fn php(word: &[u8]) -> Option<usize> {
    let digits = word.strip_prefix(b"php")?.iter();
    Some(3 + digits.take_while(|b| b.is_ascii_digit()).count())
}

/// What rule 401 says of a name, in the order it asks.
const NAMES: [&str; 23] = [
    "UPLOAD_FNAME_USER_INI",
    "UPLOAD_FNAME_PHP_INI",
    "UPLOAD_FNAME_HTACCESS",
    "UPLOAD_FNAME_HTPASSWD",
    "UPLOAD_FNAME_ENV",
    "UPLOAD_FNAME_WEB_CONFIG",
    // those are read in the name decoded once more too; an extension, not
    "UPLOAD_FNAME_PHP",
    "UPLOAD_FNAME_PHTML",
    "UPLOAD_FNAME_PHT",
    "UPLOAD_FNAME_PHAR",
    "UPLOAD_FNAME_ASP",
    "UPLOAD_FNAME_ASA",
    "UPLOAD_FNAME_ASMX",
    "UPLOAD_FNAME_ASCX",
    "UPLOAD_FNAME_JSP",
    "UPLOAD_FNAME_CER",
    "UPLOAD_FNAME_CDX",
    // and these only at the name's end
    "UPLOAD_FNAME_WAR",
    "UPLOAD_FNAME_CLASS",
    "UPLOAD_FNAME_EXE",
    "UPLOAD_FNAME_SH",
    "UPLOAD_FNAME_CGI",
    "UPLOAD_FNAME_PL",
];
const EXTENSIONS: usize = 6;

/// The first of [`NAMES`] that `s`, lowercased, is.
fn kind(s: &[u8]) -> Option<usize> {
    let of = |(at, word): (usize, &[u8])| {
        // the name's own start, or the start of a word in it
        let starts = |s: &[u8]| !s.last().is_some_and(u8::is_ascii_alphanumeric);
        let behind = |w: &[u8]| s[..at].strip_suffix(w).is_some_and(starts);
        let last = at + 1 + word.len() == s.len();
        Some(match word {
            b"ini" if behind(b"user") => 0,
            b"ini" if behind(b"php") => 1,
            b"htaccess" => 2,
            b"htpasswd" => 3,
            b"env" if starts(&s[..at]) => 4,
            b"config" if behind(b"web") => 5,
            w if php(w) == Some(w.len()) => 6,
            b"phtm" | b"phtml" => 7,
            b"pht" => 8,
            b"phar" => 9,
            b"asp" | b"aspx" => 10,
            b"asa" | b"asax" => 11,
            b"asmx" => 12,
            b"ascx" => 13,
            b"jsp" | b"jspx" => 14,
            b"cer" => 15,
            b"cdx" => 16,
            b"war" if last => 17,
            b"class" if last => 18,
            b"exe" if last => 19,
            b"sh" if last => 20,
            b"cgi" if last => 21,
            b"pl" if last => 22,
            _ => return None,
        })
    };
    extensions(s).filter_map(of).min()
}

/// `&#<digits>;` as the character it is, if that is ASCII; else as nothing.
fn entities(s: &[u8]) -> Cow<'_, [u8]> {
    if !s.contains(&b'&') {
        return Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if let Some(rest) = s[i..].strip_prefix(b"&#") {
            let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            if n > 0 && rest.get(n) == Some(&b';') {
                let add = |v: u32, b: &u8| (v * 10 + u32::from(b - b'0')).min(128);
                let v = rest[..n].iter().fold(0, add);
                out.extend((v < 128).then_some(v as u8));
                i += 2 + n + 1;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    Cow::Owned(out)
}

/// `%xx` decoded, once.
fn percent(s: &[u8]) -> Cow<'_, [u8]> {
    if !s.contains(&b'%') {
        return Cow::Borrowed(s);
    }
    let digit = |i: usize| (*s.get(i)? as char).to_digit(16);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match (s[i], digit(i + 1), digit(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

/// Rule 401 on one name: a server may run it, or read its settings from it.
pub fn filename(name: &[u8]) -> Suffix {
    // most names are none, and that needs no copy of them
    at(name, |b| matches!(b, b'.' | b'%' | b'&'))?;
    let low = name.to_ascii_lowercase();
    let name = entities(&low);
    let once_more = match percent(&name) {
        Cow::Owned(s) => kind(&s).filter(|&k| k < EXTENSIONS),
        Cow::Borrowed(_) => None,
    };
    let k = [kind(&name), once_more].into_iter().flatten().min()?;
    Some(Cow::Borrowed(NAMES[k]))
}

static FILENAME: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(["filename"])
        .expect("one short string")
});

/// A `filename=` or `filename*=` somewhere in a body.
struct Parameter {
    at: usize,
    star: bool,
    /// where its value starts, behind white space (line ends included)
    value: usize,
}

fn parameters(s: &[u8]) -> Vec<Parameter> {
    let blank = |i: usize| run(s, i, space);
    let of = |m: aho_corasick::Match| {
        let mut i = blank(m.end());
        let star = s.get(i) == Some(&b'*');
        if star {
            i = blank(i + 1);
        }
        (s.get(i) == Some(&b'=')).then(|| Parameter {
            at: m.start(),
            star,
            value: blank(i + 1),
        })
    };
    FILENAME.find_iter(s).filter_map(of).collect()
}

/// Rule 401 on a multipart body's bytes: every way the Lua read a name in them,
/// one after the other, whatever part of the body it stands in.
pub fn filenames(s: &[u8]) -> Suffix {
    refused(s).map(|(kind, _)| kind)
}

/// The same, and the name it is said of, as it was sent.
pub fn refused(s: &[u8]) -> Option<(Cow<'static, str>, &[u8])> {
    let ps = parameters(s);
    // the names of one reading, each with how long it is and where in that the name stands: the
    // next is looked for behind the one before it
    type Name = (usize, Range<usize>, Suffix);
    let first = |star: bool, read: &dyn Fn(&[u8]) -> Option<Name>| {
        let mut from = 0;
        for p in ps.iter().filter(|p| p.star == star) {
            if p.at < from {
                continue;
            }
            let v = &s[p.value..];
            if let Some((len, name, hit)) = read(v) {
                if let Some(kind) = hit {
                    return Some((kind, &v[name]));
                }
                from = p.value + len;
            }
        }
        None
    };
    let quoted = |q: u8| {
        move |v: &[u8]| {
            let n = at(v.strip_prefix(&[q])?, |b| b == q).filter(|&n| n > 0)?;
            Some((n + 2, 1..n + 1, filename(&v[1..n + 1])))
        }
    };
    let upto = |v: &[u8], end: fn(u8) -> bool| {
        let n = at(v, end).unwrap_or(v.len());
        (n > 0).then_some(n)
    };
    let plain = |v: &[u8]| {
        let n = upto(v, |b| space(b) || matches!(b, b';' | b'"' | b'\''))?;
        Some((n, 0..n, filename(&v[..n])))
    };
    // charset'language'value
    let extended = |v: &[u8]| {
        let n = upto(v, |b| space(b) || matches!(b, b';' | b'"'))?;
        let mut parts = v[..n].splitn(3, |&b| b == b'\'');
        let value = parts.nth(2).unwrap_or(&v[..n]);
        Some((n, 0..n, filename(&percent(value))))
    };
    // PHP ends a name elsewhere than its closing quote now and then
    let line = |v: &[u8]| {
        let n = upto(v, |b| matches!(b, b'\r' | b'\n'))?;
        Some((n, 0..n, filename(&v[..n])))
    };
    first(false, &quoted(b'"'))
        .or_else(|| first(false, &quoted(b'\'')))
        .or_else(|| first(false, &plain))
        .or_else(|| first(true, &extended))
        .or_else(|| first(false, &line))
        .or_else(|| first(true, &line))
}

/// What rule 414 says of a name in a zip, in the order it asks.
const ENTRIES: [&str; 7] = [
    "ZIP_PHP",
    "ZIP_PHTML",
    "ZIP_PHT",
    "ZIP_PHAR",
    "ZIP_PHPS",
    "ZIP_HTACCESS",
    "ZIP_USERINI",
];

/// Which of [`ENTRIES`] the extension `word` is, the `.` at `at` in front of it;
/// and where that starts, which for `.user.ini` is a word earlier.
fn entry(s: &[u8], at: usize, word: &[u8]) -> Option<(usize, usize)> {
    Some(match word {
        w if php(w) == Some(w.len()) => (0, at),
        b"phtm" | b"phtml" => (1, at),
        b"pht" => (2, at),
        b"phar" => (3, at),
        b"phps" => (4, at),
        b"htaccess" => (5, at),
        b"ini" if s[..at].ends_with(b".user") => (6, at - 5),
        _ => return None,
    })
}

/// Where a zip in `s` (lowercased) could have a name rule 414 refuses. Headers
/// can overlap, thousands of them naming the same 512 bytes, so the bytes are
/// read once and each name asks in O(log n).
struct Entries {
    /// extensions that are one whole: where that starts and the byte behind it
    whole: Vec<(usize, usize)>,
    /// extensions a name may end in the middle of (`.php5` of `.php56x`): where
    /// each starts, the byte behind its letters and digits, and behind `php5`
    open: Vec<(usize, usize, usize)>,
}

impl Entries {
    fn new(s: &[u8]) -> Entries {
        let (mut whole, mut open) = (Vec::new(), Vec::new());
        for (at, word) in extensions(s) {
            let end = at + 1 + word.len();
            if let Some((_, from)) = entry(s, at, word) {
                whole.push((from, end));
            }
            if matches!(word.first(), Some(b'p' | b'h' | b'i')) {
                open.push((at, end, at + 1 + php(word).unwrap_or(0)));
            }
        }
        Entries { whole, open }
    }

    /// Whether the name `s[a..z]` is one.
    fn holds(&self, s: &[u8], a: usize, z: usize) -> bool {
        // the first that starts in the name: none ends before it does
        let i = self.whole.partition_point(|&(from, _)| from < a);
        if self.whole.get(i).is_some_and(|&(_, end)| end < z) {
            return true;
        }
        let i = self.open.partition_point(|&(at, ..)| at < z);
        let Some(&(at, end, digits)) = i.checked_sub(1).and_then(|i| self.open.get(i)) else {
            return false;
        };
        if at < a || end < z {
            return false;
        }
        let word = &s[at + 1..z];
        // no other name is as long: `php` and its digits may be
        (word.len() >= 3 && z <= digits)
            || (word.len() <= 8 && entry(s, at, word).is_some_and(|(_, from)| from >= a))
    }
}

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
/// One of these is in every value [`zip_entry`] matches.
pub const ZIP: [&str; 2] = ["pk\x03\x04", "pk\x01\x02"];

/// Rule 414: a zip somewhere in the bytes names a file PHP would run, or one
/// that says what PHP runs. A zip's names are never compressed.
pub fn zip_entry(s: &[u8]) -> Suffix {
    zipped(s).map(|(kind, _)| kind)
}

/// The same, and the name it is said of.
pub fn zipped(s: &[u8]) -> Option<(Cow<'static, str>, &[u8])> {
    let mut read: Option<(Vec<u8>, Entries)> = None;
    // the header's first bytes, where the name's length is in it, and the name
    for (header, length, name) in [(LOCAL, 26, 30), (CENTRAL, 28, 46)] {
        let found = s.windows(4).enumerate().filter(|(_, w)| *w == header);
        for (at, _) in found {
            let Some(&[a, b]) = s.get(at + length..at + length + 2) else {
                break;
            };
            let n = usize::from(u16::from_le_bytes([a, b]));
            let (a, z) = (at + name, at + name + n);
            if n == 0 || n > 512 || z > s.len() {
                continue;
            }
            let (low, entries) = read.get_or_insert_with(|| {
                let low = s.to_ascii_lowercase();
                let entries = Entries::new(&low);
                (low, entries)
            });
            if entries.holds(low, a, z) {
                let name = &low[a..z];
                let kinds = extensions(name).filter_map(|(at, w)| entry(name, at, w));
                let k = kinds.map(|(k, _)| k).min()?;
                return Some((Cow::Borrowed(ENTRIES[k]), &s[a..z]));
            }
        }
    }
    None
}

/// Build the automaton now ([`crate::score::ready`]).
pub(crate) fn ready() {
    LazyLock::force(&FILENAME);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The index says of every name what a look at the name says.
    #[test]
    fn entries_index() {
        let words: [&[u8]; 18] = [
            b".",
            b"php",
            b"phps",
            b"phtml",
            b"phtm",
            b"pht",
            b"phar",
            b"htaccess",
            b"user",
            b"ini",
            b"5",
            b"56",
            b"/",
            b"_",
            b"a",
            b".php",
            b".user.ini",
            b".ph",
        ];
        let mut g = 0x401u64;
        let mut next = |n: usize| {
            g ^= g << 13;
            g ^= g >> 7;
            g ^= g << 17;
            (g >> 20) as usize % n
        };
        let mut hits = [0; 2];
        for _ in 0..3000 {
            let s: Vec<u8> = (0..2 + next(10))
                .flat_map(|_| words[next(18)].to_vec())
                .collect();
            let e = Entries::new(&s);
            for a in 0..s.len() {
                for z in a + 1..=s.len() {
                    let name = &s[a..z];
                    let plain = extensions(name).any(|(at, w)| entry(name, at, w).is_some());
                    let text = String::from_utf8_lossy;
                    assert_eq!(e.holds(&s, a, z), plain, "{} in {}", text(name), text(&s));
                    hits[usize::from(plain)] += 1;
                }
            }
        }
        assert!(hits[0] > 10_000 && hits[1] > 10_000, "{hits:?}");
    }
}
