//! Rule 701 (`WAF_SSRF`, engine 15): a protocol or an address a server is made to ask,
//! less what ordinary content carries. The twin of `detect_ssrf_proto`, `ssrf_proto_tag`
//! and `file_link_plain` of `cfm_waf_detectors.lua` (CFM's docs/waf.md, FP case 15, says
//! what each part is for). `s` is lowercase and decoded.

use std::borrow::Cow;

use memchr::{memchr2, memchr_iter, memmem};

use crate::checks::Said;
use crate::heads::List;
use crate::request::Asked;

const FILE: &[u8] = b"file://";
const USERS: &[u8] = b":/users/";

/// How each number for a host starts.
pub const NUMBERS: [&str; 5] = ["://0", "://1", "://2", "://3", "://4"];

/// How many of the first bytes are `of`.
fn run(s: &[u8], of: impl Fn(u8) -> bool) -> usize {
    s.iter().position(|&c| !of(c)).unwrap_or(s.len())
}

fn has(s: &[u8], n: &str) -> bool {
    memmem::find(s, n.as_bytes()).is_some()
}

/// `s` with what `cut` names at each place of `at` in place of so many bytes there; it is
/// asked no more for a place in what it took.
fn less<'a>(s: &'a [u8], at: impl Iterator<Item = usize>, cut: impl Fn(usize) -> Option<(usize, &'static [u8])>) -> Cow<'a, [u8]> {
    let (mut out, mut from) = (Vec::new(), 0);
    for i in at {
        if i < from {
            continue;
        }
        if let Some((n, by)) = cut(i) {
            out.extend_from_slice(&s[from..i]);
            out.extend_from_slice(by);
            from = i + n;
        }
    }
    if from == 0 {
        return Cow::Borrowed(s);
    }
    out.extend_from_slice(&s[from..]);
    Cow::Owned(out)
}

/// A number for a host, in octal, hex or decimal, behind each `://`. One in decimal behind
/// `tel` is a phone's.
fn number(s: &[u8]) -> Option<&'static str> {
    let (mut hex, mut dword) = (false, false);
    for i in memmem::find_iter(s, b"://") {
        let v = &s[i + 3..];
        if octal(v) {
            return Some("SSRF_OCTAL_IP");
        }
        hex |= v.starts_with(b"0x") && run(&v[2..], |c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) == 8;
        let n = run(v, |c| c.is_ascii_digit());
        dword |= n == 10 && &v[..n] <= b"4294967295".as_slice() && !phone(&s[..i]);
    }
    match () {
        _ if hex => Some("SSRF_HEX_IP"),
        _ if dword => Some("SSRF_DWORD_IP"),
        _ => None,
    }
}

/// `tel` as a word of its own at the end of `s`.
fn phone(s: &[u8]) -> bool {
    s.strip_suffix(b"tel").is_some_and(|v| !v.last().is_some_and(u8::is_ascii_alphanumeric))
}

/// `0[0-7]+` four times, a `.` between.
fn octal(mut v: &[u8]) -> bool {
    for part in 0..4 {
        if part > 0 {
            let Some(rest) = v.strip_prefix(b".") else {
                return false;
            };
            v = rest;
        }
        let n = run(v, |c| matches!(c, b'0'..=b'7'));
        if n < 2 || v[0] != b'0' {
            return false;
        }
        v = &v[n..];
    }
    true
}

/// A stack frame at the start of `s`: `(file:///srv/app/x.js:10:5)`.
fn frame(s: &[u8]) -> bool {
    let Some(path) = s.strip_prefix(b"(file://") else {
        return false;
    };
    let n = run(path, |c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'/' | b'-'));
    if !path[..n].starts_with(b"/") || !path[..n].ends_with(b".js") {
        return false;
    }
    let mut v = &path[n..];
    for _ in 0..2 {
        let Some(rest) = v.strip_prefix(b":") else {
            return false;
        };
        let digits = run(rest, |c| c.is_ascii_digit());
        if digits == 0 {
            return false;
        }
        v = &rest[digits..];
    }
    v.starts_with(b")")
}

/// `file:///c:/users/` at the start of `s`.
fn users(s: &[u8]) -> bool {
    s.strip_prefix(FILE).is_some_and(|v| v.len() > 2 && v[0] == b'/' && v[1].is_ascii_alphabetic() && v[2..].starts_with(USERS))
}

/// Two dots and a `/` or `\` with nothing but signs, spaces or bytes past ASCII between
/// them; `tags`: a `<` is one of those too.
fn climbs(s: &[u8], tags: bool) -> bool {
    // how many dots stand in a row so
    let mut dots = 0;
    s.iter().any(|&c| {
        match c {
            b'.' => dots += 1,
            b'/' | b'\\' if dots > 1 => return true,
            b'/' => dots = 0,
            b'<' if !tags => dots = 0,
            c if c.is_ascii_alphanumeric() => dots = 0,
            _ => {}
        }
        false
    })
}

/// `file_link_plain`: nothing in the text is a known way out of the folder of a link.
fn plain(s: &[u8]) -> bool {
    let mut v = Vec::with_capacity(s.len());
    // without the control bytes, and then without `\t`, `\n`, `\r` and `\f`
    let mut slash = false;
    for &c in s.iter().filter(|c| !c.is_ascii_control()) {
        if slash && b"tnrf".contains(&c) {
            v.pop();
            slash = false;
        } else {
            v.push(c);
            slash = c == b'\\';
        }
    }
    let s = less(&v, memmem::find_iter(&v, b"amp;"), |_| Some((4, b"")));
    let encoded = s.windows(3).any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
    let escaped = s.windows(2).any(|w| w[0] == b'\\' && w[1].is_ascii_alphanumeric());
    let of = ["&#", "&num", "&percnt", "&period", "&sol", "&bsol", "&tab", "&newline", "<base", "&lt;base", ":base"];
    if encoded || escaped || of.iter().any(|n| has(&s, n)) {
        return false;
    }
    // `&lt;` and `&gt;` first, each over the whole text: what they leave may be one more
    let s = less(&s, memmem::find_iter(&s, b"&lt;"), |_| Some((4, b"<")));
    let s = less(&s, memmem::find_iter(&s, b"&gt;"), |_| Some((4, b">")));
    let entity = |i: usize| {
        let n = run(&s[i + 1..], |c| c.is_ascii_alphanumeric());
        (s.get(i + 1 + n) == Some(&b';')).then_some((n + 2, &b""[..]))
    };
    let s = less(&s, memchr_iter(b'&', &s), entity);
    if climbs(&s, false) {
        return false;
    }
    let tag = |i: usize| {
        let n = memchr2(b'<', b'>', &s[i + 1..])?;
        (s[i + 1 + n] == b'>').then_some((n + 2, &b""[..]))
    };
    !climbs(&less(&s, memchr_iter(b'<', &s), tag), true)
}

/// `<a … href="file:///c:/users/`: where the `file://` of the tag at `i` stands.
fn link(s: &[u8], i: usize) -> Option<usize> {
    let v = s[i..].strip_prefix(b"<a")?;
    v.first().filter(|&&c| matches!(c, b' ' | b'\t'..=b'\r' | b'+'))?;
    let v = &v[1..1 + run(&v[1..], |c| c != b'<' && c != b'>')];
    let to = memmem::find_iter(v, b"href=").find_map(|h| {
        let q = h + 5;
        let q = q + usize::from(v.get(q) == Some(&b'\\'));
        (matches!(v.get(q), Some(b'"' | b'\'')) && users(&v[q + 1..])).then_some(q + 1)
    })?;
    Some(i + 3 + to)
}

/// Rule 701. The list: the schemes by tag, in the order they are told; `SSRF_FILE` is that of
/// `file://`.
pub fn address(s: &[u8], q: &Asked, lists: &[List]) -> Option<Said> {
    let [schemes] = lists else {
        return None;
    };
    let scheme = |s: &[u8]| schemes.tags_in(s).first().map(|t| t.to_string());
    let told = |tag| Some(Said { tag, ..Said::tag("") });
    match scheme(s) {
        Some(t) if t != "SSRF_FILE" || has(s, "../") || has(s, "..\\") => return told(Cow::Owned(t)),
        Some(_) => {}
        None => return told(Cow::Borrowed(number(s)?)),
    }
    // what makes each one match is taken out, and the rest is read again
    let mut s = less(s, memmem::find_iter(s, b"(file:///"), |i| frame(&s[i..]).then_some((8, &b"( "[..])));
    if memmem::find_iter(&s, FILE).any(|i| users(&s[i..])) && plain(&s) {
        let links: Vec<usize> = memmem::find_iter(&s, b"<a").filter_map(|i| link(&s, i)).collect();
        s = Cow::Owned(less(&s, links.into_iter(), |_| Some((7, b" "))).into_owned());
    }
    if q.uri.is_some_and(|u| u.starts_with(b"/wp-admin/")) {
        // a plugin's own setting, and it hides no number
        let word = |i: usize| (i == 0 || !s[i - 1].is_ascii_alphabetic()).then_some((6, &b" "[..]));
        s = Cow::Owned(less(&s, memmem::find_iter(&s, b"ftp://"), word).into_owned());
    }
    told(match scheme(&s) {
        Some(t) => Cow::Owned(t),
        None => Cow::Borrowed(number(&s)?),
    })
}
