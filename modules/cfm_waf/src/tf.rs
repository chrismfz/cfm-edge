//! The transforms (`tf`): one value in, one value out, in the order a rule
//! lists them.
//!
//! Two kinds, and the name says which:
//! - **twins of CFM's Lua**, byte for byte, so that a rule and its Lua twin read
//!   the same value: `lua_normalize`, `json_unescape_ascii`,
//!   `remove_sql_comments` (`cfm_waf_util.lua`) and `lua_base64`
//!   (`ngx.decode_base64`). `tests/transforms.rs` runs them against the Lua, and
//!   `tests/score.rs` the two that `detect_php_webshell_body` has inside it:
//!   `json_doc_unescape_ascii` and `plus_to_space`. `cut_query`, `basename` and
//!   `trim_tilde` are how rules 410, 413 and 104 come to a path's last name
//!   (`tests/request.rs`).
//! - **Coraza's**, tested with its own vectors (there too):
//!   `html_entity`, `remove_nulls`, `compress_ws`, `cmdline`, `escape_seq`.
//!
//! Each reads its value once or twice, never quadratically, and answers at most
//! one byte more for five read (two HTML entities), so a chain cannot grow.

use crate::entities::ENTITIES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tf {
    /// As PHP reads it: every target already is.
    Php,
    Lowercase,
    /// What the value holds in base64: only of a search of the whole body ([`crate::unwrap`]).
    Base64,
    LuaNormalize,
    LuaBase64,
    JsonUnescapeAscii,
    /// The same, of a value that opens as a JSON document does.
    JsonDocUnescapeAscii,
    PlusToSpace,
    RemoveSqlComments,
    HtmlEntity,
    RemoveNulls,
    CompressWs,
    Cmdline,
    EscapeSeq,
    /// Up to the first `?` or `#`, unless the value opens with it.
    CutQuery,
    /// What follows the last `/`.
    Basename,
    /// Without one `~` at its end (an editor's copy).
    TrimTilde,
}

/// What a transform made of a value.
#[derive(Debug, PartialEq, Eq)]
pub enum Out {
    /// The value as it was.
    Same,
    New(Vec<u8>),
    /// No value: it does not decode. A rule matches nothing on it, a negated
    /// operator included, as the Lua's `nil`.
    Undecodable,
}

pub fn lookup(name: &str) -> Option<Tf> {
    Some(match name {
        "php" => Tf::Php,
        "lowercase" => Tf::Lowercase,
        "lua_normalize" => Tf::LuaNormalize,
        "base64" => Tf::Base64,
        "lua_base64" => Tf::LuaBase64,
        "json_unescape_ascii" => Tf::JsonUnescapeAscii,
        "json_doc_unescape_ascii" => Tf::JsonDocUnescapeAscii,
        "plus_to_space" => Tf::PlusToSpace,
        "remove_sql_comments" => Tf::RemoveSqlComments,
        "html_entity" => Tf::HtmlEntity,
        "remove_nulls" => Tf::RemoveNulls,
        "compress_ws" => Tf::CompressWs,
        "cmdline" => Tf::Cmdline,
        "escape_seq" => Tf::EscapeSeq,
        "cut_query" => Tf::CutQuery,
        "basename" => Tf::Basename,
        "trim_tilde" => Tf::TrimTilde,
        _ => return None,
    })
}

impl Tf {
    /// What a byte of its value costs at most, in the budget's units (about 2 ns).
    pub fn work(self) -> usize {
        match self {
            Tf::Php | Tf::Lowercase | Tf::RemoveNulls | Tf::PlusToSpace => 1,
            Tf::CutQuery | Tf::Basename | Tf::TrimTilde => 1,
            Tf::HtmlEntity => 12, // a name is looked up letter by letter
            _ => 3,
        }
    }

    /// `cut`: `s` is only the first bytes of the value.
    pub fn apply(self, s: &[u8], cut: bool) -> Out {
        let done = |v: Vec<u8>| if v == s { Out::Same } else { Out::New(v) };
        let has = |c: u8| s.contains(&c);
        match self {
            // a rule that has it here does not load
            Tf::Php | Tf::Base64 => Out::Same,
            Tf::Lowercase if !s.iter().any(u8::is_ascii_uppercase) => Out::Same,
            Tf::Lowercase => Out::New(s.to_ascii_lowercase()),
            Tf::LuaNormalize => done(lua_normalize(s)),
            Tf::LuaBase64 => lua_base64(s, cut).map_or(Out::Undecodable, done),
            Tf::JsonDocUnescapeAscii if !json_doc(s) => Out::Same,
            Tf::JsonDocUnescapeAscii => Tf::JsonUnescapeAscii.apply(s, cut),
            Tf::PlusToSpace if !has(b'+') => Out::Same,
            Tf::PlusToSpace => {
                let space = |&c: &u8| if c == b'+' { b' ' } else { c };
                Out::New(s.iter().map(space).collect())
            }
            Tf::JsonUnescapeAscii if !has(b'\\') => Out::Same,
            Tf::JsonUnescapeAscii => done(json_unescape_ascii(s)),
            Tf::RemoveSqlComments => done(remove_sql_comments(s)),
            Tf::HtmlEntity if !has(b'&') => Out::Same,
            Tf::HtmlEntity => done(html_entity(s)),
            Tf::RemoveNulls if !has(0) => Out::Same,
            Tf::RemoveNulls => Out::New(s.iter().copied().filter(|&c| c != 0).collect()),
            Tf::CompressWs => done(compress_ws(s)),
            Tf::Cmdline => done(cmdline(s)),
            Tf::EscapeSeq if !has(b'\\') => Out::Same,
            Tf::EscapeSeq => done(escape_seq(s)),
            // of a value cut short the end is not known
            Tf::Basename | Tf::TrimTilde if cut => Out::Undecodable,
            Tf::CutQuery => match s.iter().position(|c| matches!(c, b'?' | b'#')) {
                None | Some(0) => Out::Same,
                Some(n) => Out::New(s[..n].to_vec()),
            },
            Tf::Basename => match s.iter().rposition(|&c| c == b'/') {
                None => Out::Same,
                Some(n) => Out::New(s[n + 1..].to_vec()),
            },
            Tf::TrimTilde => match s {
                [rest @ .., b'~'] => Out::New(rest.to_vec()),
                _ => Out::Same,
            },
        }
    }
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

fn hex2(s: &[u8]) -> Option<u8> {
    match s {
        [a, b, ..] => Some(hex(*a)? << 4 | hex(*b)?),
        _ => None,
    }
}

/// Where `n` first stands in `s` from `from` on.
pub(crate) fn find(s: &[u8], n: &[u8; 2], from: usize) -> Option<usize> {
    memchr::memchr_iter(n[0], s.get(from..)?).map(|p| from + p).find(|&p| s.get(p + 1) == Some(&n[1]))
}

/// Lua's `%s` in the C locale: space, \t, \n, \v, \f, \r.
pub(crate) fn lua_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

/// `cfm_waf_util.lua` `url_decode_once`: `%XX`, no `+`.
pub(crate) fn url_decode_once(v: &mut Vec<u8>) {
    let Some(mut w) = v.iter().position(|&c| c == b'%') else {
        return;
    };
    let mut r = w;
    while r < v.len() {
        let b = if v[r] == b'%' {
            hex2(&v[r + 1..])
        } else {
            None
        };
        v[w] = b.unwrap_or(v[r]);
        r += if b.is_some() { 3 } else { 1 };
        w += 1;
    }
    v.truncate(w);
}

/// `cfm_waf_util.lua` `normalize`: `%XX` decoded twice, then lowercased.
pub(crate) fn lua_normalize(s: &[u8]) -> Vec<u8> {
    let mut v = s.to_vec();
    url_decode_once(&mut v);
    url_decode_once(&mut v);
    v.make_ascii_lowercase();
    v
}

/// The value of each letter of base64; of any other byte 0x80.
pub(crate) const BASE64: [u8; 256] = {
    let of = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut t = [0x80; 256];
    let mut i = 0;
    while i < 64 {
        t[of[i] as usize] = i as u8;
        i += 1;
    }
    t
};

/// `ngx.decode_base64` (nginx's `ngx_decode_base64`): the standard alphabet up
/// to the first `=`, whatever follows it; any other byte, or one character over
/// a group of four, is no base64. (PHP's `base64_decode` skips such bytes.) The
/// first bytes of a longer value are read up to their last whole group: where
/// they happen to end says nothing about it.
pub(crate) fn lua_base64(s: &[u8], cut: bool) -> Option<Vec<u8>> {
    let n = match s.iter().position(|&c| c == b'=') {
        Some(n) => n,
        None if cut => s.len() - s.len() % 4,
        None => s.len(),
    };
    if n % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(n / 4 * 3 + 3);
    // of a byte that is no letter of it the high bit stands
    let mut odd = 0;
    let of = |c: &[u8; 4]| {
        let [a, b, c, d] = c.map(|c| u32::from(BASE64[usize::from(c)]));
        (a << 18 | b << 12 | c << 6 | d, a | b | c | d)
    };
    let (fours, rest) = s[..n].as_chunks();
    for (v, o) in fours.iter().map(of) {
        odd |= o;
        out.extend_from_slice(&v.to_be_bytes()[1..]);
    }
    if !rest.is_empty() {
        let mut four = *b"AAAA";
        four[..rest.len()].copy_from_slice(rest);
        let (v, o) = of(&four);
        odd |= o;
        out.extend_from_slice(&v.to_be_bytes()[1..rest.len()]);
    }
    if odd & 0x80 != 0 {
        return None;
    }
    Some(out)
}

/// `cfm_waf_util.lua` `json_unescape_ascii`: `\u0020` to `\u007E` and `\/` as
/// the byte they stand for; every other escape as written, `\\` as one unit.
pub(crate) fn json_unescape_ascii(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let printable = match s.get(i + 1..i + 6) {
            Some([b'u', b'0', b'0', h @ b'2'..=b'7', l]) => hex2(&[*h, *l]).filter(|&b| b != 0x7f),
            _ => None,
        };
        match (printable, s.get(i + 1)) {
            (Some(b), _) => {
                out.push(b);
                i += 6;
            }
            (_, Some(b'/')) => {
                out.push(b'/');
                i += 2;
            }
            _ => {
                let end = (i + 2).min(s.len());
                out.extend_from_slice(&s[i..end]);
                i = end;
            }
        }
    }
    out
}

/// Whether a value opens as a JSON object or array: Lua's `^%s*[%[{]`.
pub(crate) fn json_doc(s: &[u8]) -> bool {
    matches!(
        s.get(crate::php::run(s, 0, crate::php::space)),
        Some(b'[' | b'{')
    )
}

/// `cfm_waf_util.lua` `strip_sql_comments`: every `/* … */` (an unterminated
/// `/*` stays), then every `--` to the end of its line.
pub(crate) fn remove_sql_comments(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len());
    let mut i = 0;
    while let Some(a) = find(s, b"/*", i) {
        let Some(b) = find(s, b"*/", a + 2) else {
            break;
        };
        v.extend_from_slice(&s[i..a]);
        i = b + 2;
    }
    v.extend_from_slice(&s[i..]);
    let mut out = Vec::with_capacity(v.len());
    i = 0;
    while let Some(a) = find(&v, b"--", i) {
        out.extend_from_slice(&v[i..a]);
        i = v[a..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(v.len(), |p| a + p);
    }
    out.extend_from_slice(&v[i..]);
    out
}

/// Where the names that start with each ASCII byte stand in [`ENTITIES`], and
/// one more for the end of the last.
static FIRST: [u16; 129] = {
    let mut t = [0; 129];
    let mut i = 0;
    let mut c = 0;
    while c < 128 {
        t[c] = i as u16;
        while i < ENTITIES.len() && ENTITIES[i].0.as_bytes()[0] as usize == c {
            i += 1;
        }
        c += 1;
    }
    t[128] = i as u16;
    t
};

/// The longest name `s` starts with, as what it stands for, and its length.
fn name(s: &[u8]) -> Option<(&'static str, usize)> {
    let c = usize::from(*s.first().filter(|c| c.is_ascii_alphabetic())?);
    let mut left = &ENTITIES[usize::from(FIRST[c])..usize::from(FIRST[c + 1])];
    let mut found = None;
    // `left`: the names that start with the first `n` bytes of `s`, sorted, so
    // the one that ends there comes first
    for n in 1.. {
        match left {
            [] => break,
            [(name, text), ..] if name.len() == n => {
                found = Some((*text, n));
                left = &left[1..];
            }
            _ => {}
        }
        let Some(&c) = s.get(n) else { break };
        left = &left[left.partition_point(|(name, _)| name.as_bytes()[n] < c)..];
        left = &left[..left.partition_point(|(name, _)| name.as_bytes()[n] == c)];
    }
    found
}

/// What the numbered reference `s` starts with (behind its `&`) stands for, and
/// its length.
fn number(s: &[u8]) -> Option<(char, usize)> {
    let (from, radix) = match s {
        [b'#', b'x' | b'X', ..] => (2, 16),
        [b'#', ..] => (1, 10),
        _ => return None,
    };
    let (mut i, mut x) = (from, 0u32);
    while let Some(d) = s.get(i).and_then(|&c| (c as char).to_digit(radix)) {
        x = x.saturating_mul(radix).saturating_add(d);
        i += 1;
    }
    if i == from {
        return None;
    }
    i += usize::from(s.get(i) == Some(&b';'));
    let c = match x {
        0x80..=0x9f => WINDOWS_1252[x as usize - 0x80],
        0 => '\u{fffd}',
        _ => char::from_u32(x).unwrap_or('\u{fffd}'),
    };
    Some((c, i))
}

/// What a browser reads for `&#128;` to `&#159;`.
#[rustfmt::skip]
const WINDOWS_1252: [char; 32] = [
    '\u{20ac}', '\u{81}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{2c6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8d}', '\u{17d}', '\u{8f}',
    '\u{90}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}', '\u{153}', '\u{9d}', '\u{17e}', '\u{178}',
];

/// Coraza's `htmlEntityDecode`: every reference a browser reads (the HTML
/// standard's), named or numbered, with or without its `;`, as UTF-8.
fn html_entity(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        i += 1;
        if c != b'&' {
            out.push(c);
        } else if let Some((text, n)) = name(&s[i..]) {
            out.extend_from_slice(text.as_bytes());
            i += n;
        } else if let Some((c, n)) = number(&s[i..]) {
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            i += n;
        } else {
            out.push(c);
        }
    }
    out
}

/// Coraza's `compressWhitespace`: each run of white space is one space: ASCII's,
/// U+0085 and U+00A0 in UTF-8, and a lone 0xA0 byte that is part of no
/// character.
fn compress_ws(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut blank = false;
    let mut i = 0;
    while i < s.len() {
        let n = char_len(&s[i..]);
        let c = &s[i..i + n];
        i += n;
        if matches!(
            c,
            [b'\t'..=b'\r' | b' ' | 0xa0] | [0xc2, 0x85] | [0xc2, 0xa0]
        ) {
            if !blank {
                out.push(b' ');
            }
            blank = true;
        } else {
            out.extend_from_slice(c);
            blank = false;
        }
    }
    out
}

/// The bytes of the UTF-8 character `s` starts with; 1 when it starts none.
fn char_len(s: &[u8]) -> usize {
    let n = match s[0] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return 1,
    };
    match s.get(..n) {
        Some(c) if std::str::from_utf8(c).is_ok() => n,
        _ => 1,
    }
}

/// Coraza's `cmdLine`: what a shell drops (`\ " ' ^`) goes, a run of blanks,
/// `,` and `;` is one space, none before `/` or `(`, lowercased.
fn cmdline(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut space = false;
    for &c in s {
        match c {
            b'"' | b'\'' | b'\\' | b'^' => {}
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !space {
                    out.push(b' ');
                }
                space = true;
            }
            _ => {
                if space && matches!(c, b'/' | b'(') {
                    out.pop();
                }
                space = false;
                out.push(c.to_ascii_lowercase());
            }
        }
    }
    out
}

/// Coraza's `escapeSeqDecode`: ANSI C's escapes, `\xHH` and `\OOO` (its low
/// byte); any other `\c` is `c`, a `\` at the end stays.
fn escape_seq(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let (b'\\', Some(&c)) = (s[i], s.get(i + 1)) else {
            out.push(s[i]);
            i += 1;
            continue;
        };
        i += 2;
        out.push(match c {
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            b'x' | b'X' => match hex2(&s[i..]) {
                Some(b) => {
                    i += 2;
                    b
                }
                None => c,
            },
            b'0'..=b'7' => {
                let mut v = u32::from(c - b'0');
                for _ in 0..2 {
                    match s.get(i) {
                        Some(d @ b'0'..=b'7') => v = v << 3 | u32::from(d - b'0'),
                        _ => break,
                    }
                    i += 1;
                }
                v as u8
            }
            _ => c,
        });
    }
    out
}
