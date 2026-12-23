//! An urlencoded body's pairs, read from the bytes the engine keeps, as PHP
//! reads them (main/php_variables.c `php_default_treat_data`, `php_url_decode`;
//! `cfm_body`'s reader is the same one, streaming, and `tests/scanner.rs` compares
//! the two): split at `&`; a pair is name `=` value at the first `=`, no `=` an
//! empty value; both decoded: `+` is a space, `%XX` (two hex digits) a byte, any
//! other `%` stays; an empty name registers nothing.
//!
//! Nothing is listed up front: 32 KB can be 16 000 pairs, and most rules read
//! none of them.

use std::borrow::Cow;

/// One pair, still encoded.
#[derive(Clone, Copy, Debug)]
pub struct Pair<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
    /// Offsets in the body.
    pub name_at: usize,
    pub value_at: usize,
}

/// The pairs of `raw`, in order, the ones PHP registers nothing for included.
pub fn pairs(raw: &[u8]) -> impl Iterator<Item = Pair<'_>> {
    let mut at = 0;
    raw.split(|&b| b == b'&').map(move |p| {
        let name_at = at;
        at += p.len() + 1;
        let eq = p.iter().position(|&b| b == b'=');
        let (name, value) = match eq {
            Some(e) => (&p[..e], &p[e + 1..]),
            None => (p, &p[p.len()..]),
        };
        Pair {
            name,
            value,
            name_at,
            value_at: name_at + eq.map_or(p.len(), |e| e + 1),
        }
    })
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// One decoded byte of `s` at `i`, and how many bytes spell it.
fn step(s: &[u8], i: usize) -> (u8, usize) {
    match s[i] {
        b'+' => (b' ', 1),
        b'%' if i + 2 < s.len() => match (hex(s[i + 1]), hex(s[i + 2])) {
            (Some(h), Some(l)) => (h << 4 | l, 3),
            _ => (b'%', 1),
        },
        b => (b, 1),
    }
}

/// As PHP decodes it.
pub fn decode(s: &[u8]) -> Cow<'_, [u8]> {
    if !s.iter().any(|&b| b == b'%' || b == b'+') {
        return Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let (b, n) = step(s, i);
        out.push(b);
        i += n;
    }
    Cow::Owned(out)
}

/// `s`, of which more may follow, without an escape it ends in the middle of.
pub fn whole(s: &[u8]) -> &[u8] {
    match s {
        [a @ .., b'%'] => a,
        [a @ .., b'%', h] if hex(*h).is_some() => a,
        _ => s,
    }
}

/// Where decoded byte `k` of `s` stands in `s`.
pub fn encoded_at(s: &[u8], k: usize) -> usize {
    let mut i = 0;
    for _ in 0..k {
        if i >= s.len() {
            break;
        }
        i += step(s, i).1;
    }
    i.min(s.len())
}

/// Whether PHP registers a variable under this decoded name: it has a first
/// byte that is no space, and that is no `[` and no NUL.
pub fn registers(name: &[u8]) -> bool {
    matches!(name.iter().find(|&&c| c != b' '), Some(&c) if c != b'[' && c != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_as_php() {
        for (e, d) in [
            (&b"a+b%20c"[..], &b"a b c"[..]),
            (b"%3c%3Fphp", b"<?php"),
            (b"%", b"%"),
            (b"%4", b"%4"),
            (b"%4g%zz%41", b"%4g%zzA"),
            (b"%%41", b"%A"),
            (b"%2b%2B", b"++"),
            (b"", b""),
        ] {
            assert_eq!(&*decode(e), d, "{:?}", String::from_utf8_lossy(e));
        }
        assert_eq!(encoded_at(b"%3c%3Fphp", 0), 0);
        assert_eq!(encoded_at(b"%3c%3Fphp", 2), 6);
        assert_eq!(encoded_at(b"a", 9), 1);
    }

    #[test]
    fn splits_as_php() {
        let v: Vec<_> = pairs(b"a=1&&b&=x&c=d=e&")
            .map(|p| (p.name, p.value, p.name_at, p.value_at))
            .collect();
        assert_eq!(
            v,
            [
                (&b"a"[..], &b"1"[..], 0, 2),
                (b"", b"", 4, 4),
                (b"b", b"", 5, 6),
                (b"", b"x", 7, 8),
                (b"c", b"d=e", 10, 12),
                (b"", b"", 16, 16),
            ]
        );
        assert!(registers(b" a") && !registers(b"  ") && !registers(b"[a]") && !registers(b"\0a"));
    }
}
