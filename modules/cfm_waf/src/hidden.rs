//! PHP that hides the names of the functions it calls: rules 431 and 436, twins of
//! `detect_php_char_pool_obfuscation` and `detect_php_decode_chain` in CFM's
//! `cfm_waf_detectors.lua`. What each shape is there for is said there: CFM
//! has it in `edge-native/0012-waf-body-rules` since that Lua went (2026-12-29), and
//! `tests/hidden.rs` runs the frozen copy beside this.
//!
//! `decode_chain` reads a value the rule lowercased, `char_pool` one as it was
//! sent: PHP's variables have a case.

use crate::php::{run, space, word};

/// Every place `b` stands.
fn each(s: &[u8], b: u8) -> impl Iterator<Item = usize> + '_ {
    memchr::memchr_iter(b, s)
}

/// Past Lua's `%s*` and then `b`.
fn then(s: &[u8], i: usize, b: u8) -> Option<usize> {
    let i = run(s, i, space);
    (s.get(i) == Some(&b)).then_some(i + 1)
}

/// The name of the `$name` at `i`, and where it ends.
fn var(s: &[u8], i: usize) -> Option<(&[u8], usize)> {
    if s.get(i) != Some(&b'$') {
        return None;
    }
    let end = run(s, i + 1, word);
    (end > i + 1).then(|| (&s[i + 1..end], end))
}

/// `$name[61]` at `i`.
fn indexed(s: &[u8], i: usize) -> Option<(&[u8], usize)> {
    let (name, i) = var(s, i)?;
    if s.get(i) != Some(&b'[') {
        return None;
    }
    let end = run(s, i + 1, |b| b.is_ascii_digit());
    (end > i + 1 && s.get(end) == Some(&b']')).then_some((name, end + 1))
}

/// Rule 431: `$p[61].$p[7].$p[34]`, three characters of one variable joined.
pub fn char_pool(s: &[u8]) -> bool {
    each(s, b'$').any(|at| {
        let Some((name, mut end)) = indexed(s, at) else {
            return false;
        };
        (0..2).all(|_| {
            let more = then(s, end, b'.')
                .and_then(|i| indexed(s, run(s, i, space)))
                .filter(|(n, _)| *n == name);
            end = more.map_or(end, |(_, e)| e);
            more.is_some()
        })
    })
}

pub const DECODERS: [&str; 9] = [
    "base64_decode",
    "gzinflate",
    "gzuncompress",
    "gzdecode",
    "str_rot13",
    "strrev",
    "hex2bin",
    "convert_uudecode",
    "bzdecompress",
];
/// How far apart three of them may start.
const CHAIN: usize = 300;

/// Rule 436: three of the decoders called, the first call of each counts, within
/// 300 bytes.
pub fn decode_chain(s: &[u8]) -> bool {
    // three calls have three brackets, and most texts have fewer
    if each(s, b'(').nth(2).is_none() {
        return false;
    }
    let mut first = [None; DECODERS.len()];
    for i in 0..s.len() {
        // what one of them starts with
        if !matches!(s[i], b'b' | b'c' | b'g' | b'h' | b's') {
            continue;
        }
        for (d, at) in DECODERS.iter().zip(&mut first) {
            if at.is_none()
                && s[i] == d.as_bytes()[0]
                && s[i..].starts_with(d.as_bytes())
                && then(s, i + d.len(), b'(').is_some()
            {
                *at = Some(i);
            }
        }
    }
    let mut at: Vec<usize> = first.into_iter().flatten().collect();
    at.sort_unstable();
    at.windows(3).any(|w| w[2] - w[0] <= CHAIN)
}

#[cfg(test)]
mod tests {
    /// `decode_chain` looks at no other byte.
    #[test]
    fn what_the_decoders_start_with() {
        let mut first: Vec<char> = super::DECODERS.map(|d| d.chars().next().unwrap()).into();
        first.sort_unstable();
        first.dedup();
        assert_eq!(first, ['b', 'c', 'g', 'h', 's']);
    }
}
