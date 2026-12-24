//! PHP that hides the names of the functions it calls: rules 431, 433, 435 and
//! 436, twins of `detect_php_char_pool_obfuscation`, `detect_php_eval_loader_b64`,
//! `detect_php_concat_funcname_eval` and `detect_php_decode_chain` in CFM's
//! `cfm_waf_detectors.lua`. What each shape is there for is said there; a change
//! goes into both. `tests/hidden.rs` runs the two side by side.
//!
//! `eval_loader_b64` and `decode_chain` read a value the rule lowercased, the
//! other two one as it was sent: PHP's variables have a case.

use crate::php::{alpha, run, space, word};
use std::collections::HashSet;

/// Every place `b` stands.
fn each(s: &[u8], b: u8) -> impl Iterator<Item = usize> + '_ {
    (0..s.len()).filter(move |&i| s[i] == b)
}

/// Every place `needle` stands.
fn all<'a>(s: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    each(s, needle[0]).filter(|&i| s[i..].starts_with(needle))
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

/// The shortest literal that counts.
const LITERAL: usize = 200;

/// Rule 433: `eval($a(`, or `assert`, or `call_user_func($a`, and a quoted
/// literal of 200 bytes or more, nine in ten of them base64's.
pub fn eval_loader_b64(s: &[u8]) -> bool {
    let fed = |name: &[u8], call: bool| {
        all(s, name).any(|at| {
            let i = then(s, at + name.len(), b'(').map(|i| run(s, i, space));
            i.and_then(|i| var(s, i + usize::from(s.get(i) == Some(&b'@'))))
                .is_some_and(|(_, end)| !call || then(s, end, b'(').is_some())
        })
    };
    let b64 = |b: &&u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    // the first quote with the second, the third with the fourth, as Lua's `%b`
    let literal = |quote: u8| {
        let quotes: Vec<usize> = each(s, quote).collect();
        quotes.chunks_exact(2).any(|q| {
            let l = &s[q[0] + 1..q[1]];
            l.len() >= LITERAL && l.iter().filter(b64).count() * 10 >= l.len() * 9
        })
    };
    (fed(b"eval", true)
        || fed(b"assert", true)
        || fed(b"call_user_func", false)
        || fed(b"call_user_func_array", false))
        && (literal(b'"') || literal(b'\''))
}

/// A quoted name of one to six letters at `i`: where it ends.
fn piece(s: &[u8], i: usize) -> Option<usize> {
    let quote = |i: usize| matches!(s.get(i), Some(b'\'' | b'"'));
    if !quote(i) {
        return None;
    }
    let end = run(s, i + 1, alpha);
    ((1..=6).contains(&(end - i - 1)) && quote(end)).then_some(end + 1)
}

/// Rule 435: `$f = "sys"."tem"`, and a call `$f(` anywhere, not behind a `>`.
pub fn concat_call(s: &[u8]) -> bool {
    let called: HashSet<&[u8]> = each(s, b'$')
        .filter(|&at| at == 0 || s[at - 1] != b'>')
        .filter_map(|at| var(s, at))
        .filter_map(|(name, end)| then(s, end, b'(').map(|_| name))
        .collect();
    !called.is_empty()
        && each(s, b'$').any(|at| {
            let Some((name, end)) = var(s, at) else {
                return false;
            };
            then(s, end, b'=')
                .and_then(|i| piece(s, run(s, i, space)))
                .and_then(|i| then(s, i, b'.'))
                .and_then(|i| piece(s, run(s, i, space)))
                .is_some()
                && called.contains(name)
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
