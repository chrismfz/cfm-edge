//! The scorers: rules 404 and 417 (`detect_php_webshell_body`), 403 and 405
//! (`score_obfuscation_blob`) and 439 (`has_phpfuck_blob`), in CFM's
//! `cfm_waf_detectors.lua` and `cfm_waf_util.lua`. What each signal is there
//! for, and what it weighs, is said there: CFM has it in `edge-native/0012-waf-body-rules`
//! since that Lua went (2026-12-29), and `tests/score.rs` runs the frozen copy beside this.
//!
//! Every value is lowercased by the rule before it gets here, as in the Lua. The
//! strings of a scorer are looked for together, in one pass.

use std::borrow::Cow;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;

use crate::php::{alpha, run, space, word};

/// The strings of one scorer.
fn all_of(strings: &[&str]) -> AhoCorasick {
    AhoCorasick::new(strings).expect("a few short strings")
}

/// What a score of rule 404's can come from: a value it matches has one of them
/// (`PHP_SCORE_MARKERS`).
pub const MARKERS: [&str; 16] = [
    "<?",
    "$_",
    "eval",
    "assert",
    "system",
    "exec",
    "passthru",
    "popen",
    "proc_open",
    "b374k",
    "c99shell",
    "r57shell",
    "indoxploit",
    "0byt3m1n1",
    "weevelyshell",
    "wso",
];

/// What the PHP scorer looks for, by group; the order inside a group is the
/// Lua's, which names the first.
const PHP: [&str; 30] = [
    "<?php",
    "<?=",
    "$_get",
    "$_post",
    "$_request",
    "$_cookie",
    "$_server",
    // the names web shells give themselves
    "b374k",
    "c99shell",
    "r57shell",
    "indoxploit",
    "0byt3m1n1",
    "weevelyshell",
    "<title>c99",
    "<title>r57",
    "wso 2.",
    "wso 4.",
    "wso 5.",
    // calls
    "eval",
    "assert",
    "system",
    "exec",
    "passthru",
    "shell_exec",
    "popen",
    "proc_open",
    // an include of a variable
    "include_once",
    "require_once",
    "include",
    "require",
];
const GET: usize = 2;
const POST: usize = 3;
const REQUEST: usize = 4;
const NAMES: usize = 7;
const CALLS: usize = 18;
const EVAL: usize = CALLS;
const SYSTEM: usize = CALLS + 2;
const PASSTHRU: usize = CALLS + 4;
const INCLUDES: usize = 26;
/// The tags of `PHP[NAMES..]`.
const TAGS: [&str; PHP.len() - NAMES] = [
    "RAW_WS_B374K",
    "RAW_WS_C99SHELL",
    "RAW_WS_R57SHELL",
    "RAW_WS_INDOXPLOIT",
    "RAW_WS_0BYT3M1N1",
    "RAW_WS_WEEVELY",
    "RAW_WS_C99_TITLE",
    "RAW_WS_R57_TITLE",
    "RAW_WS_WSO",
    "RAW_WS_WSO",
    "RAW_WS_WSO",
    "RAW_EVAL",
    "RAW_ASSERT",
    "RAW_SYSTEM",
    "RAW_EXEC",
    "RAW_PASSTHRU",
    "RAW_SHELL_EXEC",
    "RAW_POPEN",
    "RAW_PROC_OPEN",
    "RAW_DYN_INCLUDE_ONCE",
    "RAW_DYN_REQUIRE_ONCE",
    "RAW_DYN_INCLUDE",
    "RAW_DYN_REQUIRE",
];
static PHP_AC: LazyLock<AhoCorasick> = LazyLock::new(|| all_of(&PHP));

/// How far in front of a name the Lua looks for what makes it no call.
const BEFORE: usize = 24;

/// `s` without the spaces and tabs at its end.
fn trim(s: &[u8]) -> &[u8] {
    let n = s
        .iter()
        .rev()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    &s[..s.len() - n]
}

/// Whether what stands in front of `name(` makes it a method's or a static call,
/// or a declaration (`has_php_callable`'s `exempt`).
fn no_call(s: &[u8]) -> bool {
    let s = &s[s.len().saturating_sub(BEFORE)..];
    if let Some(p) = s.strip_suffix(b"->") {
        // `$i-->system(`: a decrement and a comparison
        return p.strip_suffix(b"?").unwrap_or(p).last() != Some(&b'-');
    }
    if let Some(p) = s.strip_suffix(b"::") {
        return p
            .last()
            .is_some_and(|&b| word(b) || matches!(b, b')' | b']' | b'}'));
    }
    let blank = trim(s);
    let decl = |s: &[u8]| {
        s.strip_suffix(b"function")
            .is_some_and(|p| !p.last().is_some_and(|&b| alpha(b)))
    };
    (blank.len() < s.len() && decl(blank))
        || blank.strip_suffix(b"&").is_some_and(|p| decl(trim(p)))
}

/// `name $x`, `name($x`, with a `@` before the `$` or not, `i` behind the name.
fn of_variable(s: &[u8], i: usize) -> bool {
    let var = |i: usize| s.get(i + usize::from(s.get(i) == Some(&b'@'))) == Some(&b'$');
    let next = run(s, i, space);
    (next > i && var(next)) || (s.get(next) == Some(&b'(') && var(run(s, next + 1, space)))
}

/// Rules 404 and 417: code that looks like a web shell's, scored; the tag names
/// what counted most.
pub fn php_webshell(s: &[u8]) -> Option<Cow<'static, str>> {
    let mut has = [false; PHP.len()];
    for m in PHP_AC.find_overlapping_iter(s) {
        let (p, i, end) = (m.pattern().as_usize(), m.start(), m.end());
        if has[p] {
            continue;
        }
        let word_starts = || i == 0 || !alpha(s[i - 1]);
        has[p] = match p {
            INCLUDES.. => word_starts() && of_variable(s, end),
            CALLS.. => {
                word_starts() && s.get(run(s, end, space)) == Some(&b'(') && !no_call(&s[..i])
            }
            _ => true,
        };
    }
    let any = |r: std::ops::Range<usize>| has[r].iter().any(|&h| h);
    let count = |r: std::ops::Range<usize>| has[r].iter().filter(|&&h| h).count();
    let score = 2 * usize::from(any(0..GET))
        + 2 * usize::from(any(GET..NAMES))
        + 3 * usize::from(any(NAMES..CALLS))
        + 3 * count(CALLS..INCLUDES)
        + count(INCLUDES..PHP.len());
    if score < 5 {
        return None;
    }
    let named =
        |r: std::ops::Range<usize>| r.into_iter().find(|&p| has[p]).map(|p| TAGS[p - NAMES]);
    let both = |call: usize, from: usize| has[0] && has[call] && has[from];
    Some(Cow::Borrowed(match named(NAMES..CALLS) {
        Some(t) => t,
        None if both(EVAL, POST) => "RAW_EVAL_POST",
        None if both(SYSTEM, GET) => "RAW_SYSTEM_GET",
        None if both(PASSTHRU, REQUEST) => "RAW_PASSTHRU_REQUEST",
        // a score of 5 without a name has a call or an include
        None => named(CALLS..PHP.len())?,
    }))
}

/// What the obfuscation scorer looks for: one of them is in every value it
/// matches, since base64 alone weighs 3. `/e` counts only behind `preg_replace`.
pub const OBFUSCATION: [&str; 15] = [
    "base64_decode(",
    "gzinflate(",
    "gzuncompress(",
    "str_rot13(",
    "hex2bin(",
    "preg_replace",
    "chr(",
    "atob(",
    "new function(",
    "string.fromcharcode(",
    "textdecoder",
    "uint8array(",
    "charcodeat(",
    "eval(",
    "\\x",
];
const E: usize = OBFUSCATION.len();
static OBFUSCATION_AC: LazyLock<AhoCorasick> =
    LazyLock::new(|| all_of(&[&OBFUSCATION[..], &["/e"]].concat()));

/// What each signal weighs, in the order the Lua names them, which is the order
/// of the tag's bits, the lowest first: LONG_B64, B64_600, BASE64_DECODE, GZ,
/// ROT13, HEX2BIN, PREG_EVAL, CHR_STORM, ATOB, NEW_FUNCTION, FROMCHARCODE,
/// TEXTDECODER, UINT8ARRAY, XOR_LOOP, EVAL, HEX_STORM.
const WEIGHTS: [usize; 16] = [2, 1, 2, 2, 1, 2, 3, 2, 2, 3, 2, 1, 1, 3, 3, 2];

/// The first run of base64 of 180 bytes or more: how long it is.
fn base64_run(s: &[u8]) -> Option<usize> {
    s.split(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
        .filter(|r| r.len() >= 180)
        .find(|r| {
            let letters = r.iter().take_while(|&&b| b != b'=').count();
            letters > 0 && r[letters..].iter().all(|&b| b == b'=')
        })
        .map(<[u8]>::len)
}

/// Rules 403 and 405: code that hides what it is, scored. The tag's last four
/// digits, in hex, say which signals counted ([`WEIGHTS`]).
pub fn obfuscation(s: &[u8]) -> Option<Cow<'static, str>> {
    let mut n = [0usize; E + 1];
    for m in OBFUSCATION_AC.find_overlapping_iter(s) {
        n[m.pattern().as_usize()] += 1;
    }
    if n[..E] == [0; E] {
        return None;
    }
    let xor = || {
        let left = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b')' | b']');
        let right = |b: u8| b.is_ascii_alphanumeric() || b == b'(';
        s.windows(3)
            .any(|w| w[1] == b'^' && left(w[0]) && right(w[2]))
    };
    let b64 = base64_run(s);
    let signals = [
        b64.is_some(),
        b64.is_some_and(|n| n >= 600),
        n[0] > 0,
        n[1] + n[2] > 0,
        n[3] > 0,
        n[4] > 0,
        n[5] > 0 && n[E] > 0,
        n[6] >= 6,
        n[7] > 0,
        n[8] > 0,
        n[9] > 0,
        n[10] > 0,
        n[11] > 0,
        n[12] > 0 && xor(),
        n[13] > 0,
        n[14] >= 8,
    ];
    let on = || signals.iter().enumerate().filter(|(_, &on)| on);
    let score: usize = on().map(|(i, _)| WEIGHTS[i]).sum();
    let bits: u16 = on().map(|(i, _)| 1 << i).sum();
    (score >= 6).then(|| Cow::Owned(format!("OBFUSCATED_{bits:04X}")))
}

/// Rule 439: a run of nothing but digits, brackets, `.` and `^`, long enough and
/// with enough of each to be code.
pub fn numeric_xor(s: &[u8]) -> bool {
    // most values have no `^`
    s.contains(&b'^')
        && s.split(|b| !(b.is_ascii_digit() || matches!(b, b'(' | b')' | b'.' | b'^')))
            .filter(|r| r.len() >= 60)
            .any(|r| {
                let n = |c: u8| r.iter().filter(|&&b| b == c).count();
                n(b'^') >= 4 && n(b'.') >= 4 && n(b'(') >= 10
            })
}

/// Build the automata now: in the master, not in each worker on its first body.
pub(crate) fn ready() {
    LazyLock::force(&PHP_AC);
    LazyLock::force(&OBFUSCATION_AC);
}
