//! Named checks: the logic a needle list cannot say, as Rust functions with a
//! name. A rule names one (`{"op": "check", "v": "<name>"}`); an unknown name
//! means the rule is not loaded. Each one is the twin of a Lua function in
//! CFM's `cfm_waf_detectors.lua`, fuzzed here and run against the same
//! fixture as its twin until the Lua goes.
//!
//! A check answers `None` (no match) or `Some(suffix)`: the hit then carries
//! that suffix in place of the rule's `tag` (`""`: the tag stays).

use std::borrow::Cow;

use crate::{client, hidden, names, php, score};

type Suffix = Option<Cow<'static, str>>;
type Run = fn(&[u8]) -> Suffix;

/// A check that names nothing: the rule's tag stands.
fn plain(hit: bool) -> Suffix {
    hit.then_some(Cow::Borrowed(""))
}

#[derive(Clone, Copy)]
pub struct Check {
    pub run: Run,
    /// what a byte costs the request's budget (a hostile one 28 ns, 2026-12-24)
    pub work: usize,
    /// what it finds in a value's first bytes it finds in the whole value too
    pub settled: bool,
    /// lowercase strings one of which stands in every value it matches; empty:
    /// not worth a look ([`crate::present`])
    pub needs: &'static [&'static str],
    /// It panics: only for a rule of `phase: request`, where that costs an
    /// answer. Elsewhere it would end the worker.
    pub faults: bool,
}

/// The check that panics, for the tests.
pub(crate) const FAULT: &str = "test_fault";

/// The checks this engine knows, by name.
pub fn lookup(name: &str) -> Option<Check> {
    let (run, work, settled, needs): (Run, _, _, &'static [_]) = match name {
        // reads 256 bytes, less than looking for its strings would
        "php_file_start" => (|b| php_file_start(b).map(Cow::Borrowed), 1, true, &[]),
        "php_short_echo" => (|b| plain(php::short_echo(b)), 10, false, &["<?="]),
        "php_opener_loose" => (
            |b| plain(php::opener_loose(b)),
            1,
            false,
            &["<?", "<script"],
        ),
        "php_short_tag" => (|b| plain(php::short_tag(b)), 10, false, &["<?"]),
        "php_short_tag_code" => (|b| plain(php::short_tag_code(b)), 10, false, &["<?"]),
        "php_char_pool" => (|b| plain(hidden::char_pool(b)), 10, true, &[]),
        "php_eval_loader_b64" => (
            |b| plain(hidden::eval_loader_b64(b)),
            10,
            true,
            &["eval", "assert", "call_user_func"],
        ),
        "php_concat_call" => (|b| plain(hidden::concat_call(b)), 10, true, &[]),
        "php_decode_chain" => (
            |b| plain(hidden::decode_chain(b)),
            10,
            true,
            &hidden::DECODERS,
        ),
        "php_webshell_score" => (score::php_webshell, 4, true, &score::MARKERS),
        // a run of base64 may turn out to be none with the rest there
        "obfuscation_score" => (score::obfuscation, 4, false, &score::OBFUSCATION),
        "php_numeric_xor" => (|b| plain(score::numeric_xor(b)), 4, true, &[]),
        // of a name cut short the rest may make another
        "upload_filename" => (names::filename, 4, false, &[]),
        // six readings, which a body can lay over each other: 70 ns a byte then
        "multipart_filenames" => (names::filenames, 15, false, &["filename"]),
        "zip_php_entry" => (names::zip_entry, 4, true, &names::ZIP),
        // each number of it may be cut
        "ip_host" => (|b| plain(client::ip_host(b)), 2, false, &[]),
        "ua_fetch_metadata" => (|b| plain(client::ua_fetch_metadata(b)), 2, false, &[]),
        FAULT => (|b| plain(client::fault(b)), 1, false, &[]),
        _ => return None,
    };
    names::ready();
    score::ready();
    Some(Check {
        run,
        work,
        settled,
        needs,
        faults: name == FAULT,
    })
}

/// Lua's `%s` in the C locale: space, \t, \n, \v, \f, \r.
fn lua_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn has(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

/// Rule 416's kind, the twin of `detect_php_file_body`'s first half
/// (`cfm_waf_detectors.lua`): the first 256 bytes, lowercased (ASCII), one
/// UTF-8 BOM and then the whitespace in front taken off; a PHP file opens
/// with `<?php` or `<?=` (`PHP_FILE`), a GIF polyglot with `gif87a` /
/// `gif89a` and either opener anywhere in those bytes (`GIF_POLYGLOT`).
/// The Content-Type class (`_OCTET`, …) and the method, WebDAV and multipart
/// gates stay in the Lua and in the rule.
pub fn php_file_start(body: &[u8]) -> Option<&'static str> {
    let head = &body[..body.len().min(256)];
    let lower: Vec<u8> = head.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut h: &[u8] = &lower;
    if let Some(rest) = h.strip_prefix(b"\xef\xbb\xbf") {
        h = rest;
    }
    while let Some((&c, rest)) = h.split_first() {
        if !lua_space(c) {
            break;
        }
        h = rest;
    }
    if h.starts_with(b"<?php") || h.starts_with(b"<?=") {
        return Some("PHP_FILE");
    }
    if (h.starts_with(b"gif87a") || h.starts_with(b"gif89a"))
        && (has(h, b"<?php") || has(h, b"<?="))
    {
        return Some("GIF_POLYGLOT");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn php_file_start_cases() {
        let c = |s: &[u8]| php_file_start(s);
        assert_eq!(c(b"<?php echo 1;"), Some("PHP_FILE"));
        assert_eq!(c(b"<?PHP system($_GET[1]);"), Some("PHP_FILE"));
        assert_eq!(c(b"\xef\xbb\xbf \r\n\t\x0b\x0c<?= 1 ?>"), Some("PHP_FILE"));
        assert_eq!(c(b"GIF89a;<?php x"), Some("GIF_POLYGLOT"));
        assert_eq!(c(b"gif87a....<?="), Some("GIF_POLYGLOT"));
        // a second BOM is not stripped (the Lua's gsub is anchored once)
        assert_eq!(c(b"\xef\xbb\xbf\xef\xbb\xbf<?php"), None);
        // whitespace before the BOM: the BOM strip is first, so it stays
        assert_eq!(c(b" \xef\xbb\xbf<?php"), None);
        assert_eq!(c(b"<?xml version=\"1.0\"?>"), None);
        assert_eq!(c(b"hello <?php"), None);
        assert_eq!(c(b""), None);
        assert_eq!(c(b"GIF89a"), None);
        // only the first 256 bytes count
        let mut g = b"GIF89a".to_vec();
        g.extend(std::iter::repeat_n(b'x', 250));
        g.extend_from_slice(b"<?php");
        assert_eq!(c(&g), None);
        let mut w = vec![b' '; 251];
        w.extend_from_slice(b"<?php");
        assert_eq!(c(&w), Some("PHP_FILE"));
        let mut w = vec![b' '; 252];
        w.extend_from_slice(b"<?php");
        assert_eq!(c(&w), None);
    }
}
