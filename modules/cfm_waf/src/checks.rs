//! Named checks: the logic a needle list cannot say, as Rust functions with a
//! name. A rule names one (`{"op": "check", "v": "<name>"}`); an unknown name
//! means the rule is not loaded. Each one is the twin of a Lua function in
//! CFM's `cfm_waf_detectors.lua`, fuzzed here and run against the same
//! fixture as its twin until the Lua goes.
//!
//! A check answers `None` (no match) or `Some(suffix)`: the hit then carries
//! that suffix in place of the rule's `tag` (`""`: the tag stays).

use std::borrow::Cow;

use crate::heads::{self, List};
use crate::request::Asked;
use crate::texts::Text;
use crate::tf::lua_space;
use crate::{body, client, hidden, names, php, query, score, shell};

type Suffix = Option<Cow<'static, str>>;
type Run = fn(&[u8]) -> Suffix;

/// What a check that matched says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    /// in place of the rule's tag; `""`: the tag stays
    pub tag: Cow<'static, str>,
    /// a score, a length, a count: what the check's text says
    pub number: u32,
    /// None: the value it read
    pub value: Option<Vec<u8>>,
}

impl Said {
    pub(crate) fn tag(tag: &'static str) -> Said {
        Said {
            tag: Cow::Borrowed(tag),
            number: 0,
            value: None,
        }
    }
}

/// What a check reads.
#[derive(Clone, Copy)]
pub enum Reads {
    /// a value, and it says a tag at most
    Value(Run),
    /// a value
    Told(fn(&[u8], &[List]) -> Option<Said>),
    /// a value, and what it is next to
    With(fn(&[u8], &Asked, &[List]) -> Option<Said>),
    /// The request's own lines, all of them: the target `request`, which no
    /// other check reads. And what that costs, in the budget's units.
    Request(fn(&Asked, &[List]) -> Option<Said>, fn(&Asked) -> usize),
}

/// A check that names nothing: the rule's tag stands.
fn plain(hit: bool) -> Suffix {
    hit.then_some(Cow::Borrowed(""))
}

#[derive(Clone, Copy)]
pub struct Check {
    pub reads: Reads,
    /// what a byte costs the request's budget (a hostile one 28 ns, 2026-12-24)
    pub work: usize,
    /// what it finds in a value's first bytes it finds in the whole value too
    pub settled: bool,
    /// lowercase strings one of which stands in every value it matches; empty:
    /// not worth a look ([`crate::present`])
    pub needs: &'static [&'static str],
    /// Only for a rule of `phase: request`: what it counts is told there alone, and
    /// a panic costs an answer there (that of [`FAULT`], on purpose), elsewhere
    /// the worker.
    pub asked: bool,
    /// The lists its rule has to give it, and whether each is by tag.
    pub lists: &'static [(&'static str, bool)],
    /// What it says nothing without ([`crate::gate`]).
    pub(crate) gate: Gate,
}

/// What a check on a request cannot match without, beside [`Check::needs`].
#[derive(Clone, Copy)]
pub(crate) enum Gate {
    /// nothing is known
    Open,
    /// a value that is there
    Value,
    /// one of so many bytes
    Long(usize),
    /// an address
    Address,
    /// of each list one
    Words(&'static [&'static [&'static str]]),
    /// one of these in the query as [`Text::ArgsWide`] has it
    Line(&'static [&'static str]),
    /// one of these in that text, whatever the check reads
    In(Text, &'static [&'static str]),
    /// a string of the list with this number, or one of these
    List(usize, &'static [&'static str]),
    /// a byte of 0x80 or more in the query, encoded or not
    High,
    /// a control byte in the query as it was sent
    Control,
    /// a line of this header
    Header(&'static str),
    /// this header blank, or a string of the list with this number in it
    BlankOr(&'static str, usize),
    /// as [`crate::gate::Need`]'s
    Lengths,
    Braces,
    Lookups,
    Bytes(usize),
}

impl Check {
    /// What it says of a value; None too for one that reads a request.
    pub fn of(&self, value: &[u8], lists: &[List]) -> Option<Said> {
        self.of_asked(value, None, lists)
    }

    /// The same, next to the request it is from.
    pub(crate) fn of_asked(&self, value: &[u8], q: Option<&Asked>, lists: &[List]) -> Option<Said> {
        match self.reads {
            Reads::Value(run) => run(value).map(|tag| Said { tag, ..Said::tag("") }),
            Reads::Told(run) => run(value, lists),
            Reads::With(run) => run(value, q?, lists),
            Reads::Request(..) => None,
        }
    }
}

/// The check that panics, for the tests.
pub(crate) const FAULT: &str = "test_fault";

/// The checks this engine knows, by name.
pub fn lookup(name: &str) -> Option<Check> {
    if let Some(c) = of_heads(name).or_else(|| of_query(name)).or_else(|| of_body(name)) {
        return Some(c);
    }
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
        reads: Reads::Value(run),
        work,
        settled,
        needs,
        asked: name == FAULT,
        lists: &[],
        gate: match name {
            "ip_host" => Gate::Address,
            "ua_fetch_metadata" => Gate::Words(&[&["chrome/", "firefox/"]]),
            _ => Gate::Open,
        },
    })
}

/// Those of [`query`]: of a text that is whole ([`crate::texts`]).
fn of_query(name: &str) -> Option<Check> {
    use query::Pay;
    fn pay(v: &[u8], p: Pay) -> Suffix {
        plain(query::payload(v) == Some(p))
    }
    type Rule = (Reads, usize, &'static [(&'static str, bool)], &'static [&'static str]);
    let (reads, work, lists, needs): Rule = match name {
        "cmd_param" => (
            Reads::With(query::cmd_param),
            8,
            &[("commands", false), ("elfinder", false)],
            &["exec=", "passthru=", "eval=", "assert=", "system=", "cmd=", "command="],
        ),
        "path_no_data_uri" => (
            Reads::With(|_, q, _| (!query::data_uri_path(q)).then(|| Said::tag(""))),
            1,
            &[],
            &[],
        ),
        "cmd_payload_semi" => (Reads::Value(|v| pay(v, Pay::Semi)), 8, &[], Pay::Semi.needs()),
        "cmd_payload_pipe_wget" => (Reads::Value(|v| pay(v, Pay::PipeWget)), 8, &[], Pay::PipeWget.needs()),
        "cmd_payload_pipe_curl" => (Reads::Value(|v| pay(v, Pay::PipeCurl)), 8, &[], Pay::PipeCurl.needs()),
        "cmd_payload_pipe_bash" => (Reads::Value(|v| pay(v, Pay::PipeBash)), 8, &[], Pay::PipeBash.needs()),
        "cmd_payload_pipe_sh" => (Reads::Value(|v| pay(v, Pay::PipeSh)), 8, &[], Pay::PipeSh.needs()),
        "cmd_payload_backtick" => (Reads::Value(|v| pay(v, Pay::Backtick)), 8, &[], Pay::Backtick.needs()),
        "debug_toggles" => (
            Reads::Value(|v| query::debug_toggles(v).map(Cow::Borrowed)),
            2,
            &[],
            &["debug=", "xdebug_session_start=", "trace="],
        ),
        "php_code_args" => (Reads::Value(|v| query::php_code_args(v).map(Cow::Borrowed)), 12, &[], &[]),
        "oast_host" => (Reads::Told(|v, l| query::oast_host(v, l).then(|| Said::tag(""))), 4, &[("hosts", false)], &[]),
        "lfi_abs" => (
            Reads::Value(|v| plain(query::lfi_abs(v))),
            2,
            &[],
            &["/etc/passwd", "/etc/shadow", "/proc/self/environ", "/proc/self/cmdline", "win.ini"],
        ),
        _ => return None,
    };
    query::ready();
    Some(Check {
        reads,
        work,
        settled: false,
        needs,
        asked: true,
        lists,
        gate: match name {
            "php_code_args" => Gate::Line(&query::CODE),
            _ => Gate::Open,
        },
    })
}

/// Those of [`body`] and [`shell`]: of the query and the body.
fn of_body(name: &str) -> Option<Check> {
    fn tag(t: Option<&'static str>) -> Suffix {
        t.map(Cow::Borrowed)
    }
    let headers = |q: &Asked| q.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
    type Rule = (Reads, usize, &'static [(&'static str, bool)], &'static [&'static str]);
    let (reads, work, lists, needs): Rule = match name {
        "string_tautology" => (Reads::Value(|v| plain(body::string_tautology(v))), 2, &[], &[]),
        "number_tautology" => (Reads::Value(|v| plain(body::number_tautology(v))), 2, &[], &[]),
        "union_operand" => (Reads::Value(|v| plain(body::union_operand(v))), 4, &[], &[]),
        "superglobal_key" => (Reads::Value(|v| tag(body::superglobal_key(v))), 2, &[], &body::SUPERGLOBAL_KEYS),
        "b64_injection" => (Reads::Told(body::b64_injection), 8, &[("markers", true)], &[]),
        "xxe" => (Reads::With(body::xxe), 1, &[], &[]),
        "java_text" => (Reads::Value(|v| tag(body::java_text(v))), 1, &[], &["ro0ab", "aced0005"]),
        "java_body" => (Reads::Value(|v| tag(body::java_body(v))), 1, &[], &[]),
        "lookup_strong" => (Reads::Value(|v| tag(body::lookup_strong(v))), 12, &[], &["${"]),
        "lookup_weak" => (Reads::Value(|v| tag(body::lookup_weak(v))), 2, &[], &["${"]),
        "lookup_header_strong" => (Reads::Request(|q, _| body::lookup_header(q, body::lookup_strong), headers), 1, &[], &[]),
        "lookup_header_weak" => (Reads::Request(|q, _| body::lookup_header(q, body::lookup_weak), headers), 1, &[], &[]),
        "control_query" => (Reads::With(body::control_query), 1, &[], &[]),
        "control_body" => (Reads::With(body::control_body), 1, &[], &[]),
        "crlf" => (Reads::Request(body::crlf, |_| 16 * crate::texts::ARGS_READ), 1, &[], &[]),
        "request_line" => (Reads::Value(body::request_line), 4, &[], &["http/"]),
        "utf8_query" => (Reads::With(body::utf8_query), 1, &[], &[]),
        "utf8_body" => (Reads::With(body::utf8_body), 1, &[], &[]),
        "dword_address" => (Reads::Value(|v| plain(body::dword_address(v))), 1, &[], &["://0", "://1", "://2", "://3", "://4"]),
        "tunnel_host" => (Reads::Told(body::tunnel_host), 2, &[("hosts", true)], &[]),
        "xss_body" => (Reads::Told(body::xss_body), 4, &[("handlers", false)], &[]),
        "shell_write" => (Reads::Value(|v| tag(shell::write_exec(v))), 8, &[], &shell::NAMES),
        _ => return None,
    };
    Some(Check {
        reads,
        work,
        settled: false,
        needs,
        asked: true,
        lists,
        gate: match name {
            "string_tautology" => Gate::Words(&[&["and", "or"], &["='", "= '", "=\"", "= \""]]),
            "number_tautology" => Gate::Words(&[&["and", "or"], &["="]]),
            "union_operand" => Gate::Words(&[&["union"], &["select"]]),
            "control_query" => Gate::Control,
            "utf8_query" => Gate::High,
            "lookup_header_strong" | "lookup_header_weak" => Gate::Lookups,
            "crlf" => Gate::In(Text::Marks, &body::RESPONSE_HEADERS),
            "tunnel_host" => Gate::List(0, &[]),
            "xss_body" => Gate::List(0, &["<script"]),
            _ => Gate::Open,
        },
    })
}

/// Those of [`heads`]: of a request's line and headers, which are never cut short.
fn of_heads(name: &str) -> Option<Check> {
    let lines = |q: &Asked| 16 * q.headers.len();
    let bytes = |q: &Asked| q.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
    let ua = |q: &Asked| {
        let of = |v: Option<&[u8]>| v.map_or(0, <[u8]>::len);
        let named = |k: &[u8]| k.eq_ignore_ascii_case(b"user-agent") || k.eq_ignore_ascii_case(b"content-type");
        let ua: usize = q.headers.iter().filter(|h| named(h.0)).map(|h| h.1.len()).sum();
        16 * q.headers.len() + 3 * of(q.uri) + of(q.query) + 2 * ua
    };
    let gate = match name {
        "long_path_segment" => Gate::Long(heads::LONG_SEGMENT),
        "raw_path_dotdot" => Gate::Words(&[&["..", "%2e", "%252e"]]),
        "range_abuse" => Gate::Value,
        "content_type_anomaly" => Gate::Words(&[&["charset", "boundary"]]),
        "php2shell_boundary" => Gate::Words(&[&["poc", "php"], &["boundary"]]),
        "bad_ua_score" => Gate::BlankOr("user-agent", 0),
        "shellshock_header" => Gate::Braces,
        "smuggling_lengths" => Gate::Lengths,
        "header_flood" => Gate::Bytes(heads::FLOOD),
        "oversized_auth" => Gate::Header("authorization"),
        _ => Gate::Open,
    };
    let (reads, work, lists): (Reads, _, &'static [_]) = match name {
        "long_path_segment" => (Reads::Told(|v, _| heads::long_segment(v)), 1, &[]),
        "raw_path_dotdot" => (Reads::Value(|v| plain(heads::dotdot(v))), 2, &[]),
        "range_abuse" => (Reads::Told(|v, _| heads::range(v)), 1, &[]),
        "content_type_anomaly" => (Reads::Told(heads::content_type), 2, &[("charset", false)]),
        "php2shell_boundary" => (Reads::Value(|v| plain(heads::php2shell_boundary(v))), 2, &[]),
        "bad_ua_score" => (
            Reads::Request(heads::bad_ua, ua),
            1,
            &[("library", true), ("machine", false), ("secret", true)],
        ),
        "shellshock_header" => (Reads::Request(|q, _| heads::shellshock(q), bytes), 1, &[]),
        "smuggling_lengths" => (Reads::Request(|q, _| heads::smuggling(q), lines), 1, &[]),
        "header_flood" => (Reads::Request(|q, _| heads::flood(q), bytes), 1, &[]),
        "oversized_auth" => (Reads::Request(|q, _| heads::oversized_auth(q), bytes), 1, &[]),
        _ => return None,
    };
    Some(Check {
        reads,
        work,
        settled: false,
        needs: &[],
        asked: true,
        lists,
        gate,
    })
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
