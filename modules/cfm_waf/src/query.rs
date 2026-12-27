//! Checks of a request's query: rules 310, 312 to 317, 332, 335 and 801, each the twin of
//! the function of CFM's (`cfm_waf_detectors.lua`) that its text names. But for 332's
//! they read a text of [`crate::texts`]: decoded, lowercase.

use std::sync::LazyLock;

use aho_corasick::AhoCorasick;

use crate::checks::Said;
use crate::heads::List;
use crate::request::Asked;
use crate::texts::LINE_READ;
use crate::tf::{lua_normalize, lua_space};

/// Lua's `%s`.
fn space(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

fn skip(s: &[u8]) -> &[u8] {
    &s[s.iter().position(|&c| !space(c)).unwrap_or(s.len())..]
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::find(h, n)
}

fn has(h: &[u8], n: &str) -> bool {
    find(h, n.as_bytes()).is_some()
}

fn has_any(h: &[u8], l: &[&str]) -> bool {
    l.iter().any(|n| has(h, n))
}

/// Every place `n` starts at, one behind the end of the one before.
fn each<'a>(h: &'a [u8], n: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    memchr::memmem::find_iter(h, n)
}

/// `[%w_%-]`
fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
}

fn is_in(l: &List, v: &[u8]) -> bool {
    l.set.contains(v)
}

/// `arg_value`: the query's first value, and where it opens with another of that name,
/// that one.
fn arg<'a>(a: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let named = |s: &'a [u8]| s.strip_prefix(name.as_bytes())?.strip_prefix(b"=");
    let rest = named(a).or_else(|| each(a, b"&").find_map(|i| named(&a[i + 1..])))?;
    Some(rest.split(|&c| c == b'&').next().unwrap_or(rest))
}

/// `value_looks_shelly`. `words`: the names of commands.
fn shelly(v: &[u8], words: &List) -> bool {
    v.iter().any(|c| b";|`><".contains(c))
        || has_any(v, &["&&", "$(", "${"])
        || has_any(v, &["/bin/", "/tmp/", "/dev/", "/etc/", "/usr/", "/var/"])
        || is_in(words, v)
        || v.split(|&c| !word(c)).any(|w| !w.is_empty() && is_in(words, w))
}

/// `uri_is_data_uri_path`, of a path in any case: `data:` with a media type, no letter in
/// front of it. What such a path holds is a page's own data, asked for by mistake.
pub fn data_uri_path(q: &Asked) -> bool {
    let p = q.uri.unwrap_or(b"");
    let named = |s: &[u8]| {
        let n = s.iter().take_while(|c| c.is_ascii_alphabetic()).count();
        n > 0 && s.get(n) == Some(&b'/') && s.get(n + 1).is_some_and(u8::is_ascii_alphabetic)
    };
    memchr::memchr_iter(b':', p).any(|i| {
        let Some(at) = i.checked_sub(4) else {
            return false;
        };
        p[at..i].eq_ignore_ascii_case(b"data")
            && !p[..at].last().is_some_and(u8::is_ascii_alphabetic)
            && named(&p[i + 1..])
    })
}

/// `detect_cmd_param_key` (310): a parameter named after a function that runs commands,
/// or one that names a command for a dispatcher and holds a shell's. The lists: the
/// commands, and elFinder's verbs.
pub fn cmd_param(a: &[u8], q: &Asked, lists: &[List]) -> Option<Said> {
    let [words, verbs] = lists else {
        return None;
    };
    let alone = [
        ("exec", "CMD_EXEC"),
        ("passthru", "CMD_PASSTHRU"),
        ("shell_exec", "CMD_SHELL_EXEC"),
        ("eval", "CMD_EVAL"),
        ("assert", "CMD_ASSERT"),
    ];
    if let Some((_, tag)) = alone.iter().find(|(k, _)| arg(a, k).is_some()) {
        return Some(Said::tag(tag));
    }
    // elFinder itself, where the verb alone stands
    let elfinder = |v: &[u8]| {
        let uri = q.uri.unwrap_or(b"");
        let n = uri.len().saturating_sub(24);
        is_in(verbs, v)
            && (arg(a, "task") == Some(b"connector")
                || uri[n..].eq_ignore_ascii_case(b"/wp-admin/admin-ajax.php")
                    && arg(a, "action") == Some(b"mk_file_folder_manager"))
    };
    let of = |k| arg(a, k).is_some_and(|v| shelly(v, words) && !(k == "cmd" && elfinder(v)));
    let named = [("system", "CMD_SYSTEM"), ("cmd", "CMD_CMD"), ("command", "CMD_COMMAND")];
    named.iter().find(|(k, _)| of(k)).map(|(_, tag)| Said::tag(tag))
}

/// `each_kv`: the pairs of a query, a key the bytes of `key` in front of a `=`.
fn pairs(s: &[u8], key: fn(u8) -> bool, empty: bool, mut each: impl FnMut(&[u8], &[u8]) -> bool) {
    let mut at = 0;
    while let Some(eq) = memchr::memchr(b'=', &s[at..]).map(|n| at + n) {
        let start = s[at..eq].iter().rposition(|&c| !key(c)).map_or(at, |n| at + n + 1);
        let none = eq + 1 == s.len() || s[eq + 1] == b'&';
        if start == eq || none && !empty {
            at = eq + 1;
            continue;
        }
        let end = memchr::memchr(b'&', &s[eq + 1..]).map_or(s.len(), |n| eq + 1 + n);
        if each(&s[start..eq], &s[eq + 1..end]) {
            return;
        }
        at = end;
    }
}

/// `detect_debug_toggles` (801).
pub fn debug_toggles(a: &[u8]) -> Option<&'static str> {
    const TAGS: [&str; 5] = ["DBG_XDEBUG", "DBG_XDEBUG_KEY", "DBG_DEBUG", "DBG_TRACE", "DBG_STACKTRACE"];
    let mut best = TAGS.len();
    pairs(a, |c| !matches!(c, b'&' | b'=' | b'?'), true, |k, v| {
        let on = v == b"1" || v == b"true";
        let n = match k {
            b"xdebug_session_start" => 0,
            b"xdebug" => 1,
            b"debug" if on => 2,
            b"trace" if on => 3,
            b"stacktrace" if on => 4,
            _ => best,
        };
        best = best.min(n);
        best == 0
    });
    TAGS.get(best).copied()
}

/// What `detect_cmd_payload` names, one rule each.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pay {
    Semi,
    PipeWget,
    PipeCurl,
    PipeBash,
    PipeSh,
    Backtick,
}

const SEMI: [&str; 8] = [";wget", ";curl", ";bash", ";sh ", "%3bwget", "%3bcurl", "%3bbash", "%3bsh%20"];
const PIPES: [(Pay, &[&str]); 4] = [
    (Pay::PipeWget, &["|wget", "%7cwget"]),
    (Pay::PipeCurl, &["|curl", "%7ccurl"]),
    (Pay::PipeBash, &["|bash", "%7cbash"]),
    (Pay::PipeSh, &["|sh ", "%7csh%20", "%7csh+"]),
];

impl Pay {
    /// The strings one of which a value it is in holds.
    pub const fn needs(self) -> &'static [&'static str] {
        match self {
            Pay::Semi => &SEMI,
            Pay::PipeWget => PIPES[0].1,
            Pay::PipeCurl => PIPES[1].1,
            Pay::PipeBash => PIPES[2].1,
            Pay::PipeSh => PIPES[3].1,
            Pay::Backtick => &["`"],
        }
    }
}

/// Whether a query is one of those `detect_cmd_payload` leaves alone, whatever is in it.
fn left_alone(a: &[u8]) -> bool {
    if has(a, "data:") && has(a, ";base64,") {
        return true;
    }
    if find(a, b"base64,").is_some_and(|i| a.len() - (i + 7) >= 256) {
        return true;
    }
    // `=([^&]+)`, one behind the other: the `=` of a value are its own
    let mut rest = a;
    while let Some(i) = memchr::memchr(b'=', rest) {
        let v = &rest[i + 1..];
        let n = memchr::memchr(b'&', v).unwrap_or(v.len());
        if n >= 512 {
            return true;
        }
        rest = &v[n..];
    }
    let key = |c: u8| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
    if let Some(v) = a.strip_prefix(b"filters=") {
        let of = |&c: &u8| key(c) || matches!(c, b'[' | b']' | b'|');
        if !v.is_empty() && v.iter().all(of) && !has(v, "||") {
            return true;
        }
    }
    if amp_amp_value(a, key) || or_value(a, key) || has(a, "/xmlrpc.php?for=jetpack&token=") {
        return true;
    }
    has_any(a, &["fbclid=", "ttclid=", "gclid=", "msclkid=", "__bpgid="])
}

/// `has_amp_amp_value`: a name behind `?` or `&`, `=`, a value, `&&`, a name, `=`.
fn amp_amp_value(s: &[u8], key: impl Fn(u8) -> bool) -> bool {
    if !has(s, "&&") {
        return false;
    }
    // the first separator since the last `=`; the `&` that ends a value, and whether
    // `&name=` follows it
    let (mut sep, mut end) = (None, None);
    for (p, &c) in s.iter().enumerate() {
        match c {
            b'=' => {
                if sep.is_some_and(|n: usize| n + 2 <= p) {
                    if end.is_none_or(|(amp, _)| amp <= p) {
                        let amp = memchr::memchr(b'&', &s[p + 1..]).map_or(usize::MAX, |n| p + 1 + n);
                        let named = |s: &[u8]| {
                            let n = s.iter().take_while(|&&c| key(c)).count();
                            n > 0 && s.get(n) == Some(&b'=')
                        };
                        let next = s.get(amp.saturating_add(1)..).and_then(|s| s.strip_prefix(b"&"));
                        end = Some((amp, next.is_some_and(named)));
                    }
                    if end.is_some_and(|(_, ok)| ok) {
                        return true;
                    }
                }
                sep = None;
            }
            b'?' | b'&' if sep.is_none() => sep = Some(p),
            _ => {}
        }
    }
    false
}

/// `[%?&][a-z0-9_%-]+=([a-z0-9_%-]+%|%|[a-z0-9_%-]+)`: a value that is `a||b`.
fn or_value(s: &[u8], key: impl Fn(u8) -> bool) -> bool {
    each(s, b"||").any(|i| {
        let back = |end: usize| end - s[..end].iter().rev().take_while(|&&c| key(c)).count();
        let v = back(i);
        if v == i || v == 0 || s[v - 1] != b'=' || !s.get(i + 2).is_some_and(|&c| key(c)) {
            return false;
        }
        let k = back(v - 1);
        k < v - 1 && k > 0 && matches!(s[k - 1], b'?' | b'&')
    })
}

/// A backtick, a command, a backtick: between two of them, pair by pair.
fn backtick(s: &[u8]) -> bool {
    const NAMES: [&[u8]; 17] = [
        b"wget", b"curl", b"bash", b"sh", b"nc", b"ncat", b"perl", b"python", b"php", b"ruby", b"lua", b"id",
        b"uname", b"whoami", b"cat", b"ls", b"ping",
    ];
    let mut rest = s;
    while let Some(i) = memchr::memchr(b'`', rest) {
        rest = &rest[i + 1..];
        let Some(n) = memchr::memchr(b'`', rest) else {
            return false;
        };
        if n == 0 {
            continue; // `[^`]+`: the second of the two opens the next
        }
        let inner = &rest[..n];
        let first = skip(inner);
        let name = &first[..first.iter().take_while(|c| c.is_ascii_alphabetic()).count()];
        if NAMES.contains(&name) || inner.iter().any(|c| matches!(c, b';' | b'|')) || has(inner, "&&") {
            return true;
        }
        rest = &rest[n + 1..];
    }
    false
}

const SEARCH: [&[u8]; 5] = [b"q", b"s", b"term", b"search", b"query"];

/// Whether a search field holds a backtick and no command behind a `;` or `|`.
fn search_backtick(a: &[u8]) -> bool {
    let key = |c: u8| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
    let mut found = false;
    pairs(a, key, false, |k, v| {
        if !SEARCH.contains(&k) || !v.contains(&b'`') && !has(v, "%60") {
            return false;
        }
        // `%60` goes first, then every backtick, as there
        let mut kept = Vec::with_capacity(v.len());
        let mut rest = v;
        while let Some(i) = find(rest, b"%60") {
            kept.extend(&rest[..i]);
            rest = &rest[i + 3..];
        }
        kept.extend(rest);
        kept.retain(|&c| c != b'`');
        let bad = has_any(&kept, &SEMI) || PIPES.iter().any(|(_, l)| has_any(&kept, l));
        found |= !bad;
        found
    });
    found
}

/// The query without what its search fields hold.
fn no_search(a: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + 1);
    for p in a.split(|&c| c == b'&') {
        out.push(b'&');
        let name = p.iter().position(|&c| c == b'=').filter(|&n| SEARCH.contains(&&p[..n]));
        out.extend(name.map_or(p, |n| &p[..=n]));
    }
    out
}

/// `detect_cmd_payload` (312 to 317).
pub fn payload(a: &[u8]) -> Option<Pay> {
    if left_alone(a) {
        return None;
    }
    if has_any(a, &SEMI) {
        return Some(Pay::Semi);
    }
    if let Some((p, _)) = PIPES.iter().find(|(_, l)| has_any(a, l)) {
        return Some(*p);
    }
    let hit = backtick(a) && (!search_backtick(a) || backtick(&no_search(a)));
    hit.then_some(Pay::Backtick)
}

/// `oast_host` (335): a name of the list, whole. 16 places of each are looked at.
pub fn oast_host(s: &[u8], lists: &[List]) -> bool {
    lists[0].strings.iter().any(|h| {
        let whole = |i: usize| (i == 0 || !word(s[i - 1])) && !s.get(i + h.len()).is_some_and(|&c| word(c));
        each(s, h).take(16).any(whole)
    })
}

/// `detect_query_shell_redirect` (339): `2>&1` or `2>/dev/null`, blanks behind the `>` and
/// around the `&` or not.
pub fn shell_redirect(a: &[u8]) -> Option<&'static str> {
    let blanks = |s: &[u8]| s.iter().take_while(|&&c| lua_space(c) || c == b'+').count();
    let word = |c: Option<&u8>| c.is_some_and(u8::is_ascii_alphanumeric);
    let mut null = false;
    for i in memchr::memmem::find_iter(a, b"2>") {
        if i > 0 && word(a.get(i - 1)) {
            continue;
        }
        let v = &a[i + 2..];
        let v = &v[blanks(v)..];
        if let Some(v) = v.strip_prefix(b"&") {
            let v = &v[blanks(v)..];
            if v.first() == Some(&b'1') && !word(v.get(1)) {
                return Some("PAY_REDIR_STDOUT");
            }
        }
        null |= v.strip_prefix(b"/dev/null").is_some_and(|v| !word(v.first()));
    }
    null.then_some("PAY_REDIR_NULL")
}

/// `lfi_abs` (335): a value that is a file no site gives by its whole path.
pub fn lfi_abs(a: &[u8]) -> bool {
    // where a value starts; `file:///etc/…`, the slashes 16 bytes back at most
    let opens = |i: usize| match i.checked_sub(1).map(|n| a[n]) {
        None | Some(b'=' | b'&' | b',' | b';' | b' ' | b'+') => true,
        Some(b'/') => {
            let s = &a[i.saturating_sub(16)..i];
            let n = s.iter().rposition(|&c| c != b'/').map_or(0, |n| n + 1);
            s[..n].ends_with(b"file:")
        }
        _ => false,
    };
    let of = |f: &str, more: bool| {
        each(a, f.as_bytes()).any(|i| opens(i) && (more || !a.get(i + f.len()).is_some_and(|&c| word(c))))
    };
    if of("/etc/passwd", false)
        || of("/etc/shadow", false)
        || of("/proc/self/environ", true)
        || of("/proc/self/cmdline", true)
    {
        return true;
    }
    // `[\/]+windows[\/]+win%.ini`, the first
    let slash = |c: &u8| matches!(c, b'/' | b'\\');
    let win = each(a, b"windows").find_map(|i| {
        let from = i - a[..i].iter().rev().take_while(|c| slash(c)).count();
        let rest = &a[i + 7..];
        let n = rest.iter().take_while(|c| slash(c)).count();
        (from < i && n > 0 && rest[n..].starts_with(b"win.ini")).then_some(from)
    });
    win.is_some_and(|i| opens(if i > 1 && a[i - 2..i] == *b"c:" { i - 2 } else { i }))
}

/// What of a `$`-variable's name and the blanks behind it follows, at each `$`.
fn behind_variables(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    memchr::memchr_iter(b'$', s).filter_map(|i| {
        let v = &s[i + 1..];
        v.first().filter(|c| c.is_ascii_alphabetic() || **c == b'_')?;
        let n = v.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
        Some(skip(&v[n..]))
    })
}

/// `['"]%s*%.%s*['"]`: where the first such join of two strings starts and ends.
fn join(s: &[u8]) -> Option<(usize, usize)> {
    let quote = |c: &u8| matches!(c, b'\'' | b'"');
    s.iter().enumerate().filter(|(_, c)| quote(c)).find_map(|(i, _)| {
        let rest = skip(skip(&s[i + 1..]).strip_prefix(b".")?);
        rest.first().filter(|c| quote(c)).map(|_| (i, s.len() - rest.len() + 1))
    })
}

const SINKS: [&str; 23] = [
    "file_put_contents", "fopen", "fwrite", "fputs", "file_get_contents", "move_uploaded_file", "shell_exec",
    "passthru", "system", "exec", "proc_open", "popen", "pcntl_exec", "assert", "eval", "create_function",
    "call_user_func", "call_user_func_array", "include", "include_once", "require", "require_once", "curl_exec",
];

/// What a parameter with PHP's source has one of: such a call, or a string for the name of
/// one put together.
pub const CODE: [&str; SINKS.len() + 3] = {
    let mut all = ["var_dump"; SINKS.len() + 3];
    let mut i = 0;
    while i < SINKS.len() {
        all[i] = SINKS[i];
        i += 1;
    }
    (all[i], all[i + 1]) = ("'", "\"");
    all
};

/// [`SINKS`], and `var_dump` behind them, looked for in one walk: a query may have a
/// parameter for each three of its bytes, and two dozen searches in each cost a
/// millisecond.
static CALLS: LazyLock<AhoCorasick> =
    LazyLock::new(|| AhoCorasick::new(SINKS.iter().chain(&["var_dump"])).expect("a few short strings"));

/// Builds what the checks here search with: at the load, not on a request.
pub(crate) fn ready() {
    LazyLock::force(&CALLS);
}

/// `php_global_call`: a call of `name`, no method's and no longer name's. `i`: where it stands.
fn global_call(s: &[u8], i: usize, name: &str) -> bool {
    let before = &s[i.saturating_sub(2)..i];
    let named = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$');
    if before.last().is_some_and(named) || matches!(before, b"->" | b"::") {
        return false;
    }
    let end = i + name.len();
    let after = skip(&s[end..s.len().min(end + 40)]);
    // one `/* … */`, no `*` in it
    let comment = || {
        let s = after.strip_prefix(b"/*")?;
        let s = s[s.iter().position(|&c| c == b'*')?..].strip_prefix(b"*/")?;
        Some(skip(s).first() == Some(&b'('))
    };
    match after.first() {
        Some(b'(') => true,
        Some(b'\'' | b'"' | b'$') => name.starts_with("include") || name.starts_with("require"),
        _ => comment() == Some(true),
    }
}

/// `php_code_context`: something only PHP's source holds.
fn context(s: &[u8]) -> Option<&'static str> {
    if has_any(s, &["<?php", "<?="]) {
        return Some("OPEN");
    }
    let globals = ["$_get", "$_post", "$_request", "$_server", "$_cookie", "$_files", "$_env", "$globals"];
    if has_any(s, &globals) {
        return Some("SUPERGLOBAL");
    }
    let decoders = [
        "base64_decode(", "hex2bin(", "gzinflate(", "gzuncompress(", "gzdecode(", "str_rot13(", "convert_uudecode(",
    ];
    if has_any(s, &decoders) {
        return Some("DECODE");
    }
    let returns = each(s, b"return").any(|i| {
        let next = s.get(i + 6).is_some_and(|&c| space(c) || matches!(c, b'(' | b'"' | b'\'' | b'$'));
        let before = s[..i].iter().rev().find(|c| !space(**c));
        next && (i == 0 || before.is_some_and(|c| b";=&?(){}:".contains(c)))
    });
    if returns {
        return Some("RETURN");
    }
    if behind_variables(s).any(|s| s.first() == Some(&b'=') && s.get(1) != Some(&b'=')) {
        return Some("ASSIGN");
    }
    if behind_variables(s).any(|s| s.first() == Some(&b'(')) {
        return Some("DYNAMIC_CALL");
    }
    if join(s).is_some() {
        return Some("CONCAT");
    }
    (each(s, b"chr(").nth(2).is_some()).then_some("CHR_CHAIN")
}

/// `php_code_param`: one parameter, decoded.
fn php_param(p: &[u8]) -> Option<&'static str> {
    let probe = |i: usize| {
        let md5 = || skip(skip(&p[i + 8..]).strip_prefix(b"(")?).strip_prefix(b"md5");
        let n = md5().and_then(|s| skip(s).strip_prefix(b"(")).map(skip);
        n.is_some_and(|n| n.len() >= 5 && n[..5].iter().all(u8::is_ascii_digit))
    };
    let mut call = false;
    for m in CALLS.find_overlapping_iter(p) {
        match SINKS.get(m.pattern().as_usize()) {
            Some(n) => call = call || global_call(p, m.start(), n),
            None if probe(m.start()) => return Some("VAR_DUMP_MD5"),
            None => {}
        }
    }
    if let Some(tag) = call.then(|| context(p)).flatten() {
        return Some(tag);
    }
    // the name of one in pieces, and a call of what they make
    let mut whole = Vec::with_capacity(p.len());
    let mut rest = p;
    while let Some((from, to)) = join(rest) {
        whole.extend(&rest[..from]);
        rest = &rest[to..];
    }
    if whole.is_empty() && rest.len() == p.len() {
        return None;
    }
    whole.extend(rest);
    let w = &whole[..];
    let called = behind_variables(w).any(|s| s.first() == Some(&b'('))
        || memchr::memchr_iter(b')', w).any(|i| skip(&w[i + 1..]).first() == Some(&b'('));
    let quoted = || {
        CALLS.find_overlapping_iter(w).filter(|m| m.pattern().as_usize() < SINKS.len()).any(|m| {
            let before = m.start().checked_sub(1).map(|i| w[i]);
            matches!(before, Some(b'\'' | b'"')) && before == w.get(m.end()).copied()
        })
    };
    (called && quoted()).then_some("NAME_STRING")
}

/// `detect_php_code_args` (332), of a query as it was sent: PHP's source in a parameter.
pub fn php_code_args(raw: &[u8]) -> Option<&'static str> {
    let raw = &raw[..raw.len().min(LINE_READ)];
    let of = |p: &[u8], l: &[u8]| p.iter().any(|c| l.contains(c));
    raw.split(|&c| c == b'&').filter(|p| of(p, b"(%'\"$")).find_map(|p| {
        let spaced: Vec<u8> = p.iter().map(|&c| if c == b'+' { b' ' } else { c }).collect();
        let p = lua_normalize(&spaced);
        of(&p, b"('\"$").then(|| php_param(&p)).flatten()
    })
}
