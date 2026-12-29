//! Checks of what named plugins and themes read: rules 440, 10004 to 10010, 10013, 10025
//! and 10026, each once the function of CFM's Lua that its text names (its `edge-native/0011`,
//! `0013` says why each part is there).

use std::borrow::Cow;

use crate::checks::Said;
use crate::fields::{php_name, From};
use crate::req::{has, Req};
use crate::tf::{lua_base64, lua_normalize, lua_space, url_decode_once};

fn said(tag: &'static str) -> Option<Said> {
    Some(Said::tag(tag))
}

/// `%w`
fn word(c: &u8) -> bool {
    c.is_ascii_alphanumeric()
}

fn skip(s: &[u8]) -> &[u8] {
    &s[s.iter().take_while(|&&c| lua_space(c)).count()..]
}

fn trim(s: &[u8]) -> &[u8] {
    let s = skip(s);
    &s[..s.len() - s.iter().rev().take_while(|&&c| lua_space(c)).count()]
}

/// What stands behind each `n` in `s`.
fn behind<'a>(s: &'a [u8], n: &'a str) -> impl Iterator<Item = &'a [u8]> {
    memchr::memmem::find_iter(s, n).map(move |i| &s[i + n.len()..])
}

/// `../` in one of the ways it is sent, in a lowercase value that is not decoded.
pub(crate) fn climbs(s: &[u8]) -> bool {
    ["../", "..%2f", "..%5c", "%2e%2e"].iter().any(|n| has(s, n))
}

/// `_cve_sfl_has_exec_ext`: a lowercase value holds a name PHP is run by, `.php` with any
/// number, `.pht`, `.phtm(l)`, `.phar`, and no letter or digit behind it.
pub(crate) fn exec_ext(s: &[u8]) -> bool {
    behind(s, ".ph").any(|r| {
        let digits = |r: &[u8]| 1 + r[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        let n = match r {
            [b'p', ..] => digits(r),
            [b't', b'm', b'l', ..] | [b'a', b'r', ..] => 3 - usize::from(r[0] == b'a'),
            [b't', b'm', ..] => 2,
            [b't', ..] => 1,
            _ => return false,
        };
        !r.get(n).is_some_and(word)
    })
}

/// 440, `detect_plugin_dropper_cmd`: a plugin's own PHP file told to fetch and run.
pub fn dropper(r: &Req) -> Option<Said> {
    let path = r.path();
    let at = |n| memchr::memmem::find(path, n);
    let at = match (at(b"/wp-content/plugins/"), at(b"/wp-content/mu-plugins/")) {
        (Some(a), Some(b)) => a.min(b),
        (a, b) => a.or(b)?,
    };
    // a script in front of it is what runs, and this its PATH_INFO
    let (before, file) = path.split_at(at);
    if has(before, ".php") || !(file.ends_with(b".php") || has(file, ".php/")) {
        return None;
    }
    let url = |v: &[u8]| {
        let v = trim(v);
        let scheme = |c: &u8| c.is_ascii_alphanumeric() || b"+.-".contains(c);
        let n = v.iter().take_while(|c| scheme(c)).count();
        v.first().is_some_and(u8::is_ascii_alphabetic) && v[n..].starts_with(b"://")
    };
    let (mut fetch, mut run, mut from) = (false, false, false);
    r.each(|f| {
        let name = f.name.to_ascii_lowercase();
        match &*php_name(&name) {
            b"task" => {
                let v = f.value();
                fetch |= trim(&v).eq_ignore_ascii_case(b"download");
                run |= trim(&v).eq_ignore_ascii_case(b"run");
            }
            b"url" => from |= url(&f.value()),
            _ => {}
        }
    });
    match () {
        _ if fetch && from => said("DOWNLOAD"),
        _ if run => said("RUN"),
        _ => None,
    }
}

/// 10004, `detect_cve_litespeed_privesc`: a cookie only the plugin's crawler sends.
pub fn litespeed(r: &Req) -> Option<Said> {
    let c = r.cookie();
    let named = |n: &str| {
        memchr::memmem::find_iter(c, n).any(|i| {
            let blanks = c[..i].iter().rev().take_while(|&&c| lua_space(c)).count();
            i == 0 || i > blanks && c[i - blanks - 1] == b';'
        })
    };
    match () {
        _ if named("litespeed_hash=") => said("HASH_COOKIE"),
        _ if named("litespeed_role=") => said("ROLE_COOKIE"),
        _ => None,
    }
}

/// 10005, `detect_cve_revslider`.
pub fn revslider(r: &Req) -> Option<Said> {
    let post = r.is_post();
    if !(has(r.query(), "revslider_") || post && has(r.body(), "revslider_")) {
        return None;
    }
    let (args, body) = r.heads();
    if has(&args, "revslider_show_image") && climbs(&args) {
        return said("LFI");
    }
    let sent = |n| has(&args, n) || post && has(&body, n);
    let hit = sent("revslider_ajax_action") && sent("update_plugin") && !r.logged_in();
    hit.then(|| Said::tag("UPDATE_PLUGIN"))
}

/// 10006, `detect_cve_w3tc`, but for the plugin's own User-Agent, which the rule reads: a
/// comment with one of the plugin's tags.
pub fn w3tc(r: &Req) -> Option<Said> {
    let path = r.path();
    if !r.is_post() || !(has(path, "/wp-comments-post.php") || has(path, "/wp-json/wp/v2/comments")) {
        return None;
    }
    let (_, body) = r.heads();
    (has(&body, "mfunc") || has(&body, "mclude")).then(|| Said::tag("MFUNC"))
}

/// 10007, `detect_cve_post_smtp`.
pub fn post_smtp(r: &Req) -> Option<Said> {
    // `postman_%a+_log`
    let log = |s: &[u8]| {
        behind(s, "postman_").any(|b| {
            let n = b.iter().take_while(|c| c.is_ascii_alphabetic()).count();
            n > 0 && b[n..].starts_with(b"_log")
        })
    };
    let tag = match () {
        _ if has(r.path(), "/wp-json/post-smtp/") => "REST",
        _ if has(r.query(), "postman") && r.pay(5 * r.query().len()) && (log(r.path()) || log(&r.query().to_ascii_lowercase())) => "EMAIL_LOG",
        _ => return None,
    };
    (!r.logged_in()).then(|| Said::tag(tag))
}

const FUSION: [&str; 15] = [
    "call_user_func",
    "shell_exec",
    "system",
    "passthru",
    "proc_open",
    "popen",
    "assert",
    "create_function",
    "file_put_contents",
    "move_uploaded_file",
    "base64_decode",
    "gzinflate",
    "phpinfo",
    "<?php",
    "<?=",
];

/// 10008, `detect_cve_fusion_builder`.
pub fn fusion(r: &Req) -> Option<Said> {
    if !r.posted_body() || !has(r.path(), "admin-ajax.php") {
        return None;
    }
    let (args, body) = r.heads();
    let sent = |n| has(&args, n) || has(&body, n);
    if sent("fusion_form_submit_ajax") && sent("privacy_expiration_action") {
        return said("FILE_DELETE");
    }
    if !(sent("fusion_get_widget_markup") && sent("render_logics")) {
        return None;
    }
    let mut src = [r.query(), b"&", r.body()].concat();
    src.truncate(crate::texts::ARGS_READ);
    let name = "render_logics=";
    let mut rest = &src[..];
    while let Some(i) = memchr::memmem::find(rest, name.as_bytes()) {
        rest = &rest[i + name.len()..];
        let n = rest.iter().take_while(|c| !b"&\r\n".contains(c)).count();
        let mut v = rest[..n].to_vec();
        rest = &rest[n..];
        url_decode_once(&mut v);
        let calls = |mut d: Vec<u8>| {
            d.make_ascii_lowercase();
            d.len() >= 8 && FUSION.iter().any(|f| has(&d, f))
        };
        if lua_base64(&v, false).is_some_and(calls) {
            return said("RCE");
        }
    }
    None
}

/// 10009, `detect_cve_kirki_forgot_password`.
pub fn kirki(r: &Req) -> Option<Said> {
    if !r.posted_body() || !has(r.path(), "kirki-forgot-password") {
        return None;
    }
    let (args, body) = r.heads();
    let sent = |n| has(&args, n) || has(&body, n);
    (sent("username") && sent("email")).then(|| Said::tag("FORGOT_PASSWORD"))
}

/// 10010, `detect_cve_gf_multi_uploader`: the field that names the upload climbs out of
/// its folder and ends in a name PHP runs.
pub fn gf_uploader(r: &Req) -> Option<Said> {
    if !r.posted_body() {
        return None;
    }
    let low = r.query().to_ascii_lowercase();
    if !(has(&low, "gf_page=upload") || has(r.path(), "gf_page=upload")) {
        return None;
    }
    let v = form_id(r.body())?.to_ascii_lowercase();
    (climbs(&v) && exec_ext(&v)).then(|| Said::tag("TRAVERSAL_PHTML"))
}

/// `gform_unique_id_value`: a part's of that name, else a pair's.
fn form_id(b: &[u8]) -> Option<&[u8]> {
    let line = |s: &'_ [u8]| s.iter().take_while(|c| !b"\r\n".contains(c)).count();
    let part = memchr::memmem::find_iter(b, "ame=\"gform_unique_id\"").find(|&i| i > 0 && matches!(b[i - 1], b'n' | b'N'));
    if let Some((_, at)) = part.and_then(|i| blank_line(b, i)) {
        return Some(&b[at..at + line(&b[at..])]);
    }
    let v = behind(b, "gform_unique_id=").next()?;
    Some(&v[..v.iter().take_while(|c| !b"&\r\n".contains(c)).count()])
}

/// The first blank line from `from` on (`\r?\n\r?\n`): its first LF, and what stands behind.
pub(crate) fn blank_line(b: &[u8], from: usize) -> Option<(usize, usize)> {
    memchr::memchr_iter(b'\n', &b[from..]).map(|i| from + i).find_map(|lf| match b[lf + 1..] {
        [b'\n', ..] => Some((lf, lf + 2)),
        [b'\r', b'\n', ..] => Some((lf, lf + 3)),
        _ => None,
    })
}

/// 10013, `detect_cve_gravity_smtp`.
pub fn gravity_smtp(r: &Req) -> Option<Said> {
    let (path, query) = (r.sent_path(), r.query());
    if !(has(path, "gravitysmtp") || has(query, "gravitysmtp")) || !r.pay(3 * (path.len() + query.len())) {
        return None;
    }
    let all = lua_normalize(&[path, b"&", query].concat());
    (has(&all, "gravitysmtp/v1/tests/mock-data") && !r.logged_in()).then(|| Said::tag("MOCK_DATA"))
}

/// `[%s/"']on%a+%s*=`, or `name` for the `on…`; `'` only if `single`.
fn attribute(s: &[u8], name: Option<&str>, single: bool) -> bool {
    let opens = |c: u8| lua_space(c) || c == b'/' || c == b'"' || single && c == b'\'';
    memchr::memmem::find_iter(s, name.unwrap_or("on")).any(|i| {
        // first what is in front of it: then no letter is counted twice
        if i == 0 || !opens(s[i - 1]) {
            return false;
        }
        let rest = &s[i + name.map_or(2, str::len)..];
        let n = match name {
            Some(_) => 0,
            None => rest.iter().take_while(|c| c.is_ascii_alphabetic()).count(),
        };
        (n > 0 || name.is_some()) && skip(&rest[n..]).starts_with(b"=")
    })
}

/// `exec_markup`: an element that runs code by itself, or one with a handler.
fn exec_markup(v: &[u8]) -> bool {
    if !v.contains(&b'<') {
        return false;
    }
    let v = v.to_ascii_lowercase();
    let tag = |r: &[u8]| {
        let n = r.iter().take_while(|&c| word(c) || *c == b'-').count();
        matches!(&r[..n], b"script" | b"iframe" | b"frame" | b"object" | b"embed" | b"meta" | b"base")
    };
    if behind(&v, "<").any(tag) {
        return true;
    }
    let mut rest = &v[..];
    while let Some(i) = memchr::memchr(b'<', rest) {
        rest = &rest[i + 1..];
        if rest.first().is_some_and(u8::is_ascii_alphabetic) {
            let el = &rest[..memchr::memchr(b'>', rest).unwrap_or(rest.len())];
            if attribute(el, None, true) || attribute(el, Some("srcdoc"), true) || has(el, "javascript:") {
                return true;
            }
            rest = &rest[el.len()..];
        }
    }
    false
}

/// `attr_breakout`: a quote, but for a pair around it all, that opens an attribute.
fn breaks_out(v: &[u8]) -> bool {
    if !v.contains(&b'"') {
        return false;
    }
    let v = v.to_ascii_lowercase();
    let inner = v.strip_prefix(b"\"").and_then(|v| v.strip_suffix(b"\"")).unwrap_or(&v);
    let Some(q) = memchr::memchr(b'"', inner) else {
        return false;
    };
    attribute(&inner[q..], None, false) || attribute(&inner[q..], Some("style"), false)
}

/// `html_unescape`: the numbered references under 256, then these names.
fn unescaped(s: &[u8]) -> Vec<u8> {
    fn each(s: &[u8], open: &[u8], of: fn(&u8) -> bool, to: impl Fn(&[u8]) -> Option<Option<u8>>) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len());
        let mut i = 0;
        while i < s.len() {
            let rest = &s[i..];
            let opens = rest.len() > open.len() && rest[..open.len()].eq_ignore_ascii_case(open);
            let n = if opens { rest[open.len()..].iter().take_while(|c| of(c)).count() } else { 0 };
            let end = open.len() + n;
            match (n > 0).then(|| to(&rest[open.len()..end])).flatten() {
                Some(c) => {
                    out.extend(c);
                    i += end + usize::from(rest.get(end) == Some(&b';'));
                }
                None => {
                    // a name that stands for nothing is no other's start
                    out.extend_from_slice(&rest[..end.max(1).min(if n > 0 { end } else { 1 })]);
                    i += if n > 0 { end } else { 1 };
                }
            }
        }
        out
    }
    let number = |s: &[u8], base: u32| {
        let digit = |c: &u8| (*c as char).to_digit(base).unwrap_or(0);
        let n = s.iter().fold(0u32, |n, c| n.saturating_mul(base).saturating_add(digit(c)));
        Some(u8::try_from(n).ok())
    };
    let s = each(s, b"&#x", u8::is_ascii_hexdigit, |n| number(n, 16));
    let s = each(&s, b"&#", u8::is_ascii_digit, |n| number(n, 10));
    each(&s, b"&", u8::is_ascii_alphabetic, |n| {
        let c = match &*n.to_ascii_lowercase() {
            b"colon" => b':',
            b"tab" => b'\t',
            b"newline" => b'\n',
            b"sol" => b'/',
            b"lpar" => b'(',
            b"rpar" => b')',
            _ => return None,
        };
        Some(Some(c))
    })
}

/// `landing_script_url`.
fn script_url(v: &[u8], r: &Req) -> bool {
    // letter by letter, three times over
    if memchr::memchr2(b':', b'&', v).is_none() || !r.pay(24 * v.len()) {
        return false;
    }
    let mut v = unescaped(v);
    v.retain(|c| !(c.is_ascii_control() || lua_space(*c)));
    let v = &v[v.iter().take_while(|c| b"\"'".contains(c)).count()..];
    let scheme = memchr::memchr(b':', v).map(|n| v[..n].to_ascii_lowercase());
    matches!(scheme.as_deref(), Some(b"javascript" | b"vbscript" | b"data"))
}

/// The cookies of the plugin's: whether it is one, and one with a landing page.
fn pys_cookie(name: &[u8]) -> Option<bool> {
    let n = name.strip_prefix(b"last_").unwrap_or(name);
    match n {
        b"pystrafficsource" => Some(false),
        b"pys_landing_page" => Some(true),
        _ => utm(n.strip_prefix(b"pys_")?).then_some(false),
    }
}

fn utm(name: &[u8]) -> bool {
    matches!(name, b"utm_source" | b"utm_medium" | b"utm_campaign" | b"utm_term" | b"utm_content")
}

/// 10025, `detect_cve_pixelyoursite_xss`: the plugin's own cookies.
pub fn pys_cookies(r: &Req) -> Option<Said> {
    let of = |c: &[u8]| {
        if !c.windows(3).any(|w| w.eq_ignore_ascii_case(b"pys")) || !r.pay(4 * c.len()) {
            return None;
        }
        c.split(|&c| c == b';').find_map(|pair| {
            let eq = memchr::memchr(b'=', pair)?;
            let landing = pys_cookie(&php_name(skip(&pair[..eq])).to_ascii_lowercase())?;
            let mut v = pair[eq + 1..].to_vec();
            url_decode_once(&mut v);
            match () {
                _ if exec_markup(&v) => said("COOKIE_MARKUP"),
                _ if landing && breaks_out(&v) => said("COOKIE_ATTR_BREAKOUT"),
                _ if landing && script_url(&v, r) => said("COOKIE_SCRIPT_URL"),
                _ => None,
            }
        })
    };
    r.lines("cookie", Some(r.cookie())).iter().find_map(|c| of(c))
}

/// `referer_host`: what `parse_url` takes for the host.
fn referer_host(s: &[u8]) -> Option<&[u8]> {
    let s = &s[..memchr::memchr2(b'?', b'#', s).unwrap_or(s.len())];
    let scheme = |c: &&u8| word(c) || b"+.-".contains(c);
    let n = match s.first() {
        Some(c) if c.is_ascii_alphabetic() => s.iter().take_while(scheme).count(),
        _ => 0,
    };
    let head = |s: &'_ [u8]| memchr::memchr(b'/', s).unwrap_or(s.len());
    let authority = s[n..].strip_prefix(b"://").filter(|_| n > 0).or_else(|| s.strip_prefix(b"//"));
    if let Some(a) = authority {
        let a = &a[..head(a)];
        let a = &a[memchr::memrchr(b'@', a).map_or(0, |i| i + 1)..];
        let port = memchr::memrchr(b':', a).filter(|&i| a[i + 1..].iter().all(u8::is_ascii_digit));
        return Some(&a[..port.unwrap_or(a.len())]);
    }
    let s = &s[..head(s)];
    let colon = memchr::memrchr(b':', s)?;
    let port = &s[colon + 1..];
    let is = (1..=5).contains(&port.len()) && port.iter().all(u8::is_ascii_digit);
    is.then_some(&s[..colon])
}

/// 10026, `detect_cve_pixelyoursite_session_xss`: what the plugin keeps of a visit.
pub fn pys_session(r: &Req) -> Option<Said> {
    let raw = r.q.raw_uri.unwrap_or(b"");
    let path = &raw[..memchr::memchr(b'?', raw).unwrap_or(raw.len())];
    let marked = memchr::memchr2(b'<', b'"', path).is_some() && r.pay(4 * path.len());
    if marked && exec_markup(path) {
        return said("PATH_MARKUP");
    }
    if marked && breaks_out(path) {
        return said("PATH_ATTR_BREAKOUT");
    }
    let marked = |v: &Cow<[u8]>| v.contains(&b'<') && r.pay(4 * v.len()) && referer_host(v).is_some_and(exec_markup);
    if r.lines("referer", None).iter().any(marked) {
        return said("REFERER_HOST_MARKUP");
    }
    let mut hit = false;
    r.each_of(From::Query, |f| {
        let named = || utm(&php_name(&f.name).to_ascii_lowercase());
        hit = hit || named() && exec_markup(&f.value());
    });
    hit.then(|| Said::tag("QUERY_UTM_MARKUP"))
}
