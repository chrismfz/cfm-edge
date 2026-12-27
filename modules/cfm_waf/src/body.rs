//! The checks of the rules that read a request's body next to its query (engine 10):
//! 301's and 334's back references, 304, 307, 318, 326, 328, 330, 331, 601, 605, 606, 611
//! and 702. Each is the twin of a function of `cfm_waf_detectors.lua`, whose name its
//! text gives; a value is one of [`crate::texts`], lowercase and decoded, or as it was sent.

use std::borrow::Cow;
use std::collections::HashMap;

use memchr::memmem;

use crate::checks::Said;
use crate::heads::{near, List, Name};
use crate::request::Asked;
use crate::rules::{first_header, joined_type};
use crate::texts::ARGS_READ;
use crate::tf::{lua_base64, lua_normalize, lua_space as space, url_decode_once, BASE64};

fn find(h: &[u8], n: &str) -> Option<usize> {
    memmem::find(h, n.as_bytes())
}

fn has(h: &[u8], n: &str) -> bool {
    find(h, n).is_some()
}

/// Every place `n` starts at, one behind the end of the one before.
fn each<'a>(h: &'a [u8], n: &'a str) -> impl Iterator<Item = usize> + 'a {
    memmem::find_iter(h, n.as_bytes())
}

/// `s` without its first byte if that is `c`.
fn may(s: &[u8], c: u8) -> &[u8] {
    s.strip_prefix(&[c]).unwrap_or(s)
}

/// How many of the first bytes are `of`.
fn run(s: &[u8], of: impl Fn(u8) -> bool) -> usize {
    s.iter().position(|&c| !of(c)).unwrap_or(s.len())
}

/// `[%w_]`
fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn up_to(s: &[u8], n: usize) -> &[u8] {
    &s[..s.len().min(n)]
}

/// `php_media_type` of all lines: up to the first `;`, `,` or space, in any case.
fn textual(q: &Asked) -> bool {
    let ct = joined_type(q.headers);
    let media = ct[..run(&ct, |c| !b";, ".contains(&c))].to_ascii_lowercase();
    media.is_empty()
        || !has(&media, "multipart/form-data")
            && ["application/x-www-form-urlencoded", "application/json", "application/xml", "text/"]
                .iter()
                .any(|t| has(&media, t))
}

/// `is_known_binaryish_uri`
fn binaryish(uri: &[u8]) -> bool {
    let u = uri.to_ascii_lowercase();
    u.starts_with(b"/wp-json/optimization-detective/") && has(&u, "/url-metrics:store")
        || u[..run(&u, |c| c != b'?')].ends_with(b"/wp-admin/async-upload.php")
}

/// `is_od_url_metrics`: what a visitor's browser measures for Optimization Detective.
fn url_metrics(uri: &[u8], args: &[u8]) -> bool {
    const ROUTE: &str = "/optimization-detective/v1/url-metrics:store";
    let u = uri.to_ascii_lowercase();
    let end = u.strip_suffix(b"/").unwrap_or(&u);
    let pre = end.strip_suffix(ROUTE.as_bytes()).and_then(|p| p.strip_suffix(b"/wp-json"));
    let one = |p: &[u8]| p.len() > 1 && p[0] == b'/' && p[1..].iter().all(|&c| word(c) || c == b'-');
    if pre.is_some_and(|p| p.is_empty() || one(p)) {
        return true;
    }
    let alpha = |r: std::ops::Range<usize>| u.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_alphabetic));
    let rest = match u.first() == Some(&b'/') && alpha(1..3) {
        true if u.get(3) == Some(&b'/') => &u[3..],
        true if u.get(3) == Some(&b'-') && alpha(4..6) && u.get(6) == Some(&b'/') => &u[6..],
        _ => &u[..],
    };
    if rest != b"/" && rest != b"/index.php" {
        return false;
    }
    let Some(v) = args.split(|&c| c == b'&').find_map(|p| p.strip_prefix(b"rest_route=")) else {
        return false;
    };
    let mut v: Vec<u8> = v.iter().map(|&c| if c == b'+' { b' ' } else { c }).collect();
    url_decode_once(&mut v);
    v.make_ascii_lowercase();
    v == ROUTE.as_bytes() || v == ROUTE.as_bytes()[1..] || v.strip_suffix(b"/") == Some(ROUTE.as_bytes())
}

/// A control byte that is no tab and no line end. No early end: it reads many at a time.
pub(crate) fn control(s: &[u8], framing: bool) -> bool {
    s.iter().fold(false, |b, &c| {
        b | (c.wrapping_sub(1) < 0x1f && c != b'\t' && c != b'\n' && c != b'\r' && (framing || c != 0x1e))
    })
}

fn not_measured(q: &Asked) -> bool {
    let uri = q.uri.unwrap_or(b"");
    !binaryish(uri) && !url_metrics(uri, q.query.unwrap_or(b""))
}

/// `detect_ctrl_chars` (601), of the query as it was sent ...
pub fn control_query(v: &[u8], q: &Asked, _: &[List]) -> Option<Said> {
    (control(v, true) && not_measured(q)).then(|| Said::tag(""))
}

/// ... and of a body that is text, where 0x1e frames messages.
pub fn control_body(v: &[u8], q: &Asked, _: &[List]) -> Option<Said> {
    (control(v, false) && textual(q) && not_measured(q)).then(|| Said::tag(""))
}

/// `utf8_walk`
fn bad_utf8(s: &[u8]) -> Option<&'static str> {
    let mut i = 0;
    while let Some(&b) = s.get(i) {
        let (need, least) = match b {
            0xc0 | 0xc1 if s.get(i + 1).is_some_and(|c| (0x80..=0xbf).contains(c)) => return Some("UTF8_OVERLONG"),
            0xc2..=0xdf => (1, 0x80),
            0xe0..=0xef => (2, 0x800),
            0xf0..=0xf4 => (3, 0x10000),
            _ => {
                i += 1;
                continue;
            }
        };
        let more = s.get(i + 1..i + 1 + need)?;
        if !more.iter().all(|c| (0x80..=0xbf).contains(c)) {
            i += 1;
            continue;
        }
        let lead = u32::from(b) & (0x3f >> need);
        let cp = more.iter().fold(lead, |n, c| n << 6 | u32::from(c & 0x3f));
        match cp {
            _ if cp < least => return Some("UTF8_OVERLONG"),
            0xd800..=0xdfff => return Some("UTF8_SURROGATE"),
            0x110000.. => return Some("UTF8_OUT_OF_RANGE"),
            _ => i += need + 1,
        }
    }
    None
}

/// `detect_bad_utf8` (611), of the query, decoded ...
pub fn utf8_query(v: &[u8], q: &Asked, _: &[List]) -> Option<Said> {
    let tag = bad_utf8(v)?;
    (!binaryish(q.uri.unwrap_or(b""))).then(|| Said::tag(tag))
}

/// ... and of a body that is text.
pub fn utf8_body(v: &[u8], q: &Asked, _: &[List]) -> Option<Said> {
    let v = up_to(v, ARGS_READ);
    if v.is_ascii() && memchr::memchr(b'%', v).is_none() || !textual(q) || binaryish(q.uri.unwrap_or(b"")) {
        return None;
    }
    bad_utf8(&lua_normalize(v)).map(Said::tag)
}

/// `detect_superglobal_override` (318): a parameter named after one of PHP's own arrays.
pub fn superglobal_key(s: &[u8]) -> Option<&'static str> {
    const NAMES: [&str; 9] = ["_get", "_post", "_request", "_cookie", "_server", "_env", "_files", "_session", "globals"];
    NAMES.into_iter().find(|n| {
        each(s, n).any(|i| {
            (i == 0 || b"?&;".contains(&s[i - 1])) && s.get(i + n.len()).is_some_and(|c| b"=[".contains(c))
        })
    })
}
pub const SUPERGLOBAL_KEYS: [&str; 18] = [
    "_get=", "_post=", "_request=", "_cookie=", "_server=", "_env=", "_files=", "_session=", "globals=", "_get[", "_post[",
    "_request[", "_cookie[", "_server[", "_env[", "_files[", "_session[", "globals[",
];

/// What a condition of SQL's follows: a number, a string or a `)`, a space behind it or not.
fn behind_a_value(s: &[u8], at: usize) -> bool {
    let v = s[..at].strip_suffix(b" ").unwrap_or(&s[..at]);
    v.last().is_some_and(|c| c.is_ascii_digit() || b"'\")".contains(c))
}

/// ` ?%(? ?`
fn opened(s: &[u8]) -> &[u8] {
    may(may(may(s, b' '), b'('), b' ')
}

/// `detect_sqli_probe`'s condition that is always true (301): `' or 'a'='a`.
pub fn string_tautology(s: &[u8]) -> bool {
    let holds = |s: &[u8]| -> Option<bool> {
        let s = opened(s);
        let quote = *s.first().filter(|c| b"'\"".contains(c))?;
        let n = run(&s[1..], word);
        let (w, s) = s[1..].split_at(n);
        let s = may(s.strip_prefix(&[quote])?, b' ').strip_prefix(b"=")?;
        let s = may(s, b' ').strip_prefix(&[quote])?.strip_prefix(w)?;
        Some(n > 0 && !s.first().is_some_and(|&c| word(c)))
    };
    ["and", "or"].iter().any(|k| each(s, k).any(|i| behind_a_value(s, i) && holds(&s[i + k.len()..]) == Some(true)))
}

/// `num_tautology` (334): the same number on both sides, closed as SQL is.
pub fn number_tautology(s: &[u8]) -> bool {
    let holds = |s: &[u8]| -> Option<bool> {
        let s = opened(s);
        let (n, s) = s.split_at(run(s, |c| c.is_ascii_digit()));
        let s = may(may(s, b' ').strip_prefix(b"=")?, b' ').strip_prefix(n)?;
        let closes = |c: &u8| b")'\"&#-".contains(c);
        Some(
            n.len() > 2
                && match s {
                    [] | [b' '] => true,
                    [b' ', c, ..] => closes(c),
                    [c, ..] => c.is_ascii_alphabetic() || closes(c),
                },
        )
    };
    let starts = |i: usize| i == 0 || !s[i - 1].is_ascii_alphanumeric();
    ["and", "or"].iter().any(|k| each(s, k).any(|i| starts(i) && holds(&s[i + k.len()..]) == Some(true)))
}

/// `sql_operand_closes`: a column of a `select`, and what ends one behind it.
fn operand(s: &[u8]) -> bool {
    let quoted = |q: u8| {
        let v = s.strip_prefix(&[q])?;
        let n = run(v, |c| c != q && c != b'&');
        (v.get(n) == Some(&q)).then_some(n + 2)
    };
    let number = || {
        let v = may(s, b'-');
        let n = run(v, |c| c.is_ascii_digit());
        (n > 0).then_some(s.len() - v.len() + n)
    };
    let named = |open: &[u8], of: fn(u8) -> bool| {
        let n = run(s.strip_prefix(open)?, of);
        (n > 0).then_some(open.len() + n)
    };
    let call = || {
        s.first().filter(|&&c| c.is_ascii_alphabetic() || c == b'_')?;
        let v = may(&s[run(s, word)..], b' ').strip_prefix(b"(")?;
        let n = run(v, |c| !b"()&".contains(&c));
        (v.get(n) == Some(&b')')).then_some(s.len() - v.len() + n + 1)
    };
    // the first that is one: `0x1f` is the number 0 and more
    let end = (s.starts_with(b"null").then_some(4))
        .or_else(|| quoted(b'\''))
        .or_else(|| quoted(b'"'))
        .or_else(number)
        .or_else(|| named(b"@@", |c| c.is_ascii_alphabetic() || c == b'_'))
        .or_else(call);
    end.is_some_and(|n| matches!(may(&s[n..], b' '), [] | [b',' | b')' | b'&' | b'#', ..] | [b'-', b'-', ..]))
}

/// `union_operand` (334): a `union select` with a column behind it. Sixteen of them are
/// read: each reads ahead.
pub fn union_operand(s: &[u8]) -> bool {
    each(s, "union").take(16).any(|i| {
        let s = &s[i + 5..];
        let kind = |k: &[u8]| may(s, b' ').strip_prefix(k);
        let s = kind(b"all").or_else(|| kind(b"distinct")).unwrap_or(s);
        opened(s).strip_prefix(b"select").is_some_and(|s| operand(may(s, b' ')))
    })
}

/// `detect_b64_injection` (304): what a parameter holds in base64. The list: what no one
/// sends so, by tag; an object of PHP's only where nothing of it stands anywhere.
pub fn b64_injection(s: &[u8], lists: &[List]) -> Option<Said> {
    let [markers] = lists else {
        return None;
    };
    let digit = |c: u8| BASE64[usize::from(c)] != 0x80;
    let (mut at, mut object) = (0, false);
    while let Some(i) = memchr::memchr(b'=', &s[at..]).map(|n| at + n + 1) {
        let mut n = run(&s[i..], digit);
        at = i;
        if n == 0 {
            continue;
        }
        n += run(&s[i + n..], |c| c == b'=');
        at = i + n;
        if n < 24 {
            continue;
        }
        let Some(mut d) = lua_base64(&s[i..at], false).filter(|d| d.len() >= 12) else {
            continue;
        };
        d.make_ascii_lowercase();
        if let Some(t) = markers.tags_in(&d).first() {
            return Some(Said { tag: Cow::Owned(t.to_string()), ..Said::tag("") });
        }
        object = object || serialized(&d);
    }
    object.then(|| Said::tag("B64_OBJ_INJECT"))
}

/// `%f[%a][oc]:%d+:"`
fn serialized(d: &[u8]) -> bool {
    memchr::memchr_iter(b':', d).any(|i| {
        let named = i > 0 && b"oc".contains(&d[i - 1]) && !(i > 1 && d[i - 2].is_ascii_alphabetic());
        let n = run(&d[i + 1..], |c| c.is_ascii_digit());
        named && n > 0 && d[i + 1 + n..].starts_with(b":\"")
    })
}

/// `detect_xxe` and `xxe_external_entity` (307): a DTD in a body that may be XML, and as
/// the number whether it fetches one or an entity from elsewhere.
pub fn xxe(v: &[u8], q: &Asked, _: &[List]) -> Option<Said> {
    let ct = first_header(q.headers, b"content-type").to_ascii_lowercase();
    if !ct.is_empty() && !["xml", "text/", "application/x-www-form-urlencoded"].iter().any(|t| has(&ct, t)) {
        return None;
    }
    let s = up_to(v, ARGS_READ);
    // neither stands in most bodies
    memchr::memchr(b'!', s)?;
    let s = s.to_ascii_lowercase();
    let (dtd, entity) = (has(&s, "<!doctype"), has(&s, "<!entity"));
    let tag = match () {
        _ if (dtd || entity) && has(&s, "system") => "XXE_SYSTEM",
        _ if entity && has(&s, "public") => "XXE_PUBLIC",
        _ => return None,
    };
    let names = |d: &[u8], k: &str| {
        each(d, k).any(|i| {
            let v = &d[i + k.len()..];
            i > 0 && space(d[i - 1]) && v.get(run(v, space)).is_some_and(|c| b"'\"".contains(c))
        })
    };
    let outside = each(&s, "<!doctype").any(|i| {
        let d = up_to(&s[i + 9..], 400);
        let d = &d[..run(d, |c| c != b'>' && c != b'[')];
        names(d, "system") && !has(d, "about:legacy-compat")
    }) || each(&s, "<!entity").any(|i| {
        let d = up_to(&s[i + 8..], 400);
        let d = &d[..run(d, |c| c != b'>')];
        names(d, "system") || names(d, "public")
    });
    Some(Said { number: outside.into(), ..Said::tag(tag) })
}

/// `check_text` of `detect_java_deserialize` (326): where a value opens with Java's own
/// form of an object, in base64 or hex.
pub fn java_text(s: &[u8]) -> Option<&'static str> {
    let opens = |i: usize| i == 0 || !(word(s[i - 1]) || b"+/-".contains(&s[i - 1]));
    if each(s, "rO0AB").any(opens) {
        return Some("B64_PREFIX");
    }
    let hex = |i: usize| i >= 4 && s[i - 4..i].eq_ignore_ascii_case(b"aced") && opens(i - 4);
    // it may stand in more of them: `00050005`
    memmem::find_iter(s, b"0005").any(hex).then_some("HEX_PREFIX")
}

/// The same of a body, which may hold it as it is.
pub fn java_body(s: &[u8]) -> Option<&'static str> {
    match memmem::find(s, b"\xac\xed\x00\x05") {
        Some(_) => Some("RAW_MAGIC"),
        None => java_text(s),
    }
}

/// `resolves_to_jndi`: Log4j's lookups resolved from the innermost out, eight times.
fn resolves(s: &[u8]) -> Option<&'static str> {
    let mut s = Cow::Borrowed(s);
    for _ in 0..8 {
        let mut out: Vec<u8> = Vec::new();
        let mut from = 0;
        for i in each(&s, "${") {
            if i < from {
                continue;
            }
            let inner = &s[i + 2..];
            let n = run(inner, |c| !b"${}".contains(&c));
            if inner.get(n) != Some(&b'}') {
                continue;
            }
            let v = &inner[..n];
            if v.starts_with(b"jndi:") {
                return Some("RESOLVED");
            }
            out.extend(&s[from..i]);
            out.extend(match find(v, ":-") {
                Some(d) => &v[d + 2..],
                None => (v.strip_prefix(b"lower:"))
                    .or_else(|| v.strip_prefix(b"upper:"))
                    .or_else(|| v.strip_prefix(b"date:'")?.strip_suffix(b"'"))
                    .unwrap_or(b""),
            });
            from = i + n + 3;
        }
        if from == 0 {
            return None;
        }
        out.extend(&s[from..]);
        s = Cow::Owned(out);
    }
    // `%${[^}]*%${`: from the first one behind a `}` on
    let deep = s.split(|&c| c == b'}').any(|p| each(p, "${").nth(1).is_some());
    deep.then_some("DEEP")
}

/// `log4shell_strong` (328)
pub fn lookup_strong(s: &[u8]) -> Option<&'static str> {
    let named = [("${jndi:", "JNDI"), ("${::-", "DEFAULT_VAL"), ("${lower:", "LOWER"), ("${upper:", "UPPER")];
    named.iter().find(|(n, _)| has(s, n)).map(|(_, t)| *t).or_else(|| resolves(s))
}

/// `log4shell_weak`
pub fn lookup_weak(s: &[u8]) -> Option<&'static str> {
    let named = [
        ("${${", "NESTED"),
        ("${env:", "ENV"),
        ("${sys:", "SYS"),
        ("${main:", "MAIN"),
        ("${date:", "DATE"),
        ("${base64:", "BASE64"),
    ];
    named.iter().find(|(n, _)| has(s, n)).map(|(_, t)| *t)
}

/// The same of every header, once decoded: of those of one name the first that says
/// anything. Which header the Lua reads first is chance.
pub fn lookup_header(q: &Asked, of: fn(&[u8]) -> Option<&'static str>) -> Option<Said> {
    let mut first: Option<HashMap<Name, usize>> = None;
    for (i, (name, v)) in q.headers.iter().enumerate().filter(|(_, (_, v))| near(v).1) {
        let mut d = v.to_vec();
        url_decode_once(&mut d);
        d.make_ascii_lowercase();
        let Some(tag) = of(&d) else {
            continue;
        };
        let first = first.get_or_insert_with(|| {
            let mut n = HashMap::with_capacity(q.headers.len());
            for (i, (k, v)) in q.headers.iter().enumerate() {
                if !v.iter().all(|c| matches!(c, b' ' | b'\t')) {
                    n.entry(Name(k)).or_insert(i);
                }
            }
            n
        });
        if first.get(&Name(name)) == Some(&i) {
            let name = String::from_utf8_lossy(up_to(name, 32)).to_ascii_lowercase();
            return Some(Said { tag: Cow::Owned(format!("{tag}:HDR:{name}")), ..Said::tag("") });
        }
    }
    None
}

/// `crlf_then`: a header's name, blanks and a `:`, and in front of it a line end with
/// neither a letter nor a digit between them.
fn header_line(s: &[u8], name: &str) -> bool {
    each(s, name).any(|i| {
        let v = &s[i + name.len()..];
        v.get(run(v, space)) == Some(&b':')
            && s[..i].iter().rev().take_while(|c| !c.is_ascii_alphanumeric()).any(|c| b"\r\n".contains(c))
    })
}
pub const RESPONSE_HEADERS: [&str; 4] = ["content-type", "content-length", "set-cookie", "location"];

/// `detect_crlf_injection` (605), of the query and the body as they were sent.
pub fn crlf(q: &Asked, _: &[List]) -> Option<Said> {
    let args = up_to(q.query.unwrap_or(b""), ARGS_READ).to_ascii_lowercase();
    let mut all = args.clone();
    all.push(b'&');
    all.extend(up_to(q.body.unwrap_or(b""), ARGS_READ).to_ascii_lowercase());
    let of = |args: &[u8], all: &[u8]| {
        let in_args = [("content-type", "CRLF_CONTENT_TYPE"), ("content-length", "CRLF_CONTENT_LENGTH")];
        let in_all = [("set-cookie", "CRLF_SET_COOKIE"), ("location", "CRLF_LOCATION")];
        let first = |s: &[u8], l: [(&str, &'static str); 2]| l.iter().find(|(n, _)| header_line(s, n)).map(|(_, t)| *t);
        first(args, in_args).or_else(|| first(all, in_all))
    };
    let decode = |s: &[u8]| {
        let mut out = Vec::with_capacity(s.len());
        let mut s = s;
        while let Some(i) = memchr::memchr(b'%', s) {
            out.extend(&s[..i]);
            let (c, n) = match s.get(i + 1..i + 3) {
                Some(b"0d") => (b'\r', 3),
                Some(b"0a") => (b'\n', 3),
                _ => (b'%', 1),
            };
            out.push(c);
            s = &s[i + n..];
        }
        out.extend(s);
        out
    };
    let tag = of(&args, &all).or_else(|| {
        // of the two of the query only the type
        let named = has(&all, "%0a") && matches!(of(&decode(&args), b""), Some("CRLF_CONTENT_TYPE"));
        let any = named || has(&all, "%0a") && of(b"", &decode(&all)).is_some();
        any.then_some("CRLF_URL_ENCODED")
    });
    tag.map(Said::tag)
}

/// `smug_check` of `detect_http_smuggling` (606): a request line, but for one an access
/// log has quoted.
pub fn request_line(v: &[u8]) -> Option<Cow<'static, str>> {
    const VERBS: [&str; 17] = [
        "get", "post", "head", "put", "delete", "options", "patch", "connect", "trace", "track", "propfind", "proppatch",
        "mkcol", "copy", "move", "lock", "unlock",
    ];
    // `http/` in any case, and what stands in front of it
    let sent = memchr::memchr2_iter(b'h', b'H', v).any(|i| {
        let before = &v[..i];
        v[i..].len() > 4
            && v[i..i + 5].eq_ignore_ascii_case(b"http/")
            && (before.ends_with(b" ") || before.ends_with(b"+") || before.ends_with(b"%20"))
    });
    if !sent {
        return None;
    }
    let s = v.to_ascii_lowercase();
    let line = |i: usize, verb: &str| {
        // to the digit behind `http/`
        let mut at = i + verb.len();
        for of in [true, false, true] {
            let n = run(&s[at..], |c| space(c) == of);
            if n == 0 || !of && s[at] != b'/' {
                return None;
            }
            at += n;
        }
        let v = s[at..].strip_prefix(b"http/")?;
        v.first()?.is_ascii_digit().then_some(at + 6)
    };
    let logged = |i: usize, end: usize| {
        let v = &s[end..];
        let v = &v[run(v, |c| c.is_ascii_digit() || c == b'.')..];
        let Some(v) = v.strip_prefix(b"\"") else {
            return false;
        };
        let n = run(v, space);
        i > 0 && s[i - 1] == b'"' && n > 0 && run(&v[n..], |c| c.is_ascii_digit()) == 3
    };
    let verb = VERBS.iter().find(|verb| {
        each(&s, verb).any(|i| {
            let starts = i == 0 || !s[i - 1].is_ascii_alphabetic();
            starts && line(i, verb).is_some_and(|end| !logged(i, end))
        })
    });
    verb.map(|v| Cow::Owned(format!("SMUG_{}", v.to_ascii_uppercase())))
}

/// `detect_ssrf_proto`'s last: an address as one number. 701 as CFM shipped it before
/// engine 15 asks it ([`crate::ssrf`] since).
pub fn dword_address(s: &[u8]) -> bool {
    each(s, "://").any(|i| {
        let v = &s[i + 3..];
        let n = run(v, |c| c.is_ascii_digit());
        n == 10 && &v[..n] <= b"4294967295".as_slice()
    })
}

/// `detect_c2_tunnel` (702): a host (and the path in front of what is fetched) that no
/// other one ends in. The list: those, by tag.
pub fn tunnel_host(s: &[u8], lists: &[List]) -> Option<Said> {
    let [hosts] = lists else {
        return None;
    };
    let mut best = usize::MAX;
    for m in hosts.ac.find_overlapping_iter(s) {
        let (n, at) = (m.pattern().as_usize(), m.start());
        if n < best && !(at > 0 && s[at - 1].is_ascii_alphanumeric()) {
            best = n;
        }
    }
    hosts.tags.get(best).map(|t| Said { tag: Cow::Owned(t.clone()), ..Said::tag("") })
}

/// `detect_xss_body` (330). The list: the names of the handlers.
pub fn xss_body(s: &[u8], lists: &[List]) -> Option<Said> {
    let [handlers] = lists else {
        return None;
    };
    let blank = |c: u8| space(c) || c == b'+';
    let gap = |c: u8| blank(c) || c == b'/';
    let quote = |c: u8| b"'\"`".contains(&c);
    // `(on%a+)[%s+]*=` at `i`: the name's end and the one of it all
    let handler = |i: usize| -> Option<(usize, usize)> {
        let v = s.get(i..)?;
        if !v.starts_with(b"on") {
            return None;
        }
        let n = run(v, |c| c.is_ascii_alphabetic());
        let to = n + run(&v[n..], blank);
        (n > 2 && v.get(to) == Some(&b'=')).then_some((i + n, i + to + 1))
    };
    let known = |i: usize, end: usize| handlers.set.contains(&s[i..end]);
    let named = memchr::memchr_iter(b'=', s).any(|i| {
        let v = &s[..i];
        let v = &v[..v.iter().rposition(|&c| !blank(c)).map_or(0, |n| n + 1)];
        let v = &v[v.iter().rposition(|c| !c.is_ascii_alphabetic()).map_or(0, |n| n + 1)..];
        v.windows(3).any(|w| w.starts_with(b"on"))
    });
    // one that is none is read over with what stands in front of it
    let any = |starts: &dyn Fn(u8) -> bool, of: &dyn Fn(usize) -> Option<(usize, usize, usize)>| {
        let mut at = 0;
        while let Some(i) = s[at..].iter().position(|&c| starts(c)).map(|n| at + n) {
            at = i + 1;
            if let Some((from, name, end)) = of(i) {
                if known(from, name) {
                    return true;
                }
                at = end;
            }
        }
        false
    };
    if named {
        let within = |i: usize, sep: &dyn Fn(u8) -> bool, ends: &dyn Fn(u8) -> bool| {
            for (n, &c) in s.get(i..)?.iter().enumerate() {
                if sep(c) {
                    if let Some((name, end)) = handler(i + n + 1) {
                        return Some((i + n + 1, name, end));
                    }
                }
                if ends(c) {
                    return None;
                }
            }
            None
        };
        let tag = any(&|c| c == b'<', &|i| {
            s.get(i + 1).filter(|c| c.is_ascii_alphabetic())?;
            within(i + 2, &|c| gap(c) || c == b'"' || c == b'\'', &|c| c == b'<' || c == b'>')
        });
        if tag {
            return Some(Said::tag("TAG_HANDLER"));
        }
        let next = any(&quote, &|i| {
            let from = i + 1 + run(&s[i + 1..], gap);
            handler(from).map(|(name, end)| (from, name, end))
        });
        let later = || {
            any(&quote, &|i| {
                s.get(i + 1).filter(|&&c| gap(c))?;
                within(i + 2, &gap, &|c| quote(c) || b"<>=\r\n".contains(&c))
            })
        };
        if next || later() {
            return Some(Said::tag("ATTR_BREAKOUT"));
        }
    }
    let script = |i: usize| s.get(i + 7).is_some_and(|&c| gap(c) || c == b'>');
    each(s, "<script").any(script).then(|| Said::tag("SCRIPT_TAG"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8() {
        for (s, want) in [
            (&b"\xce\xb1\xe2\x82\xac\xf0\x9f\x98\x80"[..], None),
            (b"\xc0\xaf", Some("UTF8_OVERLONG")),
            (b"\xc0a\xe0\x80\x80", Some("UTF8_OVERLONG")),
            (b"\xed\xa0\x80", Some("UTF8_SURROGATE")),
            (b"\xf4\x90\x80\x80", Some("UTF8_OUT_OF_RANGE")),
            (b"\xf5\x80\x80\x80\xff", None),
            (b"\xe0\x80", None),
        ] {
            assert_eq!(bad_utf8(s), want, "{s:x?}");
        }
    }

    #[test]
    fn metrics() {
        for (uri, args, is) in [
            ("/wp-json/optimization-detective/v1/url-metrics:store", "", true),
            ("/shop/WP-json/optimization-detective/v1/url-metrics:store/", "", true),
            ("/a/b/wp-json/optimization-detective/v1/url-metrics:store", "", false),
            ("/", "x=1&rest_route=%2Foptimization-detective%2Fv1%2Furl-metrics:store", true),
            ("/el/", "rest_route=optimization-detective/v1/url-metrics:store", true),
            ("/pt-br/index.php", "rest_route=/optimization-detective/v1/url-metrics:store/", true),
            ("/login", "rest_route=/optimization-detective/v1/url-metrics:store", false),
            ("/", "rest_route=/a&rest_route=/optimization-detective/v1/url-metrics:store", false),
        ] {
            assert_eq!(url_metrics(uri.as_bytes(), args.as_bytes()), is, "{uri}?{args}");
        }
        assert!(binaryish(b"/a/wp-admin/ASYNC-upload.php?x") && !binaryish(b"/wp-admin/async-upload.php/x"));
    }

    #[test]
    fn lookups() {
        let of = |s: &str| lookup_strong(s.as_bytes());
        assert_eq!(of("${${a:-j}ndi:x}"), Some("RESOLVED"));
        assert_eq!(of("${${date:'j'}${x:-n}di:x}"), Some("RESOLVED"));
        assert_eq!(of("${a} ${b}"), None);
        let deep = "${a".repeat(10) + &"}".repeat(10);
        assert_eq!((of(&deep), of(&"${a".repeat(9))), (Some("DEEP"), None));
    }
}
