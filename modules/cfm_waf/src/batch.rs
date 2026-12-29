//! Rules 10011 and 10042: WordPress's REST batch route (`wp2shell_batch_request`,
//! `detect_cve_wp2shell`, `detect_cve_wp2shell_shape`, `wp2shell_core_route` and
//! `wp2shell_oversize` of CFM's Lua, which it took out: its
//! `edge-native/0013-waf-cve-rules` says why each part is there).

use crate::checks::Said;
use crate::fields::From;
use crate::req::{has, Req};
use crate::tf::{lua_normalize, lua_space};

const ROUTE: &str = "batch/v1";

fn skip(s: &[u8]) -> &[u8] {
    &s[s.iter().take_while(|&&c| lua_space(c)).count()..]
}

/// `/` and `\` at the end of it taken off.
fn unslashed(s: &[u8]) -> &[u8] {
    &s[..s.len() - s.iter().rev().take_while(|c| b"/\\".contains(c)).count()]
}

fn path(r: &Req) -> Vec<u8> {
    match r.pay(3 * r.sent_path().len()) {
        true => lua_normalize(r.sent_path()),
        false => Vec::new(),
    }
}

/// Whether it is a POST to a batch route, as WordPress reads one.
fn asks_batch(r: &Req) -> bool {
    let query = || r.pay(3 * r.query().len()) && has(&lua_normalize(r.query()), ROUTE);
    let named = has(&path(r), ROUTE) || query() || {
        let body = r.body();
        let may = || memchr::memchr(b'%', body).is_some() || body.windows(5).any(|w| w.eq_ignore_ascii_case(b"batch"));
        r.posted_body() && may() && r.field("rest_route").any(|(_, v)| has(&lua_normalize(&v), ROUTE))
    };
    if !named || r.is_post() {
        return named;
    }
    if r.header("x-http-method-override").eq_ignore_ascii_case(b"post") {
        return true;
    }
    let mut method = r.field("_method").filter(|f| f.0 == From::Query);
    method.any(|(_, v)| v.eq_ignore_ascii_case(b"post"))
}

/// `wp2shell_core_route`: WordPress's own.
fn core_route(r: &Req) -> bool {
    let is = |v: &[u8]| {
        let v = lua_normalize(v);
        let v = &unslashed(&v)[..];
        &v[v.iter().take_while(|c| b"/\\".contains(c)).count()..] == ROUTE.as_bytes()
    };
    unslashed(&path(r)).ends_with(b"/batch/v1") || r.field("rest_route").any(|(_, v)| is(&v))
}

/// `wp2shell_oversize`: the body was not all there, and whether a login sent it.
fn oversize(r: &Req) -> Option<&'static str> {
    let len = r.body().len();
    let more = |n: usize| r.length().is_some_and(|l| l > n as u64);
    let cut = match () {
        _ if r.q.body_deferred => more(r.body_read()),
        _ if r.is_post() => r.q.body_unread || r.body_cut(),
        _ => r.q.body_unread || r.sent("transfer-encoding") || more(len) || len >= r.body_read(),
    };
    if !cut {
        return None;
    }
    let login = r.cookie().split(|&c| c == b';').any(|c| {
        skip(c).strip_prefix(b"wordpress_logged_in_").is_some_and(|c| {
            c[c.iter().take_while(|c| c.is_ascii_alphanumeric()).count()..].starts_with(b"=")
        })
    });
    let nonce = || {
        let named = |p: &[u8]| p.strip_prefix(b"_wpnonce=").is_some_and(|v| !v.is_empty());
        !r.header("x-wp-nonce").is_empty() || r.query().split(|&c| c == b'&').any(named)
    };
    Some(if login && nonce() { "OVERSIZE_WP_LOGGED_IN" } else { "OVERSIZE" })
}

/// `_wp2shell_sqli_in_author_param`: a list of authors that is no list of numbers.
fn authors(s: &[u8]) -> bool {
    ["author_exclude", "author_not_in"].iter().any(|key| {
        memchr::memmem::find_iter(s, key).any(|i| {
            let v = &s[i + key.len()..];
            let v = &v[v.iter().take_while(|c| b"[]0123456789".contains(c)).count()..];
            let number = |c: &u8| c.is_ascii_digit() || b",+".contains(c) || lua_space(*c);
            let end = |c: &u8| b"\"&\\".contains(c);
            let odd = |v: &[u8]| v.iter().take_while(|c| !end(c)).any(|c| !number(c));
            v.strip_prefix(b"=").is_some_and(odd)
        })
    })
}

/// Each `"name"%s*:%s*`: where it stands, and where what is behind it does. The quote that
/// closes one may open the next.
fn keys<'a>(s: &'a [u8], name: &'a str) -> impl Iterator<Item = (usize, usize)> + 'a {
    let find = memchr::memmem::Finder::new(name);
    let mut from = 0;
    let each = std::iter::from_fn(move || {
        let i = from + find.find(&s[from..])?;
        from = i + name.len() - 1;
        Some(i)
    });
    each.filter_map(move |i| {
        let v = skip(&s[i + name.len()..]).strip_prefix(b":")?;
        Some((i, s.len() - skip(v).len()))
    })
}

#[derive(PartialEq)]
enum Odd {
    Desync,
    Confusion,
}

/// `path_tag`.
fn odd_path(p: &[u8]) -> Option<Odd> {
    if p == b"///" {
        return Some(Odd::Desync);
    }
    let p = &p[..memchr::memchr2(b'?', b'#', p).unwrap_or(p.len())];
    let odd = p.ends_with(b"//") || p.windows(3).any(|w| matches!(w, b"///" | b"//:"));
    odd.then_some(Odd::Confusion)
}

/// `detect_cve_wp2shell`: the exploit's own marks, wherever they stand.
fn marks(all: &[u8]) -> Option<&'static str> {
    if authors(all) {
        return Some("SQLI");
    }
    let slash = |v: &'_ [u8]| usize::from(v.first() == Some(&b'\\'));
    let primer = keys(all, "path\"").any(|(_, i)| {
        let quoted = all[i..].strip_prefix(b"\"");
        let three = (0..3).try_fold(quoted.unwrap_or(b""), |v, _| v[slash(v)..].strip_prefix(b"/"));
        three.is_some_and(|v| v.starts_with(b"\""))
    });
    primer.then_some("DESYNC")
}

/// `json_paths`: whether the value of some `"path"` is odd.
fn confused(all: &[u8]) -> bool {
    let mut from = 0;
    keys(all, "\"path\"").any(|(key, i)| {
        // a key inside of the value before it, or that its last quote opens, is none
        if key < from || all.get(i) != Some(&b'"') {
            return false;
        }
        let mut end = i + 1;
        while let Some(n) = memchr::memchr2(b'"', b'\\', &all[end.min(all.len())..]) {
            end += n;
            if all[end] == b'"' {
                break;
            }
            end += 2;
            if end >= all.len() {
                break;
            }
        }
        if all.get(end) != Some(&b'"') || end < i + 1 {
            end = all.len();
        }
        from = end + 1;
        odd_path(&all[i + 1..end]) == Some(Odd::Confusion)
    })
}

/// 10011. Number 1: only a request that is not 10042's is this rule's.
pub fn batch(r: &Req) -> Option<Said> {
    if !asks_batch(r) {
        return None;
    }
    let all = r.all();
    if let Some(tag) = marks(all) {
        return Some(Said::tag(tag));
    }
    let (mut mark, mut soft) = (None, None);
    r.each(|f| {
        if mark.is_some() || !f.name.contains(&b'[') {
            return;
        }
        let name = f.name.to_ascii_lowercase();
        let name = &name[name.iter().take_while(|&&c| c == b' ').count()..];
        let Some(rest) = name.strip_prefix(b"requests[") else {
            return;
        };
        let Some(rest) = memchr::memchr(b']', rest).map(|i| &rest[i + 1..]) else {
            return;
        };
        if rest.starts_with(b"[body][requests]") {
            soft = soft.or(Some("NESTED"));
        }
        if rest.strip_prefix(b"[path]").is_some_and(|r| !r.starts_with(b"[")) {
            let v = f.value().to_ascii_lowercase();
            match odd_path(&v) {
                _ if authors(&v) => mark = Some("SQLI"),
                Some(Odd::Desync) => mark = Some("DESYNC"),
                Some(Odd::Confusion) => soft = soft.or(Some("PATH_CONFUSION")),
                None => {}
            }
        }
    });
    if let Some(tag) = mark {
        return Some(Said::tag(tag));
    }
    let tag = match soft {
        Some(t) => t,
        None if confused(all) => "PATH_CONFUSION",
        None if keys(all, "\"requests\"").filter(|&(_, i)| all.get(i) == Some(&b'[')).nth(1).is_some() => "NESTED",
        None => return None,
    };
    let number = u32::from(core_route(r) && oversize(r).is_some());
    Some(Said { number, ..Said::tag(tag) })
}

/// 10042.
pub fn batch_oversize(r: &Req) -> Option<Said> {
    // what is read of the request alone comes first
    let tag = oversize(r)?;
    (asks_batch(r) && core_route(r)).then(|| Said::tag(tag))
}
