//! Column 15: what a login's answer was (`log-cfm.lua` `auth_field`). Facts only: the daemon says what
//! they mean.

use crate::{has, path, plain, some, trim_start, Request};

const MAX_COOKIES: usize = 8;
const MAX_NAME: usize = 48;
const MAX_LOCATION: usize = 96;

/// A `Set-Cookie` line's name and what is behind its `=`.
fn cookie(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let s = trim_start(line);
    let n = s.iter().take_while(|&&c| c != b'=' && c != b';' && !crate::space(c)).count();
    (n > 0 && s.get(n) == Some(&b'=')).then(|| (&s[..n], &s[n + 1..]))
}

/// Whether the answer left the visitor with a WordPress login's cookie, and whether it set one and took it back.
pub fn wp_logged_in(set: &[&[u8]]) -> (bool, bool) {
    let mut seen: Vec<(&[u8], bool, bool)> = Vec::new(); // its name, the last one is real, one was
    for (name, v) in set.iter().filter_map(|l| cookie(l)) {
        if !name.starts_with(b"wordpress_logged_in_") {
            continue;
        }
        let real = v.iter().take_while(|&&c| c != b';').count() >= 20;
        match seen.iter_mut().find(|s| s.0 == name) {
            Some(s) => (s.1, s.2) = (real, s.2 || real),
            None => seen.push((name, real, real)),
        }
    }
    (seen.iter().any(|s| s.1), seen.iter().any(|s| !s.1 && s.2))
}

fn slash(c: &u8) -> bool {
    matches!(c, b'/' | b'\\')
}

/// `scheme:` of a URL, and where what is behind it begins.
fn scheme(s: &[u8]) -> Option<(&[u8], usize)> {
    if !s.first()?.is_ascii_alphabetic() {
        return None;
    }
    let n = s.iter().take_while(|&&c| c.is_ascii_alphanumeric() || b"+.-".contains(&c)).count();
    (s.get(n) == Some(&b':')).then(|| (&s[..n], n + 1))
}

/// Where the host of a URL begins and ends, however many slashes, of either kind, are in front.
fn authority(s: &[u8], at: usize) -> (usize, usize) {
    let from = at + s[at..].iter().take_while(|c| slash(c)).count();
    (from, from + s[from..].iter().take_while(|c| !slash(c)).count())
}

fn relative(s: &[u8]) -> bool {
    s.len() >= 2 && slash(&s[0]) && slash(&s[1])
}

/// What of `//host` (two slashes, no more) is the host.
fn after_two(s: &[u8]) -> usize {
    2 + s[2..].iter().take_while(|c| !slash(c)).count()
}

fn query(s: &[u8]) -> &[u8] {
    let s = &s[..s.iter().position(|&c| c == b'#').unwrap_or(s.len())];
    s.iter().position(|&c| c == b'?').map_or(b"", |i| &s[i + 1..])
}

fn host(auth: &[u8]) -> Vec<u8> {
    let s = &auth[auth.iter().rposition(|&c| c == b'@').map_or(0, |i| i + 1)..];
    let port = s.iter().rposition(|&c| c == b':').filter(|&i| s[i + 1..].iter().all(u8::is_ascii_digit));
    s[..port.unwrap_or(s.len())].to_ascii_lowercase()
}

/// The path of the redirect, and whether it leaves the scheme or the host the site saw.
fn redirect(r: &dyn Request, all: &[u8]) -> (Vec<u8>, bool) {
    let loc = &all[..all.iter().position(|c| b"?#".contains(c)).unwrap_or(all.len())];
    let sch = scheme(loc);
    let auth = match sch {
        Some((_, at)) => {
            let (from, to) = authority(loc, at);
            &loc[from..to]
        }
        None if relative(loc) => &loc[2..after_two(loc)],
        None => b"",
    };
    let mut cross = false;
    if !auth.is_empty() {
        let own = |name| r.var(name).unwrap_or(b"").to_ascii_lowercase();
        let (h, rhost) = (host(auth), own("host"));
        let rsch = if some(r, "cf_xfp").is_some() { own("cf_xfp") } else { own("scheme") };
        let sch = sch.map(|s| s.0.to_ascii_lowercase());
        cross = h != rhost || sch.as_ref().is_some_and(|s| *s != rsch);
        // to https, on the same host: canonical only where the query is the request's
        if cross && h == rhost && sch.as_deref() == Some(b"https") && rsch == b"http" {
            cross = query(all) == query(r.var("request_uri").unwrap_or(b""));
        }
    }
    let mut rest = loc;
    if let Some((_, at)) = scheme(rest) {
        rest = &rest[authority(rest, at).1..];
    }
    if relative(rest) {
        rest = &rest[after_two(rest)..];
    }
    (plain(&rest[..rest.len().min(MAX_LOCATION)], b"-._~/%").collect(), cross)
}

/// The query's `action` as PHP reads it: the last one of this very name; one without a `=` is none.
fn action(args: &[u8]) -> Option<Vec<u8>> {
    let mut last = None;
    // (as lua-nginx-module counts them: one without a name is none)
    for p in cfm_waf::form::pairs(args).filter(|p| !p.name.is_empty()).take(1000) {
        if cfm_waf::form::decode(p.name)[..] == b"action"[..] {
            last = (p.value_at > p.name_at + p.name.len()).then(|| cfm_waf::form::decode(p.value).into_owned());
        }
    }
    last.filter(|a| !a.is_empty())
}

pub fn column(r: &dyn Request) -> Option<Vec<u8>> {
    if r.var("request_method")? != b"POST" {
        return None;
    }
    let path = path(some(r, "request_uri")?);
    if !has(&path, "login") && !has(&path, "admin") {
        return None;
    }
    let tag = cfm_waf::login_endpoint(&path)?.0;
    if tag == "AUTH_WP_XMLRPC" {
        return None;
    }
    let set = r.set_cookies();
    let names: Vec<&[u8]> = set.iter().filter_map(|l| cookie(l)).map(|c| c.0).collect();
    let (loc, cross) = match some(r, "upstream_http_location").or_else(|| r.location()) {
        Some(all) => redirect(r, all),
        None => (Vec::new(), false),
    };
    let mut v = tag.trim_start_matches("AUTH_").as_bytes().to_vec();
    v.extend_from_slice(match wp_logged_in(&set) {
        (true, _) => b";li=1",
        (_, true) => b";li=2",
        _ => b";li=0",
    });
    if let Some(a) = action(r.args()) {
        v.extend_from_slice(b";a=");
        let known = a.len() <= 24 && a.iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_'));
        v.extend_from_slice(if known { &a } else { b"~" });
    }
    if cross {
        v.extend_from_slice(b";x=1");
    }
    if names.iter().any(|n| *n == b"wordpress_test_cookie") {
        v.extend_from_slice(b";tc=1");
    }
    v.extend_from_slice(b";l=");
    v.extend(loc);
    v.extend_from_slice(b";c=");
    for (i, n) in names.iter().take(MAX_COOKIES).enumerate() {
        if i > 0 {
            v.push(b',');
        }
        v.extend(plain(&n[..n.len().min(MAX_NAME)], b"-._"));
    }
    Some(v)
}
