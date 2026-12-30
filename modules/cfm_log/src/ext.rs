//! Column 17: the readings, one flat JSON object (`log-cfm.lua` `ext_field`; the daemon's `ingest_ext.go`).
//! Its values are numbers and words of `[A-Za-z0-9_./-]`, never a client's own string.

use std::fmt::Write;

use crate::{crc32, has, plain, some, space, trim_start, Request, Tls};

struct Object(Vec<u8>);

impl Object {
    fn key(&mut self, k: &str) -> &mut Vec<u8> {
        self.0.extend_from_slice(if self.0.is_empty() { b"{\"" } else { b",\"" });
        self.0.extend_from_slice(k.as_bytes());
        self.0.extend_from_slice(b"\":");
        &mut self.0
    }

    fn number(&mut self, k: &str, n: u32) {
        let mut s = String::new();
        let _ = write!(s, "{n}");
        self.key(k).extend_from_slice(s.as_bytes());
    }

    fn word(&mut self, k: &str, v: impl IntoIterator<Item = u8>) {
        let o = self.key(k);
        o.push(b'"');
        o.extend(v);
        o.push(b'"');
    }

    fn hash(&mut self, k: &str, n: u32) {
        self.word(k, format!("{n:08x}").into_bytes());
    }
}

fn number(v: &[u8]) -> Option<u32> {
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// Which of the headers only a browser sends are there.
fn browser_bits(r: &dyn Request) -> u32 {
    let names = ["http_sec_fetch_site", "http_sec_fetch_mode", "http_sec_fetch_dest", "http_sec_ch_ua"];
    let mut n = (0..4).filter(|&i| some(r, names[i]).is_some()).map(|i| 1 << i).sum();
    if r.var("https") == Some(b"on") {
        n += 16;
    }
    n
}

/// How many cookies of the site's own the request has, 99 at most.
fn site_cookies(r: &dyn Request) -> u32 {
    let Some(c) = some(r, "http_cookie") else { return 0 };
    let own = |pair: &&[u8]| {
        let Some(eq) = pair.iter().position(|&c| c == b'=') else { return false };
        let s = pair.len() - trim_start(pair).len();
        s < eq && !pair[s..].starts_with(b"cfm_")
    };
    c[..c.len().min(8192)].split(|&c| c == b';').filter(own).take(99).count() as u32
}

fn hashes(s: &[u8]) -> bool {
    let hash = |s: &[u8]| s.len() == 12 && s.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    s.len() == 26 && s[0] == b'_' && s[13] == b'_' && hash(&s[1..13]) && hash(&s[14..])
}

fn ja4n(s: &[u8]) -> bool {
    let low = |c: u8| c.is_ascii_digit() || c.is_ascii_lowercase();
    s.len() == 36
        && b"tqd".contains(&s[0])
        && low(s[1])
        && low(s[2])
        && b"di".contains(&s[3])
        && s[4..8].iter().all(u8::is_ascii_digit)
        && s[8..10].iter().all(u8::is_ascii_alphanumeric)
        && hashes(&s[10..])
}

fn qtp(s: &[u8]) -> bool {
    s.len() == 28 && s[..2].iter().all(u8::is_ascii_digit) && hashes(&s[2..])
}

/// `$cfm_tls_rtt`: `N/N/N/N` or `N/-/-/-`.
fn rtt(s: &[u8]) -> bool {
    let p: Vec<&[u8]> = s.split(|&c| c == b'/').collect();
    let n = |v: &&[u8]| !v.is_empty() && v.len() <= 10 && v.iter().all(u8::is_ascii_digit);
    s.len() <= 64 && p.len() == 4 && n(&p[0]) && (p[1..].iter().all(|v| n(&v)) || p[1..].iter().all(|v| *v == b"-"))
}

/// `$cfm_syn`: `OPTIONS/WINDOW/MSS/SCALE/TTL/FLAGS`.
fn syn(s: &[u8]) -> bool {
    let p: Vec<&[u8]> = s.split(|&c| c == b'/').collect();
    let n = |v: &[u8], most: usize| !v.is_empty() && v.len() <= most && v.iter().all(u8::is_ascii_digit);
    if s.len() > 256 || p.len() != 6 || p[0].is_empty() {
        return false;
    }
    let mut o = p[0];
    if o == b"-" {
        o = b"";
    }
    // a letter each, or `x` and the number of one without a letter
    while let Some((c, rest)) = o.split_first() {
        let digits = rest.iter().take(3).take_while(|c| c.is_ascii_digit()).count();
        o = match c {
            b'x' if digits > 0 => &rest[digits..],
            c if b"mstnwz".contains(c) => rest,
            _ => return false,
        };
    }
    n(p[1], 5)
        && (p[2] == b"-" || n(p[2], 5))
        && (p[3] == b"-" || n(p[3], 3))
        && n(p[4], 3)
        && [&b"d"[..], b"e", b"de", b"-"].contains(&p[5])
}

/// `$cfm_h2fp` as the daemon's tuples have it (`cfm_tlsfp.lua` `h2_field`).
fn h2(s: &[u8]) -> Option<Vec<u8>> {
    let p: Vec<&[u8]> = s.split(|&c| c == b'|').collect();
    if s.len() > 1024 || p.len() != 5 {
        return None;
    }
    let mut v = Vec::with_capacity(s.len());
    for (i, p) in p.iter().enumerate() {
        if i > 0 {
            v.push(b'/');
        }
        for &c in *p {
            match c {
                b';' if i == 0 => v.push(b','),
                b',' if i == 3 => {}
                b'~' => v.push(b'_'),
                b'?' => v.push(b'x'),
                c => v.push(c),
            }
        }
    }
    v.iter().all(|c| c.is_ascii_alphanumeric() || b":,_/".contains(c)).then_some(v)
}

/// A page: a GET a browser goes to, or one that does not say.
fn page(r: &dyn Request) -> bool {
    r.var("request_method") == Some(b"GET") && r.var("http_sec_fetch_dest").is_none_or(|d| d == b"document")
}

/// The headers' order, without those that come and go from one page to the next.
fn header_order(r: &dyn Request) -> Option<(u32, u32)> {
    const SKIP: [&str; 10] = [
        "cookie", "referer", "host", "if-none-match", "if-modified-since", "cache-control", "pragma", "sec-fetch-user", "sec-purpose",
        "purpose",
    ];
    if !page(r) {
        return None;
    }
    let names = some(r, "cfm_hdr_names")?.split(|&c| c == b':');
    let kept = names.filter(|n| !n.is_empty() && !n.starts_with(b"x-cfm-") && !SKIP.iter().any(|s| s.as_bytes() == *n));
    let kept: Vec<&[u8]> = kept.take(99).collect();
    (!kept.is_empty()).then(|| (crc32(&kept, b","), kept.len() as u32))
}

fn page_hints(r: &dyn Request, o: &mut Object) {
    if !page(r) {
        return;
    }
    if let Some(pf) = some(r, "http_sec_ch_ua_platform") {
        let mut k: Vec<u8> = if pf.len() <= 32 { pf.iter().filter(|&&c| c != b'"').map(u8::to_ascii_lowercase).collect() } else { vec![] };
        while k.last().is_some_and(|&c| space(c)) {
            k.pop();
        }
        o.word("pf", [match trim_start(&k) {
            b"windows" => b'w',
            b"macos" | b"mac os x" => b'm',
            b"linux" => b'l',
            b"android" => b'a',
            b"ios" => b'i',
            b"chrome os" | b"chromeos" => b'c',
            _ => b'o',
        }]);
    }
    match some(r, "http_accept_language") {
        None => o.word("al", *b"n"),
        Some(v) => {
            let v = v[..v.len().min(64)].to_ascii_lowercase();
            let v = trim_start(&v);
            let n = v.iter().take_while(|c| c.is_ascii_lowercase()).count();
            let ends = v.get(n).is_none_or(|&c| b"-_,;".contains(&c) || space(c));
            if n == 2 && ends { o.word("al", v[..2].to_vec()) } else { o.word("al", *b"x") }
        }
    }
    o.word("ac", [match some(r, "http_accept") {
        None => b'n',
        Some(v) => {
            let v = v[..v.len().min(256)].to_ascii_lowercase();
            if has(&v, "text/html") { b'h' } else if v == b"*/*" { b's' } else { b'o' }
        }
    }]);
}

fn word_len(s: &[u8]) -> usize {
    s.iter().take_while(|c| c.is_ascii_alphanumeric() || b"_-".contains(c)).count()
}

/// The Site Cache's word on the request.
fn cache(r: &dyn Request, o: &mut Object) {
    let cookie = |o: &mut Object, name: Option<&[u8]>| {
        // (`_`: a line cfm-edge could not read)
        if let Some(n) = name.filter(|n| !n.is_empty() && *n != b"_") {
            o.word("cn", plain(&n[..n.len().min(64)], b"_.-").collect::<Vec<_>>());
        }
    };
    let status = match r.var("upstream_cache_status").unwrap_or(b"") {
        b"HIT" => b'h',
        b"MISS" => b'm',
        b"EXPIRED" => b'e',
        b"BYPASS" => b'b',
        b"STALE" => b's',
        b"UPDATING" => b'u',
        b"REVALIDATED" => b'r',
        _ => 0,
    };
    if status != 0 {
        o.word("cs", [status]);
        if b"me".contains(&status) && r.var("cfm_upstream") == Some(b"cfm_apache_micro") {
            if let Some(no) = r.unstorable() {
                let name = no.strip_prefix(b"setcookie:").filter(|n| !n.is_empty());
                cookie(o, name);
                let n = word_len(no);
                if name.is_none_or(|n| n == b"_") && no != b"not-reported" && n > 0 {
                    o.word("cy", [b"uncacheable/", &no[..n.min(28)]].concat());
                }
            } else {
                let vary = r.var("upstream_http_vary").unwrap_or(b"").to_ascii_lowercase();
                if has(&vary, "cookie") {
                    o.word("cy", *b"vary-cookie");
                } else if has(&vary, "user-agent") {
                    o.word("cy", *b"vary-user-agent");
                }
            }
        }
    } else if let Some(why) = some(r, "cfm_micro_why").filter(|w| *w != b"-") {
        let n = word_len(why);
        if n > 0 {
            let mut a = why[..n].to_vec();
            let rest = why[n..].strip_prefix(b":").unwrap_or(&why[n..]);
            let m = word_len(rest);
            if a == b"uncacheable" && m > 0 {
                a.push(b'/');
                a.extend_from_slice(&rest[..m]);
            }
            a.truncate(40);
            o.word("cy", a);
            let name = [&b"auth:"[..], b"strict:", b"uncacheable:setcookie:"].iter().find_map(|p| why.strip_prefix(*p));
            cookie(o, name);
        }
    }
    match r.var("cfm_cache_wrote") {
        Some(b"1") => o.number("cw", 1),
        Some(b"2") => o.number("cw", 2),
        _ => {}
    }
}

/// Of a request that a trusted proxy relayed: the visitor's own headers alone, for the connection is the proxy's.
fn proxied(r: &dyn Request) -> Object {
    let mut o = Object(Vec::new());
    o.number("px", 1);
    let mut bits = browser_bits(r) & 15;
    if r.var("http_cf_visitor").is_some_and(|v| v.len() <= 64 && has(v, "\"scheme\":\"https\"")) {
        bits += 16;
    }
    if bits > 0 {
        o.number("sf", bits);
    }
    o.number("ck", site_cookies(r));
    page_hints(r, &mut o);
    cache(r, &mut o);
    o
}

fn direct(r: &dyn Request) -> (Object, Option<Tls>) {
    let mut o = Object(Vec::new());
    let mut tls = None;
    let bits = browser_bits(r);
    if bits > 0 {
        o.number("sf", bits);
    }
    let nth = r.var("connection_requests").and_then(number).filter(|n| (1..=1 << 30).contains(n));
    if let Some(n) = nth {
        o.number("cr", n);
    }
    // the connection's own readings go with its first request
    if nth == Some(1) {
        if r.var("https") == Some(b"on") {
            match r.var("ssl_session_reused") {
                Some(b"r") => o.number("rs", 1),
                Some(b".") => o.number("rs", 0),
                _ => {}
            }
        }
        let j = some(r, "cfm_ja4").and(some(r, "cfm_ja4n")).filter(|j| ja4n(j));
        let q = r.var("cfm_qtp").filter(|q| j.is_some() && qtp(q));
        if let Some(j) = j {
            o.word("j", j.to_vec());
        }
        if let Some(q) = q {
            o.word("qt", q.to_vec());
        }
        if r.var("https") == Some(b"on") {
            tls = Some(Tls { ja4: j.is_some(), qtp: q.is_some() });
        }
        if let Some(v) = r.var("cfm_tls_rtt").filter(|v| rtt(v)) {
            o.word("rtt", v.to_vec());
        }
        if let Some(v) = r.var("cfm_syn").filter(|v| syn(v)) {
            o.word("tcp", v.to_vec());
        }
        if let Some(v) = some(r, "cfm_h2fp").and_then(h2) {
            o.hash("h2", crc32(&[&v], b""));
        }
        let us = r.var("tcpinfo_rtt").filter(|v| v.len() <= 8).and_then(number);
        if let Some(us) = us.filter(|n| (1..=60_000_000).contains(n)) {
            o.number("trt", us);
        }
    }
    if let Some((hash, n)) = header_order(r) {
        o.hash("ho", hash);
        o.number("hn", n);
    }
    let cookies = site_cookies(r);
    if cookies > 0 || !o.0.is_empty() {
        o.number("ck", cookies);
    }
    if !o.0.is_empty() {
        page_hints(r, &mut o);
    }
    cache(r, &mut o);
    (o, tls)
}

pub fn column(r: &dyn Request) -> (Option<Vec<u8>>, Option<Tls>) {
    let (peer, addr) = (some(r, "realip_remote_addr"), some(r, "remote_addr"));
    let relayed = peer.is_some() && addr.is_some() && peer != addr;
    let (mut o, tls) = if relayed { (proxied(r), None) } else { direct(r) };
    if o.0.is_empty() {
        return (None, tls);
    }
    o.0.push(b'}');
    (Some(o.0), tls)
}
