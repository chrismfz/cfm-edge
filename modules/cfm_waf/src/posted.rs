//! Checks that go by a request's fields as PHP registers them ([`crate::fields`]): rules
//! 10017 to 10020, 10029, 10030, 10034 to 10037 and 10043, each the twin of the function of
//! CFM's (`cfm_waf_detectors.lua`) that its text names.

use std::borrow::Cow;

use crate::checks::Said;
use crate::fields::{boundary, content_type, php_name, From, Posted};
use crate::form;
use crate::heads::List;
use crate::plugins::blank_line;
use crate::req::{has, Req};
use crate::request::Asked;
use crate::tf::{json_doc, lua_normalize, lua_space, url_decode_once};

fn said(tag: &'static str) -> Option<Said> {
    Some(Said::tag(tag))
}

fn skip(s: &[u8]) -> &[u8] {
    &s[s.iter().take_while(|&&c| lua_space(c)).count()..]
}

/// `any_value` reads a value without its CRs: PHP drops some of them.
fn plain(v: &[u8]) -> Cow<'_, [u8]> {
    match memchr::memchr(b'\r', v) {
        None => Cow::Borrowed(v),
        Some(_) => Cow::Owned(v.iter().copied().filter(|&c| c != b'\r').collect()),
    }
}

fn any(r: &Req, name: &str, of: impl Fn(&[u8]) -> bool) -> bool {
    r.field(name).any(|(_, v)| of(&plain(&v)))
}

/// `has_dotdot_segment`
fn climbs(v: &[u8]) -> bool {
    v.split(|c| b"/\\".contains(c)).any(|s| s == b"..")
}

/// 10017, `detect_cve_wp_pagename_traversal`.
pub fn pagename(r: &Req) -> Option<Said> {
    if !r.may_have("pagename", false) {
        return None;
    }
    let mut body = false;
    for (from, v) in r.field("pagename") {
        if climbs(&lua_normalize(&v)) {
            match from {
                From::Query => return said("ARG"),
                From::Body => body = true,
            }
        }
    }
    let loose = || {
        let ct = content_type(r.q.headers).to_ascii_lowercase();
        let body = r.body();
        r.posted_body()
            && has(&ct, "multipart/form-data")
            && (!r.whole() || has(r.all(), "pagename"))
            && r.pay(8 * body.len().min(r.q.body_budget))
            && named_loosely(&body[..body.len().min(r.q.body_budget)])
    };
    (body || loose()).then(|| Said::tag("BODY"))
}

/// What the rule read before it had PHP's reader, and reads beside it: every `name=` of a
/// body, whatever it stands in, and behind it the first line behind the next blank one.
fn named_loosely(b: &[u8]) -> bool {
    /// how much of a name says whether it is this one
    const HEAD: usize = 96;
    let low = b.to_ascii_lowercase();
    let find = memchr::memmem::Finder::new("name");
    let blank = |p: usize| p + low[p..].iter().take_while(|&&c| lua_space(c)).count();
    let (mut pos, mut at) = (0, 0);
    // the first blank line from `pos` on, and the one looked at last
    let (mut next, mut read) = (None::<(usize, usize)>, 0);
    while let Some(i) = find.find(&low[at..]).map(|i| at + i) {
        at = i + 4;
        // the byte in front of it is one behind what was read before
        if i <= pos || low[i - 1].is_ascii_alphanumeric() || low[i - 1] == b'_' {
            continue;
        }
        let eq = blank(i + 4);
        if low.get(eq) != Some(&b'=') {
            continue;
        }
        pos = blank(eq + 1);
        let quote = low.get(pos).copied().filter(|c| b"\"'".contains(c));
        let start = match quote {
            Some(_) => pos + 1 + low[pos + 1..].iter().take_while(|&&c| c == b' ').count(),
            None => pos,
        };
        let ends = |c: &u8| *c == b';' || Some(*c) == quote || lua_space(*c);
        let head = &low[start..low.len().min(start + HEAD)];
        let name = &head[..head.iter().position(|c| ends(c)).unwrap_or(head.len())];
        let end = start + name.len();
        // whether it goes on behind what was read of it
        let more = match (quote, low.get(end)) {
            (_, None) => false,
            (Some(q), Some(&c)) => c != q && !b"\r\n".contains(&c),
            (None, Some(c)) => name.len() == HEAD && !ends(c),
        };
        pos = pos.max(end);
        at = at.max(pos);
        if !(name.first() == Some(&b'%') || name.starts_with(b"p") && (name.starts_with(b"pagename") || name.contains(&b'%'))) {
            continue;
        }
        let name = lua_normalize(name);
        let bare = &name[name.iter().take_while(|&&c| c == b' ').count()..];
        if &*php_name(&name) != b"pagename" || more && bare == b"pagename" {
            continue;
        }
        if next.is_none_or(|(lf, _)| lf < pos) {
            next = blank_line(&low, pos);
        }
        let Some((_, value)) = next else {
            return false;
        };
        if value != read {
            read = value;
            let v = &b[value..];
            let v = &v[..v.iter().position(|c| b"\r\n".contains(c)).unwrap_or(v.len())];
            if climbs(&lua_normalize(v)) {
                return true;
            }
        }
    }
    false
}

/// `detect_cve_translatepress_reset_preview`: a login's is 10020's, any other 10018's.
pub fn reset_preview(r: &Req, login: bool) -> Option<Said> {
    if !r.is_post() || r.logged_in() != login || !r.may_have("trp-edit-translation", false) {
        return None;
    }
    let sent = |n| r.field(n).next().is_some();
    if !sent("trp-edit-translation") {
        return None;
    }
    match () {
        _ if any(r, "action", |v| matches!(v, b"lostpassword" | b"retrievepassword")) => said("LOSTPASSWORD"),
        _ if sent("user_login") && (sent("wc_reset_password") || sent("woocommerce-lost-password-nonce")) => {
            said("WC_LOSTPASSWORD")
        }
        _ => None,
    }
}

/// 10019, `detect_cve_translatepress_id_lookup`.
pub fn string_ids(r: &Req) -> Option<Said> {
    let action = "trp_get_translations_regular";
    if r.logged_in() || !r.may_have(action, true) || !any(r, "action", |v| v == action.as_bytes()) {
        return None;
    }
    let some = |v: &[u8]| v.iter().any(|&c| !(lua_space(c) || b"[]".contains(&c)));
    any(r, "string_ids", some).then(|| Said::tag("STRING_IDS"))
}

/// 10036, `detect_cve_sneeit_callback`. Its lists: the functions nobody may name, and those
/// a theme might (`_HOOK`). The value: the function's name.
pub fn sneeit(r: &Req, lists: &[List]) -> Option<Said> {
    if !r.may_have("sneeit_", true) || r.field("callback").next().is_none() {
        return None;
    }
    let (tag, hook) = match () {
        _ if any(r, "action", |v| v == b"sneeit_articles_pagination") => ("PAGINATION", "PAGINATION_HOOK"),
        _ if any(r, "action", |v| v == b"sneeit_compact_menu_mega_content") => ("MEGA_MENU", "MEGA_MENU_HOOK"),
        _ => return None,
    };
    [(tag, &lists[0]), (hook, &lists[1])].into_iter().find_map(|(tag, list)| {
        r.field("callback").find_map(|(_, v)| {
            let v = plain(&v).to_ascii_lowercase();
            let v = v.strip_prefix(b"\\").unwrap_or(&v);
            list.set.contains(v).then(|| Said { value: Some(v.to_vec()), ..Said::tag(tag) })
        })
    })
}

/// 10037, `detect_cve_joomla_api_public`.
pub fn joomla_public(r: &Req) -> Option<Said> {
    let (path, query) = (r.path(), r.query());
    if query.is_empty() {
        return None;
    }
    let users = |p: &[u8]| matches!(p, b"" | b"/") || p.starts_with(b"/");
    let tag = match () {
        _ if has(path, "/api/index.php/") => "INDEX",
        _ if path.starts_with(b"/api/v1/config/") => "SEF",
        _ if path.strip_prefix(b"/api/v1/users").is_some_and(users) => "SEF",
        _ => return None,
    };
    if !r.pay(6 * query.len()) {
        return None;
    }
    // Joomla takes the `&amp;` of a link for a `&`
    let mut sent = Vec::with_capacity(query.len());
    let mut from = 0;
    for i in memchr::memmem::find_iter(query, "&amp;") {
        sent.extend_from_slice(&query[from..=i]);
        from = i + 5;
    }
    sent.extend_from_slice(&query[from..]);
    let q = Asked { query: Some(&sent), ..Asked::default() };
    let public = Posted::Nothing.each(&q).any(|f| php_name(&f.name).eq_ignore_ascii_case(b"public"));
    public.then(|| Said::tag(tag))
}

/// 10029, `detect_cve_fabrik_listfilter_eval`.
pub fn fabrik(r: &Req) -> Option<Said> {
    if !r.may_have("eval", true) {
        return None;
    }
    let mut route = has(r.path(), "fabrik");
    if !route && r.whole() && !(has(r.all(), "fabrik") || has(r.all(), "___")) {
        return None;
    }
    let (mut set, mut zero) = (None, false);
    r.each(|f| {
        let name = f.name.to_ascii_lowercase();
        if !route && skip(&name) == b"option" {
            let v = f.value();
            let v = skip(&v);
            route = v.len() >= 10 && v[..10].eq_ignore_ascii_case(b"com_fabrik");
        }
        let index = memchr::memchr_iter(b'[', &name).any(|i| {
            let index = skip(&name[i + 1..]).strip_prefix(b"eval");
            index.is_some_and(|v| skip(v).starts_with(b"]"))
        });
        if !index {
            return;
        }
        route |= has(&name, "___");
        match &*f.value() {
            b"" => {}
            b"0" => zero = true,
            _ if f.from == From::Query => set = Some("EVAL_ARG"),
            _ => set = set.or(Some("EVAL_BODY")),
        }
    });
    let tag = set.or(zero.then_some("EVAL_ZERO"))?;
    route.then(|| Said::tag(tag))
}

/// Drupal's keys that name a function, and each one's tag. The first alone is looked for
/// in a field's value.
const RENDER: [(&str, &str); 5] = [
    ("region_callback", "REGION_CALLBACK"),
    ("post_render", "POST_RENDER"),
    ("pre_render", "PRE_RENDER"),
    ("lazy_builder", "LAZY_BUILDER"),
    ("access_callback", "ACCESS_CALLBACK"),
];
/// How much of a JSON body that does not say it is one is read: CFM's budget for one that
/// does, as it ships (at another one the Lua does not compare).
const JSON_READ: usize = 32768;

/// `[#key]` in a field's name.
fn render_name(name: &[u8]) -> Option<&'static str> {
    let of = |s: &[u8]| {
        let s = s.to_ascii_lowercase();
        let named = |k: &str| memchr::memmem::find_iter(&s, k).any(|i| s[..i].ends_with(b"[#") && s[i + k.len()..].starts_with(b"]"));
        RENDER.iter().find(|k| named(k.0)).map(|k| k.1)
    };
    if name.contains(&b'#') {
        return of(name);
    }
    let more = form::decode(name);
    if more.contains(&b'#') { of(&more) } else { None }
}

/// `\u00` and two hex digits, the first one of these.
fn escaped(s: &[u8], first: std::ops::RangeInclusive<u8>, open: &str) -> bool {
    memchr::memmem::find_iter(s, open).any(|i| match s[i + open.len()..] {
        [a, b, ..] => first.contains(&a) && b.is_ascii_hexdigit(),
        _ => false,
    })
}

/// JSON's strings with `\u00XX` as what it stands for and any other escape as a byte that
/// is none of a key's.
fn json_unescaped(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 == s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let hex = &s[i + 2..s.len().min(i + 6)];
        let hex = &hex[..hex.iter().take_while(|c| c.is_ascii_hexdigit()).count()];
        let n = hex.iter().fold(0, |n, c| n << 4 | (*c as char).to_digit(16).unwrap_or(0));
        match (s[i + 1], hex.len()) {
            (b'u', 4) if n < 0x80 && n != 0x22 && n != 0x5c => out.push(n as u8),
            (b'u', 4) => out.push(1),
            _ => {
                out.push(1);
                out.extend_from_slice(hex);
            }
        }
        i += 2 + hex.len();
    }
    out
}

/// `"#key":` in JSON.
fn render_json(j: &[u8], keys: &[(&str, &'static str)]) -> Option<&'static str> {
    if !(j.contains(&b'#') || has(j, "\\u")) {
        return None;
    }
    let hidden = has(j, "\\u0023") || escaped(j, b'4'..=b'7', "\\u00");
    let mut s = if hidden { json_unescaped(j) } else { j.to_vec() };
    s.make_ascii_lowercase();
    let is_key = |k: &str| {
        memchr::memmem::find_iter(&s, k).any(|i| {
            let opens = s[..i].strip_suffix(b"\"#").is_some_and(|b| b.last() != Some(&b'\\'));
            opens && s[i + k.len()..].strip_prefix(b"\"").is_some_and(|v| skip(v).starts_with(b":"))
        })
    };
    keys.iter().find(|k| is_key(k.0)).map(|k| k.1)
}

/// `drupal_render_skip`: a long query or form that holds no key's words.
fn no_render(s: &[u8]) -> bool {
    if s.len() < 4096 {
        return false;
    }
    let d = form::decode(s).to_ascii_lowercase();
    if has(&d, "\\u0023") || escaped(&d, b'4'..=b'7', "\\u00") || escaped(&d, b'2'..=b'7', "%5cu00") {
        return false;
    }
    !RENDER.iter().any(|k| k.0.split('_').all(|p| has(&d, p)))
}

/// 10030, `detect_cve_drupal_render_callback`.
pub fn drupal_render(r: &Req) -> Option<Said> {
    let (query, body) = (r.query(), r.body());
    if !r.pay(8 * (query.len() + body.len())) {
        return None;
    }
    let form = matches!(r.posted(), Posted::Form);
    let (no_query, no_body) = (no_render(query), form && no_render(body));
    let mut hit = None;
    if !(no_query && no_body) {
        r.each(|f| {
            if hit.is_some() || (if f.from == From::Query { no_query } else { no_body }) {
                return;
            }
            hit = render_name(&f.name);
            if hit.is_some() {
                return;
            }
            let v = f.value();
            if f.name.eq_ignore_ascii_case(b"destination") {
                hit = render_name(&v);
            } else if v.iter().any(|c| b"#%\\".contains(c)) {
                let twice = !v.contains(&b'"') && has(&v, "%22");
                let v = if twice { form::decode(&v).into_owned() } else { v.into_owned() };
                if json_doc(&v) {
                    hit = render_json(&v, &RENDER[..1]);
                }
            }
        });
    }
    let sends = [&b"post"[..], b"put", b"patch"].iter().any(|m| r.q.method.eq_ignore_ascii_case(m));
    if hit.is_none() && sends && !body.is_empty() {
        let media = r.media();
        let json = |n: usize| render_json(&body[..body.len().min(n)], &RENDER);
        hit = match &media[..] {
            m if has(m, "json") => json(r.q.body_budget),
            b"multipart/form-data" | b"application/x-www-form-urlencoded" => None,
            _ if json_doc(body) => json(JSON_READ),
            _ => None,
        };
    }
    hit.map(Said::tag)
}

/// `rocket_is_origin`: `scheme://host[:port]`, as a browser writes one.
fn is_origin(v: &[u8]) -> bool {
    if v.is_empty() || v == b"null" {
        return true;
    }
    let scheme = |c: &&u8| c.is_ascii_alphanumeric() || b"+.-".contains(c);
    let n = v.iter().take_while(scheme).count();
    let Some(rest) = v[n..].strip_prefix(b"://").filter(|_| v[0].is_ascii_alphabetic()) else {
        return false;
    };
    let ends = |c: &u8| b"/?#@\\".contains(c) || c.is_ascii_control();
    let host = &rest[..rest.iter().position(ends).unwrap_or(rest.len())];
    if host.is_empty() || !matches!(&rest[host.len()..], b"" | b"/") {
        return false;
    }
    // an escape is of a character that can only stand in a host
    let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16));
    let fine = |i: usize| match (hex(host.get(i + 1)), hex(host.get(i + 2))) {
        (Some(a), Some(b)) => {
            let c = (a << 4 | b) as u8;
            (0x20..0x7f).contains(&c) && !b"/?#@\\%:.".contains(&c)
        }
        _ => false,
    };
    if !memchr::memchr_iter(b'%', host).all(fine) {
        return false;
    }
    let port = memchr::memrchr(b':', host).filter(|&i| i + 1 < host.len() && host[i + 1..].iter().all(u8::is_ascii_digit));
    let host = &host[..port.unwrap_or(host.len())];
    if let Some(v6) = host.strip_prefix(b"[").and_then(|h| h.strip_suffix(b"]")) {
        if !v6.is_empty() && v6.iter().all(|c| c.is_ascii_hexdigit() || b":.".contains(c)) {
            return true;
        }
    }
    !host.iter().any(|c| b":[]".contains(c))
}

/// `rocket_bad_font`: an entry WordPress stores as one that names Google's font host.
fn bad_font(v: &[u8]) -> bool {
    let mut out: Vec<u8> = Vec::with_capacity(v.len());
    let mut put = |c: u8| {
        out.push(c.to_ascii_lowercase());
        // `%0a` and `%0d` go, and what then stands together
        if out.ends_with(b"%0a") || out.ends_with(b"%0d") {
            out.truncate(out.len() - 3);
        }
    };
    let mut i = 0;
    while i < v.len() {
        let mut c = v[i];
        i += 1;
        if c == b'\\' {
            // `\x` is an x, `\0` nothing, and so is a `\` that is left
            match v.get(i) {
                Some(&next) => c = next,
                None => break,
            }
            i += 1;
            if c == b'0' || c == b'\\' {
                continue;
            }
        }
        match c {
            b' ' => b"%20".iter().for_each(|c| put(*c)),
            c if c.is_ascii_alphanumeric() || c >= 0x80 || b"-~+_.?#=!&;,/:%@$|*'()[]".contains(&c) => put(c),
            _ => {}
        }
    }
    has(&out, "fonts.googleapis.com")
}

/// The lists of a beacon and what is wrong with an entry of each.
type Wrong = (&'static str, fn(&[u8]) -> bool);

fn beacon_list(key: &[u8]) -> Option<Wrong> {
    match key {
        b"preconnect_external_domain" => Some(("NON_ORIGIN", |v| !is_origin(v))),
        b"preload_fonts" => Some(("PRELOAD_FONTS", bad_font)),
        _ => None,
    }
}

/// `rocket_json`: the JSON PHP decodes, and in it the first wrong entry of a beacon's lists.
struct Beacon<'a> {
    s: &'a [u8],
    at: usize,
    found: Option<Said>,
}

/// Where a value stands.
#[derive(Clone, Copy)]
enum Place {
    Top,
    /// that of a list's key: an entry, or what holds them
    List(Wrong),
    Entry(Wrong),
    Else,
}

impl Beacon<'_> {
    /// None: PHP decodes nothing, or no list and no object.
    fn read(s: &[u8]) -> Option<Option<Said>> {
        let mut b = Beacon { s, at: 0, found: None };
        b.blank();
        b.next().filter(|c| b"[{".contains(c))?;
        b.value(0, Place::Top)?;
        b.blank();
        (b.at == s.len()).then_some(b.found)
    }

    fn next(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    fn blank(&mut self) {
        self.at += self.s[self.at..].iter().take_while(|c| b" \t\r\n".contains(c)).count();
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let h = self.s.get(at..at + 4)?;
        h.iter().try_fold(0, |n, c| Some(n << 4 | (*c as char).to_digit(16)?))
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        self.at += 1;
        let mut out = Vec::new();
        loop {
            let c = self.next()?;
            self.at += 1;
            match c {
                b'"' => return Some(out),
                0..32 => return None,
                b'\\' => {
                    let c = self.next()?;
                    self.at += 1;
                    out.push(match c {
                        b'"' | b'\\' | b'/' => c,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'u' => {
                            let mut n = self.hex4(self.at)?;
                            self.at += 4;
                            if (0xd800..0xdc00).contains(&n) && self.s[self.at..].starts_with(b"\\u") {
                                if let Some(low) = self.hex4(self.at + 2).filter(|l| (0xdc00..0xe000).contains(l)) {
                                    n = 0x10000 + ((n - 0xd800) << 10) + (low - 0xdc00);
                                    self.at += 6;
                                }
                            }
                            // half of a pair too, as its number's bytes
                            let tail = |shift: u32| 0x80 | (n >> shift & 0x3f) as u8;
                            match n {
                                0..0x80 => out.push(n as u8),
                                0x80..0x800 => out.extend([0xc0 | (n >> 6) as u8, tail(0)]),
                                0x800..0x10000 => out.extend([0xe0 | (n >> 12) as u8, tail(6), tail(0)]),
                                _ => out.extend([0xf0 | (n >> 18) as u8, tail(12), tail(6), tail(0)]),
                            }
                            continue;
                        }
                        _ => return None,
                    });
                }
                c => out.push(c),
            }
        }
    }

    fn digits(&mut self) -> Option<usize> {
        let n = self.s[self.at..].iter().take_while(|c| c.is_ascii_digit()).count();
        self.at += n;
        (n > 0).then_some(n)
    }

    fn number(&mut self) -> Option<()> {
        self.at += usize::from(self.next() == Some(b'-'));
        let zero = self.next() == Some(b'0');
        if self.digits()? > 1 && zero {
            return None;
        }
        if self.next() == Some(b'.') {
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.next(), Some(b'e' | b'E')) {
            self.at += 1;
            self.at += usize::from(matches!(self.next(), Some(b'+' | b'-')));
            self.digits()?;
        }
        Some(())
    }

    /// `depth`: what it stands in; PHP takes 511.
    fn value(&mut self, depth: usize, place: Place) -> Option<()> {
        match self.next()? {
            b'"' => {
                let v = self.string()?;
                if let (Place::List((tag, wrong)) | Place::Entry((tag, wrong)), None) = (place, &self.found) {
                    self.found = wrong(&v).then(|| Said { value: Some(v), ..Said::tag(tag) });
                }
                Some(())
            }
            b'{' => self.many(depth + 1, place, b'}'),
            b'[' => self.many(depth + 1, place, b']'),
            _ => match [&b"true"[..], b"false", b"null"].iter().find(|w| self.s[self.at..].starts_with(w)) {
                Some(w) => {
                    self.at += w.len();
                    Some(())
                }
                None => self.number(),
            },
        }
    }

    fn many(&mut self, depth: usize, place: Place, close: u8) -> Option<()> {
        if depth > 511 {
            return None;
        }
        self.at += 1;
        self.blank();
        if self.next() == Some(close) {
            self.at += 1;
            return Some(());
        }
        loop {
            self.blank();
            let mut inside = match place {
                Place::List(w) => Place::Entry(w),
                _ => Place::Else,
            };
            if close == b'}' {
                if self.next() != Some(b'"') {
                    return None;
                }
                let key = self.string()?;
                self.blank();
                if self.next() != Some(b':') {
                    return None;
                }
                self.at += 1;
                self.blank();
                if let Place::Top = place {
                    inside = beacon_list(&key).map_or(Place::Else, Place::List);
                }
            }
            self.value(depth, inside)?;
            self.blank();
            let c = self.next()?;
            self.at += 1;
            match c {
                b',' => {}
                c if c == close => return Some(()),
                _ => return None,
            }
        }
    }
}

/// `rocket_cut_tag`: whether a body that is not all there ends inside the one long field a
/// beacon has.
fn beacon_cut(r: &Req) -> bool {
    const FIELDS: [&[u8]; 6] = [b"action", b"rocket_beacon_nonce", b"url", b"is_mobile", b"status", b"results"];
    const SHORT: usize = 4096;
    let (mut results, mut fine) = (None, true);
    r.each_of(From::Body, |f| {
        let name = php_name(&f.name);
        let twice = &*name == b"results" && results.is_some();
        if twice || !FIELDS.contains(&&*name) {
            fine = false;
        } else if &*name == b"results" {
            results = Some(f.value().into_owned());
        } else {
            fine &= f.value().len() <= SHORT;
        }
    });
    let Some(v) = results.filter(|v| fine && v.starts_with(b"{\"")) else {
        return false;
    };
    let body = r.body();
    if !r.multipart() {
        let last = &body[memchr::memrchr(b'&', body).map_or(0, |i| i + 1)..];
        let name = memchr::memchr(b'=', last).map_or(&b""[..], |i| &last[..i]);
        return &*php_name(&form::decode(name)) == b"results";
    }
    if body.ends_with(&v) {
        return true;
    }
    // it ends inside the line behind the value
    let ct = content_type(r.q.headers);
    let line = [b"--", boundary(&ct).unwrap_or(b""), b"--"].concat();
    [&b"\r\n"[..], b"\n"].iter().any(|nl| {
        let close = [nl, &line[..], nl].concat();
        (1..=close.len()).any(|k| body.strip_suffix(&close[..k]).is_some_and(|b| !b.is_empty() && b.ends_with(&v)))
    })
}

/// `detect_cve_wp_rocket_beacon`: 10034 (`exploit`) or 10035. The value: the entry.
pub fn beacon(r: &Req, exploit: bool) -> Option<Said> {
    if !r.is_post() || r.q.body_deferred || r.q.body_unread {
        return None;
    }
    if !r.may_have("rocket_beacon", true) || !any(r, "action", |v| v == b"rocket_beacon") {
        return None;
    }
    let mut unparsed = None;
    for (_, v) in r.field("results") {
        let v = plain(&v);
        if !r.pay(4 * v.len()) {
            return None;
        }
        match Beacon::read(&v) {
            Some(Some(s)) => return exploit.then_some(s),
            Some(None) => {}
            None if unparsed.is_some() => {}
            None => {
                let low = v.to_ascii_lowercase();
                let at = |s: &[u8], n: &str| memchr::memmem::find(s, n.as_bytes());
                let at = at(&low, "preconnect").or(at(&low, "preload")).or(at(&v, "\\u"));
                // from a little in front of what made it suspect
                unparsed = at.map(|p| v[if p > 19 { p - 20 } else { 0 }..].to_vec());
            }
        }
    }
    if r.body_cut() {
        return match beacon_cut(r) {
            true => (!exploit).then(|| Said::tag("OVERSIZE_RESULTS")),
            false => exploit.then(|| Said::tag("OVERSIZE")),
        };
    }
    let value = unparsed.filter(|_| !exploit)?;
    Some(Said { value: Some(value), ..Said::tag("UNPARSED") })
}

/// `strip_comments`: a PHP comment goes; behind a dot it leaves one, which joins.
fn uncommented(p: Vec<u8>) -> Vec<u8> {
    let find = |n: &str, from: usize| memchr::memmem::find(&p[from..], n.as_bytes()).map(|i| from + i);
    let Some(mut i) = find("/*", 0) else {
        return p;
    };
    let mut out = Vec::with_capacity(p.len());
    let mut from = 0;
    loop {
        out.extend_from_slice(&p[from..i]);
        if i > 0 && p[i - 1] == b'.' {
            out.push(b'.');
        }
        let Some(end) = find("*/", i + 2) else {
            return out;
        };
        from = end + 2;
        match find("/*", from) {
            Some(next) => i = next,
            None => break,
        }
    }
    out.extend_from_slice(&p[from..]);
    out
}

/// `%.[(%-+.]`
fn joins(p: &[u8]) -> bool {
    matches!(p, [b'.', b'(' | b'-' | b'+' | b'.', ..])
}

fn bitwise(p: &[u8]) -> bool {
    p.iter().any(|c| b"^|&".contains(c))
}

/// `calls_built_name`: a group that joins strings and combines them bit by bit is called.
fn calls_built_name(p: &[u8]) -> bool {
    if !bitwise(p) || !has(p, ")(") || !p.windows(2).any(joins) {
        return false;
    }
    let mut open: Vec<(bool, bool)> = Vec::new();
    for (i, c) in p.iter().enumerate() {
        match c {
            b'(' => open.push((false, false)),
            b')' => {
                let Some((op, join)) = open.pop() else { continue };
                if op && join && p.get(i + 1) == Some(&b'(') {
                    return true;
                }
                if let Some(around) = open.last_mut() {
                    *around = (around.0 || op, around.1 || join);
                }
            }
            b'^' | b'|' | b'&' => open.iter_mut().last().into_iter().for_each(|o| o.0 = true),
            b'.' if joins(&p[i..]) => open.iter_mut().last().into_iter().for_each(|o| o.1 = true),
            _ => {}
        }
    }
    false
}

/// `rm_number_field`: the field, or one of its `[keys]`, is a number of a page's.
fn number_field(name: &[u8], fields: &List) -> bool {
    let is = |n: &[u8]| fields.set.contains(&n.to_ascii_lowercase());
    if is(&php_name(name)) {
        return true;
    }
    let mut at = 0;
    while let Some(i) = memchr::memchr(b'[', &name[at..]).map(|i| at + i) {
        let Some(n) = memchr::memchr(b']', &name[i + 1..]) else {
            return false;
        };
        if n < 32 && is(&name[i + 1..i + 1 + n]) {
            return true;
        }
        at = i + 1 + n + 1;
    }
    false
}

/// A path `ajax/render<…>/<template>` that starts here.
fn renders(p: &[u8]) -> bool {
    let rest = p.strip_prefix(b"ajax/render");
    let name = rest.and_then(|r| Some(&r[memchr::memchr(b'/', r)? + 1..]));
    name.is_some_and(|n| n.first().is_some_and(|&c| c != b'/'))
}

/// 10043, `detect_cve_vbulletin_runmaths`. Its list: the fields that are numbers.
pub fn runmaths(r: &Req, lists: &[List]) -> Option<Said> {
    let path = r.path();
    let mut path = Cow::Borrowed(path);
    if path.contains(&b'%') {
        url_decode_once(path.to_mut());
        path.to_mut().make_ascii_lowercase();
    }
    let mut route = memchr::memmem::find_iter(&path, "/ajax/render").any(|i| renders(&path[i + 1..]));
    if !route && !has(&path, "ajax/render") && !r.may_have("ajax/render", true) {
        return None;
    }
    let (uri, query, body) = (r.sent_path(), r.query(), r.body());
    if !r.pay(4 * (uri.len() + query.len() + body.len())) {
        return None;
    }
    let (mut page, mut payload) = (false, false);
    let mut field = |name: &[u8], v: &[u8]| {
        if !route && v.len() > 12 && v[..11].eq_ignore_ascii_case(b"ajax/render") {
            let low = v.to_ascii_lowercase();
            if renders(&low) && &*php_name(name) == b"routestring" {
                route = true;
                return;
            }
        }
        if page || !v.iter().any(|c| b"^|&(".contains(c)) {
            return;
        }
        let kept = |c: &u8| c.is_ascii_digit() || b"+-*=/()^<>&|.".contains(c);
        let p = uncommented(v.iter().copied().filter(kept).collect());
        if (bitwise(&p) || has(&p, ")(") || has(&p, ".(")) && number_field(name, &lists[0]) {
            page = true;
        } else if !payload {
            payload = calls_built_name(&p);
        }
    };
    // the site's own rewrite pastes the path into the query
    if let Some(i) = memchr::memchr(b'&', uri) {
        let q = Asked { query: Some(&uri[i + 1..]), ..Asked::default() };
        Posted::Nothing.each(&q).for_each(|f| field(&f.name, &f.value()));
    }
    r.each(|f| field(&f.name, &f.value()));
    match () {
        _ if !route => None,
        _ if page => said("PAGE_FIELD"),
        _ if payload => said("PAYLOAD"),
        _ if r.is_post() && !r.q.body_deferred && !r.q.body_unread && r.body_cut() => said("OVERSIZE"),
        _ => None,
    }
}
