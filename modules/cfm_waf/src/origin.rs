//! Where a request comes from: rules 530 and 531, a crawler that puts things in a cart or
//! a wishlist, the twin of `detect_wc_cart_get_crawl` of CFM's `cfm_waf_detectors.lua`.

use crate::checks::Said;
use crate::client::without_port;
use crate::fields::{php_name, From};
use crate::heads::List;
use crate::req::{has, Req};
use crate::request::Asked;
use crate::tf::lua_space;

/// `url_host`: an absolute URL's host in lowercase.
pub(crate) fn url_host(s: &[u8]) -> Option<Vec<u8>> {
    let rest = &s[behind_scheme(s)?..];
    let authority = &rest[..rest.iter().position(|c| b"/?#".contains(c)).unwrap_or(rest.len())];
    if authority.is_empty() {
        return None;
    }
    Some(bare(&authority[memchr::memrchr(b'@', authority).map_or(0, |i| i + 1)..]))
}

/// `^%a[%w+.%-]*://`
fn behind_scheme(s: &[u8]) -> Option<usize> {
    let scheme = |c: &&u8| c.is_ascii_alphanumeric() || b"+.-".contains(c);
    let n = s.iter().take_while(scheme).count();
    (s.first()?.is_ascii_alphabetic() && s[n..].starts_with(b"://")).then_some(n + 3)
}

/// A host without its port and the dot behind it.
fn bare(host: &[u8]) -> Vec<u8> {
    let host = without_port(host);
    host.strip_suffix(b".").unwrap_or(host).to_ascii_lowercase()
}

/// `request_host`
pub(crate) fn own_host(r: &Req) -> Vec<u8> {
    match r.header("host") {
        b"" => bare(r.q.host.unwrap_or(b"")),
        h => bare(h),
    }
}

pub(crate) fn low(r: &Req, name: &str) -> Vec<u8> {
    r.header(name).to_ascii_lowercase()
}

/// 530. Its lists: the words crawlers name themselves by; those of browsers inside apps;
/// and those of the apps whose links open in one. Number 1: such a browser.
pub fn cart_crawl(r: &Req, lists: &[List], field: &str) -> Option<Said> {
    let get = [&b"get"[..], b"head"].iter().any(|m| r.q.method.eq_ignore_ascii_case(m));
    let seen = || r.query().len() > r.q.body_budget || has(r.all(), field);
    if !get || r.query().is_empty() || !seen() {
        return None;
    }
    let mut adds = false;
    r.each_of(From::Query, |f| {
        adds = adds || &*php_name(&f.name) == field.as_bytes() && f.value().iter().any(u8::is_ascii_digit);
    });
    if !adds {
        return None;
    }
    // a cart or a login, by its cookie's name
    let mut cookies = r.cookie().split(|c| *c == b';');
    let cart = |c: &[u8]| {
        let c = c[c.iter().take_while(|&&c| lua_space(c)).count()..].to_ascii_lowercase();
        ["wp_woocommerce_session_", "woocommerce_items_in_cart", "wordpress_logged_in_"].iter().any(|n| c.starts_with(n.as_bytes()))
    };
    let site = low(r, "sec-fetch-site");
    if cookies.any(cart) || matches!(&site[..], b"same-origin" | b"same-site") {
        return None;
    }
    let (referer, host) = (url_host(r.header("referer")), own_host(r));
    if let (Some(from), false) = (&referer, host.is_empty()) {
        let from = from.strip_prefix(b"www.").unwrap_or(from);
        let host = host.strip_prefix(b"www.").unwrap_or(&host);
        if from == host || from.strip_suffix(host).is_some_and(|f| f.ends_with(b".")) {
            return None;
        }
    }
    let ua = low(r, "user-agent");
    let named = |l: &List| l.ac.is_match(&ua);
    let app = named(&lists[1]) || has(&ua, "[pinterest/");
    let bot = |i: usize| matches!(ua[i + 3..], [] | [b'/' | b';' | b')', ..]);
    if !app && (named(&lists[0]) || memchr::memmem::find_iter(&ua, b"bot").any(bot)) {
        return Some(Said::tag("CRAWLER"));
    }
    if referer.is_some() || site == b"cross-site" {
        return Some(Said::tag("XSITE"));
    }
    let number = u32::from(app || named(&lists[2]));
    Some(Said { number, ..Said::tag("NO_REFERER") })
}

/// Rule 448: a body that no POST sent, by its method; how long it is as its number. What is in it is for the
/// judge's second look ([`crate::judge::Host::as_post`]).
pub fn other_method(q: &Asked) -> Option<Said> {
    const KNOWN: [&str; 6] = ["PUT", "PATCH", "DELETE", "GET", "HEAD", "OPTIONS"];
    let body = q.not_posted()?;
    let known = KNOWN.iter().find(|m| q.method.eq_ignore_ascii_case(m.as_bytes()));
    Some(Said { number: u32::try_from(body.len()).unwrap_or(u32::MAX), ..Said::tag(known.unwrap_or(&"OTHER")) })
}
