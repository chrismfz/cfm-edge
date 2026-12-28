//! Checks of what a client says of itself and of the site it asks for: rules 602
//! and 612, twins of `detect_ip_host` and `detect_fetch_metadata_missing`
//! (`cfm_waf_detectors.lua`). What is a list there stands in the rules file.

use crate::checks::Said;
use crate::request::Asked;
use crate::rules::first_header;

/// Rule 337, `detect_cf_noclient`: a request from Cloudflare that names no client of its own.
/// The number: 1, it came from a Worker.
pub(crate) fn no_client(q: &Asked) -> Option<Said> {
    // the address of every Worker's own requests
    const WORKER: &[u8] = b"2a06:98c0:3600::103";
    let (client, peer) = (q.client?, q.peer?);
    let tag = match client == peer {
        _ if client.is_empty() || peer.is_empty() => return None,
        true if q.proxy => "NOCLIENT",
        false if client.eq_ignore_ascii_case(WORKER) => "WORKER",
        false if q.proxy => "CF_CLIENT",
        _ => return None,
    };
    let number = u32::from(!first_header(q.headers, b"cf-worker").is_empty());
    Some(Said { number, ..Said::tag(tag) })
}

/// The digits `s` opens with, and what follows them.
fn digits(s: &[u8]) -> (&[u8], &[u8]) {
    s.split_at(s.iter().take_while(|c| c.is_ascii_digit()).count())
}

/// Whether a decimal number of any length is at least `n`.
fn at_least(d: &[u8], n: u32) -> bool {
    let v = d.iter().fold(0u32, |v, c| {
        v.saturating_mul(10).saturating_add(u32::from(c - b'0'))
    });
    v >= n
}

/// `strip_host_port`: a host without its port, an IPv6 address without its
/// brackets.
pub(crate) fn without_port(host: &[u8]) -> &[u8] {
    let space = |c: &u8| matches!(c, b' ' | b'\t'..=b'\r');
    let Some(from) = host.iter().position(|c| !space(c)) else {
        return b"";
    };
    let to = host.iter().rposition(|c| !space(c)).map_or(from, |n| n + 1);
    let host = &host[from..to];
    let port = |p: &[u8]| !p.is_empty() && p.iter().all(u8::is_ascii_digit);
    if let [b'[', rest @ ..] = host {
        let end = rest.iter().position(|&c| c == b']').filter(|&n| n > 0);
        if let Some(n) = end {
            match &rest[n + 1..] {
                [] => return &rest[..n],
                [b':', p @ ..] if port(p) => return &rest[..n],
                _ => {}
            }
        }
    }
    match host.iter().position(|&c| c == b':') {
        Some(n) if n > 0 && port(&host[n + 1..]) => &host[..n],
        _ => host,
    }
}

/// `is_ipv4_literal`: four numbers up to 255, of any length.
pub(crate) fn is_v4(h: &[u8]) -> bool {
    let four = h.split(|&c| c == b'.');
    let byte = |d: &[u8]| !d.is_empty() && digits(d).1.is_empty() && !at_least(d, 256);
    four.clone().count() == 4 && four.clone().all(byte)
}

/// Rule 602: the site is asked for by an address.
pub fn ip_host(host: &[u8]) -> bool {
    let h = without_port(host);
    is_v4(h) || (h.contains(&b':') && h.iter().all(|&c| c == b':' || c.is_ascii_hexdigit()))
}

/// Rule 612: a User-Agent, in lower case, that names a browser which sends
/// `Sec-Fetch-*` with every page it asks for: Chrome 76, Firefox 90 and later. The
/// first number counts, as in the Lua.
pub fn ua_fetch_metadata(ua: &[u8]) -> bool {
    let named = |name: &[u8], from: u32| {
        let mut at = ua.windows(name.len()).enumerate();
        let mut number = at
            .by_ref()
            .filter(|(_, w)| *w == name)
            .map(|(i, _)| digits(&ua[i + name.len()..]).0);
        number.find(|d| !d.is_empty()).is_some_and(|d| at_least(d, from))
    };
    named(b"chrome/", 76) || named(b"firefox/", 90)
}

/// Panics on a value that says so: the tests' way to show that a fault in one
/// rule costs that rule's answer and nothing else.
pub fn fault(s: &[u8]) -> bool {
    assert!(s != b"fault", "cfm_waf: a fault on purpose (test_fault)");
    false
}

thread_local! {
    static CAUGHT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a panic from here on is caught: said by the caller that catches it.
pub fn caught(on: bool) {
    CAUGHT.set(on);
}

/// [`fault`] for a rule on a body, which may panic only where that is caught (a body the
/// Lua hands over): nginx's own body filter would take the worker with it.
pub fn fault_held(s: &[u8]) -> bool {
    CAUGHT.get() && fault(s)
}
