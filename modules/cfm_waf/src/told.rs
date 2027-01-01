//! What becomes of a verdict with a hit, as CFM's `cfm.lua` has it: which hit the daemon is told of and as what, in which words, how often for one
//! client, and where a crawler that would fill a cart is sent. Without nginx, so that `tests/told.tsv`, which CFM's own Lua made, tests it whole.

use crate::fields::php_name;
use crate::form;
use crate::judge::{Cleared, Mode, Recorded, Verdict};

/// Families whose pushes are told apart by their first tag too: a small, fixed set of tags that are read next to each other, and no block among them.
/// The same list as `cfm_waf.lua`'s PUSH_KEY_KEEPS_TAG, which says why of each.
const KEEPS_TAG: [&[u8]; 14] = [
    b"WAF_FETCH_METADATA",
    b"WAF_CART_CRAWL",
    b"WAF_WISHLIST_CRAWL",
    b"WAF_PHP_DIR",
    b"WAF_TRAVERSAL_FIELD",
    b"WAF_BODY_METHOD",
    b"WAF_OBJECT_FIELD",
    b"WAF_SQLI_SUBQUERY",
    b"WAF_COOKIE_COMMAND",
    b"WAF_UPLOAD_PROGRAM",
    b"WAF_SCRIPT_FIELD",
    b"WAF_GUEST_ROLE",
    b"WAF_GUEST_OPTION",
    b"WAF_SQLI_FIELD",
];
/// Those that a client is told of once an hour where they only log (PUSH_COOLDOWN_FAMILY).
const HOURLY: [&[u8]; 3] = [b"WAF_CART_CRAWL", b"WAF_WISHLIST_CRAWL", b"WAF_FETCH_METADATA"];
const HOUR: u32 = 3600;
/// The most other rules that are named with the one that heads a verdict.
const NAMED: usize = 16;

const NO_CLIENT: u32 = 337;
const LOGINS: u32 = 501;
const CART: u32 = 530;
const WISHLIST: u32 = 531;

/// Who asked, and for what: the request's own words.
#[derive(Clone, Copy, Debug, Default)]
pub struct Who<'a> {
    pub ip: &'a [u8],
    pub host: &'a [u8],
    /// the target as it came
    pub uri: &'a [u8],
    pub method: &'a [u8],
    /// every header line, in order
    pub headers: &'a [(&'a [u8], &'a [u8])],
    /// `$http_user_agent`
    pub agent: &'a [u8],
    /// of the client's own handshake; empty: none
    pub fingerprint: &'a [u8],
}

impl<'a> Who<'a> {
    /// A header as one text: the first line that is not empty, where there are more.
    fn header(&self, name: &[u8]) -> Option<&'a [u8]> {
        let mut all = self.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(name)).map(|h| trimmed(h.1));
        let first = all.next()?;
        let Some(second) = all.next() else { return Some(first) };
        [first, second].into_iter().chain(all).find(|v| !v.is_empty())
    }
}

fn trimmed(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// The verdict as it is acted on.
#[derive(Clone, Copy, Debug)]
pub struct Told<'a> {
    hits: &'a [Recorded],
    /// the hit that it is named after
    pub by: &'a Recorded,
    pub action: Mode,
    /// it was this, of a client who has solved a challenge
    pub from: Option<Mode>,
}

fn family(reason: &[u8]) -> &[u8] {
    match reason.split(|&c| c == b':').next() {
        Some(f) if !f.is_empty() => f,
        _ => b"WAF",
    }
}

impl<'a> Told<'a> {
    /// `cleared`: the client has solved a challenge. None: nothing hit.
    pub fn of(v: &'a Verdict, after: Option<&Cleared>, cleared: bool) -> Option<Told<'a>> {
        let head = v.headline()?;
        let plain = Told { hits: &v.hits, by: head, action: head.action, from: None };
        let Some(c) = after.filter(|_| cleared) else { return Some(plain) };
        let by = v.hits.get(c.head)?;
        Some(if c.converted { Told { by, action: c.action, from: Some(head.action), ..plain } } else { Told { by, ..plain } })
    }

    /// Too many logins, of a client whose challenge is behind it: what its post is refused for, wherever it stands among the hits.
    pub fn burst(&self) -> Option<Told<'a>> {
        let challenges = |m: Mode| m > Mode::Logonly && m < Mode::Block;
        let by = self.hits.iter().find(|h| h.id == LOGINS && challenges(h.action))?;
        (self.action == Mode::Logonly && self.from.is_some()).then_some(Told { by, ..*self })
    }

    /// A crawler that would fill a cart, and nothing worse.
    pub fn crawl(&self) -> bool {
        self.action == Mode::Logonly && self.hits.iter().any(|h| h.id == CART && h.reason == b"WAF_CART_CRAWL:CRAWLER")
    }

    /// All that hit is about who sent it, or measures: the request is served as without it.
    pub fn identity(&self) -> bool {
        self.action == Mode::Logonly && self.from.is_none() && self.hits.iter().all(|h| matches!(h.id, NO_CLIENT | WISHLIST))
    }

    /// The first hit of the rule it is named after: what `was` is read of.
    fn rule(&self) -> &Recorded {
        self.hits.iter().find(|h| h.id == self.by.id).unwrap_or(self.by)
    }

    /// It does what it does only because this site says so: it counts for no ban.
    pub fn own(&self) -> bool {
        self.rule().was.is_some_and(|w| w != self.action)
    }

    /// What one client is told of once in [`Self::window`] seconds: the family, not the whole reason, whose tail is another with each request; the action, or a
    /// hit that only logs would hide the block behind it; the rule of a block, or one whose ban is held would hide one that bans; and what is this site's alone.
    pub fn key(&self, ip: &[u8]) -> Vec<u8> {
        let mut of = family(&self.by.reason);
        if KEEPS_TAG.contains(&of) {
            let tag = self.by.reason[of.len()..].get(1..).and_then(|t| t.split(|&c| c == b':').next()).unwrap_or_default();
            if !tag.is_empty() {
                of = &self.by.reason[..of.len() + 1 + tag.len()];
            }
        }
        let mut o = [b"wafpush|", of].concat();
        if self.action == Mode::Block {
            o.extend(format!("#{}", self.by.id).as_bytes());
        }
        if self.own() {
            o.extend(b"#site");
        }
        o.extend([b"|", self.action.name().as_bytes(), b"|", ip].concat());
        o
    }

    /// `secs`: the node's `push_cooldown_sec`.
    pub fn window(&self, secs: u32) -> u32 {
        if self.action == Mode::Logonly && HOURLY.contains(&family(&self.by.reason)) { HOUR } else { secs }
    }

    /// The other rules that hit: the first of them as they were found, then by number.
    fn also(&self) -> Vec<u32> {
        let mut o = Vec::new();
        for h in self.hits {
            if h.id > 0 && h.id != self.by.id && !o.contains(&h.id) && o.len() < NAMED {
                o.push(h.id);
            }
        }
        o.sort_unstable();
        o
    }

    /// The hits whose rule does another thing on this site, and what it would have done: the one that it is named after first.
    fn modes(&self) -> Vec<String> {
        let mut o: Vec<String> = Vec::new();
        for h in self.hits {
            let Some(was) = h.was else { continue };
            let s = format!("{}:{}", h.id, if was == Mode::Disabled { "none" } else { was.name() });
            if h.id == self.by.id {
                o.insert(0, s);
                o.truncate(NAMED);
            } else if o.len() < NAMED {
                o.push(s);
            }
        }
        o
    }

    /// For `/nginx/ip`.
    pub fn push(&self, who: &Who) -> Vec<u8> {
        let mut o = Json::new();
        o.text("ip", who.ip);
        o.text("action", self.action.name().as_bytes());
        o.raw("ttl_sec", &self.by.ttl.to_string());
        o.text("reason", &self.by.reason);
        o.text("host", who.host);
        o.text("uri", who.uri);
        o.text("method", who.method);
        o.raw("waf_rule_id", &self.by.id.to_string());
        for (name, header) in [("ua", &b"user-agent"[..]), ("referer", b"referer"), ("content_type", b"content-type")] {
            if let Some(v) = who.header(header) {
                o.text(name, v);
            }
        }
        if !who.fingerprint.is_empty() {
            o.text("fingerprint", who.fingerprint);
        }
        let also = self.also();
        if !also.is_empty() {
            o.raw("also_rule_ids", &format!("{also:?}"));
        }
        let modes = self.modes();
        if !modes.is_empty() {
            o.raw("site_modes", &format!("{modes:?}")); // digits, `:` and words of ours
        }
        // only where the edge itself saw that Cloudflare sent it: anybody can send the header
        if self.hits.iter().any(|h| h.id == NO_CLIENT) {
            if let Some(w) = who.header(b"cf-worker").filter(|w| !w.is_empty()) {
                o.text("cf_worker", &w[..w.len().min(253)]);
            }
        }
        o.end()
    }

    /// For `/nginx/observe`: this request was refused for it.
    pub fn refused(&self, who: &Who, status: u16) -> Vec<u8> {
        self.refused_for(who, status, &self.by.reason)
    }

    /// The same of a POST that came back from a challenge, and would meet one again.
    pub fn refused_again(&self, who: &Who, status: u16) -> Vec<u8> {
        self.refused_for(who, status, b"REPLAYED_POST_RECHALLENGED")
    }

    fn refused_for(&self, who: &Who, status: u16, reason: &[u8]) -> Vec<u8> {
        let mut o = Json::new();
        o.text("ip", who.ip);
        o.text("host", who.host);
        o.text("uri", who.uri);
        o.text("method", who.method);
        o.raw("status", &status.to_string());
        o.text("reason", reason);
        o.raw("waf_rule_id", &self.by.id.to_string());
        o.text("ua", &who.agent[..who.agent.len().min(256)]);
        o.end()
    }
}

/// An object, its texts as lua-cjson writes them: bytes that are no UTF-8 stay as they are, for the daemon to read as it always did.
struct Json(Vec<u8>);

impl Json {
    fn new() -> Json {
        Json(vec![b'{'])
    }

    fn name(&mut self, name: &str) {
        if self.0.len() > 1 {
            self.0.push(b',');
        }
        self.0.extend(format!("\"{name}\":").as_bytes());
    }

    fn raw(&mut self, name: &str, v: &str) {
        self.name(name);
        self.0.extend(v.as_bytes());
    }

    fn text(&mut self, name: &str, v: &[u8]) {
        self.name(name);
        self.0.push(b'"');
        for &c in v {
            match c {
                b'"' | b'\\' | b'/' => self.0.extend([b'\\', c]),
                8 => self.0.extend(b"\\b"),
                9 => self.0.extend(b"\\t"),
                10 => self.0.extend(b"\\n"),
                12 => self.0.extend(b"\\f"),
                13 => self.0.extend(b"\\r"),
                0..=31 | 127 => self.0.extend(format!("\\u{c:04x}").as_bytes()),
                _ => self.0.push(c),
            }
        }
        self.0.push(b'"');
    }

    fn end(mut self) -> Vec<u8> {
        self.0.push(b'}');
        self.0
    }
}

/// Where a crawler goes that asked for `target` with a thing for the cart: the same page without it. Always a path of this site: no two slashes in
/// front, which would be another's name, and nothing but the path of a target that is a whole URL.
pub fn without_cart(target: &[u8]) -> Vec<u8> {
    let at = target.iter().position(|&c| c == b'?').unwrap_or(target.len());
    let (path, query) = (&target[..at], target.get(at + 1..).unwrap_or_default());
    let one = |p: &[u8]| -> Vec<u8> {
        let n = p.iter().take_while(|c| matches!(c, b'/' | b'\\')).count();
        if n == 0 { p.to_vec() } else { [b"/", &p[n..]].concat() }
    };
    let mut o = one(path);
    if o.first() != Some(&b'/') {
        o = url_path(&o).map_or_else(|| b"/".to_vec(), one);
    }
    let kept: Vec<&[u8]> = query
        .split(|&c| c == b'&')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            let name = p.split(|&c| c == b'=').next().unwrap_or_default();
            php_name(&form::decode(name)) != &b"add-to-cart"[..]
        })
        .collect();
    if !kept.is_empty() {
        o.push(b'?');
        o.extend(kept.join(&b'&'));
    }
    o
}

/// The path of `scheme://host/path`.
fn url_path(s: &[u8]) -> Option<&[u8]> {
    let colon = s.iter().position(|&c| c == b':')?;
    let (first, rest) = s[..colon].split_first()?;
    let scheme = first.is_ascii_alphabetic() && rest.iter().all(|c| c.is_ascii_alphanumeric() || b"+.-".contains(c));
    let host = s[colon..].strip_prefix(b"://").filter(|_| scheme)?;
    host.iter().position(|&c| c == b'/').map(|i| &host[i..])
}
