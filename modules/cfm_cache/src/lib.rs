//! CFM's Site Cache (NATIVE-CACHE.md): may this request be served from a stored copy, and may
//! this answer be stored? By the policies the cfm daemon writes ([`Policies`]). nginx stores and
//! serves the copies.
//!
//! The rules are CFM's `cfm_cache.lua`, and `tests/cases.txt`, which both repositories have, holds
//! the two to each other. In doubt the answer is no: a page that is not stored costs its site a
//! request, one stored wrongly shows a visitor's page to another.
//!
//! No dependencies, no panics: what it reads is a request's and a site's.

pub mod answered;
mod hosts;
pub mod marks;
pub mod node;
mod policy;
mod write;

pub use hosts::Hosts;
pub use node::Node;
pub use policy::{normal_host, Policies, Policy};
pub use write::{Done, Wrote, wrote};

/// Why not, as one token for a log: `auth:PHPSESSID`.
pub type Why = String;

/// How long a page is good for, of the seconds a site has: 5 s (none given, too) to a day.
pub fn lifetime(secs: u64) -> u64 {
    secs.clamp(5, 86400)
}

/// What the rules read of a request. A header that is there twice comes joined, as nginx's
/// `$http_…` has it.
#[derive(Default, Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a [u8],
    /// decoded, without the query (`$uri`)
    pub path: &'a [u8],
    pub args: &'a [u8],
    pub host: &'a [u8],
    pub cookie: &'a [u8],
    pub authorization: &'a [u8],
    pub range: &'a [u8],
    pub accept: &'a [u8],
    /// has a header, empty or not, that asks for a part of a page ([`FRAGMENT`])
    pub fragment: bool,
    /// has a header, empty or not, that says who the client is ([`CREDENTIAL`])
    pub credential: bool,
    /// the cookies [`for_everyone`] takes out do not go to the site
    pub hidden: bool,
}

/// Apps answer these with a fragment, mostly without `Vary`.
pub const FRAGMENT: [&str; 5] = ["x-requested-with", "x-pjax", "hx-request", "turbo-frame", "x-inertia"];
/// The answer is that client's alone.
pub const CREDENTIAL: [&str; 6] =
    ["cart-token", "woocommerce-session", "x-wp-nonce", "x-api-key", "x-auth-token", "x-access-token"];

/// May a page be served from, and stored in, the page cache? On a trial never: `trial` is what it would be yes for.
pub fn page(p: &Policy, r: &Request) -> Result<(), Why> {
    let no = |why: &str| Err(why.to_string());
    if p.page.is_none() {
        return no("unarmed");
    }
    if !matches!(r.method, b"GET" | b"HEAD") {
        return no("method");
    }
    if !r.authorization.is_empty() {
        return no("authorization");
    }
    if !r.range.is_empty() {
        return no("range");
    }
    if has(&r.accept.to_ascii_lowercase(), b"text/event-stream") {
        return no("event-stream");
    }
    if r.fragment {
        return no("fragment");
    }
    if r.credential {
        return no("credential-header");
    }
    let args = r.args.to_ascii_lowercase();
    if path_blocked(r.path) || has(&args, b"doing_wp_cron") || has(&args, b"_envelope") {
        return no("path");
    }
    if panel_host(r.host) {
        return no("panel");
    }
    cookies(r.cookie, p, r.hidden)?;
    if p.trial { no("trial") } else { Ok(()) }
}

/// May a static file be? Its answer's own headers say the rest, to nginx.
pub fn asset(p: &Policy, host: &[u8]) -> bool {
    p.asset && !panel_host(host)
}

fn has(s: &[u8], what: &[u8]) -> bool {
    s.windows(what.len()).any(|w| w == what)
}

/// The panel's services by the name's first label, and the ones cPanel makes for mail clients.
fn panel_host(host: &[u8]) -> bool {
    let h = policy::normal_host(host);
    let Some(dot) = h.iter().position(|&c| c == b'.') else { return false };
    let label = &h[..dot];
    [
        "cpanel", "whm", "webmail", "webdisk", "mail", "autodiscover", "autoconfig", "cpcalendars", "cpcontacts",
    ]
    .iter()
    .any(|p| p.as_bytes() == label)
}

/// An admin, transfer or script path. A script's name counts as a whole segment (PATH_INFO).
fn path_blocked(path: &[u8]) -> bool {
    let p = path.to_ascii_lowercase();
    let starts: [&[u8]; 7] =
        [b"/.well-known/", b"/acctxfer", b"/wp-admin", b"/administrator/", b"/admin/", b"/sysadmin/", b"/___proxy_subdomain_"];
    starts.iter().any(|s| p.starts_with(s))
        || p.split(|&c| c == b'/').any(|seg| {
            seg.iter().rposition(|&c| c == b'.').is_some_and(|dot| {
                let ext = &seg[dot + 1..];
                matches!(ext, b"php" | b"phtml" | b"pht" | b"phar") || matches!(ext, [b'p', b'h', b'p', b'0'..=b'9'])
            })
        })
}

// ---- cookies ----------------------------------------------------------------------------

/// Names of sessions, logins, and of what a site shows differently: in the form of [`key`]. `pys_advanced_form_data` is
/// a visitor's name, email and phone, which PixelYourSite printed into the page up to 11.4.1 (Pro: 12.6.6 does, 12.6.8 does not).
const AUTH: [&str; 33] = [
    "phpsessid", "cpsession", "whmsession", "roundcube_sessid", "roundcube_sessauth", "laravel_session",
    "ci_session", "xsrf-token", "horde", "ocsessid", "frontend", "private_content_version", "moodlesession",
    "edd_items_in_cart", "sid", "token", "auth", "_csrf", "csrftoken", "wp-wpml_current_language",
    "_icl_current_language", "wmc_current_currency", "woocs_current_currency", "aelia_cs_selected_currency",
    "cookie_notice_accepted", "hu-consent", "viewed_cookie_policy", "moove_gdpr_popup", "jsessionid",
    "asp_net_sessionid", "connect_sid", "sessionid", "pys_advanced_form_data",
];
const AUTH_STARTS: [&str; 16] = [
    "wordpress_logged_in_", "wordpress_sec_", "wp-postpass_", "comment_author_", "woocommerce_",
    "wp_woocommerce_session_", "wp_edd_session_", "prestashop-", "horde_", "mage-", "cmplz_", "age_gate",
    "sess", "ssess", "_aspnetcore_", "whmcs",
];
const AUTH_ENDS: [&str; 2] = ["_session", "_sid"];
const AUTH_HAS: [&str; 2] = ["csrf", "xsrf"];
/// WooCommerce Order Attribution's, and PixelYourSite's mark that a visit has begun (`true`): written by their scripts
/// in the browser, read by no page.
const AUTH_NOT: [&str; 2] = ["sbjs_session", "pys_start_session"];

/// What a site with `strict` still lets by.
const IGNORED: [&str; 6] = ["_ga", "_gid", "_fbp", "_gat", "euconsent", "euconsent-v2"];
const IGNORED_STARTS: [&str; 8] = ["cfm_", "_ga_", "_gat", "_gcl_", "_gac_", "_dc_gtm_", "__cmp", "_hj"];

/// Cookies of ads and statistics that a site's server sets; case counts.
const TRACKING: [&str; 20] = [
    "_fbp", "_fbc", "_ga", "_gid", "_gat", "_gcl_au", "_gcl_aw", "_gcl_dc", "_gcl_gb", "_gcl_gf", "_gcl_ha",
    "_gcl_gs", "_ttp", "ttclid", "ttcsid", "_pin_unauth", "_epik", "_derived_epik", "_uetsid", "_uetvid",
];
const TRACKING_TOO: &str = "_uetmsclkid";

/// What a site may not call tracking, whatever its policy says; with [`AUTH`]'s.
const NEVER: [&str; 15] = [
    "sid", "frontend", "private_content_version", "cpsession", "whmsession", "moodlesession", "jsessionid",
    "cookie_notice_accepted", "hu-consent", "viewed_cookie_policy", "moove_gdpr_popup", "_icl_current_language",
    "wmc_current_currency", "woocs_current_currency", "aelia_cs_selected_currency",
];
const NEVER_STARTS: [&str; 10] =
    ["sess", "ssess", "wp_", "wp-", "age_gate", "cmplz_", "horde", "mage-", "prestashop-", "whmcs"];
const NEVER_HAS: [&str; 13] = [
    "sessid", "auth", "login", "logged", "token", "csrf", "xsrf", "cart", "wordpress", "woocommerce", "cfm_",
    "nonce", "remember",
];

const COOKIES_MAX: usize = 8192;
const NAME_MAX: usize = 128;

fn is(k: &[u8], names: &[&str]) -> bool {
    names.iter().any(|n| n.as_bytes() == k)
}
fn starts(k: &[u8], with: &[&str]) -> bool {
    with.iter().any(|n| k.starts_with(n.as_bytes()))
}
fn ends(k: &[u8]) -> bool {
    AUTH_ENDS.iter().any(|n| k.ends_with(n.as_bytes()))
}
fn contains(k: &[u8], any: &[&str]) -> bool {
    any.iter().any(|n| has(k, n.as_bytes()))
}

fn session(k: &[u8]) -> bool {
    !is(k, &AUTH_NOT) && (is(k, &AUTH) || contains(k, &AUTH_HAS) || starts(k, &AUTH_STARTS) || ends(k))
}

/// A cookie's name as PHP has it, in lower case: `%xx` and `+` read, up to a zero byte, no
/// leading blanks, an array's name (`cart[id]`) up to its bracket, ` `, `.` and `[` as `_`;
/// without `__Host-` or `__Secure-`.
pub fn key(name: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut n = Vec::with_capacity(name.len());
    let mut i = 0;
    while i < name.len() {
        let c = name[i];
        i += 1;
        n.push(match (c, name.get(i).copied().and_then(hex), name.get(i + 1).copied().and_then(hex)) {
            (b'+', ..) => b' ',
            (b'%', Some(a), Some(b)) => {
                i += 2;
                a << 4 | b
            }
            _ => c,
        });
    }
    if let Some(z) = n.iter().position(|&c| c == 0) {
        n.truncate(z);
    }
    let blanks = n.iter().take_while(|&&c| c == b' ').count();
    n.drain(..blanks);
    if let Some(b) = n.iter().position(|&c| c == b'[') {
        if n[b..].contains(&b']') {
            n.truncate(b);
        }
    }
    for c in &mut n {
        *c = if matches!(c, b' ' | b'.' | b'[') { b'_' } else { c.to_ascii_lowercase() };
    }
    for prefix in [&b"__host-"[..], b"__secure-"] {
        if n.starts_with(prefix) {
            n.drain(..prefix.len());
            break;
        }
    }
    n
}

fn space(c: &u8) -> bool {
    matches!(c, b' ' | 9..=13)
}

/// The name of a `name=value`, trimmed; None when there is none.
fn name_of(pair: &[u8]) -> Option<&[u8]> {
    let raw = pair.split(|&c| c == b'=').next()?;
    let from = raw.iter().position(|c| !space(c))?;
    let to = raw.iter().rposition(|c| !space(c))?;
    raw.get(from..=to)
}

fn plain(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= NAME_MAX && name.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// No cookie of a session, nor any the site named; with `strict` none but the known ones.
fn cookies(header: &[u8], p: &Policy, hidden: bool) -> Result<(), Why> {
    if header.len() > COOKIES_MAX {
        return Err("cookie-size".into());
    }
    for name in header.split(|&c| c == b';').filter_map(name_of) {
        let k = key(name);
        if consent(name, &k, p, hidden) || viewed(name, p, hidden) {
            continue;
        }
        if session(&k) || p.auth.contains(&k) {
            return Err(token("auth:", name, 64));
        }
        if hidden && consent_elsewhere(&k) {
            continue;
        }
        if p.strict && !is(&k, &IGNORED) && !starts(&k, &IGNORED_STARTS) && !(plain(name) && tracking(name, p)) {
            return Err(token("strict:", name, 64));
        }
    }
    Ok(())
}

/// Complianz' cookies, what a visitor answered to its banner. The browser acts on them, but the
/// site can too (its consent areas, plugins that ask for the consent), so a page fetched with
/// them may be good for this visitor alone. Hidden from the site ([`for_everyone`]) the page is
/// the one of a visitor who did not answer, good for everyone.
const CONSENT: &str = "cmplz_";
/// The same answer for other plugins to read: WP Consent API's, WP Go Maps', WP DoNotTrack's. They never kept
/// a request out, and are hidden with it.
const CONSENT_ELSEWHERE: &str = "wp_consent_";
const CONSENT_TOO: [&str; 2] = ["wpgmza-api-consent-given", "dont_track_me"];
/// In a site's list of sessions: its pages do differ by the answer.
const CONSENT_ALL: &[u8] = b"cmplz_*";

/// Spelled as the plugin does, and none of [`NEVER_HAS`] or [`AUTH_ENDS`] in it.
fn consent_name(name: &[u8], k: &[u8]) -> bool {
    name.starts_with(CONSENT.as_bytes()) && plain(name) && !(ends(k) || contains(k, &NEVER_HAS))
}

/// A request's consent cookie that does not keep it out: one hidden from the site, or let by by an entry
/// of the site's tracking list that starts with [`CONSENT`]; never one on its list of sessions. Requests
/// only: an answer that sets one is still the visitor's ([`tracking`]).
fn consent(name: &[u8], k: &Vec<u8>, p: &Policy, hidden: bool) -> bool {
    let listed = || {
        p.tracking.iter().any(|t| name == &t[..])
            || p.tracking_starts.iter().any(|t| t.starts_with(CONSENT.as_bytes()) && name.starts_with(t))
    };
    consent_name(name, k) && (hidden || listed()) && !p.auth.iter().any(|a| a == k || a == CONSENT_ALL)
}

/// In any spelling that PHP reads as one of them.
fn consent_elsewhere(k: &[u8]) -> bool {
    k.starts_with(CONSENT_ELSEWHERE.as_bytes()) || is(k, &CONSENT_TOO)
}

/// WooCommerce's list of the products a visitor saw, for its "Recently viewed" widget. The widget has every product's
/// page set it, for everyone, so with it a shop's product pages are nobody's copy.
const VIEWED: &str = "woocommerce_recently_viewed";

/// A site can have it ignored (the policy file's `r`), at the price of the widget: only while it is hidden from the site,
/// whose page is then that of a visitor who saw nothing yet; in that very spelling, and not on its list of sessions.
fn viewed(name: &[u8], p: &Policy, hidden: bool) -> bool {
    p.viewed && hidden && name == VIEWED.as_bytes() && !p.auth.iter().any(|a| a == VIEWED.as_bytes())
}

/// A request's cookies as they go to the site for a page that is stored: without the consent's, and without [`VIEWED`].
/// That one whatever the site's policy is: where it counts no such request gets here, and a policy that changes while
/// a request waits must not put a visitor's list in everyone's page. None when there is none of them.
pub fn for_everyone(header: &[u8]) -> Option<Vec<u8>> {
    let ours = |pair: &&[u8]| {
        name_of(pair).is_some_and(|n| {
            let k = key(n);
            consent_name(n, &k) || consent_elsewhere(&k) || k == VIEWED.as_bytes()
        })
    };
    let pairs = || header.split(|&c| c == b';');
    if !pairs().any(|p| ours(&p)) {
        return None;
    }
    let left: Vec<&[u8]> = pairs().filter(|p| !ours(p)).map(<[u8]>::trim_ascii).filter(|p| !p.is_empty()).collect();
    Some(left.join(&b"; "[..]))
}

/// Did the visitor agree to more than what a site needs?
pub fn agreed(header: &[u8]) -> bool {
    header.split(|&c| c == b';').any(|pair| {
        name_of(pair).is_some_and(|n| matches!(n, b"cmplz_marketing" | b"cmplz_statistics" | b"cmplz_preferences"))
            && pair.splitn(2, |&c| c == b'=').nth(1).is_some_and(|v| v.trim_ascii() == b"allow")
    })
}

/// Cookies of ads and statistics that only scripts in the browser read, by their start; next to [`TRACKING`].
const SHREDDED: [&str; 12] = [
    "_clck", "_clsk", "_hjsession", "__gads", "__gpi", "__hstc", "__hssc", "__hssrc", "_ym_", "_scid", "_rdt_uuid",
    "li_fat_id",
];

/// Does this line of an answer take one of them back? Complianz does when it sees no consent.
fn takes_back(line: &[u8], name: &[u8]) -> bool {
    let k = key(name);
    let gone = |a: &[u8]| {
        let a = a.trim_ascii().to_ascii_lowercase();
        a.strip_prefix(b"max-age=").is_some_and(|v| v == b"0" || v.first() == Some(&b'-'))
    };
    starts(&k, &SHREDDED) && line.split(|&c| c == b';').skip(1).any(gone)
}

/// Whether a cookie the site sets is one of ads or statistics.
fn tracking(name: &[u8], p: &Policy) -> bool {
    let bare = [&b"__secure-"[..], b"__host-"]
        .iter()
        .find(|x| name.len() >= x.len() && name[..x.len()].eq_ignore_ascii_case(x))
        .map_or(name, |x| &name[x.len()..]);
    let id = |prefix: &[u8]| {
        bare.strip_prefix(prefix).is_some_and(|r| !r.is_empty() && r.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
    };
    if is(bare, &TRACKING) || bare == TRACKING_TOO.as_bytes() || id(b"_ga_") || id(b"ttcsid_") {
        return true;
    }
    if !p.tracking.iter().any(|t| bare == &t[..]) && !p.tracking_starts.iter().any(|t| bare.starts_with(t)) {
        return false;
    }
    let k = key(bare);
    !(is(&k, &NEVER) || starts(&k, &NEVER_STARTS) || ends(&k) || contains(&k, &NEVER_HAS) || session(&k) || p.auth.contains(&k))
}

// ---- the answer --------------------------------------------------------------------------

/// A `Set-Cookie` line of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// taken out of the answer, and no reason not to store it
    Tracking,
    /// the edge's own for this visitor: it stays, and nginx does not store it
    Edge,
    /// the site's: the answer is this visitor's. Its name, if it can be told.
    Site(Option<Vec<u8>>),
}

/// `edge`: what the edge itself added, a line each (`$cfm_edge_sc`). `hidden`: as in [`Request`]. `agreed`: the visitor
/// did ([`agreed`]), which the site was not told when it was hidden, so ads' and statistics' cookies that it takes back
/// for want of it stay with the visitor.
pub fn set_cookie(line: &[u8], edge: &[u8], p: &Policy, hidden: bool, agreed: bool) -> Line {
    let pair = line.split(|&c| c == b';').next().unwrap_or_default();
    let name = if pair.contains(&b'=') && !pair.contains(&b',') { name_of(pair).filter(|n| plain(n)) } else { None };
    if name.is_some_and(|n| tracking(n, p) || viewed(n, p, hidden)) {
        Line::Tracking
    } else if !line.is_empty() && edge.split(|&c| c == b'\n').any(|l| l == line) {
        Line::Edge
    } else if hidden && agreed && name.is_some_and(|n| takes_back(line, n) && !p.auth.contains(&key(n))) {
        Line::Tracking
    } else {
        Line::Site(name.map(<[u8]>::to_vec))
    }
}

/// What the rules read of a site's answer; headers as in [`Request`].
#[derive(Default, Clone, Copy, Debug)]
pub struct Answer<'a> {
    /// 0: not a single, clear one
    pub status: u16,
    pub length: &'a [u8],
    pub cache_control: &'a [u8],
    pub accel_expires: &'a [u8],
    pub accel_buffering: &'a [u8],
    pub vary: &'a [u8],
    /// `Cart-Token` or `WooCommerce-Session`: a session handed out in a header
    pub session: bool,
    /// the first [`Line::Site`]
    pub cookie: Option<&'a Line>,
}

/// nginx stores no longer `Vary`.
const VARY_MAX: usize = 128;

/// May this answer of the site be stored as everyone's page?
pub fn store(a: &Answer) -> Result<(), Why> {
    let no = |why: &str| Err(why.to_string());
    if a.status != 200 {
        return Err(if a.status == 0 { "status:_".into() } else { format!("status:{}", a.status) });
    }
    if big(a.length) {
        return no("too-big");
    }
    match a.cookie {
        Some(Line::Site(Some(name))) => return Err(token("setcookie:", name, 128)),
        Some(Line::Site(None)) => return no("setcookie:_"),
        _ => (),
    }
    if a.session {
        return no("session-header");
    }
    if a.accel_buffering.eq_ignore_ascii_case(b"no") {
        return no("x-accel-buffering");
    }
    if private(&a.cache_control.to_ascii_lowercase()) {
        return no("cache-control");
    }
    if a.accel_expires.first() == Some(&b'@') || !a.accel_expires.is_empty() && a.accel_expires.iter().all(|&c| c == b'0') {
        return no("x-accel-expires");
    }
    if a.vary.contains(&b'*') || a.vary.len() > VARY_MAX {
        return no("vary");
    }
    Ok(())
}

/// 5,000,000 bytes or more.
fn big(length: &[u8]) -> bool {
    length.iter().all(u8::is_ascii_digit) && matches!((length.len(), length.first()), (7, Some(b'5'..=b'9')) | (8.., Some(b'1'..=b'9')))
}

/// `s-maxage=0` too, in lower case.
fn private(cc: &[u8]) -> bool {
    const SHARED: &[u8] = b"s-maxage=";
    contains(cc, &["private", "no-store", "no-cache"])
        || (0..cc.len()).filter_map(|i| cc[i..].strip_prefix(SHARED)).any(|v| {
            v.iter().find(|&&c| c != b'0').is_none_or(|c| !c.is_ascii_digit())
        })
}

/// `what` and a name of the client's or the site's, fit for a log line.
fn token(what: &str, name: &[u8], most: usize) -> Why {
    let mut s = what.to_string();
    s.extend(name.iter().take(most).map(|&c| if c.is_ascii_alphanumeric() || b"_.:-".contains(&c) { c as char } else { '_' }));
    s
}
