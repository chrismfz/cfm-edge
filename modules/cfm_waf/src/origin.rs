//! Checks of where a request comes from: rule 503, a WordPress admin action that its own
//! screen did not send, and 530, a crawler that puts things in a cart: the twins of
//! `detect_wp_admin_cross_screen` and `detect_wc_cart_get_crawl` of CFM's
//! `cfm_waf_detectors.lua`.

use std::borrow::Cow;

use crate::checks::Said;
use crate::client::without_port;
use crate::fields::{php_name, From};
use crate::heads::List;
use crate::req::{has, Req};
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

/// An action of WordPress's admin, and from where it is sent.
struct Leg {
    tag: &'static str,
    /// The screens it is sent from. None: only what the browser says of itself is read.
    from: Option<&'static [&'static str]>,
    /// It is always a script's.
    xhr: bool,
}

const fn form(tag: &'static str, from: &'static [&'static str]) -> Leg {
    Leg { tag, from: Some(from), xhr: false }
}

const fn xhr(tag: &'static str, from: &'static [&'static str]) -> Leg {
    Leg { tag, from: Some(from), xhr: true }
}

static USER_NEW: Leg = form("USER_NEW", &["user-new.php"]);
static USERS: Leg = form("USERS", &["users.php"]);
static USERS_ROLE: Leg = form("USERS_ROLE", &["users.php"]);
static USER_EDIT: Leg = form("USER_EDIT", &["user-edit.php"]);
static PROFILE: Leg = form("PROFILE", &["profile.php", "user-edit.php"]);
static SITE_USERS: Leg = form("SITE_USERS", &["site-users.php"]);
static OPTIONS_GENERAL: Leg = form("OPTIONS_GENERAL", &["options-general.php"]);
static UPLOAD_PLUGIN: Leg = form("UPLOAD_PLUGIN", &["plugin-install.php", "update.php"]);
static UPLOAD_THEME: Leg = form("UPLOAD_THEME", &["theme-install.php", "update.php"]);
/// update.php with an action that was not seen.
static UPLOAD: Leg = form("UPLOAD", &["plugin-install.php", "theme-install.php", "update.php"]);
static INSTALL_PLUGIN: Leg = form("INSTALL_PLUGIN", &["plugin-install.php"]);
static INSTALL_THEME: Leg = form("INSTALL_THEME", &["theme-install.php", "themes.php"]);
static ACTIVATE: Leg = Leg { tag: "ACTIVATE", from: None, xhr: false };
static FILE_EDITOR_FORM: Leg = form("FILE_EDITOR", &["theme-editor.php", "plugin-editor.php"]);
static FILE_EDITOR: Leg = xhr("FILE_EDITOR", &["theme-editor.php", "plugin-editor.php"]);
static AJAX_PLUGIN: Leg = xhr("AJAX_PLUGIN", &["plugins.php", "plugin-install.php"]);
static REST_USERS: Leg = xhr("REST_USERS", &[]);
static REST_APP_PASSWORD: Leg = xhr("REST_APP_PASSWORD", &["profile.php", "user-edit.php", "authorize-application.php"]);
static REST_PLUGINS: Leg = xhr("REST_PLUGINS", &["plugins.php", "plugin-install.php"]);

/// Screens that hold a nonce for one of them.
const NONCES: [&str; 11] = [
    "user-new.php",
    "users.php",
    "user-edit.php",
    "profile.php",
    "site-users.php",
    "plugins.php",
    "plugin-install.php",
    "theme-install.php",
    "theme-editor.php",
    "plugin-editor.php",
    "options-general.php",
];
/// Screens that are files of their own: no REST route is served there.
const FILES: [&str; 21] = [
    "post.php",
    "post-new.php",
    "edit.php",
    "admin.php",
    "index.php",
    "upload.php",
    "async-upload.php",
    "admin-post.php",
    "admin-ajax.php",
    "load-scripts.php",
    "load-styles.php",
    "edit-tags.php",
    "term.php",
    "nav-menus.php",
    "widgets.php",
    "customize.php",
    "site-editor.php",
    "options.php",
    "themes.php",
    "update-core.php",
    "media-new.php",
];
const WRITES: [&[u8]; 4] = [b"post", b"put", b"patch", b"delete"];

fn is(list: &[&str], s: &[u8]) -> bool {
    list.iter().any(|l| l.as_bytes() == s)
}

/// `XSC.screen`: the admin screen of a lowercase path.
fn screen(path: &[u8]) -> Option<&[u8]> {
    let s = &path[memchr::memmem::find(path, b"/wp-admin/")? + 10..];
    let s = s.strip_prefix(b"network/").unwrap_or(s);
    let s = s.strip_prefix(b"user/").unwrap_or(s);
    // what stands behind its `.php` is no other
    let file = &s[..memchr::memchr(b'/', s).unwrap_or(s.len())];
    let s = memchr::memmem::find(file, b".php").map_or(s, |i| &s[..i + 4]);
    Some(if s.is_empty() { b"index.php" } else { s })
}

fn token(s: &[u8]) -> Vec<u8> {
    let safe = |c: &u8| if c.is_ascii_alphanumeric() || b"._-/".contains(c) { *c } else { b'_' };
    s.iter().take(48).map(safe).collect()
}

/// The first value of the field `of` says something of, as WordPress compares them.
fn any<T>(r: &Req, name: &str, of: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    r.field(name).find_map(|(_, v)| {
        let v: Vec<u8> = v.iter().filter(|c| **c != b'\r').map(u8::to_ascii_lowercase).collect();
        of(&v)
    })
}

/// `XSC.leg_of`
fn leg_of(r: &Req, screen: &[u8]) -> Option<&'static Leg> {
    let post = r.is_post();
    let action = |of: &[&str]| any(r, "action", |v| is(of, v).then_some(())).is_some();
    let sent = |n| r.field(n).next().is_some();
    let on = |hit: bool, leg: &'static Leg| hit.then_some(leg);
    match screen {
        b"users.php" => match () {
            _ if sent("changeit") || sent("changeit2") || action(&["promote"]) => Some(&USERS_ROLE),
            _ => on(action(&["dodelete", "doremove"]) || post, &USERS),
        },
        b"user-new.php" => on(post || action(&["adduser", "createuser"]), &USER_NEW),
        b"user-edit.php" => on(post, &USER_EDIT),
        b"profile.php" => on(post, &PROFILE),
        b"site-users.php" => on(post || action(&["newuser", "adduser", "promote", "remove"]), &SITE_USERS),
        b"options.php" => {
            let general = || any(r, "option_page", |v| (v == b"general").then_some(())).is_some();
            on(post && general(), &OPTIONS_GENERAL)
        }
        b"update.php" => {
            let one = any(r, "action", |v| match v {
                b"upload-plugin" => Some(&UPLOAD_PLUGIN),
                b"upload-theme" => Some(&UPLOAD_THEME),
                b"install-plugin" => Some(&INSTALL_PLUGIN),
                b"install-theme" => Some(&INSTALL_THEME),
                b"activate-plugin" => Some(&ACTIVATE),
                _ => None,
            });
            one.or(on(post, &UPLOAD))
        }
        b"plugins.php" => on(action(&["activate", "activate-selected"]), &ACTIVATE),
        b"theme-editor.php" | b"plugin-editor.php" => on(post, &FILE_EDITOR_FORM),
        b"admin-ajax.php" if post => any(r, "action", |v| match v {
            b"edit-theme-plugin-file" => Some(&FILE_EDITOR),
            b"install-plugin" | b"activate-plugin" => Some(&AJAX_PLUGIN),
            _ => None,
        }),
        _ => None,
    }
}

/// `XSC.rest_leg`: that of a REST route, as WordPress matches one.
fn rest_leg(r: &Req, route: &[u8]) -> Option<&'static Leg> {
    let route = &route[..route.iter().rposition(|c| !b"/\\".contains(c))? + 1];
    let route = route.strip_suffix(b"\n").unwrap_or(route).to_ascii_lowercase();
    if route == b"/wp/v2/plugins" || route.starts_with(b"/wp/v2/plugins/") {
        return Some(&REST_PLUGINS);
    }
    match route.strip_prefix(b"/wp/v2/users")? {
        b"" => Some(&REST_USERS),
        b"/me" => names_account_field(r.all()).then_some(&REST_USERS),
        user => {
            let user = user.strip_prefix(b"/")?;
            let id = user.iter().take_while(|c| **c != b'/').count();
            if id > 0 && user[id..].starts_with(b"/application-passwords") {
                return Some(&REST_APP_PASSWORD);
            }
            (!user.is_empty() && user.iter().all(u8::is_ascii_digit)).then_some(&REST_USERS)
        }
    }
}

/// `XSC.names_account_field`: as a key, of JSON or of a form.
fn names_account_field(all: &[u8]) -> bool {
    ["email", "password", "roles", "username"].iter().any(|k| {
        memchr::memmem::find_iter(all, k).any(|i| {
            let rest = &all[i + k.len()..];
            match i.checked_sub(1).map(|i| all[i]) {
                None => rest.starts_with(b"="),
                Some(b'"') => rest.strip_prefix(b"\"").is_some_and(|v| {
                    v[v.iter().take_while(|&&c| lua_space(c)).count()..].starts_with(b":")
                }),
                Some(b'&' | b'?') => matches!(rest, [b'=' | b'[', ..]),
                _ => false,
            }
        })
    })
}

/// 503. The value: the screen it came from, or the one whose nonce it takes.
pub fn admin_action(r: &Req) -> Option<Said> {
    let login = "wordpress_logged_in_";
    if !has(r.cookie(), login) {
        return None;
    }
    let path = r.path();
    let screen_ = screen(path);
    let json = match screen_ {
        None => memchr::memmem::find(path, b"/wp-json/").map(|i| &path[i + 8..]),
        _ => None,
    };
    let routed = || !(r.query().is_empty() && r.body().is_empty()) && has(r.all(), "route");
    if screen_.is_none() && json.is_none() && !routed() {
        return None;
    }
    let dest = low(r, "sec-fetch-dest");
    let framed = matches!(&dest[..], b"iframe" | b"frame" | b"object" | b"embed");
    let scripted = !matches!(&dest[..], b"" | b"document");
    let at = |tag: Cow<'static, str>, s: &[u8]| Some(Said { tag, number: 0, value: Some(token(s)) });

    let mut leg = None;
    if let Some(s) = screen_ {
        if s == b"admin-ajax.php" && !(r.is_post() && r.may_have("plugin", true)) {
            return None;
        }
        leg = leg_of(r, s);
        if leg.is_none() && r.q.method.eq_ignore_ascii_case(b"get") {
            if !scripted || !is(&NONCES, s) || has(&low(r, "sec-purpose"), "prefetch") {
                return None;
            }
            if !framed {
                return at("NONCE_SCRAPE".into(), s);
            }
            // the one screen WordPress frames itself
            let info = || any(r, "tab", |v| (v == b"plugin-information").then_some(())).is_some();
            let own = s == b"plugin-install.php" && info();
            return if own { None } else { at("NONCE_FRAME".into(), s) };
        }
        if leg.is_none() && is(&FILES, s) {
            return None;
        }
    }
    if leg.is_none() {
        if json.is_none() && !routed() {
            return None;
        }
        let write = |m: &[u8]| WRITES.contains(&m);
        let writes = write(&r.q.method.to_ascii_lowercase())
            || write(&low(r, "x-http-method-override"))
            || any(r, "_method", |v| write(v).then_some(())).is_some();
        if !writes {
            return None;
        }
        leg = r.field("rest_route").find_map(|(_, v)| rest_leg(r, &v));
        leg = leg.or_else(|| rest_leg(r, json?));
    }
    let leg = leg?;
    let one = |how: &str| Some(Said { tag: format!("{}_{how}", leg.tag).into(), number: 0, value: None });
    if !leg.xhr && scripted {
        return one(if framed { "FRAME" } else { "SCRIPT" });
    }
    let site = low(r, "sec-fetch-site");
    if let Some(screens) = leg.from {
        let (host, referer) = (own_host(r), r.header("referer"));
        let mut none = referer.is_empty();
        if !host.is_empty() && url_host(referer).is_some_and(|h| h == host) {
            let rest = &referer[behind_scheme(referer).unwrap_or(0)..];
            let rest = &rest[rest.iter().position(|c| b"/?#".contains(c)).unwrap_or(rest.len())..];
            let end = memchr::memchr2(b'?', b'#', rest).unwrap_or(rest.len());
            let from = &rest[..end];
            if matches!(from, b"" | b"/") && rest.get(end) != Some(&b'?') {
                none = true; // a bare origin names no screen
            } else {
                let from = from.to_ascii_lowercase();
                let sent = screen(&from);
                if !sent.is_some_and(|s| is(screens, s)) {
                    return at(format!("{}_FROM", leg.tag).into(), sent.unwrap_or(b"front"));
                }
            }
        }
        if leg.xhr && none && site == b"same-origin" {
            return one("NO_REFERER");
        }
    }
    let unasked = || {
        !leg.xhr && low(r, "sec-fetch-mode") == b"navigate" && dest == b"document" && r.header("sec-fetch-user").is_empty()
    };
    match () {
        _ if site == b"cross-site" => one("CROSS_SITE"),
        _ if unasked() => one("NO_ACTIVATION"),
        _ => None,
    }
}

/// 530. Its lists: the words crawlers name themselves by; those of browsers inside apps;
/// and those of the apps whose links open in one. Number 1: such a browser.
pub fn cart_crawl(r: &Req, lists: &[List]) -> Option<Said> {
    const FIELD: &str = "add-to-cart";
    let get = [&b"get"[..], b"head"].iter().any(|m| r.q.method.eq_ignore_ascii_case(m));
    let seen = || r.query().len() > r.q.body_budget || has(r.all(), FIELD);
    if !get || r.query().is_empty() || !seen() {
        return None;
    }
    let mut adds = false;
    r.each_of(From::Query, |f| {
        adds = adds || &*php_name(&f.name) == FIELD.as_bytes() && f.value().iter().any(u8::is_ascii_digit);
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
