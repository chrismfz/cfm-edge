//! Column 16: which fields a form that sends mail or makes an account was posted with (`log-cfm.lua`
//! `form_field`). Names, never a value.

use cfm_waf::fields::{php_name, From, Posted};
use cfm_waf::Asked;

use crate::{auth, has, path, some, trim_start, Request, HEADERS};

const FIELDS: [&str; 20] = [
    "email", "log", "login", "message", "ne", "nn", "password", "pwd", "register", "subject", "user_email", "user_login", "user_pass",
    "username", "woocommerce-login-nonce", "woocommerce-lost-password-nonce", "woocommerce-register-nonce", "your-email", "your-message",
    "your-name",
];
const PATH_WORDS: [&str; 20] = [
    "regist", "signup", "sign-up", "account", "password", "forgot", "pwreset", "contact", "kontakt", "epikoinonia", "epikinonia",
    "επικοινωνία", "λογαριασμ", "feedback", "profiles-add", "reset", "eggrafi", "εγγραφ", "send", "mail.php",
];
const QUERY_WORDS: [&str; 12] = [
    "regist", "account", "password", "forgotten", "recover", "contact", "profiles.add", "action=tnp", "na=s", "na=ajaxsub", "action=rp",
    "reset",
];
/// `admin-ajax.php`'s actions that send a form a person filled in.
const ACTIONS: [&str; 9] = [
    "wpforms_submit", "forminator_submit_form_custom-forms", "nf_ajax_submit", "fluentform_submit", "frm_entries_create",
    "everest_forms_ajax_form_submission", "kb_process_ajax_submit", "kb_process_advanced_form_submit",
    "user_registration_user_form_submit",
];
const QUERY_MAX: usize = 512;
const MAX: usize = 240;
const BODY_MAX: usize = 65536;

fn listed(a: &[u8]) -> Option<&'static str> {
    ACTIONS.into_iter().find(|l| l.as_bytes() == a)
}

/// Whether the address alone makes it a form, and whether it is WordPress's `admin-ajax.php`.
fn gate(uri: &[u8]) -> (bool, bool) {
    let path = path(uri);
    let ajax = path.ends_with(b"/wp-admin/admin-ajax.php");
    if PATH_WORDS.iter().any(|w| has(&path, w)) {
        return (true, ajax);
    }
    let Some(at) = uri.iter().position(|&c| c == b'?') else { return (false, ajax) };
    let q = &uri[at + 1..];
    let q = &q[..q.iter().position(|&c| c == b'#').unwrap_or(q.len()).min(QUERY_MAX)];
    let mut q = if q.contains(&b'%') { cfm_waf::form::decode(q).into_owned() } else { q.to_vec() };
    q.make_ascii_lowercase();
    if QUERY_WORDS.iter().any(|w| has(&q, w)) {
        return (true, ajax);
    }
    let action = |p: &[u8]| p.strip_prefix(b"action=").map(<[u8]>::to_vec);
    let last = q.split(|&c| c == b'&').filter_map(action).last();
    (ajax && last.is_some_and(|a| listed(&a).is_some()), ajax)
}

pub fn column(r: &dyn Request) -> Option<Vec<u8>> {
    if r.var("request_method")? != b"POST" {
        return None;
    }
    let (gated, ajax_page) = gate(some(r, "request_uri")?);
    if !gated && !ajax_page {
        return None;
    }
    let headers = r.headers();
    let first = |name: &str| headers.iter().take(HEADERS).find(|h| h.0.eq_ignore_ascii_case(name.as_bytes())).map(|h| h.1);
    let ct = trim_start(first("content-type").unwrap_or(b""));
    let mt = ct[..ct.iter().position(|&c| c == b';' || crate::space(c)).unwrap_or(ct.len())].to_ascii_lowercase();
    let json = mt == b"application/json" || mt.ends_with(b"+json");
    let script = first("sec-fetch-mode").is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case(b"navigate"));
    let ajax = json || first("x-requested-with").is_some() || script;

    let (mut read, mut names, mut action) = (false, [false; FIELDS.len()], None);
    let body = if headers.len() <= HEADERS { r.body(BODY_MAX) } else { None };
    if let Some(body) = body.filter(|b| !b.is_empty() && b.len() <= BODY_MAX) {
        read = true;
        let asked = Asked { method: b"POST", body: Some(&body), headers: &headers, ..Asked::default() };
        let mut actions: Vec<Vec<u8>> = Vec::new();
        for f in Posted::of(&asked).each(&asked).filter(|f| f.from == From::Body) {
            let name = php_name(&f.name).to_ascii_lowercase();
            if let Some(i) = FIELDS.iter().position(|n| n.as_bytes() == name) {
                names[i] = true;
            } else if ajax_page && name == b"action" {
                actions.push(f.value().into_owned());
            }
        }
        if let Some((a, more)) = actions.split_first() {
            action = listed(a).filter(|_| more.iter().all(|m| m == a));
        }
    }
    if !gated && action.is_none() {
        return None;
    }
    let bit = |b: bool| if b { '1' } else { '0' };
    let mut v = format!("b={};ac={};aj={};j={}", bit(read), bit(auth::wp_logged_in(&r.set_cookies()).0), bit(ajax), bit(json));
    if let Some(a) = action {
        v.push_str(";aa=");
        v.push_str(a);
    }
    v.push_str(";f=");
    let sent: Vec<&str> = FIELDS.iter().zip(names).filter(|n| n.1).map(|n| *n.0).collect();
    v.push_str(&sent.join(","));
    v.truncate(MAX);
    Some(v.into_bytes())
}
