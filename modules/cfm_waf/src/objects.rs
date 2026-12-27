//! Rules 329 and 333: a PHP object in a request (`detect_php_object_injection` of CFM's
//! `cfm_waf_detectors.lua`), but for the two that Joomla's own updates send
//! (`is_akeeba_restore_endpoint`, `is_joomla_autoupdate_request`).

use crate::checks::Said;
use crate::fields::Posted;
use crate::req::{has, Req};
use crate::tf::lua_base64;

fn digits(s: &[u8]) -> usize {
    s.iter().take_while(|c| c.is_ascii_digit()).count()
}

/// Whether `<letter>:<digits><end>` stands in it, the letter one of these.
fn mark(s: &[u8], letters: &[u8], colon: &str, end: &str) -> bool {
    memchr::memmem::find_iter(s, colon).any(|i| {
        let rest = &s[i + colon.len()..];
        let n = digits(rest);
        i > 0 && letters.contains(&s[i - 1]) && n > 0 && rest[n..].starts_with(end.as_bytes())
    })
}

/// `_has_php_object_marker`, of a lowercase text.
fn object(s: &[u8]) -> bool {
    mark(s, b"oc", ":", ":\"") || mark(s, b"oc", "%3a", "%3a%22")
}

/// One in base64.
fn encoded(s: &[u8]) -> bool {
    let mut from = 0;
    while let Some(i) = memchr::memmem::find(&s[from..], b"zo").map(|i| from + i) {
        // read only behind one that opens it: once, then
        let opens = i > from && b"TQ".contains(&s[i - 1]);
        let letter = |c: &&u8| c.is_ascii_alphanumeric() || b"+/".contains(c);
        let letters = if opens { s[i + 2..].iter().take_while(letter).count() } else { 0 };
        if letters == 0 {
            from = i + 1;
            continue;
        }
        let mut end = i + 2 + letters;
        end += s[end..].iter().take_while(|&&c| c == b'=').count();
        let v = &s[i - 1..end];
        from = end;
        if v.len() >= 12 && lua_base64(v, false).is_some_and(|d| object(&d.to_ascii_lowercase())) {
            return true;
        }
    }
    false
}

/// Joomla's and Akeeba's own extraction scripts.
fn restores(path: &[u8]) -> bool {
    let (restore, last) = (has(path, "restore.php"), has(path, "finalisation.php"));
    has(path, "com_joomlaupdate/") && (has(path, "extract.php") || restore || last)
        || has(path, "com_akeeba") && (restore || last)
}

/// `_has_serialized_gadget`: an object, an enum or a reference.
fn gadget(s: &[u8]) -> bool {
    let s = s.to_ascii_lowercase();
    mark(&s, b"ocer", ":", ":\"") || mark(&s, b"r", ":", ";")
}

/// `_serialized_objects_only`: every object in it is one of these.
fn only(s: &[u8], classes: &[&[u8]]) -> bool {
    if mark(s, b"Ee", ":", ":\"") || mark(s, b"Rr", ":", ";") {
        return false;
    }
    memchr::memchr_iter(b':', s).filter(|&i| i > 0 && b"OoCc".contains(&s[i - 1])).all(|i| {
        let rest = &s[i + 1..];
        if !rest.first().is_some_and(|c| c.is_ascii_digit() || b"+-".contains(c)) {
            return true;
        }
        let d = digits(rest);
        let n = rest[..d].iter().fold(0usize, |n, c| n.saturating_mul(10).saturating_add(usize::from(c - b'0')));
        let name = rest[d..].strip_prefix(b":\"").filter(|_| d > 0);
        let name = name.and_then(|v| v.split_at_checked(n)).filter(|(_, v)| v.starts_with(b"\""));
        name.is_some_and(|(name, _)| classes.iter().any(|c| name.eq_ignore_ascii_case(c)))
    })
}

/// Base64 that every reader reads alike.
fn canonical(v: &[u8]) -> Option<Vec<u8>> {
    let end = v.strip_suffix(b"==").or(v.strip_suffix(b"=")).unwrap_or(v);
    let fine = v.len() % 4 == 0 && end.iter().all(|c| c.is_ascii_alphanumeric() || b"+/".contains(c));
    fine.then(|| lua_base64(v, false)).flatten()
}

/// `is_joomla_autoupdate_request`: nothing in it but what its extract.php reads, and no
/// object but its own.
fn autoupdate(r: &Req) -> bool {
    let (query, body) = (r.query(), r.body());
    if !has(query, "jautoupdate") || !r.sent_path().ends_with(b"/index.php") {
        return false;
    }
    if r.q.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(b"content-length")).count() > 1 {
        return false;
    }
    let length = r.length();
    if !body.is_empty() || length.is_some_and(|n| n > 0) {
        let form = has(&r.header("content-type").to_ascii_lowercase(), "application/x-www-form-urlencoded");
        if length != Some(body.len() as u64) || !form {
            return false;
        }
    }
    if !r.pay(12 * (query.len() + body.len())) {
        return false;
    }
    let mut routed = false;
    for f in Posted::Nothing.each(r.q) {
        if &*f.name == b"jautoupdate" {
            routed = !matches!(&*f.value(), b"" | b"0");
        }
    }
    const NAMES: [&[u8]; 4] = [b"jautoupdate", b"password", b"instance", b"task"];
    let mut seen = [false; 4];
    let fine = |f: crate::fields::Field| {
        let Some(n) = NAMES.iter().position(|n| *n == &*f.name) else {
            return false;
        };
        let v = f.value();
        !std::mem::replace(&mut seen[n], true)
            && match n {
                2 => canonical(&v).is_some_and(|d| only(&d, &[b"zipextraction", b"stdclass"])),
                3 => matches!(&*v, b"startExtract" | b"stepExtract" | b"finalizeUpdate"),
                _ => !(gadget(&v) || canonical(&v).is_some_and(|d| gadget(&d))),
            }
    };
    routed && Posted::Form.each(r.q).all(fine) && seen[3]
}

/// Of a WordPress login (333), or of anyone else (329).
pub fn injected(r: &Req, login: bool) -> Option<Said> {
    if r.logged_in() != login {
        return None;
    }
    let (query, body) = (r.query(), r.body());
    if !r.pay(4 * (query.len() + body.len())) {
        return None;
    }
    let tag = match () {
        _ if object(r.all()) => "PLAIN",
        _ if encoded(query) || encoded(body) => "BASE64",
        _ => return None,
    };
    (!restores(r.path()) && !autoupdate(r)).then(|| Said::tag(tag))
}
