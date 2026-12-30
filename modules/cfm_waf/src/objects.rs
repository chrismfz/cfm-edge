//! Rules 329 and 333: a PHP object in a request (`detect_php_object_injection` of CFM's
//! `cfm_waf_detectors.lua`), but for the two that Joomla's own updates send
//! (`is_akeeba_restore_endpoint`, `is_joomla_autoupdate_request`), and the one in the file of WP
//! All Import's upload (`is_wp_all_import_upload`).

use crate::checks::Said;
use crate::fields::{php_name, From, Posted, READS};
use crate::req::{has, Req};
use crate::tf::{lua_base64, lua_normalize};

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

/// WP All Import's own file upload, a shop's product export with serialized meta in its cells: a
/// POST to `wp-admin/admin.php?page=pmxi-admin-settings&action=upload` whose object stands inside
/// an uploaded file and nowhere else. WordPress asks for the login and the nonce before the
/// plugin sees it. Kept narrow, since the edge cannot check the login: the exact script, in the
/// document root or one directory below it (a front controller that routes on the path's segments
/// needs more of them in front to reach an upload), one `page` and one `action`, and an
/// object in the query, in a field or in a file's name still counts.
fn all_import(r: &Req) -> bool {
    let path = r.sent_path();
    let dir = path.strip_suffix(b"/wp-admin/admin.php").map(|d| d.strip_prefix(b"/").unwrap_or(d));
    let word = |d: &[u8]| d.iter().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(c));
    if !has(r.query(), "pmxi-admin-settings") || !dir.is_some_and(word) || path.starts_with(b"//") {
        return false;
    }
    let (mut page, mut action) = (Vec::new(), Vec::new());
    r.each_of(From::Query, |f| match &php_name(&f.name).to_ascii_lowercase()[..] {
        b"page" => page.push(f.value().into_owned()),
        b"action" => action.push(f.value().into_owned()),
        _ => {}
    });
    if page != [b"pmxi-admin-settings"] || action != [b"upload"] || !r.multipart() || !r.pay(READS * r.body().len()) {
        return false;
    }
    // everything but what the files hold
    let (body, mut rest, mut from) = (r.body(), Vec::new(), 0);
    for p in r.parts().iter().flat_map(|p| &p.parts).filter(|p| p.filename.is_some()) {
        if p.at.start >= from {
            rest.extend_from_slice(&body[from..p.at.start]);
            rest.push(b'\n');
            from = p.at.end;
        }
    }
    rest.extend_from_slice(&body[from..]);
    let q = r.query();
    // of a body without a file that is all of it, object and all
    !object(&lua_normalize(&[q, &rest].join(&b'&'))) && !encoded(q) && !encoded(&rest)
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
    (!restores(r.path()) && !autoupdate(r) && !(login && all_import(r))).then(|| Said::tag(tag))
}
