//! Checks of uploads and of a multipart body as a whole: the endpoints of plugins that keep
//! what they are sent (rules 10001 to 10003, 10014, 10016 and 10044) and what of PHP's own
//! reading of a body is attacked (10021, 10022, 10024, 10031 and 10033). Each was the function
//! of CFM's Lua that its text names (its `edge-native/0013-waf-cve-rules` says why each part is
//! there).

use std::ops::Range;

use memchr::memmem::find;

use crate::checks::Said;
use crate::fields::{self, AHEAD, BOUNDARY};
use crate::names;
use crate::origin::{low, own_host, url_host};
use crate::php;
use crate::plugins::{blank_line, climbs, exec_ext};
use crate::req::{has, Req};
use crate::texts::ARGS_READ;

const MULTIPART: &[u8] = b"multipart/form-data";

fn said(tag: &'static str) -> Option<Said> {
    Some(Said::tag(tag))
}

/// Rule 401 on this body, `detect_upload_filename`: a file a server may run.
fn runs(r: &Req) -> bool {
    let Some(body) = r.upload() else {
        return false;
    };
    if r.pay(15 * body.len()) && names::filenames(body).is_some() {
        return true;
    }
    let files = r.sent_as_parts();
    files.iter().filter_map(|p| p.filename.as_deref()).any(|name| r.pay(4 * name.len()) && names::filename(name).is_some())
}

/// Rule 414 on it, `detect_upload_archive_php`: a zip with such a name in it.
fn zips(r: &Req) -> bool {
    r.upload().is_some_and(|b| r.pay(4 * b.len()) && names::zip_entry(b).is_some())
}

/// Rule 402 on it, `detect_upload_content`: code in its first bytes.
fn holds_code(r: &Req) -> bool {
    let Some(body) = r.upload() else {
        return false;
    };
    let head = |at: Range<usize>| body[at.start..at.end.min(ARGS_READ)].to_ascii_lowercase();
    if !r.pay(16 * body.len().min(ARGS_READ)) {
        return false;
    }
    let b = head(0..body.len());
    let any = |s: &[u8], l: &[&str]| l.iter().any(|n| has(s, n));
    if any(&b, &["<?php", "<jsp:", "push graphic-context"]) || php::short_echo(&b) {
        return true;
    }
    let files = r.sent_as_parts();
    files.iter().filter(|p| p.filename.is_some()).map(|p| p.at.clone()).take_while(|at| at.start < ARGS_READ).any(|at| {
        // parts can stand inside one another
        let part = if r.pay(4 * (ARGS_READ - at.start)) { head(at) } else { return false };
        any(&part, &["$_get", "$_post", "$_request", "$_files", "$_server", "$_cookie"]) && php::opener_loose(&part)
    })
}

/// 10001, `detect_cve_simple_file_list_upload`.
pub fn file_list(r: &Req) -> Option<Said> {
    if !r.posted_body() {
        return None;
    }
    let to = |file: &str| has(r.path(), file);
    if to("/simple-file-list/ee-file-engine.php") {
        let (args, body) = r.heads();
        if exec_ext(&[&args, &b"&"[..], &body].concat()) {
            return said("RENAME_TO_PHP");
        }
    }
    (to("/simple-file-list/ee-upload-engine.php") && holds_code(r)).then(|| Said::tag("UPLOAD_PHP"))
}

/// Whether `word` is in the path or the query.
fn asked_for(r: &Req, word: &str) -> bool {
    has(r.path(), word) || r.pay(r.query().len()) && has(&r.query().to_ascii_lowercase(), word)
}

/// 10002, `detect_cve_joomla_jce_profile_import`.
pub fn jce_import(r: &Req) -> Option<Said> {
    let import = || asked_for(r, "profiles.import") || has(&r.heads().1, "profiles.import");
    (r.posted_body() && asked_for(r, "com_jce") && import() && runs(r)).then(|| Said::tag("PROFILE_IMPORT"))
}

/// 10014, `detect_cve_sppagebuilder_upload`.
pub fn page_builder(r: &Req) -> Option<Said> {
    let upload = || asked_for(r, "asset.upload") || has(&r.heads().1, "asset.upload");
    match () {
        _ if !(r.posted_body() && asked_for(r, "com_sppagebuilder") && upload()) => None,
        _ if runs(r) => said("PHP_FILENAME"),
        _ if zips(r) => said("PHP_IN_ZIP"),
        _ if holds_code(r) => said("PHP_CONTENT"),
        _ => None,
    }
}

/// The first bytes of the query and of the body of a POST to `admin-ajax.php` with this
/// action in them.
fn ajax(r: &Req, action: &str) -> Option<[Vec<u8>; 2]> {
    if !r.posted_body() || !has(r.path(), "admin-ajax.php") {
        return None;
    }
    let (args, body) = r.heads();
    (has(&args, action) || has(&body, action)).then_some([args, body])
}

/// 10003, `detect_cve_ninja_forms_fu_upload`.
pub fn ninja_forms(r: &Req) -> Option<Said> {
    let all = ajax(r, "nf_fu_upload")?.join(&b'&');
    if runs(r) {
        return said("UPLOAD_PHP");
    }
    fn up_to<'a>(s: &'a [u8], end: &[u8]) -> &'a [u8] {
        &s[..s.iter().take_while(|c| !end.contains(c)).count()]
    }
    let pair = find(&all, b"image_jpg=").map(|i| up_to(&all[i + 10..], b"&\r\n"));
    let part = |name: &[u8]| Some(up_to(&all[blank_line(&all, find(&all, name)? + name.len())?.1..], b"\r\n"));
    let to = [pair, part(b"name=\"image_jpg\""), part(b"name='image_jpg'")];
    let hit = to.into_iter().flatten().any(|v| climbs(v) || has(v, "..\\"));
    hit.then(|| Said::tag("TRAVERSAL"))
}

/// 10016, `detect_cve_elementor_pro_form_upload`.
pub fn elementor(r: &Req) -> Option<Said> {
    ajax(r, "elementor_pro_forms_send_form")?;
    runs(r).then(|| Said::tag("UPLOAD_PHP"))
}

/// 10044, `detect_cve_tatsu_font_upload`.
pub fn font_upload(r: &Req) -> Option<Said> {
    if !r.posted_body() || !has(r.path(), "admin-ajax.php") {
        return None;
    }
    let cut = r.body_cut();
    if !cut && !r.may_have("add_custom_font", true) {
        return None;
    }
    let (mut named, mut asked) = (false, false);
    r.field("action").for_each(|(_, v)| {
        named = true;
        asked |= *v == *b"add_custom_font";
    });
    let login = r.logged_in();
    match asked {
        true if zips(r) => said("PHP_IN_ZIP"),
        true => (!login).then(|| Said::tag("ANON")),
        false => (cut && !login && !named && zips(r)).then(|| Said::tag("CUT_PHP_IN_ZIP")),
    }
}

/// 10021, `detect_cve_php_multipart_oom`: parts that cost PHP memory without end.
pub fn costly(r: &Req) -> Option<Said> {
    if !r.multipart() || !r.pay(2 * r.body().len() + 8192) {
        return None;
    }
    let tag = fields::costly(r.body(), &fields::content_type(r.q.headers));
    tag.or_else(|| r.parts()?.over.then_some("OVERLAP")).map(Said::tag)
}

/// 10022, `detect_cve_php_multipart_no_length`.
pub fn unmeasured(r: &Req) -> Option<Said> {
    (r.q.body_unmeasured && r.is_post() && r.media() == MULTIPART).then(|| Said::tag("NO_CL"))
}

/// `same_site`: one of the two under the other, or both under one parent with a dot in it.
fn same_site(a: &[u8], b: &[u8]) -> bool {
    let under = |a: &[u8], b: &[u8]| a.strip_suffix(b).is_some_and(|a| a.ends_with(b"."));
    fn parent(h: &[u8]) -> Option<&[u8]> {
        let up = &h[memchr::memchr(b'.', h).filter(|&i| i > 0)? + 1..];
        // `^[^.]+%.(.+%..+)$`
        let dotted = up.len() > 2 && up[1..up.len() - 1].contains(&b'.');
        dotted.then_some(up)
    }
    a == b || under(a, b) || under(b, a) || parent(a).is_some_and(|p| parent(b) == Some(p))
}

/// 10024, `detect_cve_php_upload_progress`: the field PHP's upload progress is told by, and
/// what the browser says of where the form stands.
pub fn upload_progress(r: &Req) -> Option<Said> {
    let named = |n: &Vec<u8>| n.eq_ignore_ascii_case(b"php_session_upload_progress");
    if !r.multipart() || !r.parts()?.parts.iter().filter_map(|p| p.name.as_ref()).any(named) {
        return None;
    }
    let host = own_host(r);
    let (referer, origin) = (url_host(r.header("referer")), url_host(r.header("origin")));
    let site = low(r, "sec-fetch-site");
    let near = matches!(&site[..], b"same-origin" | b"same-site");
    if !host.is_empty() {
        let from = |of: &dyn Fn(&[u8]) -> bool| [&referer, &origin].into_iter().flatten().any(|h| of(h));
        if from(&|h| h == host) {
            return said(if near { "SAME_SITE" } else { "NO_FETCH_METADATA" });
        }
        let hidden = near && referer.is_none() && low(r, "origin") == b"null";
        if hidden || site == b"same-site" && from(&|h| same_site(h, &host)) {
            return said("SAME_SITE");
        }
    }
    said(if referer.is_some() || origin.is_some() { "XSITE" } else { "NO_REFERER" })
}

/// `PHP2611.fcgi_begin`: a FastCGI record that begins a request, and one with its parameters
/// behind it.
fn begins_request(b: &[u8]) -> bool {
    memchr::memmem::find_iter(b, b"\0\x08").any(|z| {
        let Some(s) = z.checked_sub(4) else {
            return false;
        };
        let is = |i: usize, of: &dyn Fn(u8) -> bool| b.get(s + i).is_some_and(|&c| of(c));
        let head = is(0, &|c| c >= 1) && is(1, &|c| c == 1) && is(8, &|c| c == 0) && is(9, &|c| (1..=3).contains(&c));
        head && {
            let next = 16 + usize::from(b[s + 6]);
            is(next, &|c| c >= 1) && is(next + 1, &|c| c == 4)
        }
    })
}

/// `PHP2611.fcgi_param`: one of these behind its length, and that of its value.
fn has_param(b: &[u8]) -> bool {
    ["SCRIPT_FILENAME", "PATH_TRANSLATED", "PHP_ADMIN_VALUE", "REMOTE_ADDR"].iter().any(|n| {
        memchr::memmem::find_iter(b, n).any(|i| {
            let long = |of: usize| i >= of && usize::from(b[i - of]) == n.len();
            long(2) && b[i - 1] < 128 || long(5) && b[i - 4] >= 128
        })
    })
}

/// 10031, `detect_cve_php_fpm_smuggle`.
pub fn smuggled(r: &Req) -> Option<Said> {
    let b = r.body();
    if !r.posted_body() || !r.pay(b.len()) {
        return None;
    }
    match () {
        _ if begins_request(b) => said("FCGI_BEGIN_REQUEST"),
        _ if has_param(b) => said("FCGI_PARAMS"),
        _ => None,
    }
}

/// 10033, `detect_cve_php_multipart_desync`: a body PHP stops reading before its end. The
/// number: how many bytes it leaves.
pub fn unread_rest(r: &Req) -> Option<Said> {
    let b = r.body();
    if !r.multipart() || b.iter().all(|&c| php::space(c)) {
        return None;
    }
    let ct = fields::content_type(r.q.headers);
    let Some(boundary) = fields::boundary(&ct) else {
        return said("NO_BOUNDARY");
    };
    if boundary.len() > BOUNDARY {
        return said("BOUNDARY_TOO_LARGE");
    }
    let rest = &b[r.parts()?.garbled?..];
    if r.body_cut() {
        return said("GARBLED_STOP_TRUNC");
    }
    let trim = |s: &'_ [u8]| s.iter().rposition(|&c| c > b' ').map_or(0, |i| i + 1);
    let rest = &rest[..trim(rest)];
    let close = [b"--", boundary, b"--"].concat();
    let rest = rest.strip_suffix(&close[..]).map_or(rest, |s| &s[..trim(s)]);
    let number = rest.len() as u32;
    let tag = if rest.len() > AHEAD { "GARBLED_STOP" } else { "GARBLED_STOP_SMALL" };
    (number > 0).then(|| Said { number, ..Said::tag(tag) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites() {
        for (a, b, want) in [
            ("a.gr", "a.gr", true),
            ("www.a.gr", "a.gr", true),
            ("a.gr", "b.gr", false),
            ("x.a.gr", "y.a.gr", true),
            ("x.a.gr", "x.b.gr", false),
            ("xa.gr", "a.gr", false),
            (".a.gr", ".b.gr", false),
        ] {
            assert_eq!(same_site(a.as_bytes(), b.as_bytes()), want, "{a} {b}");
            assert_eq!(same_site(b.as_bytes(), a.as_bytes()), want, "{b} {a}");
        }
    }
}
