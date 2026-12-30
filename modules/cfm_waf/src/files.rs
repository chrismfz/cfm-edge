//! The uploaded files of a request on which a rule has hit, for CFM's Lua, which has no reader of
//! its own (`cfm_waf_upload_v1`): what the file is called, for the log, and whether a hit that
//! only chance may have made stands on WordPress's own media upload. It decides nothing, and
//! nothing here is asked of a request without a hit.

use std::borrow::Cow;

use crate::fields::{content_type, media, parts, php_name, Parts, Posted};
use crate::names;
use crate::request::Asked;
use crate::rules::trim_ows;

fn files(p: &Parts) -> impl Iterator<Item = (&[u8], &crate::fields::Part)> {
    p.parts.iter().filter_map(|p| Some((p.filename.as_deref()?, p)))
}

/// The parts of the body, whatever PHP would make of its type.
fn read(q: &Asked) -> Parts {
    parts(q.body.unwrap_or(b""), &content_type(q.headers))
}

/// The name rule 401 refuses, as it was sent.
pub fn refused<'a>(q: &Asked<'a>) -> Option<Cow<'a, [u8]>> {
    if let Some((_, name)) = names::refused(q.body?) {
        return Some(Cow::Borrowed(name));
    }
    let p = read(q);
    let name = files(&p).find(|(name, _)| names::filename(name).is_some())?.0;
    Some(Cow::Owned(name.to_vec()))
}

/// The name in a zip that rule 414 refuses.
pub fn zipped<'a>(q: &Asked<'a>) -> Option<Cow<'a, [u8]>> {
    names::zipped(q.body?).map(|(_, name)| Cow::Borrowed(name))
}

/// The name of the uploaded file that the body's byte `at` is in.
pub fn at(q: &Asked, at: usize) -> Option<Vec<u8>> {
    let p = read(q);
    let (name, part) = files(&p).find(|(_, p)| p.at.end >= at)?;
    (part.at.start <= at).then(|| name.to_vec())
}

/// WordPress's media upload, at the root or up to two directories down: the raw path exactly,
/// with no `%`, `//` or `.` in front of it. True: the REST route, false: the form's.
fn page(path: &[u8]) -> Option<bool> {
    let dir = |c: &u8| c.is_ascii_alphanumeric() || b"_-".contains(c);
    let mut rest = path;
    for _ in 0..=2 {
        if rest == b"/wp-admin/async-upload.php" {
            return Some(false);
        }
        if let Some(r) = rest.strip_prefix(b"/wp-json/wp/v2/media") {
            let id = r.strip_prefix(b"/").and_then(|r| r.strip_suffix(b"/sideload"));
            if r.is_empty() || id.is_some_and(|id| !id.is_empty() && id.iter().all(u8::is_ascii_digit)) {
                return Some(true);
            }
        }
        let name = rest.strip_prefix(b"/")?;
        let n = name.iter().take_while(|c| dir(c)).count();
        if n == 0 {
            return None;
        }
        rest = &name[n..];
    }
    None
}

/// What WordPress keeps as it was sent and a server never runs.
const MEDIA: [&str; 28] = [
    "jpg", "jpeg", "jpe", "png", "gif", "webp", "avif", "heic", "heif", "ico", "tif", "tiff", "pdf", "mp3", "m4a", "ogg", "oga",
    "wav", "flac", "mp4", "m4v", "mov", "webm", "ogv", "mkv", "doc", "xls", "ppt",
];
const RTF: &[u8] = b"rtf";

fn is_media(name: &[u8]) -> bool {
    let Some(dot) = name.iter().rposition(|&c| c == b'.') else {
        return false;
    };
    let ext = name[dot + 1..].to_ascii_lowercase();
    ext == RTF || MEDIA.iter().any(|m| m.as_bytes() == ext)
}

/// Whether the request is an upload to WordPress's media library in the shape WordPress's own
/// pages send it, with nothing but files of a media extension: a `wordpress_logged_in_*` cookie, and
///   - `/wp-admin/async-upload.php`: a `_wpnonce` field and the file in `async-upload`;
///   - `/wp-json/wp/v2/media` and `/wp-json/wp/v2/media/<id>/sideload`: an `X-WP-Nonce` header and
///     the file in `file`. The second takes an image's small sizes, which the browser makes and
///     sends one by one since WordPress 7.1.
///
/// WordPress's own code there refuses who may not upload files and keeps a file only under an
/// allowed extension. The edge cannot tell that the site runs WordPress: on one whose front
/// controller takes every path and stores uploads without a login, a sender who forges all this
/// has it too, which is why it is asked only of a hit that chance may have made. WordPress takes a REST
/// route from a `rest_route` parameter before the path, so there may be none.
pub fn wordpress_media(q: &Asked) -> bool {
    let raw = q.raw_uri.unwrap_or(b"");
    let (path, query) = match memchr::memchr(b'?', raw) {
        Some(i) => (&raw[..i], &raw[i + 1..]),
        None => (raw, &b""[..]),
    };
    let Some(rest) = page(path) else {
        return false;
    };
    let cookie = q.cookie.unwrap_or(b"").to_ascii_lowercase();
    if memchr::memmem::find(&cookie, b"wordpress_logged_in_").is_none() || media(&content_type(q.headers)) != b"multipart/form-data" {
        return false;
    }
    let q = Asked { query: Some(query), ..*q };
    let posted = Posted::of(&q);
    let Posted::Multipart(p) = &posted else {
        return false;
    };
    let field = if rest { &b"file"[..] } else { b"async-upload" };
    let fine = |(name, p): (&[u8], &crate::fields::Part)| p.name.as_deref() == Some(field) && is_media(name);
    if p.over || files(p).next().is_none() || !files(p).all(fine) {
        return false;
    }
    if posted.each(&q).any(|f| php_name(&f.name).eq_ignore_ascii_case(b"rest_route")) {
        return false;
    }
    if !rest {
        return p.parts.iter().any(|p| p.filename.is_none() && p.name.as_deref() == Some(b"_wpnonce"));
    }
    let mut nonces = q.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(b"x-wp-nonce")).map(|h| trim_ows(h.1)).peekable();
    let hex = |v: &[u8]| !v.is_empty() && v.iter().all(u8::is_ascii_hexdigit);
    nonces.peek().is_some() && nonces.all(hex)
}
