//! Did this request change the site? For a site whose pages are to go when its owner saves
//! (NATIVE-CACHE.md, "Auto-purge"). WordPress and WooCommerce, by the paths they save through;
//! what changes the database by itself (cron, the command line, `admin-ajax.php`, which does not
//! say what it did) is not seen, so the lifetime of a copy stays its limit.
//!
//! Whoever fakes such a request empties a cache, and shows nobody anything.

use crate::{COOKIES_MAX, has, key, name_of};

/// What is read of a request and its answer.
#[derive(Default, Clone, Copy, Debug)]
pub struct Done<'a> {
    pub method: &'a [u8],
    /// decoded, without the query
    pub path: &'a [u8],
    pub args: &'a [u8],
    pub cookie: &'a [u8],
    pub authorization: &'a [u8],
    pub status: u16,
    /// the answer's `Location`
    pub location: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrote {
    No,
    /// the owner, or a program of theirs
    Saved,
    /// a customer placed an order (the stock changes), or tried to
    Ordered,
}

/// Admin pages that change no page of the site, or do not say whether they did.
const NOT_A_SAVE: [&[u8]; 3] = [b"admin-ajax.php", b"admin-post.php", b"async-upload.php"];
/// What the REST API saves of a site: WordPress' own objects, WooCommerce's, and several at once.
const REST: [&[u8]; 3] = [b"/wp/v2/", b"/wc/v", b"/batch/v1"];

pub fn wrote(d: &Done) -> Wrote {
    if !matches!(d.method, b"POST" | b"PUT" | b"PATCH" | b"DELETE") || !(200..400).contains(&d.status) {
        return Wrote::No;
    }
    let rest = after(d.path, b"/wp-json").map(<[u8]>::to_vec).or_else(|| rest_route(d.args));
    if let Some(route) = rest {
        let ok = d.status < 300;
        if ok && route.starts_with(b"/wc/store/") && route.ends_with(b"/checkout") && cookie(d.cookie, b"wp_woocommerce_session_") {
            return Wrote::Ordered;
        }
        // an editor's draft copy each minute, and its own settings
        let same = has(&route, b"/autosaves") || route.starts_with(b"/wp/v2/users/me") || route.starts_with(b"/wp/v2/block-renderer");
        let theirs = REST.iter().any(|r| route.starts_with(r)) && !same;
        let known = !d.authorization.is_empty() || has(d.args, b"consumer_key=") || logged_in(d.cookie);
        return if ok && theirs && known { Wrote::Saved } else { Wrote::No };
    }
    if let Some(page) = after(d.path, b"/wp-admin/") {
        let login = has(d.location, b"wp-login.php"); // the cookie was not good
        let save = page.ends_with(b".php") && !NOT_A_SAVE.iter().any(|n| page.ends_with(n));
        return if save && !login && logged_in(d.cookie) { Wrote::Saved } else { Wrote::No };
    }
    let checkout = d.args.split(|&c| c == b'&').any(|a| a == b"wc-ajax=checkout");
    if d.status == 200 && checkout && cookie(d.cookie, b"wp_woocommerce_session_") { Wrote::Ordered } else { Wrote::No }
}

/// What follows the first `what` in a path.
fn after<'a>(path: &'a [u8], what: &[u8]) -> Option<&'a [u8]> {
    path.windows(what.len()).position(|w| w == what).map(|i| &path[i + what.len()..])
}

/// `?rest_route=/wp/v2/…`, how a site without pretty addresses is asked.
fn rest_route(args: &[u8]) -> Option<Vec<u8>> {
    let v = args.split(|&c| c == b'&').find_map(|a| a.strip_prefix(b"rest_route="))?;
    crate::policy::path(v)
}

fn logged_in(header: &[u8]) -> bool {
    cookie(header, b"wordpress_logged_in_") || cookie(header, b"wordpress_sec_")
}

/// Is there a cookie whose name starts so?
fn cookie(header: &[u8], start: &[u8]) -> bool {
    header.len() <= COOKIES_MAX
        && header.split(|&c| c == b';').filter_map(name_of).any(|n| n.len() <= 256 && key(n).starts_with(start))
}
