//! What a client does at a site's login and at WordPress's XML-RPC: rules 501 (a password sent),
//! 502 (`wp-login.php` probed), 510 and 511 (what is called) and 512 (that something is). They were
//! Lua in CFM until 2026-12-29: `tests/frozen_login.lua` and `frozen_body.lua` say what is read,
//! and why so.
//!
//! 501 and 512, and 502 of a HEAD, say that a request **counts**, and as what. How many of a
//! client's do in a window is another question ([`crate::rate`]), and CFM asks it.

use memchr::memmem;

use crate::checks::Said;
use crate::fields::From;
use crate::req::{has, Req};
use crate::texts::ARGS_READ;
use crate::tf::{json_unescape_ascii, lua_normalize, lua_space};

fn said(tag: &'static str, number: u32) -> Option<Said> {
    Some(Said { number, ..Said::tag(tag) })
}

/// Which login a POST is to, and whether nothing else is done there. CFM's access log has the same
/// list (`auth_endpoint_tag`, `cfm_waf_detectors.lua`): change the two together.
pub fn endpoint(path: &[u8]) -> Option<(&'static str, bool)> {
    let is = |s| has(path, s);
    Some(match () {
        _ if is("/wp-login.php") => ("AUTH_WP_LOGIN", true),
        _ if is("phpmyadmin") => ("AUTH_PHPMYADMIN", false),
        _ if is("/xmlrpc.php") => ("AUTH_WP_XMLRPC", false),
        _ if is("/user/login") => ("AUTH_DRUPAL_LOGIN", true),
        _ if is("/administrator/index.php") => ("AUTH_JOOMLA_ADMIN", false),
        _ if is("/admin") && (is("login") || is("auth")) => ("AUTH_MAGENTO_ADMIN", true),
        _ if is("/admin/") && is("index.php") => ("AUTH_OPENCART_ADMIN", false),
        _ if is("/login") => ("AUTH_LOGIN_POST", true),
        _ => return None,
    })
}

/// A password's key in a JSON text, in lowercase.
fn json_password(b: &[u8]) -> bool {
    ["\"pass\"", "\"password\"", "\"pwd\"", "\"passwd\""].iter().any(|k| {
        let mut from = 0;
        while let Some(at) = memmem::find(&b[from..], k.as_bytes()) {
            let after = from + at + k.len();
            if b[after..].iter().find(|&&c| !lua_space(c)) == Some(&b':') {
                return true;
            }
            from = after - 1; // the quote that ends one may begin the next
        }
        false
    })
}

/// Rule 501: a POST that sends a password to a login. The tag: which kind of login.
pub fn login(r: &Req) -> Option<Said> {
    const MAGENTO: &str = "AUTH_MAGENTO_ADMIN";
    if !r.is_post() || r.q.body_unread {
        return None;
    }
    let (path, body) = (r.path(), r.body());
    let (tag, only) = match endpoint(path) {
        Some(t) => t,
        // an admin's save too: only the fields tell
        None if has(path, "/admin/") || path.ends_with(b"/admin") => ("", false),
        None => return None,
    };
    if tag == "AUTH_WP_XMLRPC" {
        return None; // 510 to 512
    }
    let start = |v: &[u8]| v.iter().position(|&c| c != 0 && !lua_space(c)).unwrap_or(v.len());
    let route = |v: &[u8]| v[start(v)..].get(..12).is_some_and(|v| v.eq_ignore_ascii_case(b"common/login"));
    let query = |name| r.field(name).filter(|f| f.0 == From::Query).map(|f| f.1);
    if r.body_cut() {
        let only = only || tag == "AUTH_OPENCART_ADMIN" && query("route").any(|v| route(&v));
        return if only { said(tag, 0) } else { None };
    }
    if body.is_empty() {
        return None;
    }
    // Drupal reads the body by it, whatever its type
    if tag == "AUTH_DRUPAL_LOGIN" && query("_format").next().is_some() {
        return said(tag, 0);
    }
    let sent = |name| r.field(name).filter(|f| f.0 == From::Body).count();
    if tag.is_empty() {
        return if sent("login") >= 2 { said(MAGENTO, 0) } else { None };
    }
    let named = ["pwd", "pass", "passwd", "password", "pma_password"].iter().any(|n| sent(n) > 0);
    let json = || {
        let open = body.iter().find(|&&c| !lua_space(c)) == Some(&b'{');
        (open || has(&r.media(), "json"))
            && r.pay(8 * body.len())
            && json_password(&json_unescape_ascii(body).to_ascii_lowercase())
    };
    if named || sent("login") >= 2 || json() { said(tag, 0) } else { None }
}

/// Rule 502: `wp-login.php` asked for as no browser does. The number: 0, a HEAD that only
/// counts.
pub fn wp_login(r: &Req) -> Option<Said> {
    if !has(r.path(), "/wp-login.php") {
        return None;
    }
    let ua = r.header("user-agent");
    if r.is_post() {
        return if ua.is_empty() && r.header("referer").is_empty() { said("AUTH_WP_LOGIN_NO_UA_REF", 1) } else { None };
    }
    if !r.q.method.eq_ignore_ascii_case(b"head") {
        return None;
    }
    const TOOLS: [&str; 7] = ["sqlmap", "nikto", "nmap", "masscan", "curl/", "python-requests", "wget/"];
    let low = ua.to_ascii_lowercase();
    let alone = ua.is_empty() || r.header("accept").is_empty() || TOOLS.iter().any(|t| has(&low, t));
    said("AUTH_WP_LOGIN_HEAD", u32::from(alone))
}

/// `is_known_legit_xmlrpc` but for the address, which CFM looks at: it says it is Jetpack.
fn jetpack(r: &Req) -> bool {
    let low = |s: &[u8]| lua_normalize(&s[..s.len().min(ARGS_READ)]);
    let ua = r.header("user-agent").to_ascii_lowercase();
    has(&low(r.query()), "for=jetpack") || has(&low(r.body()), "jetpack") || has(&ua, "jetpack") || has(&ua, "wordpress.com")
}

/// The numbers of 510, 511 and 512, added up: it says it is Jetpack ...
const JETPACK: u32 = 2;
/// ... and (511) the method WordPress calls is `pingback.ping`, as far as it can be seen.
const REAL: u32 = 1;

fn rpc(r: &Req) -> bool {
    r.is_post() && has(r.path(), "/xmlrpc.php") && r.pay(8 * ARGS_READ)
}

fn flags(r: &Req, real: bool) -> u32 {
    let who = if jetpack(r) { JETPACK } else { 0 };
    if real { who | REAL } else { who }
}

/// Rule 512: a POST to XML-RPC.
pub fn xmlrpc_post(r: &Req) -> Option<Said> {
    if rpc(r) { said("AUTH_WP_XMLRPC_POST_BURST", flags(r, false)) } else { None }
}

/// Lua's `tonumber` of letters and digits: decimal, `0x`, `0b`, and `1e1`. None: no number,
/// or none below 128.
fn lua_number(v: &[u8]) -> Option<u8> {
    let of = |v: &[u8], base: u32| {
        let one = |n: Option<u32>, &c: &u8| Some((n? * base + char::from(c).to_digit(base)?).min(128));
        (!v.is_empty()).then(|| v.iter().fold(Some(0), one)).flatten()
    };
    // a power, of 10 or of 2; past 2^7 any number but 0 is too large
    let times = |n: Option<u32>, e: &[u8], by: u32| {
        let (mut n, e) = (n?, of(e, 10)?);
        (0..e.min(8)).for_each(|_| n = (n * by).min(128));
        Some(n)
    };
    let cut = |v: &[u8], c: u8| v.iter().position(|&x| x == c);
    let n = match v {
        [b'0', b'x', v @ ..] => match cut(v, b'p') {
            Some(p) => times(of(&v[..p], 16), &v[p + 1..], 2),
            None => of(v, 16),
        },
        [b'0', b'b', v @ ..] => of(v, 2),
        _ => match cut(v, b'e') {
            Some(e) => times(of(&v[..e], 10), &v[e + 1..], 10),
            None => of(v, 10),
        },
    };
    n.filter(|&n| n < 128).map(|n| n as u8)
}

/// `xml_text`: text in lowercase with its references read; one that is none stays.
fn text(t: &[u8], out: &mut Vec<u8>) {
    let mut from = 0;
    while let Some(i) = memchr::memchr(b'&', &t[from..]) {
        out.extend_from_slice(&t[from..from + i]);
        let rest = &t[from + i + 1..];
        let number = rest.first() == Some(&b'#');
        let v = &rest[usize::from(number)..];
        let n = v.iter().take_while(|c| c.is_ascii_alphanumeric()).count();
        let c = match (&v[..n], v.get(n)) {
            ([], _) => None,
            (_, c) if c != Some(&b';') => None,
            ([b'x', h @ ..], _) if number => {
                let h = h.strip_prefix(b"0x").filter(|h| !h.is_empty()).unwrap_or(h);
                // of(…, 16), as `0x` in front of it says
                Some(lua_number(&[b"0x", h].concat()).filter(|_| h.iter().all(u8::is_ascii_hexdigit)).unwrap_or(b'?'))
            }
            (v, _) if number => Some(lua_number(v).unwrap_or(b'?')),
            (b"amp", _) => Some(b'&'),
            (b"lt", _) => Some(b'<'),
            (b"gt", _) => Some(b'>'),
            (b"quot", _) => Some(b'"'),
            (b"apos", _) => Some(b'\''),
            _ => None,
        };
        from += i + 1;
        match c {
            Some(c) => {
                out.push(c);
                from += usize::from(number) + n + 1;
            }
            None => out.push(b'&'),
        }
    }
    out.extend_from_slice(&t[from..]);
}

fn php_trim(s: &[u8]) -> &[u8] {
    let blank = |c: &u8| b" \t\n\r\0\x0b".contains(c);
    let s = &s[s.iter().take_while(|c| blank(c)).count()..];
    &s[..s.len() - s.iter().rev().take_while(|c| blank(c)).count()]
}

/// The methods an XML-RPC body names, in lowercase, as WordPress's `IXR_Message` reads them
/// (`xmlrpc_method_names`).
fn methods(body: &[u8], mut name: impl FnMut(&[u8])) {
    let find = |s: &[u8], n: &str, from: usize| Some(from + memmem::find(s.get(from..)?, n.as_bytes())?);
    let mut b = php_trim(body).to_ascii_lowercase();
    // one declaration in the first 100 bytes goes, wherever it is
    let head = &php_trim(body)[..b.len().min(100)];
    if let Some(at) = find(head, "<?xml", 0) {
        if let Some(end) = find(head, "?>", at + 5) {
            b.drain(at..end + 2);
        }
    }
    let mut close = |kept: &mut Vec<u8>| {
        // a reference may be a capital
        kept.make_ascii_lowercase();
        name(php_trim(kept));
        kept.clear();
    };
    let (mut kept, mut at) = (Vec::new(), 0);
    while let Some(open) = find(&b, "<", at) {
        text(&b[at..open], &mut kept);
        let tag = &b[open..];
        let end = match tag {
            [_, b'!', b'-', b'-', ..] => find(tag, "-->", 4).map(|e| e + 3),
            _ if tag.starts_with(b"<![cdata[") => find(tag, "]]>", 9).map(|e| {
                kept.extend_from_slice(&tag[9..e]);
                e + 3
            }),
            [_, b'?', ..] => find(tag, "?>", 2).map(|e| e + 2),
            [_, b'!', ..] => find(tag, ">", 2).map(|e| e + 1),
            _ => {
                // up to the first `>` that is in no quotes
                let mut j = 1;
                loop {
                    let Some(k) = tag.get(j..).and_then(|t| memchr::memchr3(b'"', b'\'', b'>', t)) else {
                        break None;
                    };
                    let k = j + k;
                    if tag[k] == b'>' {
                        break Some(k + 1);
                    }
                    match memchr::memchr(tag[k], &tag[k + 1..]) {
                        Some(q) => j = k + q + 2,
                        None => break None,
                    }
                }
                .inspect(|&end| {
                    let named = |s: &[u8], or: u8| tag.strip_prefix(s).is_some_and(|t| t.first().is_some_and(|&c| c == or || lua_space(c)));
                    if named(b"</methodname", b'>') {
                        close(&mut kept);
                    } else if tag[1] != b'/' && tag[end - 2] == b'/' && named(b"<methodname", b'/') {
                        kept.clear();
                        close(&mut kept);
                    }
                    kept.clear();
                })
            }
        };
        match end {
            Some(e) => at = open + e,
            None => return,
        }
    }
}

/// Rules 510 and 511: what an XML-RPC call calls. One reader for both; `multi`: which.
pub fn xmlrpc_call(r: &Req, multi: bool) -> Option<Said> {
    /// a body so long that its method may stand behind what is read of it
    const LONG: [&[u8]; 12] = [
        b"wp.uploadfile", b"metaweblog.newmediaobject", b"wp.newpost", b"wp.editpost", b"metaweblog.newpost",
        b"metaweblog.editpost", b"wp.newpage", b"wp.editpage", b"blogger.newpost", b"blogger.editpost", b"wp.newcomment",
        b"wp.editcomment",
    ];
    let body = r.body();
    if body.is_empty() || !rpc(r) || !r.pay(12 * body.len()) {
        return None;
    }
    let (mut many, mut ping, mut last) = (false, false, Vec::new());
    methods(body, |m| {
        many = many || m == b"system.multicall";
        ping = ping || m == b"pingback.ping";
        last.clear();
        last.extend_from_slice(&m[..m.len().min(256)]);
    });
    let words = lua_normalize(&body[..body.len().min(ARGS_READ)]);
    let (tag, real) = match () {
        _ if many || has(&words, "system.multicall") => ("AUTH_WP_XMLRPC_MULTICALL", false),
        _ if ping || has(&words, "pingback.ping") => ("AUTH_WP_XMLRPC_PINGBACK", last == b"pingback.ping" && !r.body_cut()),
        _ if body.len() >= r.body_read() && !LONG.contains(&&last[..]) => ("AUTH_WP_XMLRPC_HIDDEN_METHOD", false),
        _ => return None,
    };
    if multi == (tag != "AUTH_WP_XMLRPC_PINGBACK") { said(tag, flags(r, real)) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(body: &str) -> Vec<String> {
        let mut all = Vec::new();
        methods(body.as_bytes(), |m| all.push(String::from_utf8_lossy(m).into_owned()));
        all
    }

    #[test]
    fn methods_as_wordpress_reads_them() {
        for (body, want) in [
            ("<methodCall><methodName>wp.getUsersBlogs</methodName>", &["wp.getusersblogs"][..]),
            ("<methodName>system&#46;multicall</methodName>", &["system.multicall"]),
            ("<methodName>&#x53;ystem.multicall</methodName >", &["system.multicall"]),
            ("<methodName><![CDATA[a.b]]></methodName>", &["a.b"]),
            ("<methodName>a<!-- > -->.b</methodName>", &["a.b"]),
            ("<methodName>x<y/> a.b\n</methodName>", &["a.b"]),
            ("<methodName a=\">\">a.b</methodName>", &["a.b"]),
            ("<methodName/>", &[""]),
            ("<methodName>a</methodName><methodName>b</methodName>", &["a", "b"]),
            (" <?xml version=\"1.0\"?><methodName>a</methodName>", &["a"]),
            ("<method<?xml?>Name>a</methodName>", &["a"]),
            ("<methodName>&amp;&nope;&#200;&;&#;</methodName>", &["&&nope;?&;&#;"]),
            ("<methodName>a", &[]),
            ("<methodName a='>a</methodName>", &[]),
            ("<", &[]),
        ] {
            assert_eq!(read(body), want, "{body}");
        }
    }

    #[test]
    fn a_password_key() {
        for (b, want) in [
            (r#"{"pwd" : 1}"#, true), (r#"{"pwd"pwd":1}"#, true), (r#"["pass","passwd":"#, true), (r#"["pwd","pwd"]"#, false),
            (r#""pwd""#, false), (r#"{"apwd":1}"#, false),
        ] {
            assert_eq!(json_password(b.as_bytes()), want, "{b}");
        }
    }

    #[test]
    fn numbers_as_lua_reads_them() {
        for (v, want) in [
            ("46", Some(46)), ("0046", Some(46)), ("127", Some(127)), ("128", None), ("99999999999999999999", None),
            ("0x2e", Some(46)), ("0b101", Some(5)), ("1e1", Some(10)), ("0e99", Some(0)), ("0x1p3", Some(8)), ("0x", None),
            ("1e", None), ("e1", None), ("inf", None), ("nan", None), ("12a", None), ("0b2", None), ("4e2", None),
        ] {
            assert_eq!(lua_number(v.as_bytes()), want, "{v}");
        }
    }
}
