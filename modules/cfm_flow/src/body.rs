//! A request with a body (NATIVE-FLOW.md, step 5.6), without nginx: is it read before the request goes on, how far does the WAF read it by its
//! type, and where is a visitor sent whose POST waits for the challenge. CFM's `cfm.lua` and `cfm_waf_util.lua` say it in Lua;
//! `tests/body_cfm.tsv` is what these said (`tests/body_cfm.lua` made it).

/// The longest body that is read where the location would not hold it back anyway (`waf_body_read_max_cl`).
pub const READ: u64 = 1 << 20;

fn has(s: &[u8], what: &[u8]) -> bool {
    s.windows(what.len()).any(|w| w.eq_ignore_ascii_case(what))
}

/// What a request says of its body, and where it goes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Asked<'a> {
    pub method: &'a [u8],
    /// the path as nginx read it (`$uri`)
    pub path: &'a [u8],
    pub args: &'a [u8],
    pub ctype: &'a [u8],
    /// `Content-Length`; None: it says none
    pub length: Option<u64>,
    /// the location holds a body back until it is whole (`$cfm_body_buffered`)
    pub buffered: bool,
}

/// Paths whose POSTs are read whatever they are: programs, and what attackers ask for.
const PATHS: [&[u8]; 41] = [
    b"/xmlrpc.php", b"/wp-login.php", b"/wp-signup.php", b"/wp-activate.php", b"/admin-ajax.php", b"/ajax", b"/api/", b"/graphql", b"/rest/", b"/wp-json/",
    b"/wp-admin/", b"/wp-content/", b"/wp-includes/", b"/wc-api/", b"/administrator/", b"/components/", b"/modules/", b"/plugins/", b"/templates/", b"/media/",
    b"/user/login", b"/admin", b"/login", b"/auth", b"/upload", b"/import", b"/install", b"/setup", b"/update", b"/filemanager", b"/connector", b"/shell", b"/cmd",
    b"/cgi-bin/", b"/_ignition/", b"timthumb.php", b"/webservice/", b"/backend/", b"/catalog/", b"/system/", b"/extension/",
];

fn program(path: &[u8]) -> bool {
    let ends = |w: &[u8]| path.len() >= w.len() && path[path.len() - w.len()..].eq_ignore_ascii_case(w);
    PATHS.iter().any(|p| has(path, p))
        || has(path, b"/sites/default/")
        || path.windows(7).position(|w| w.eq_ignore_ascii_case(b"/files/")).is_some_and(|i| has(&path[i + 7..], b".php"))
        || [&b".php?"[..], b".php/", b".phtml?", b".phtml/"].iter().any(|w| has(path, w))
        || ends(b".php")
        || ends(b".phtml")
}

/// A type that the WAF's rules can read; none at all is one.
fn readable(ctype: &[u8]) -> bool {
    ctype.is_empty() || [&b"urlencoded"[..], b"json", b"multipart", b"xml", b"text/"].iter().any(|w| has(ctype, w))
}

fn gate(a: &Asked, buffered: bool) -> bool {
    readable(a.ctype) && (buffered || a.length.is_some_and(|n| n <= READ))
}

/// Magento's SOAP service, which reads a body of any type.
fn soap(path: &[u8], args: &[u8]) -> bool {
    if args.is_empty() || !has(path, b"soap") {
        return false;
    }
    let mut p = Vec::with_capacity(path.len());
    for &c in path {
        if c != b'/' || p.last() != Some(&b'/') {
            p.push(c.to_ascii_lowercase());
        }
    }
    (p.ends_with(b"/soap") || has(&p, b"/soap/")) && has(&decode(args), b"services")
}

fn decode(s: &[u8]) -> Vec<u8> {
    let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16)).map(|n| n as u8);
    let (mut o, mut i) = (Vec::with_capacity(s.len()), 0);
    while i < s.len() {
        match (s[i], hex(s.get(i + 1)), hex(s.get(i + 2))) {
            (b'%', Some(a), Some(b)) => {
                o.push(a << 4 | b);
                i += 2;
            }
            (b'+', ..) => o.push(b' '),
            (c, ..) => o.push(c),
        }
        i += 1;
    }
    o
}

/// Is the body read, whole, before the request goes on? One that is not goes on as it comes.
pub fn read(a: &Asked) -> bool {
    let is = |m: &[u8]| a.method.eq_ignore_ascii_case(m);
    let post = is(b"post");
    if !post && !is(b"put") && !is(b"patch") {
        // nearly every GET ends here
        return a.length.is_some_and(|n| n > 0) && !is(b"connect") && gate(a, false);
    }
    let buffered = post && a.buffered;
    if post && (program(a.path) || a.args.split(|&c| c == b'&').any(|p| p.len() >= 8 && p[..8].eq_ignore_ascii_case(b"wc-ajax="))) {
        return true;
    }
    gate(a, buffered) || (buffered || a.length.is_some_and(|n| n <= READ)) && soap(a.path, a.args)
}

/// How much of a body the WAF's rules read, by its type (`body_scan_budget`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Budgets {
    pub other: u32,
    pub form: u32,
    pub json: u32,
    pub xml: u32,
    pub multipart: u32,
}

impl Budgets {
    /// Of every type that the header names the one with the most: a parameter cannot make it less.
    pub fn of(&self, ctype: &[u8]) -> u32 {
        let suffix = |w: &[u8]| ctype.windows(w.len() + 1).any(|c| matches!(c[0], b'/' | b'+') && c[1..].eq_ignore_ascii_case(w));
        [
            (has(ctype, b"multipart/form-data"), self.multipart),
            (has(ctype, b"application/x-www-form-urlencoded"), self.form),
            (suffix(b"json"), self.json),
            (suffix(b"xml"), self.xml),
        ]
        .iter()
        .filter(|(is, _)| *is)
        .map(|(_, n)| *n)
        .max()
        .unwrap_or(self.other)
    }
}

/// The challenge's address for the visitor of a POST that is kept as `token`: `uri` is where the POST was sent.
pub fn challenge(uri: &[u8], token: &str) -> Vec<u8> {
    let mut o = b"/__cfm_challenge?next=".to_vec();
    let sep: &[u8] = if uri.contains(&b'?') { b"&" } else { b"?" };
    for &c in uri.iter().chain(sep).chain(b"cfm_rt=").chain(token.as_bytes()) {
        // as lua-nginx-module's ngx.escape_uri
        if c.is_ascii_alphanumeric() || b"-._~!'()*".contains(&c) {
            o.push(c);
        } else {
            o.extend(format!("%{c:02X}").as_bytes());
        }
    }
    o
}

/// The daemon's word on a file that a visitor waits with: what ClamAV found in it, where it is to be refused. None: it passes.
pub fn infected(answer: &[u8]) -> Option<Vec<u8>> {
    crate::answer::blocked(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_to() {
        let of = |u: &str| String::from_utf8(challenge(u.as_bytes(), "n00")).unwrap();
        assert_eq!(of("/a b.php"), "/__cfm_challenge?next=%2Fa%20b.php%3Fcfm_rt%3Dn00");
        assert_eq!(of("/~x/?a=1&b=%CE%B1"), "/__cfm_challenge?next=%2F~x%2F%3Fa%3D1%26b%3D%25CE%25B1%26cfm_rt%3Dn00");
    }

    #[test]
    fn what_was_found() {
        for (s, want) in [
            (r#"{"block":true,"verdict":"infected","signature":"Eicar-Test"}"#, Some("Eicar-Test")),
            (r#"{"block":true}"#, Some("")),
            (r#"{"block":false,"signature":"x"}"#, None),
            (r#"{"block":1}"#, None),
            (r#"{"block":"true"}"#, None),
            (r#"[true]"#, None),
            ("", None),
            (r#"{"block":true"#, None),
        ] {
            assert_eq!(infected(s.as_bytes()), want.map(|w| w.as_bytes().to_vec()), "{s}");
        }
    }
}
