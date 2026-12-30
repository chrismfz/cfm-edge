//! The rules on what a client does at a login and at WordPress's XML-RPC (`src/login.rs`), on
//! what cfm_body says of a body (`src/facts.rs`) and on a proxy that names no client: by hand,
//! with `CFM_WAF_LUA` (`make test-rust`) against CFM's own detectors, or what they were (337 and
//! 531: `frozen_request.lua`, 510 and 511: `frozen_body.lua`; CFM took them out), on made-up
//! requests, and `fixtures/clients.tsv` (their answers, recorded; `CFM_WAF_LUA_RECORD=1` writes
//! it anew).
use cfm_waf::{Asked, RuleSet};
use std::cell::RefCell;
use std::collections::BTreeMap;

#[allow(dead_code)]
mod lua;

struct Gen(RefCell<lua::Gen>);

impl Gen {
    fn next(&self, n: usize) -> usize {
        self.0.borrow_mut().next(n)
    }

    fn pick<'a>(&self, l: &[&'a str]) -> &'a str {
        l[self.next(l.len())]
    }

    fn one_in(&self, n: usize) -> bool {
        self.next(n) == 0
    }
}

macro_rules! rules {
    ($($id:literal)*) => { [$(($id, include_str!(concat!("fixtures/rule-", $id, ".json")))),*] };
}
const RULES: [(u32, &str); 10] = rules!(337 418 419 420 501 502 510 511 512 531);

fn load(rules: &[&str]) -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(",")).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

#[derive(Clone, Default)]
struct Req {
    method: String,
    uri: Vec<u8>,
    query: Vec<u8>,
    body: Vec<u8>,
    headers: Vec<(String, Vec<u8>)>,
    unread: bool,
    client: String,
    peer: String,
    proxy: bool,
    facts: Vec<u8>,
}

impl std::fmt::Debug for Req {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let show = |v: &[u8]| {
            let s = v[..v.len().min(600)].escape_ascii().to_string();
            if v.len() > 600 { format!("{s}.. ({})", v.len()) } else { s }
        };
        write!(f, "{} {} ? {} body {} unread {}", self.method, show(&self.uri), show(&self.query), show(&self.body), self.unread)?;
        write!(f, " from {} by {} proxy {} facts {}", self.client, self.peer, self.proxy, show(&self.facts))?;
        self.headers.iter().try_for_each(|(k, v)| write!(f, " | {k}: {}", show(v)))
    }
}

const FORM: &str = "application/x-www-form-urlencoded";
const PARTS: &str = "multipart/form-data; boundary=x";
const JSON: &str = "application/json";

fn told(s: &RuleSet, r: &Req) -> String {
    let headers: Vec<(&[u8], &[u8])> = r.headers.iter().map(|(k, v)| (k.as_bytes(), &v[..])).collect();
    let ct = r.headers.iter().find(|h| h.0 == "Content-Type").map_or("", |h| std::str::from_utf8(&h.1).unwrap_or(""));
    let q = Asked {
        method: r.method.as_bytes(),
        uri: Some(&r.uri),
        raw_uri: Some(&r.uri),
        query: Some(&r.query),
        host: Some(b"example.gr"),
        cookie: r.headers.iter().find(|h| h.0 == "Cookie").map(|h| &h.1[..]),
        body: Some(&r.body),
        body_budget: match ct { FORM => 8192, PARTS => 16384, JSON => 32768, _ => 2048 },
        body_unread: r.unread,
        client: Some(r.client.as_bytes()),
        peer: Some(r.peer.as_bytes()),
        proxy: r.proxy,
        facts: (!r.facts.is_empty()).then_some(&r.facts[..]),
        headers: &headers,
        ..Asked::default()
    };
    let (a, each) = (s.ask(&q), s.ask_each(&q, cfm_waf::request::BUDGET));
    assert_eq!(format!("{:?}", a.hits), format!("{:?}", each.hits), "{r:?}");
    assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?} {r:?}");
    let one = |h: &cfm_waf::Hit| match h.number {
        0 => format!("{}={}", h.id, h.tag),
        n => format!("{}={}/{n}", h.id, h.tag),
    };
    let mut all: Vec<_> = a.hits.iter().map(one).collect();
    all.sort();
    all.join(" ")
}

fn sent(r: &Req) -> Vec<u8> {
    let bit = |b, s: &'static str| if b { s.as_bytes() } else { b"" };
    let mut all: Vec<&[u8]> = vec![bit(r.unread, "unread"), r.client.as_bytes(), r.peer.as_bytes(), bit(r.proxy, "1"), &r.facts, &r.body];
    all.extend([r.method.as_bytes(), &r.uri, &r.uri, &r.query]);
    all.extend(r.headers.iter().flat_map(|(k, v)| [k.as_bytes(), v]));
    all.iter().flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat()).collect()
}

fn read(hex: &str) -> Req {
    let (v, mut parts, mut at) = (lua::unhex(hex), Vec::new(), 0);
    while at < v.len() {
        let to = at + v[at..].iter().position(|&c| c == b':').unwrap();
        let end = to + 1 + std::str::from_utf8(&v[at..to]).unwrap().parse::<usize>().unwrap();
        parts.push(v[to + 1..end].to_vec());
        at = end;
    }
    let text = |i: usize| String::from_utf8(parts[i].clone()).unwrap();
    Req {
        unread: !parts[0].is_empty(),
        client: text(1),
        peer: text(2),
        proxy: !parts[3].is_empty(),
        facts: parts[4].clone(),
        body: parts[5].clone(),
        method: text(6),
        uri: parts[7].clone(),
        query: parts[9].clone(),
        headers: (10..parts.len()).step_by(2).map(|i| (text(i), parts[i + 1].clone())).collect(),
    }
}

fn header(r: &mut Req, name: &str, value: &str) {
    r.headers.push((name.into(), value.into()));
}

/// The body in one of the ways a client sends it, with its length or a wrong one.
fn fill(g: &Gen, r: &mut Req, fields: &[(&str, &str)]) {
    let one = |(k, v): &(&str, &str)| match g.next(5) {
        0 => format!("{k}={}", v.replace('/', "%2F").replace(' ', "+")),
        1 => format!("{}%{:02x}={v}", &k[..k.len() - 1], k.as_bytes()[k.len() - 1]),
        _ => format!("{k}={v}"),
    };
    let part = |(k, v): &(&str, &str)| format!("--x\r\nContent-Disposition: form-data; name=\"{k}\"{}\r\n\r\n{v}\r\n", g.pick(&["", "", "", "; filename=\"a\""]));
    let json = |(k, v): &(&str, &str)| {
        let k = if g.one_in(4) { format!("\\u{:04x}{}", k.as_bytes()[0], &k[1..]) } else { (*k).into() };
        format!("\"{k}\"{}:{}\"{v}\"", g.pick(&["", "", " ", "\n", "x"]), g.pick(&["", " "]))
    };
    let join = |sep: &str, f: &dyn Fn(&(&str, &str)) -> String| fields.iter().map(f).collect::<Vec<_>>().join(sep);
    let (body, ct) = match g.next(6) {
        0 | 1 => (join("&", &one), FORM),
        2 => (join("", &part) + "--x--\r\n", PARTS),
        3 => (format!("{}{{{}}}", g.pick(&["", "", " \n"]), join(",", &json)), g.pick(&[JSON, "application/vnd.api+json", "text/plain", FORM])),
        4 => (format!("[{}]", join(",", &json)), g.pick(&[JSON, "text/plain"])),
        _ => (join("&", &one), g.pick(&["", "text/plain", JSON])),
    };
    r.body = body.into();
    if !ct.is_empty() {
        header(r, "Content-Type", ct);
    }
}

fn length(g: &Gen, r: &mut Req) {
    if g.one_in(20) {
        r.body.resize(32_760 + g.next(12), b' ');
    }
    if g.one_in(24) {
        r.body.clear();
    }
    match g.next(12) {
        0 => {}
        1 => header(r, "Content-Length", g.pick(&["0", "40000", "7", "999999999999999"])),
        _ => header(r, "Content-Length", &r.body.len().to_string()),
    }
}

fn login(g: &Gen) -> Req {
    let uri = g.pick(&[
        "/wp-login.php", "/WP-login.php", "/blog/wp-login.php", "/phpMyAdmin/index.php", "/user/login", "/administrator/index.php",
        "/admin", "/admin/", "/x/Admin/index/key/1", "/admin/index.php", "/shop/admin/index.php", "/admin/login", "/admin/auth/x",
        "/login", "/customer/login.aspx", "/xmlrpc.php", "/wp-admin/admin-ajax.php", "/adminx", "/log-in", "/admin/xmlrpc.php",
    ]);
    let query = g.pick(&[
        "", "", "", "route=common/login", "route=common%2Flogin&x", "r=1&route=+%00common/login", "route=Common/Login.save", "route=common/logi",
        "_format=json", ".format=xml", "%5Fformat=x", "_formats=1", "_format[]=1", "route[]=common/login", "xroute=common/login",
    ]);
    let mut r = Req { method: g.pick(&["POST", "POST", "POST", "POST", "POST", "GET", "PUT"]).into(), uri: uri.into(), query: query.into(), ..Req::default() };
    let names = ["pwd", "pass", "passwd", "password", "pma_password", "login", "login[a]", "login[b]", "login", "user", "Pwd", "pass[]", "pwd.x", "option", " pwd"];
    let all: Vec<(&str, &str)> = (0..1 + g.next(3)).map(|_| (g.pick(&names), g.pick(&["x", "", "a b", "1/2"]))).collect();
    fill(g, &mut r, &all);
    length(g, &mut r);
    r.unread = g.one_in(20);
    r
}

fn probe(g: &Gen) -> Req {
    let mut r = Req { method: g.pick(&["HEAD", "HEAD", "HEAD", "POST", "POST", "GET"]).into(), uri: g.pick(&["/wp-login.php", "/a/WP-LOGIN.php", "/wp-login.php/x", "/wp-login"]).into(), ..Req::default() };
    for (name, values) in [
        ("User-Agent", &["Mozilla/5.0", "curl/8.1", "SQLMAP/1", "Wget/1.2", "x nikto", "masscan", "Python-Requests/2", "nmap", "curl"][..]),
        ("Accept", &["*/*", "text/html"]),
        ("Referer", &["https://a.gr/", "-"]),
    ] {
        match g.next(8) {
            0 | 1 => {}
            2 => header(&mut r, name, ""),
            3 => {
                header(&mut r, name, g.pick(&["", "x"]));
                header(&mut r, name, g.pick(values));
            }
            _ => header(&mut r, name, g.pick(values)),
        }
    }
    r
}

/// An XML-RPC call, its method written in one of the ways WordPress reads.
fn call(g: &Gen) -> String {
    let name = g.pick(&[
        "system.multicall", "System.multiCall", "pingback.ping", "pingback.ping", "wp.getUsersBlogs", "wp.uploadFile", "metaWeblog.newPost",
        "system&#46;multicall", "system&#x2e;multicall", "pingback&#0046;ping", "&#112;ingback.ping", "pingback&#0x2E;ping", "pingback&#4e1;ping", "system.listMethods",
        "<![CDATA[system.multicall]]>", "sys<!-- x -->tem.multicall", "a<b/>pingback.ping", " pingback.ping\n", "pingback.p&#105;ng;", "&amp;lt;", "x&#300;", "&#x0;system.multicall",
        "pingback%2eping", "system%252emulticall", "wp.newPost&", "&#83;ystem.multicall",
    ]);
    let open = g.pick(&["<methodName>", "<methodName>", "<methodName>", "<MethodName >", "<methodName a='>'>", "<methodName a=\">", "<x>", "<methodName/>", "<methodname\t/>"]);
    let close = g.pick(&["</methodName>", "</methodName>", "</methodName>", "</METHODNAME >", "</methodName\nx>", "</methodNames>", "", "</methodName"]);
    format!("{open}{name}{close}")
}

fn xmlrpc(g: &Gen) -> Req {
    let mut r = Req { method: g.pick(&["POST", "POST", "POST", "POST", "POST", "GET", "HEAD"]).into(), uri: g.pick(&["/xmlrpc.php", "/xmlrpc.php", "/blog/XMLRPC.php", "/xmlrpc.php/x", "/xmlrpc"]).into(), ..Req::default() };
    r.query = g.pick(&["", "", "", "for=jetpack&token=1", "FOR%3Djetpack", "for=jetpac"]).into();
    let mut b = g.pick(&["", "<?xml version=\"1.0\"?>", "<?xml version=\"1.0\"?>", " \n<?XML version='1.0'?>", "<?xml", "<?xml ?><?xml ?>", "<!DOCTYPE a>", "<!-- <methodName>pingback.ping</methodName> -->"]).to_string();
    b += "<methodCall>";
    if g.one_in(8) {
        b += &" ".repeat([90, 2040, 32_740][g.next(3)]);
    }
    for _ in 0..[1, 1, 1, 2, 0, 3][g.next(6)] {
        b += &call(g);
        b += g.pick(&["", "", "\n", "<params/>", "<params><param><value>pingback.ping</value></param></params>", "<p>system.multicall</p>", "<p>Jetpack</p>", "<?php ?>", "<!x>", "<![CDATA[</methodName>]]>"]);
    }
    if g.one_in(12) {
        b = b.replacen("<methodName>", "<method<?xml ?>Name>", 1);
    }
    r.body = b.into();
    header(&mut r, "Content-Type", g.pick(&["text/xml", "application/xml", FORM, PARTS]));
    length(g, &mut r);
    if g.one_in(3) {
        header(&mut r, "User-Agent", g.pick(&["Jetpack by WordPress.com", "a wordpress.com b", "WordPress/6.8; https://a.gr", ""]));
    }
    r
}

fn proxied(g: &Gen) -> Req {
    let addresses = ["172.70.1.1", "192.0.2.7", "2a06:98c0:3600::103", "2A06:98C0:3600::103", "2a06:98c0:3600::1030", ""];
    let mut r = Req { method: "GET".into(), uri: b"/".to_vec(), client: g.pick(&addresses).into(), peer: g.pick(&addresses).into(), proxy: g.one_in(2), ..Req::default() };
    if g.one_in(2) {
        r.peer.clone_from(&r.client);
    }
    for _ in 0..g.next(3) {
        header(&mut r, g.pick(&["CF-Worker", "cf-worker", "CF-Ray"]), g.pick(&["a.workers.dev", "", "x"]));
    }
    r
}

const MARKS: [&str; 34] = [
    "php_tag", "php_tag_pct", "php_tag_json", "php_tag_json2", "php_echo", "php_echo_pct", "php_short", "ws_b374k", "ws_c99", "ws_r57",
    "ws_indoxploit", "ws_0byt3m1n1", "ws_weevely", "eval", "assert", "create_func", "shell_exec", "passthru", "system", "proc_open",
    "fput_contents", "move_upload", "gzinflate", "str_rot13", "php_wrapper", "phar", "expect", "sg_get", "sg_post", "sg_request",
    "sg_cookie", "sg_server", "sg_files", "sg_globals",
];

fn part(g: &Gen) -> String {
    let file = g.one_in(2);
    let field = ["newcontent", "wpcode_snippet_code", "wpcode_snippet_text", "a", "a[b]", "-"];
    let ext = [
        "-", ".jpg", ".php", ".php2", ".php3", ".php4", ".php5", ".php6", ".php7", ".php8", ".phtml", ".pht", ".phps", ".phar", ".inc", ".shtml",
        ".cgi", ".pl", ".asp", ".aspx", ".jsp", ".jspx", ".htaccess", ".php9",
    ];
    let class = [
        "jpeg", "png", "gif", "webp", "tiff", "ico", "pdf", "heif_mp4", "riff", "mkv", "mp3", "ogg", "flac", "ole", "rtf", "bin", "elf", "exe",
        "zip", "gzip", "bzip2", "xz", "rar", "7z", "text", "php", "html", "text", "text",
    ];
    let mut p = format!("{}:{}:{}:{}:{}:{}", if file { "F" } else { "f" }, g.pick(&field), g.pick(&ext), g.pick(&["-", "image/jpeg"]), g.pick(&class), g.next(90_000));
    p += g.pick(&["", "", "+"]);
    p += g.pick(&["", "", "~mm"]);
    p += g.pick(&["", "", "~av"]);
    // few of them, and those that depend on another more often
    let mark = || match g.next(4) {
        0 => "php_echo",
        1 => ["php_short", "sg_get", "sg_post", "eval"][g.next(4)],
        2 => ["php_echo_pct", "other", "system", "sg_files"][g.next(4)],
        _ => g.pick(&MARKS),
    };
    let marks: Vec<&str> = (0..g.next(4)).map(|_| mark()).collect();
    if !marks.is_empty() {
        let past = marks.iter().filter(|_| g.one_in(2)).map(|m| format!("past_{m}"));
        p += &format!("!{}", marks.iter().map(|m| m.to_string()).chain(past).collect::<Vec<_>>().join("+"));
    }
    p + g.pick(&["", "", "", "!name:php_tag", "!name:eval+sg_get"])
}

fn body_facts(g: &Gen) -> Req {
    let uri = g.pick(&["/", "/upload.php", "/wp-admin/admin-ajax.php", "/wp-admin/theme-editor.php", "/wp-admin/plugin-editor.php", "/wp-admin/admin.php", "/wp-admin/admin.php", "/WP-admin/admin-ajax.php", "/a/wp-admin/admin-ajax.php"]);
    let mut r = Req { method: g.pick(&["POST", "POST", "POST", "POST", "POST", "PUT"]).into(), uri: uri.into(), body: g.pick(&["x", "x", "x", "x", ""]).into(), ..Req::default() };
    r.query = g.pick(&["", "page=wpcode-snippet-manager", "page=wpcode-snippet-manager&id=1", "page=wpcode-snippet-manager&page=x", "page[]=1&page=wpcode-snippet-manager", "pa%67e=1&page=wpcode-snippet-manager", "page=x", "page", "pages=1&page=wpcode-snippet-manager"]).into();
    if g.one_in(12) {
        r.uri.extend(b"?x");
    }
    let mut l = g.pick(&["enc=mp ", "enc=mp ", "enc=mp ", "enc=mp ", "enc=mp ", "enc=form ", ""]).to_string();
    l += g.pick(&["bytes=70000 n=3 closed=1", "bytes=5 partial=1"]);
    l += g.pick(&[" past=1", " past=1", " past=1", " past=0", ""]);
    l += g.pick(&[" pm=1", " pm=1", ""]);
    l += g.pick(&["", "", "", "", " glued=1"]);
    l += g.pick(&["", "", "", "", " drop=3", " drop=0", " drop=2 hidden=1", " hidden=0"]);
    let parts: Vec<String> = (0..g.next(4)).map(|_| part(g)).collect();
    for p in &parts {
        l += " ";
        l += p;
    }
    if g.one_in(8) {
        l.truncate(l.len() - g.next(l.len().min(20)));
        l += " cut=1";
    }
    r.facts = l.into();
    r
}

fn wish(g: &Gen) -> Req {
    let mut r = Req { method: g.pick(&["GET", "GET", "HEAD", "GET", "POST"]).into(), uri: b"/shop/".to_vec(), ..Req::default() };
    r.query = g.pick(&["add_to_wishlist=12", "add_to_wishlist=12&add-to-cart=3", "add.to.wishlist=7", "add%5Fto_wishlist=1", "add_to_wishlist[]=5", "add_to_wishlist=x", "add_to_wishlists=1", "add-to-cart=3", ""]).into();
    let mut some = |name, values: &[&str]| {
        if g.one_in(2) {
            header(&mut r, name, g.pick(values));
        }
    };
    some("User-Agent", &["Mozilla/5.0 Chrome/143", "Googlebot/2.1", "x FBAN/1", "Foo-bot", "[Pinterest/iOS]", "a crawler"]);
    some("Referer", &["https://example.gr/a", "https://other.gr/", "x"]);
    some("Sec-Fetch-Site", &["same-origin", "cross-site", "none"]);
    if g.one_in(8) {
        header(&mut r, "Cookie", g.pick(&["a=1; wordpress_logged_in_1=x", "a=wordpress_logged_in_1"]));
    }
    r
}

const KINDS: [(&str, fn(&Gen) -> Req); 6] = [("login", login), ("probe", probe), ("xmlrpc", xmlrpc), ("proxied", proxied), ("facts", body_facts), ("wish", wish)];

fn near(g: &Gen, of: fn(&Gen) -> Req) -> Req {
    let mut r = of(g);
    if g.one_in(8) {
        let v = match g.next(3) {
            0 => &mut r.uri,
            1 => &mut r.query,
            _ => &mut r.body,
        };
        let at = g.next(v.len() + 1);
        match g.next(3) {
            0 if at < v.len() => _ = v.remove(at),
            1 => _ = v.splice(at..at, g.pick(&["&", "=", "%", "+", "\\", "\"", "[", "]", ";", " ", "%00", "\0", ">", "<", "'", "/"]).bytes()),
            _ => v.truncate(at),
        }
    }
    r.body.truncate(32_768);
    r
}

#[test]
fn by_hand() {
    let s = load(&RULES.map(|r| r.1));
    let post = |uri: &str, ct: &str, body: &str| {
        let mut r = Req { method: "POST".into(), uri: uri.into(), body: body.into(), ..Req::default() };
        header(&mut r, "Content-Type", ct);
        header(&mut r, "Content-Length", &body.len().to_string());
        header(&mut r, "User-Agent", "Mozilla/5.0");
        r
    };
    let facts = |line: &str| Req { facts: line.into(), ..post("/up.php", FORM, "x") };
    let from = |client: &str, peer: &str, proxy| Req { method: "GET".into(), uri: b"/".to_vec(), client: client.into(), peer: peer.into(), proxy, ..Req::default() };
    let rpc = |name: &str| post("/xmlrpc.php", "text/xml", &format!("<?xml version=\"1.0\"?><methodCall><methodName>{name}</methodName></methodCall>"));
    for (r, want) in [
        (post("/wp-login.php", FORM, "log=a&pwd=b"), "501=AUTH_WP_LOGIN"),
        (post("/wp-login.php", FORM, "action=logout"), ""),
        (post("/wp-login.php", FORM, ""), ""),
        (Req { unread: true, ..post("/wp-login.php", FORM, &"x".repeat(32_768)) }, ""),
        (post("/wp-login.php", FORM, &"x".repeat(32_768)), "501=AUTH_WP_LOGIN"),
        (post("/administrator/index.php", FORM, &"x".repeat(32_768)), ""),
        (Req { query: b"route=%20common%2Flogin.login".to_vec(), ..post("/admin/index.php", FORM, &"x".repeat(32_768)) }, "501=AUTH_OPENCART_ADMIN"),
        (Req { query: b"route=common/filemanager.upload".to_vec(), ..post("/admin/index.php", FORM, &"x".repeat(32_768)) }, ""),
        (post("/admin/catalog/product/save/", FORM, &"x".repeat(32_768)), ""),
        (post("/xmlrpc.php", "text/xml", &"x".repeat(32_768)), "510=AUTH_WP_XMLRPC_HIDDEN_METHOD 512=AUTH_WP_XMLRPC_POST_BURST"),
        (post("/admin/x/", FORM, "login[username]=a&login[password]=b"), "501=AUTH_MAGENTO_ADMIN"),
        (post("/admin/x/", FORM, "login=a"), ""),
        (post("/api/login", JSON, "{\"p\\u0061ssword\" : \"x\"}"), "501=AUTH_LOGIN_POST"),
        (post("/api/login", JSON, "{\"passwords\":1}"), ""),
        (rpc("wp.getUsersBlogs"), "512=AUTH_WP_XMLRPC_POST_BURST"),
        (rpc("system&#46;multicall"), "510=AUTH_WP_XMLRPC_MULTICALL 512=AUTH_WP_XMLRPC_POST_BURST"),
        (rpc("pingback.ping"), "511=AUTH_WP_XMLRPC_PINGBACK/1 512=AUTH_WP_XMLRPC_POST_BURST"),
        (Req { query: b"for=jetpack".to_vec(), ..rpc("system.multicall") }, "510=AUTH_WP_XMLRPC_MULTICALL/2 512=AUTH_WP_XMLRPC_POST_BURST/2"),
        (from("172.70.1.1", "172.70.1.1", true), "337=NOCLIENT"),
        (from("192.0.2.1", "192.0.2.1", false), ""),
        (from("192.0.2.1", "172.70.1.1", false), ""),
        (from("2a06:98c0:3600::103", "172.70.1.1", true), "337=WORKER"),
        (from("172.70.2.2", "172.70.1.1", true), "337=CF_CLIENT"),
        (from("", "", true), ""),
        (facts("enc=mp bytes=99999 past=1 pm=1 F:a:.jpg:image/jpeg:text:99:!php_tag+past_eval"), ""),
        (facts("enc=mp bytes=99999 past=1 pm=1 F:a:.jpg:image/jpeg:text:99!php_tag+past_eval"), "418=PAST_PHP_TAG_FILE"),
        (facts("enc=mp bytes=99999 past=1 pm=1 f:a:-:-:text:99!php_tag+eval+past_eval"), ""),
        (facts("enc=mp past=1 f:a:-:-:text:99!eval+sg_get F:b:.php:-:text:9!php_tag"), "418=PAST_PHP_TAG_FILE"),
        (facts("enc=mp past=1 hidden=2"), "418=HIDDEN"),
        // a file's PHP, none of it past the window
        (facts("enc=mp bytes=24000 past=0 pm=1 f:a:-:-:text:9 F:a:.txt:text/plain:text:23000!php_tag+system"), "418=EARLY_PHP_TAG_FILE"),
        (facts("enc=mp bytes=99999 past=1 pm=1 F:a:.txt:-:text:23000!php_echo F:b:.txt:-:text:70000!eval+past_eval"), "418=EARLY_PHP_ECHO_FILE"),
        (facts("enc=mp bytes=99999 past=1 pm=1 F:a:.txt:-:text:23000!php_tag f:b:-:-:text:70000!php_tag+past_php_tag"), "418=EARLY_PHP_TAG_FILE"),
        (facts("enc=mp bytes=99999 past=1 pm=1 F:a:.txt:-:text:23000!php_tag F:b:.txt:-:text:70000!php_tag+past_php_tag"), "418=PAST_PHP_TAG_FILE"),
        (facts("enc=mp past=0 pm=1 F:a:.dat:-:bin:23000!php_short+eval F:b:.dat:-:bin:9!php_echo"), ""),
        (facts("enc=mp past=0 pm=1 F:a:.dat:-:bin:23000!php_echo+eval"), "418=EARLY_PHP_ECHO_FILE"),
        (facts("enc=mp past=0 pm=1 F:a:.txt:-:text:23000!eval+sg_get"), ""),
        (facts("enc=mp past=0 pm=1 f:a:-:-:text:23000!php_tag hidden=1"), ""),
        (facts("enc=mp F:a:.php:image/jpeg:jpeg:9~mm"), "419=DISGUISE"),
        (facts("enc=mp glued=1 F:a:.jpg:image/jpeg:jpeg:9!php_tag"), "418=EARLY_PHP_TAG_FILE 419=POLYGLOT 420=GLUED"),
        (Req { uri: b"/wp-admin/admin-ajax.php".to_vec(), ..facts("enc=form past=1 f:newcontent:-:-:text:99!php_tag") }, ""),
        (Req { method: "HEAD".into(), uri: b"/wp-login.php".to_vec(), ..Req::default() }, "502=AUTH_WP_LOGIN_HEAD/1"),
        (Req { headers: vec![("Accept".into(), b"*/*".to_vec()), ("User-Agent".into(), b"Mozilla/5.0".to_vec())], method: "HEAD".into(), uri: b"/wp-login.php".to_vec(), ..Req::default() }, "502=AUTH_WP_LOGIN_HEAD"),
        (Req { method: "GET".into(), query: b"add_to_wishlist=1".to_vec(), uri: b"/".to_vec(), ..Req::default() }, "531=NO_REFERER"),
    ] {
        assert_eq!(told(&s, &r), want, "{r:?}");
    }
}

/// Whether the Lua said the same, but for 418's `EARLY_…_FILE`, which it did not know: that goes in
/// front of what 418 only logged.
fn same(ours: &str, lua: &str) -> bool {
    let blocks = |w: &str| w.ends_with("_FILE") && !w.contains("_SG_");
    let but = |s: &str, f: &dyn Fn(&str) -> bool| s.split(' ').filter(|w| !f(w)).collect::<Vec<_>>().join(" ");
    let early = |w: &str| w.starts_with("418=EARLY_");
    match ours.split(' ').any(early) {
        true => but(ours, &early) == but(lua, &|w| w.starts_with("418=") && !blocks(w)),
        false => ours == lua,
    }
}

#[test]
fn recorded() {
    let s = load(&RULES.map(|r| r.1));
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    for l in include_str!("fixtures/clients.tsv").lines().filter(|l| !l.starts_with('#')) {
        let (hex, want) = l.split_once('\t').unwrap();
        let r = read(hex);
        let ours = told(&s, &r);
        assert!(same(&ours, want), "{ours} {want} {r:?}");
        want.split(' ').for_each(|w| *n.entry(w).or_default() += 1);
    }
    assert!(n.len() > 40, "{} {n:?}", n.len());
}

/// What CFM's own tests asked of these rules while they had a Lua.
#[test]
fn what_cfm_asked() {
    let s = load(&RULES.map(|r| r.1));
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut asked, mut said) = (Vec::new(), Vec::new());
    for l in include_str!("fixtures/login_cfm.tsv").lines().filter(|l| !l.starts_with('#')) {
        let (hex, want) = l.split_once('\t').unwrap();
        let r = read(hex);
        assert_eq!(told(&s, &r), want, "{r:?}");
        want.split(' ').for_each(|w| *n.entry(w).or_default() += 1);
        asked.push(("clients", lua::unhex(hex)));
        said.push(want);
    }
    assert!(asked.len() > 500 && n.len() >= 19, "{} {n:?}", asked.len());
    // and the Lua still says so
    let Some(lua) = lua::ask(&asked) else { return };
    assert!(lua.iter().eq(said), "tests/frozen_login.lua is not what it was");
}

#[test]
fn as_the_lua_says() {
    let s = load(&RULES.map(|r| r.1));
    let alone: Vec<RuleSet> = RULES.iter().map(|r| load(&[r.1])).collect();
    let g = Gen(RefCell::new(lua::Gen(std::env::var("BODY_SEED").map_or(0x2545_f491_4f6c_dd1d, |n| n.parse().unwrap()))));
    let rounds: usize = std::env::var("BODY_ROUNDS").map_or(6_000, |n| n.parse().unwrap());
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut said = Vec::new();
    for (kind, of) in KINDS {
        for i in 0..rounds {
            let r = near(&g, of);
            let t = told(&s, &r);
            if i % 16 == 0 {
                let each: Vec<_> = alone.iter().map(|s| told(s, &r)).filter(|t| !t.is_empty()).collect();
                assert_eq!(each.join(" "), t, "{r:?}");
            }
            t.split(' ').for_each(|w| *kinds.entry(if w.is_empty() { kind } else { w }.into()).or_default() += 1);
            said.push((r, t));
        }
    }
    if std::env::var("BODY_ROUNDS").is_ok() {
        eprintln!("{kinds:#?}");
    }
    let q: Vec<(&str, Vec<u8>)> = said.iter().map(|(r, _)| ("clients", sent(r))).collect();
    let Some(lua) = lua::ask(&q) else { return };
    let wrong: Vec<_> = said.iter().zip(&lua).filter(|((_, t), l)| !same(t, l)).collect();
    wrong.iter().take(8).for_each(|((r, t), l)| eprintln!("[{t}], the Lua [{l}]: {r:?}"));
    assert!(wrong.is_empty(), "{} of {}", wrong.len(), said.len());
    // and 418 says `EARLY` of the file that it would say `PAST` of, were it far down the body
    let past = |r: &Req| {
        let l = String::from_utf8_lossy(&r.facts).replace(" pm=1", "").replace("past=0", "past=1");
        let l = if l.contains("past=1") { l } else { l + " past=1" };
        (!r.facts.is_empty() && !l.contains(" cut=1")).then(|| Req { facts: l.into_bytes(), ..r.clone() })
    };
    let far: Vec<_> = said.iter().filter_map(|(r, t)| Some((past(r)?, t))).collect();
    let lua = lua::ask(&far.iter().map(|(r, _)| ("clients", sent(r))).collect::<Vec<_>>()).unwrap();
    let mut early = 0;
    for ((r, t), l) in far.iter().zip(&lua) {
        let of = |s: &str| s.split(' ').find_map(|w| w.strip_prefix("418=").map(str::to_string)).unwrap_or_default();
        let blocks = |w: &str| w.ends_with("_FILE") && !w.contains("_SG_");
        let (ours, theirs) = (of(t), of(l));
        let is = |w: &str| if blocks(w) { w.split_once('_').unwrap().1.to_string() } else { String::new() };
        if !ours.starts_with("PAST_") || !blocks(&ours) {
            assert_eq!(is(&ours), is(&theirs), "{t} [{l}] {r:?}");
            early += usize::from(blocks(&ours));
        }
    }
    assert!(early * 20 > rounds, "{early}");
    let few: Vec<_> = RULES.iter().filter(|r| kinds.iter().filter(|k| k.0.starts_with(&format!("{}=", r.0))).map(|k| k.1).sum::<usize>() * 20 < rounds).map(|r| r.0).collect();
    assert!(few.is_empty(), "{few:?} {kinds:?}");
    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from("# A request in hex (tests/clients.rs `sent`) and what CFM's Lua says of it. Written by that test\n# (CFM_WAF_LUA_RECORD=1).\n");
        RULES.iter().for_each(|r| f.push_str(&format!("# rule: {}\n", r.1.trim_end().replace('\n', ""))));
        let mut n: BTreeMap<&str, usize> = BTreeMap::new();
        for ((r, _), l) in said.iter().zip(&lua) {
            let v = sent(r);
            if v.len() < 700 && l.split(' ').any(|w| *n.get(w).unwrap_or(&0) < if w.is_empty() { 200 } else { 8 }) {
                l.split(' ').for_each(|w| *n.entry(w).or_default() += 1);
                f.push_str(&format!("{}\t{l}\n", lua::hex(&v)));
            }
        }
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/clients.tsv"), f).unwrap();
    }
}
