//! The other rules on a request's line and headers (`src/heads.rs`, and what of them is
//! data): 102, 103, 201, 202, 308, 321, 411, 603, 604, 607 to 609, 613, 10012, 10023 and
//! 10032, by hand, and with `CFM_WAF_LUA` (`make test-rust`) against the Lua they were, which
//! CFM took out (`frozen_request.lua`, `frozen_cve.lua`), on made-up requests, and `fixtures/heads.tsv` (its answers, recorded; `CFM_WAF_LUA_RECORD=1` writes
//! it anew, CFM's tests hold copies). And `fixtures/line_cfm.tsv`.
use cfm_waf::{Asked, RuleSet};
use lua::Gen;
use std::collections::BTreeMap;

#[allow(dead_code)]
mod lua;

/// What a User-Agent names in rule 201, and what a path does.
const TOOLS: [&str; 17] = [
    "sqlmap", "nikto", "nessus", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster", "wfuzz", "awvs", "appscan",
    "msie 7.", "MSIE \t5.", "windows 95", "windows ce", "win 9x 4.90", "trident/3.",
];
const SECRETS: [&str; 8] = [
    "/.git/", "/.env", "/wp-config.php", "/.htaccess", "/.htpasswd", "/config.php", "/configuration.php", "/settings.php",
];

const RULES: [(u32, &str); 16] = [
    (102, include_str!("fixtures/rule-102.json")),
    (103, include_str!("fixtures/rule-103.json")),
    (201, include_str!("fixtures/rule-201.json")),
    (202, include_str!("fixtures/rule-202.json")),
    (308, include_str!("fixtures/rule-308.json")),
    (321, include_str!("fixtures/rule-321.json")),
    (411, include_str!("fixtures/rule-411.json")),
    (603, include_str!("fixtures/rule-603.json")),
    (604, include_str!("fixtures/rule-604.json")),
    (607, include_str!("fixtures/rule-607.json")),
    (608, include_str!("fixtures/rule-608.json")),
    (609, include_str!("fixtures/rule-609.json")),
    (613, include_str!("fixtures/rule-613.json")),
    (10012, include_str!("fixtures/rule-10012.json")),
    (10023, include_str!("fixtures/rule-10023.json")),
    (10032, include_str!("fixtures/rule-10032.json")),
];

fn all() -> RuleSet {
    let f = format!(r#"{{"version": 1, "rules": [{}]}}"#, RULES.map(|r| r.1).join(","));
    let s = RuleSet::load(f.as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

type Heads = Vec<(Vec<u8>, Vec<u8>)>;

#[derive(Clone, Default)]
struct Req {
    method: Vec<u8>,
    uri: Vec<u8>,
    raw: Vec<u8>,
    query: Vec<u8>,
    heads: Heads,
}

impl Req {
    /// As `lua_twins.lua` reads it: each value behind its length.
    fn told(&self) -> Vec<u8> {
        let line = [&self.method, &self.uri, &self.raw, &self.query];
        let all = line.into_iter().chain(self.heads.iter().flat_map(|(k, v)| [k, v]));
        all.flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat()).collect()
    }

    fn from(v: &[u8]) -> Req {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut rest = v;
        while !rest.is_empty() {
            let at = rest.iter().position(|&c| c == b':').unwrap();
            let len: usize = std::str::from_utf8(&rest[..at]).unwrap().parse().unwrap();
            parts.push(rest[at + 1..at + 1 + len].to_vec());
            rest = &rest[at + 1 + len..];
        }
        let heads = parts[4..].chunks(2).map(|h| (h[0].clone(), h[1].clone())).collect();
        let [method, uri, raw, query] = [0, 1, 2, 3].map(|i| parts[i].clone());
        Req { method, uri, raw, query, heads }
    }

    fn one(&self, name: &str) -> Option<&[u8]> {
        self.heads.iter().find(|h| h.0.eq_ignore_ascii_case(name.as_bytes())).map(|h| &h.1[..])
    }

    fn ask(&self, s: &RuleSet) -> cfm_waf::Answer {
        let heads: Vec<(&[u8], &[u8])> = self.heads.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        let q = Asked {
            method: &self.method,
            uri: Some(&self.uri),
            raw_uri: Some(&self.raw),
            query: Some(&self.query),
            // as cfm.lua hands them over beside the headers
            host: self.one("host"),
            cookie: self.one("cookie"),
            headers: &heads,
            ..Asked::default()
        };
        // a rule that is not asked could have said nothing
        let (a, each) = (s.ask(&q), s.ask_each(&q, cfm_waf::request::BUDGET));
        assert_eq!(format!("{:?}", a.hits), format!("{:?}", each.hits));
        a
    }

    /// What one rule says, as the Lua says it.
    fn tag(&self, s: &RuleSet, id: u32) -> String {
        let a = self.ask(s);
        assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?}");
        let Some(h) = a.hits.iter().find(|h| h.id == id) else {
            return "nil".into();
        };
        let value = |most: usize| String::from_utf8_lossy(&h.value[..h.value.len().min(most)]).into_owned();
        let (t, n) = (&h.tag, h.number);
        match id {
            102 => format!("{t}_{n}"),
            201 => format!("{t}:score={}", if n == 0 { 99 } else { n }),
            308 => format!("{t}:{}", value(32)),
            321 => {
                let name = t.strip_prefix("PROXY_HDR_SQLI_").unwrap().to_ascii_lowercase();
                format!("PROXY_HDR_SQLI:{}", name.replace('_', "-"))
            }
            604 if t == "CT_CHARSET_BYPASS" => format!("{t}:{}", value(32)),
            609 => format!("{t}:{n}"),
            10032 => format!("{t}:len={n}"),
            _ => t.clone(),
        }
    }

    /// The hit as the edge hands it to the Lua: tag, value in hex, number.
    fn raw(&self, s: &RuleSet, id: u32) -> String {
        let a = self.ask(s);
        let hit = a.hits.iter().find(|h| h.id == id);
        hit.map_or("-".into(), |h| format!("{}:{}:{}", h.tag, lua::hex(&h.value), h.number))
    }

    /// 308 and 321 walk the headers in no fixed order there: every name they could say.
    fn names(&self, s: &RuleSet, id: u32) -> Vec<String> {
        let one = |(k, _): &(Vec<u8>, Vec<u8>)| {
            let same = |h: &&(Vec<u8>, Vec<u8>)| h.0.eq_ignore_ascii_case(k);
            let heads = self.heads.iter().filter(same).cloned().collect();
            Req { heads, ..self.clone() }.tag(s, id)
        };
        self.heads.iter().map(one).collect()
    }
}

fn req(method: &str, uri: &str, heads: &[(&str, &str)]) -> Req {
    let b = |s: &str| s.as_bytes().to_vec();
    let heads = heads.iter().map(|(k, v)| (b(k), b(v))).collect();
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    Req { method: b(method), uri: b(path), raw: b(uri), query: b(query), heads }
}

#[test]
fn by_hand() {
    let s = all();
    let get = |id, uri: &str, h: &[(&str, &str)]| req("GET", uri, h).tag(&s, id);
    let post = |id, uri: &str, h: &[(&str, &str)]| req("POST", uri, h).tag(&s, id);
    let a = |n| "a".repeat(n);

    assert_eq!(get(102, &format!("/x/{}/y", a(800)), &[]), "SEG_800");
    assert_eq!(get(102, &format!("/x/{}/{}", a(799), a(799)), &[]), "nil");
    assert_eq!(get(102, &format!("/data:text/javascript,{}", a(900)), &[]), "nil");
    assert_eq!(get(102, &format!("/data:text,{}", a(900)), &[]), "SEG_910");
    assert_eq!(get(102, &format!("/Image/jpeg;BASE64,/{}", a(900)), &[]), "nil");

    for (raw, tag) in [
        ("/a/../b", "RAW_PATH"),
        ("/a/%2e%2E/b", "RAW_PATH"),
        ("/a/%252e./b", "RAW_PATH"),
        ("/a/..%5cb", "RAW_PATH"),
        ("/a/..", "RAW_PATH"),
        ("/a/..?x=1", "RAW_PATH"),
        ("/a/...", "nil"),
        ("/a..b/", "nil"),
        ("/a?x=/../", "nil"),
        ("/%CE%B1%CE%B2", "nil"),
        ("/a/..;/b", "nil"),
    ] {
        assert_eq!(get(103, raw, &[]), tag, "{raw}");
    }

    let ua = |v| get(201, "/", &[("User-Agent", v)]);
    assert_eq!(ua("sqlmap/1.8 nuclei"), "UA_SQLMAP:score=99");
    assert_eq!(ua("Mozilla/4.0 (compatible; MSIE  7.0)"), "UA_FAKE_LEGACY_MSIE:score=99");
    assert_eq!(ua("Mozilla/4.0 (compatible; MSIE 7.0; Trident/7.0)"), "nil");
    assert_eq!(ua("Mozilla/4.0 (compatible; MSIE 10.0; Trident/3.0)"), "UA_FAKE_LEGACY_TRIDENT:score=99");
    assert_eq!(ua("Win 9x 4.90"), "UA_FAKE_LEGACY_WINDOWS:score=99");
    assert_eq!(ua("Mozilla/5.0"), "nil");
    assert_eq!(ua("python-requests/2"), "UA_PY_REQUESTS:score=2");
    assert_eq!(get(201, "/x/.env", &[]), "UA_EMPTY+NO_ACCEPT+NO_REFERER+URI_ENV:score=8");
    assert_eq!(get(201, "/api/.env", &[]), "UA_EMPTY+URI_ENV:score=6");
    assert_eq!(post(201, "/contact", &[("Accept", "*/*")]), "UA_EMPTY+NO_REFERER:score=3");
    let json = |host| post(201, "/x.php", &[("Host", host), ("Content-Type", "Application/JSON; charset=utf-8")]);
    assert_eq!(json("shop.gr:443"), "UA_EMPTY:score=2");
    assert_eq!(json("1.2.3.4."), "UA_EMPTY+NO_ACCEPT+NO_REFERER:score=4");
    assert_eq!(json("[::ffff:1.2.3.4]:80"), "UA_EMPTY+NO_ACCEPT+NO_REFERER:score=4");
    assert_eq!(post(201, "/?a=1&wc-api=Viva", &[]), "UA_EMPTY:score=2");
    assert_eq!(post(201, "/index.php?rest_route=%2Fx", &[]), "UA_EMPTY:score=2");
    assert_eq!(post(201, "/index.php?rest_route=1", &[]), "UA_EMPTY+NO_ACCEPT+NO_REFERER:score=4");
    assert_eq!(
        req("HEAD", "/old/passwords.txt.sql.gz", &[]).tag(&s, 201),
        "UA_EMPTY+HEAD+NO_ACCEPT+NO_REFERER+URI_SQL_DUMP+URI_CRED_FILE+URI_BACKUP_ARCHIVE:score=8"
    );
    assert_eq!(
        get(201, "/", &[("Referer", "http://Code.google.com/p/slowhttptest/"), ("User-Agent", "nikto")]),
        "REF_SLOWLORIS:score=99"
    );

    assert_eq!(get(202, "/", &[("user-agent", "\t\"Mozilla/5.0\"")]), "QUOTED");
    assert_eq!(get(202, "/", &[("user-agent", "Mozilla \"x\"")]), "nil");

    assert_eq!(get(308, "/", &[("X-A", "() { :;}; echo")]), "SHELLSHOCK_HDR:x-a");
    assert_eq!(get(308, "/", &[("X-A", "%28%29%20%20{ :;}")]), "SHELLSHOCK_HDR:x-a");
    assert_eq!(get(308, "/", &[("X-A", "(){ :;}")]), "nil");
    assert_eq!(get(308, "/", &[("X-A", "() { :;}"), ("x-a", "")]), "nil", "a repeated one is not read there");

    assert_eq!(get(321, "/", &[("X-Real-IP", "1' or 1")]), "PROXY_HDR_SQLI:x-real-ip");
    assert_eq!(get(321, "/", &[("X-Forwarded-For", ""), ("X-Forwarded-For", "'")]), "PROXY_HDR_SQLI:x-forwarded-for");
    assert_eq!(get(321, "/", &[("X-Forwarded-For", "1"), ("X-Forwarded-For", "'")]), "nil");

    let ping = |uri, h: &[(&str, &str)]| post(411, uri, h);
    assert_eq!(ping("/a.PHP", &[("Content-Length", "0")]), "PING");
    assert_eq!(ping("/a.phtml", &[("Content-Length", "0"), ("User-Agent", " \t")]), "PING");
    assert_eq!(ping("/a.php", &[("Content-Length", "0"), ("User-Agent", "x")]), "nil");
    assert_eq!(ping("/a.php", &[("Content-Length", "00")]), "nil");
    assert_eq!(ping("/a.php", &[]), "nil");
    assert_eq!(get(411, "/a.php", &[("Content-Length", "0")]), "nil");

    assert_eq!(get(603, "/", &[("PROXY", "")]), "HEADER_HTTPOXY");
    assert_eq!(get(603, "/", &[("Proxy-Connection", "x")]), "nil");
    assert_eq!(req("PUT", "/a/Session", &[("content-range", "")]).tag(&s, 603), "CVE_2025_24813");
    assert_eq!(req("PUT", "/a/session", &[]).tag(&s, 603), "nil");
    assert_eq!(post(603, "/a/session", &[("content-range", "")]), "nil");

    let ct = |v| get(604, "/", &[("Content-Type", v)]);
    for (v, tag) in [
        ("application/x-www-form-urlencoded; charset=IBM037", "CT_CHARSET_BYPASS:ibm037"),
        ("text/html; charset = \"utf-7\"", "CT_CHARSET_BYPASS:utf-7"),
        ("text/html; charset=windows-1253", "nil"),
        ("text/html; charset=ISO-8859-15", "nil"),
        ("text/html; charset=iso-8859-155", "CT_CHARSET_BYPASS:iso-8859-155"),
        ("text/html; charset=utf-8; charset=utf-8", "CT_MULTI_CHARSET"),
        ("multipart/form-data; boundary=a; boundary=b", "CT_MULTI_BOUNDARY"),
        ("multipart/form-data; boundary=----WebKitFormBoundaryX", "nil"),
        ("multipart/form-data; boundary=\"a=b:c\"", "nil"),
        ("multipart/form-data; boundary=a<b", "CT_BAD_BOUNDARY"),
        ("multipart/form-data; boundary=", "nil"),
        ("", "nil"),
    ] {
        assert_eq!(ct(v), tag, "{v}");
    }
    let twice = [("Content-Type", ""), ("content-type", "")];
    assert_eq!(get(604, "/", &twice), "CT_NON_STRING");
    assert_eq!(get(613, "/", &twice), "CT_REPEATED");
    assert_eq!(get(613, "/", &twice[..1]), "nil");

    for (m, tag) in [("TRACE", "TRACE"), ("Track", "TRACK"), ("CONNECT", "CONNECT_NOT_PROXY"), ("PROPFIND", "nil")] {
        assert_eq!(req(m, "/", &[]).tag(&s, 607), tag, "{m}");
    }

    let (cl, te) = ("Content-Length", "Transfer-Encoding");
    for (h, tag) in [
        (&[(cl, "5"), (te, "x")][..], "CL_AND_TE"),
        (&[(cl, "5"), (cl, "5")], "MULTI_CL"),
        (&[(cl, "5, 6")], "MULTI_CL"),
        (&[(cl, " 5")], "CL_MALFORMED"),
        (&[(te, "chunked"), (te, "chunked")], "MULTI_TE"),
        (&[(te, "chunked, identity")], "MULTI_TE"),
        (&[(te, "gzip, chunked")], "nil"),
        (&[(te, "gzip, br")], "nil"),
        (&[(cl, "5")], "nil"),
        (&[(cl, "")], "nil"),
    ] {
        assert_eq!(post(608, "/", h), tag, "{h:?}");
    }

    let long = a(16_000);
    assert_eq!(get(609, "/", &[("X-Long", &long), ("Y", &a(369))]), "FLOOD:16384");
    assert_eq!(get(609, "/", &[("X-Long", &long), ("Y", &a(368))]), "nil");
    assert_eq!(get(609, "/", &[("Cookie", &long), ("AUTHORIZATION", &long), ("Y", "x")]), "nil");
    assert_eq!(get(609, "/", &[("X", &long), ("x", &long)]), "nil", "a repeated one counts once");

    assert_eq!(get(10012, "/", &[("X-WCPay-Platform-Checkout-User", "")]), "PLATFORM_CHECKOUT_HDR");
    assert_eq!(get(10012, "/", &[("X-WCPay-Platform-Checkout", "1")]), "nil");

    assert_eq!(get(10032, "/", &[("Authorization", &format!("Basic {}", a(8170)))]), "BASIC_OVERSIZE:len=8176");
    assert_eq!(get(10032, "/", &[("Authorization", &format!("Basic {}", a(8169)))]), "nil");
    assert_eq!(get(10032, "/", &[("Authorization", "x"), ("authorization", &a(9000))]), "OVERSIZE:len=9000");
}

/// What a rules file may say since engine 8, and what of it is refused.
#[test]
fn what_a_rule_may_say() {
    let why = |rule: &str| {
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{rule}]}}"#).as_bytes());
        assert!(s.error.is_none(), "{:?}", s.error);
        s.not_loaded.first().map_or("loaded".into(), |n| n.1.clone())
    };
    let r = |phase: &str, t: &str, more: &str, m: &str| {
        why(&format!(r#"{{"id": 1, "tag": "T", "phase": "{phase}", "where": [{t}], {more} "match": [{m}]}}"#))
    };
    let (req, head) = (r#"{"t": "request"}"#, r#"{"t": "header", "key": "x-a"}"#);
    let ck = |c: &str, more: &str| format!(r#"{{"op": "check", "v": "{c}"{more}}}"#);
    let (flood, eq) = (ck("header_flood", ""), r#"{"op": "eq", "v": "x"}"#);
    assert_eq!(r("request", req, "", &flood), "loaded");
    let alone = "where.t request: alone, and only for a check that reads it";
    assert_eq!(r("request", req, "", eq), alone);
    assert_eq!(r("request", req, "", &format!("{flood}, {eq}")), alone);
    assert_eq!(r("request", &format!("{req}, {head}"), "", &flood), alone);
    assert_eq!(r("request", req, "", &ck("long_path_segment", "")), alone);
    assert_eq!(r("request", req, r#""tf": ["lowercase"],"#, &flood), "where.t request: no tf, multi or head");
    assert_eq!(r("request", head, "", &flood), "check: this one reads the target request");
    for (t, m) in [("request", &flood[..]), ("method", eq), ("content_type", eq)] {
        let t1 = format!(r#"{{"t": "{t}"}}"#);
        assert_eq!(r("body", &t1, "", m), format!("where.t {t}: not in phase body"));
    }
    assert_eq!(r("body", head, "", &ck("long_path_segment", "")), "check: this one is only for phase request");

    let lines = |n: &str| format!(r#"{{"op": "lines", "v": {n}}}"#);
    assert_eq!(r("request", head, "", &lines("2")), "loaded");
    assert_eq!(r("request", r#"{"t": "uri"}"#, "", &lines("2")), "lines: only of a header");
    for bad in ["0", "-1", "1001"] {
        assert_eq!(r("request", head, "", &lines(bad)), "lines: 1 to 1000", "{bad}");
    }
    assert_ne!(r("request", head, "", &lines(r#""2""#)), "loaded");
    assert_eq!(r("request", head, r#""when": {"header_present": ["x-b"]},"#, eq), "loaded");
    assert_eq!(r("request", head, r#""when": {"header_present": ["x b"]},"#, eq), "when.header_present: header names");

    let ct = |lists: &str| r("request", head, "", &ck("content_type_anomaly", lists));
    assert_eq!(ct(r#", "lists": {"charset": ["utf-8"]}"#), "loaded");
    for bad in ["", r#", "lists": {}"#] {
        assert_eq!(ct(bad), "lists: the check reads charset, once", "{bad}");
    }
    assert_eq!(ct(r#", "lists": {"charset": {"A": ["utf-8"]}}"#), "lists: charset is without tags");
    assert_eq!(ct(r#", "lists": {"charset": ["utf-8"], "x": ["y"]}"#), "lists: x is none of the check's");
    assert_ne!(ct(r#", "lists": {"charset": []}"#), "loaded");
    assert_eq!(ct(r#", "lists": {"charset": ["UTF-8"]}"#), "lists: charset: UTF-8 is not in lower case");
    assert_eq!(r("request", head, "", &ck("long_path_segment", r#", "lists": {"x": ["y"]}"#)), "lists: x is none of the check's");
    assert_eq!(r("request", head, "", r#"{"op": "eq", "v": "x", "lists": {"x": ["y"]}}"#), "lists: not for eq");
    let ua = |library: &str| {
        let lists = format!(r#", "lists": {{"library": {library}, "machine": ["/api"], "secret": {{"S": ["/s"]}}}}"#);
        r("request", req, "", &ck("bad_ua_score", &lists))
    };
    assert_eq!(ua(r#"{"A": ["a"]}"#), "loaded");
    assert_eq!(ua(r#"["a"]"#), "lists: library is by tag");
}

/// A target of several lines, a negated check, and what a hit tells.
#[test]
fn what_a_hit_tells() {
    let ask = |rule: &str, q: &Req| {
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{rule}]}}"#).as_bytes());
        assert!(s.not_loaded.is_empty(), "{}", s.summary());
        let a = q.ask(&s);
        assert!(a.unread.is_empty());
        a.hits.first().map(|h| (h.tag.clone(), h.target, h.number, String::from_utf8_lossy(&h.value).into_owned()))
    };
    let rule = |t: &str, m: &str| format!(r#"{{"id": 1, "tag": "T", "phase": "request", "where": [{t}], "match": [{m}]}}"#);
    let q = req("GET", "/", &[("Content-Type", " a "), ("X", "1"), ("content-type", ""), ("Content-TYPE", "b,")]);
    let ct = rule(r#"{"t": "content_type"}"#, r#"{"op": "suffix", "v": "a, b,"}"#);
    assert_eq!(ask(&ct, &q), Some(("T".into(), "content_type", 0, "a, b,".into())));
    let none = rule(r#"{"t": "content_type"}"#, r#"{"op": "eq", "v": "a"}"#);
    assert_eq!(ask(&none, &req("GET", "/", &[])), None);

    let x = r#"{"t": "header", "key": "x"}"#;
    let (seg, told) = ("a".repeat(900), "a".repeat(128));
    let many = req("GET", "/", &[("X", &seg)]);
    let check = rule(x, r#"{"op": "check", "v": "long_path_segment"}"#);
    assert_eq!(ask(&check, &many), Some(("SEG".into(), "header", 900, told.clone())));
    // what it did not find it does not count
    let not = rule(x, r#"{"op": "check", "v": "long_path_segment", "negate": true}"#);
    assert_eq!(ask(&not, &many), None);
    assert_eq!(ask(&not, &req("GET", "/", &[("X", "1")])), Some(("T".into(), "header", 0, "1".into())));
    let not = rule(r#"{"t": "request"}"#, r#"{"op": "check", "v": "header_flood", "negate": true}"#);
    assert_eq!(ask(&not, &many), Some(("T".into(), "request", 0, String::new())));
    let long = req("GET", "/", &[("X", &"a".repeat(20_000))]);
    assert_eq!(ask(&not, &long), None);
    // of two checks, all that the first one says
    let two = rule(x, r#"{"op": "check", "v": "long_path_segment"}, {"op": "check", "v": "php_opener_loose"}"#);
    assert_eq!(ask(&two, &req("GET", "/", &[("X", &(seg + "<?php"))])), Some(("SEG".into(), "header", 905, told)));
    // a header's name, not its value
    let shell = rule(r#"{"t": "request"}"#, r#"{"op": "check", "v": "shellshock_header"}"#);
    let name = "x-".to_string() + &"n".repeat(200);
    let hit = ask(&shell, &req("GET", "/", &[(&name, "() {")])).unwrap();
    assert_eq!((hit.0.as_str(), hit.3.len()), ("SHELLSHOCK_HDR", 128));
}

/// Each string of a rule's own lists, and of its twin's source.
fn words(id: u32, rule: &str) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = rule.split('"').skip(1).step_by(2).map(|w| w.as_bytes().to_vec()).collect();
    let src = include_str!("frozen_request.lua");
    let parts: &[(&str, &str)] = match id {
        201 => &[
            ("local function is_machine_style_endpoint", "\nend"),
            ("local function is_front_controller_machine_query", "\nend"),
            ("function _M.detect_bad_ua_scored", "\nend"),
        ],
        321 => &[("function _M.detect_proxy_header_sqli", "\nend")],
        604 => &[("local CHARSET_SAFE = {", "\n}")],
        _ => &[],
    };
    for (from, to) in parts {
        let at = src.find(from).unwrap_or_else(|| panic!("{id}: no {from}"));
        let part = &src[at..at + src[at..].find(to).unwrap()];
        for l in part.lines().map(|l| l.split("--").next().unwrap()) {
            // a pattern's own marks would never be in a request
            let w = l.split('"').skip(1).step_by(2);
            out.extend(w.map(|w| w.replace('%', "").trim_end_matches('$').as_bytes().to_vec()));
        }
    }
    out
}

/// One to `most` of `ws`, one behind the other.
fn join(g: &mut Gen, ws: &[&str], most: usize) -> Vec<u8> {
    let k = g.next(most);
    (0..=k).flat_map(|_| ws[g.next(ws.len())].as_bytes().to_vec()).collect()
}

/// Any case, now and then.
fn cased(g: &mut Gen, v: Vec<u8>) -> Vec<u8> {
    match g.next(4) {
        0 => v.to_ascii_uppercase(),
        1 => v.iter().map(|c| if g.next(2) == 0 { c.to_ascii_uppercase() } else { *c }).collect(),
        _ => v,
    }
}

/// A request near one of the rules.
fn near(g: &mut Gen, id: u32, own: &[Vec<u8>]) -> Req {
    let methods = ["GET", "GET", "HEAD", "POST", "POST", "PUT", "PATCH", "OPTIONS"];
    let mut r = req(methods[g.next(methods.len())], "/", &[]);
    let word = |g: &mut Gen| own[g.next(own.len())].clone();
    let b = |s: &str| s.as_bytes().to_vec();
    let sp = ["", "", " ", "\t", "  "];
    match id {
        102 => {
            let parts = ["/", "/", "a", "?", "#", "data:", "text/x", ",", ";base64,", ";", "Data:a/b;", "+", "\n"];
            r.uri = join(g, &parts, 7);
            let at = g.next(r.uri.len() + 1);
            let n = [796, 799, 800, 801, 900, 2000][g.next(6)];
            r.uri.splice(at..at, vec![b'x'; n]);
        }
        103 => {
            let parts = ["/", "/", "/..", ".", "..", "%2e", "%2E", "%252e", "%252E", "\\", "%5c", "%2f", "a", "?", "%", "2e"];
            r.raw = join(g, &parts, 6);
            if g.next(20) == 0 {
                r.raw.splice(0..0, vec![b'y'; 8180 + g.next(16)]);
            }
        }
        201 => {
            let ua = ["", "x ", "MSIE ", "msie\t ", "7.", "8", "10.0", "trident/", "4.", "5.", ";", "Mozilla/5.0 "];
            let blank: [&[u8]; 4] = [b"", b" ", b"\t", b"\x0b"];
            let v = match g.next(14) {
                0..=4 => g.of(&blank).to_vec(),
                5 => join(g, &ua, 6),
                6 | 7 => [join(g, &ua, 2), b(["python-requests", "libwww-perl", "winhttp", "httrack"][g.next(4)])].concat(),
                8 => [join(g, &ua, 2), word(g), join(g, &ua, 2)].concat(),
                _ => [join(g, &ua, 1), b(TOOLS[g.next(17)]), join(g, &ua, 2)].concat(),
            };
            if g.next(4) > 0 {
                r.heads.push((b("User-Agent"), cased(g, v)));
            }
            let path = [
                "/", "/", "/shop/", "index.php", "a", ".sql", ".gz", ".zip", ".tar", "passwords.txt", "secret.env", "/old/", "/bak/",
                "/backup", ".json", ".js", ".woff2", "/lost-password", "/passwd", "credential", "s.txt", ".env", "password",
            ];
            r.uri = match g.next(4) {
                0 => [join(g, &path, 1), word(g), join(g, &path, 2)].concat(),
                1 => [b(["", "/a"][g.next(2)]), b(SECRETS[g.next(8)]), join(g, &path, 1)].concat(),
                _ => join(g, &path, 4),
            };
            r.uri = cased(g, r.uri.clone());
            let query = ["wc-api=", "rest_route=", "&", "&", "/", "%2f", "%2F", "x", "a=1", "wc_api=", "="];
            if g.next(3) == 0 {
                r.query = join(g, &query, 5);
                r.query = cased(g, r.query.clone());
            }
            let of: [(&str, &[&str]); 4] = [
                ("Accept", &["", " ", "*/*"]),
                ("Referer", &["", "http://a.gr/", "x code.google.com/p/slowhttptest"]),
                ("Content-Type", &["application/", "json", "+json", "x", "vnd.a-b", ";", " ", "text/"]),
                ("Host", &["1.2.3.4", "a.gr", ".", ":80", "[", "]", "::1", "fe80", ":", "256", " "]),
            ];
            for (k, ws) in of {
                if g.next(2) == 0 {
                    r.heads.push((b(k), join(g, ws, if k == "Referer" || k == "Accept" { 1 } else { 4 })));
                }
            }
        }
        202 => {
            for _ in 0..=g.next(2) {
                r.heads.push((b("User-Agent"), join(g, &["\"", "\"", " ", "\t", "'", "", "Mozilla"], 3)));
            }
        }
        308 => {
            let parts = ["()", "(", ")", " ", "\t", "{", "() {", "%28%29", "%28", "%29", "%20", "%7b", "%7B", "{ :;}", "%2528", "x"];
            for _ in 0..=g.next(3) {
                let k = ["X-A", "x-a", "Cookie", "User-Agent", "Content-Length", "A-Name-That-Is-Longer-Than-Its-32-Bytes"][g.next(6)];
                r.heads.push((b(k), join(g, &parts, 5)));
            }
        }
        321 => {
            for _ in 0..=g.next(3) {
                let k = match g.next(5) {
                    0 => word(g),
                    1 => b("X-Client-IP-2"),
                    _ => b(["X-Forwarded-For", "X-REAL-IP", "Client-Ip", "x-client-ip"][g.next(4)]),
                };
                r.heads.push((k, join(g, &["1.2.3.4", ", ", "'", "\"", "", "%27", " "], 4)));
            }
        }
        411 => {
            r.method = b(["POST", "POST", "POST", "POST", "GET"][g.next(5)]);
            r.uri = join(g, &["/", "a", ".php", ".PHP", ".phtml", ".phar", ".php5", "?", "#"], 4);
            for _ in 0..=g.next(8) / 7 {
                r.heads.push((b("Content-Length"), b(["0", "0", "0", "0", "0", "", " 0", "00", "1"][g.next(9)])));
            }
            for _ in 0..[0, 0, 1, 1, 2][g.next(5)] {
                r.heads.push((b("User-Agent"), join(g, &["", " ", "\t", "\x0b", "\x0c", "", " ", "x", "\u{a0}"], 2)));
            }
        }
        603 => {
            r.method = b(["PUT", "PUT", "PUT", "POST"][g.next(4)]);
            let uri = b(["/a/session", "/session", "/xsession", "/session/", "/a/session"][g.next(5)]);
            r.uri = cased(g, uri);
            for k in ["Proxy", "Content-Range", "Proxy-Authorization", "X-Proxy"] {
                if g.next(if k == "Content-Range" { 2 } else { 6 }) == 0 {
                    r.heads.push((cased(g, b(k)), b(["", "x"][g.next(2)])));
                }
            }
        }
        604 | 613 => {
            let parts = [
                "charset", "charset=", "charset = ", "boundary=", "boundary =", "boundary", "\"", "; ", ";", ",", " ", "utf-8", "ibm037",
                "utf-7", "a", "--x", "<", "'()+_,./:=?", "@", "multipart/form-data", "iso-8859-", "iso8859-", "windows-125", "cp125", "7",
                "15", "\t", "\x0b", "=",
            ];
            for _ in 0..[1, 1, 1, 2, 3][g.next(5)] {
                let mut v = join(g, &parts, 7);
                match g.next(6) {
                    0 | 1 => v = [b("text/html; charset="), word(g), join(g, &parts, 1)].concat(),
                    2 => {
                        let of = ["boundary=", "a", "--x", "<", "@", ";", " ", "'()+_,./:=?", "\"", "charset=utf-8;"];
                        v = [b(["boundary=", "charset=utf-8;"][g.next(2)]), join(g, &of, 4)].concat();
                    }
                    _ => {}
                }
                r.heads.push((cased(g, b("Content-Type")), cased(g, v)));
            }
        }
        607 => {
            let m = ["TRACE", "TRACK", "CONNECT", "GET", "TRAC", "TRACEX", "SEARCH", ""][g.next(8)];
            r.method = cased(g, b(m));
        }
        608 => {
            for _ in 0..g.next(3) {
                r.heads.push((b("Content-Length"), join(g, &["5", "0", "", "", ",", " ", "-", "+1", "x", "17"], 2)));
            }
            for _ in 0..g.next(3) {
                let te = ["chunked", "Chunked", "gzip", ",", ", ", " ", "identity", "", "\t", "x"];
                r.heads.push((b("Transfer-Encoding"), join(g, &te, 5)));
            }
        }
        609 => {
            let names = ["Cookie", "AUTHORIZATION", "X-A", "x-a", "X-B", "Content-Length", "Transfer-Encoding", "Accept", "X-C"];
            for _ in 0..=g.next(6) {
                let n = [0, 10, 3000, 5000, 8000, 16_340, 16_368, 16_380][g.next(8)] + g.next(12);
                let pad = |g: &mut Gen| b(sp[g.next(5)]);
                r.heads.push((b(names[g.next(names.len())]), [pad(g), vec![b'v'; n], pad(g)].concat()));
            }
        }
        10012 => {
            let k = ["X-WCPAY-Platform-Checkout-User", "x-wcpay-platform-checkout-user", "X-WCPAY-Platform-Checkout", "X-User"][g.next(4)];
            r.heads.push((cased(g, b(k)), b(["", "1"][g.next(2)])));
        }
        10023 => {
            let ua = join(g, &["PHP2Shell", "-", "-", "php2shell-1.0", " ", "x"], 2);
            r.heads.push((b("User-Agent"), if g.next(3) == 0 { ua } else { b("x") }));
            let parts = [
                "boundary=", "boundary =", "boundary= ", "\"", ";", ",", " ", ";", "b7kQpoc61", "3", "N", "UctxPoc20", "42", "-", "--",
                "nphp618", "nphp619", "nphp617", "php2shell", "x.y_", "multipart/form-data; ", "\t", "@",
            ];
            for _ in 0..[1, 1, 1, 2][g.next(4)] {
                let mut v = join(g, &parts, 8);
                if g.next(3) > 0 {
                    let n = [0, 1, 60, 69, 70, 71, 79, 80, 81][g.next(9)];
                    let fill = b(["-", "a", "."][g.next(3)]).repeat(n);
                    let tool = ["nphp618", "php2shell", "b7kqpoc611", "uctxpoc2011", "php2shellphp2shell", "nphp"][g.next(6)];
                    v = [b(";boundary="), join(g, &["", "", "\"", " "], 1), fill, b(tool), join(g, &parts, 2)].concat();
                }
                r.heads.push((b("Content-Type"), cased(g, v)));
            }
        }
        10032 => {
            for _ in 0..[1, 1, 2, 3][g.next(4)] {
                let n = [10, 8165, 8170, 8175, 8176, 8180, 9000][g.next(7)];
                let word = ["Basic ", "basic\t", "BASIC", "Basicx ", "Bearer ", " basic  ", "\x0bbasic\x0b"][g.next(7)];
                let v = [b(word), vec![b'Q'; n], b(sp[g.next(5)])].concat();
                r.heads.push((b(["Authorization", "authorization", "X-Authorization"][g.next(3)]), v));
            }
        }
        _ => unreachable!(),
    }
    // any byte, where it is no other's length
    if !matches!(id, 609 | 10032) && g.next(6) == 0 {
        let c = g.next(256) as u8;
        let v = match r.heads.len() {
            0 if id == 103 => &mut r.raw,
            0 => &mut r.uri,
            n => &mut r.heads[g.next(n)].1,
        };
        let at = g.next(v.len() + 1);
        v.insert(at, c);
    }
    r
}

/// The kind of an answer, without what a client chose of it.
fn kind(id: u32, tag: &str) -> String {
    let t = tag.split(':').next().unwrap();
    match id {
        102 if t != "nil" => "SEG".into(),
        // what the score is made of, one by one below
        201 if tag.contains('+') => "SUM".into(),
        321 if t != "nil" => tag.into(),
        _ => t.into(),
    }
}

#[test]
fn recorded() {
    let s = all();
    let mut n = BTreeMap::new();
    for l in include_str!("fixtures/heads.tsv").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('\t').collect();
        let id = f[0].strip_prefix("rule_").unwrap().parse().unwrap();
        let r = Req::from(&lua::unhex(f[1]));
        assert_eq!((&r.tag(&s, id)[..], &r.raw(&s, id)[..]), (f[2], f[3]), "{l}");
        *n.entry((id, kind(id, f[2]))).or_insert(0) += 1;
    }
    assert!(n.len() >= 60 && n.values().all(|&n| n >= 2), "{} {n:?}", n.len());
}

/// What CFM's own tests had asked the Lua of every rule of its second group without one
/// (`frozen_request.lua`), those of query.rs, body.rs, requests.rs and clients.rs too.
#[test]
fn what_cfm_asked() {
    let of = |id: u32| {
        let read = |id| std::fs::read_to_string(format!("{}/tests/fixtures/rule-{id}.json", env!("CARGO_MANIFEST_DIR"))).unwrap();
        // one function there for 312 to 317
        let rules: Vec<String> = (id..=if id == 312 { 317 } else { id }).map(read).collect();
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(",")).as_bytes());
        assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
        s
    };
    let mut sets: BTreeMap<u32, (RuleSet, usize)> = BTreeMap::new();
    for l in include_str!("fixtures/line_cfm.tsv").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('\t').collect();
        let id = f[0].strip_prefix("rule_").unwrap().parse().unwrap();
        let (s, n) = sets.entry(id).or_insert_with(|| (of(id), 0));
        let r = Req::from(&lua::unhex(f[1]));
        let tag = match id {
            312 => (312..=317).map(|id| r.tag(s, id)).find(|t| t != "nil").unwrap_or("nil".into()),
            530 | 531 => {
                let in_app = r.ask(s).hits.first().is_some_and(|h| h.number == 1);
                r.tag(s, id) + if in_app { "/1" } else { "" }
            }
            _ => r.tag(s, id),
        };
        // of two names the Lua may say either
        assert!(tag == f[2] || matches!(id, 308 | 321) && tag != "nil" && r.names(s, id).iter().any(|n| n == f[2]), "{tag}: {l}");
        *n += 1;
    }
    assert!(sets.len() == 26 && sets.values().all(|s| s.1 >= 5), "{:?}", sets.iter().map(|s| (s.0, s.1 .1)).collect::<Vec<_>>());
}

#[test]
fn as_the_lua_says() {
    let s = all();
    let mut g = Gen(0x2545_f491_4f6c_dd1d);
    let own = RULES.map(|(id, r)| words(id, r));
    let rounds: usize = std::env::var("HEADS_ROUNDS").map_or(20_000, |n| n.parse().unwrap());
    let (mut asked, mut said) = (Vec::new(), Vec::new());
    let mut kinds: BTreeMap<(u32, String), usize> = BTreeMap::new();
    let mut add = |id: u32, r: Req| {
        let tag = r.tag(&s, id);
        *kinds.entry((id, kind(id, &tag))).or_insert(0) += 1;
        if id == 201 {
            for part in tag.split(':').next().unwrap().split('+') {
                *kinds.entry((id, part.into())).or_insert(0) += 1;
            }
        }
        asked.push((format!("rule_{id}"), r.told()));
        said.push((id, tag, r));
    };
    for (i, (id, _)) in RULES.iter().enumerate() {
        // one has 40 answers, another 6, two take 16 KB a request
        for _ in 0..match id {
            201 => 8 * rounds,
            604 => 4 * rounds,
            609 | 10032 => rounds / 2,
            _ => rounds,
        } {
            add(*id, near(&mut g, *id, &own[i]));
        }
    }
    // each string of the lists where it counts
    for w in &own[2] {
        let w = String::from_utf8_lossy(w);
        add(201, req("GET", "/x", &[("User-Agent", &w)]));
        for m in ["GET", "POST"] {
            add(201, req(m, &format!("/x{w}"), &[]));
            add(201, req(m, &format!("/x{w}/y.zip"), &[]));
        }
        add(201, req("POST", &format!("/index.php?{w}/x"), &[]));
    }
    for w in &own[8] {
        let w = String::from_utf8_lossy(w);
        add(604, req("GET", "/", &[("content-type", &format!("x; charset={w}"))]));
        add(604, req("GET", "/", &[("content-type", &format!("x; charset=\"{w}\""))]));
    }
    // every answer a rule has, often enough: silence on both sides proves nothing
    let few: Vec<_> = kinds.iter().filter(|(_, n)| **n * 20 < rounds).collect();
    assert!(kinds.len() >= 75 && few.is_empty(), "{} {few:?}", kinds.len());

    let q: Vec<(&str, Vec<u8>)> = asked.iter().map(|(f, v)| (&f[..], v.clone())).collect();
    let Some(lua) = lua::ask(&q) else { return };
    for ((id, tag, r), l) in said.iter().zip(&lua) {
        let same = match id {
            308 | 321 if tag != "nil" => r.names(&s, *id).contains(l),
            _ => tag == l,
        };
        assert!(same, "{id}: {tag}, the Lua {l}: {:?}", String::from_utf8_lossy(&r.told()));
    }
    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A rule, a request in hex (its method, path, path as sent and query, then each\n\
             # header's name and value, each behind its length and a `:`), what CFM's Lua says,\n\
             # the engine's hit (its tag, value in hex and number; `-`: none).\n\
             # Written by tests/heads.rs (CFM_WAF_LUA_RECORD=1).\n",
        );
        let mut n: BTreeMap<(u32, String), usize> = BTreeMap::new();
        for ((id, tag, r), l) in said.iter().zip(&lua) {
            let k = n.entry((*id, kind(*id, l))).or_default();
            let v = r.told();
            // the length is what these are about: a few of them
            let (most, long) = match id {
                102 | 609 | 10032 => (2, 18_000),
                201 if l.contains('+') => (120, 300),
                201 => (6, 300),
                _ => (if l == "nil" { 40 } else { 12 }, 300),
            };
            // of two names the Lua may say either
            if *k < most && v.len() < long && tag == l {
                *k += 1;
                f.push_str(&format!("rule_{id}\t{}\t{l}\t{}\n", lua::hex(&v), r.raw(&s, *id)));
            }
        }
        let to = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/heads.tsv");
        std::fs::write(to, f).unwrap();
    }
}

/// What a request costs is the rules that run on it. On a visitor's hardly any
/// does: a rule that starts to run on all of them makes every
/// request slower, and no other test would say so.
#[test]
fn what_runs_on_a_visitors_request() {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let of = |n: &str| n.starts_with("rule-").then(|| std::fs::read_to_string(format!("{dir}/{n}")).unwrap());
    let files = std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap());
    let files: Vec<String> = files.filter_map(|n| of(&n)).chain(RULES.iter().map(|r| r.1.to_string())).collect();
    let files: Vec<String> = files.into_iter().filter(|r| r.contains(r#""phase": "request""#)).collect();
    let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, files.join(",")).as_bytes());
    assert_eq!(s.request.len(), 131, "{}", s.summary());
    let uas = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.7390.122 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    ];
    let paths = [
        ("/", ""), ("/el/andrika-papoutsia/sneakers/", ""), ("/wp-content/uploads/2025/11/IMG_2041-1024x683.jpg", ""),
        ("/wp-includes/js/dist/i18n.min.js", "ver=c26c3dc7bed366793375"), ("/products.php", "id=5521&cat=12&sort=price_asc"),
        ("/blog/2024/03/how-to-choose-a-tent", "utm_source=facebook&utm_medium=cpc&utm_campaign=spring-sale&fbclid=IwZXh0bgNhZW0"),
        ("/search", "q=red+running+shoes&page=3"), ("/_next/static/chunks/webpack-8fa1640cc84ba8fe.js", ""),
        ("/component/virtuemart/", "keyword=&limitstart=40&option=com_virtuemart&view=category"),
        ("/shop/", "s=%CF%80%CE%B1%CF%80%CE%BF%CF%8D%CF%84%CF%83%CE%B9%CE%B1&post_type=product"),
        ("/wp-json/contact-form-7/v1/contact-forms/123/refill", "_locale=user"),
    ];
    let mut run = Vec::new();
    for ua in uas {
        let heads: Vec<(&[u8], &[u8])> = vec![
            (b"Host", b"www.example.com"), (b"User-Agent", ua.as_bytes()), (b"Accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            (b"Accept-Language", b"el-GR,el;q=0.8,en-US;q=0.5,en;q=0.3"), (b"Accept-Encoding", b"gzip, deflate, br, zstd"),
            (b"Referer", b"https://www.example.com/el/"), (b"Cookie", b"PHPSESSID=0ab1c2d3e4f5; _ga=GA1.2.1234567890.1700000000"),
            (b"Sec-Fetch-Mode", b"navigate"), (b"Sec-Fetch-Site", b"same-origin"), (b"Sec-Fetch-Dest", b"document"), (b"Connection", b"keep-alive"),
        ];
        for (path, query) in paths {
            let raw = format!("{path}?{query}");
            let q = Asked {
                method: b"GET", uri: Some(path.as_bytes()), raw_uri: Some(raw.as_bytes()), query: Some(query.as_bytes()),
                host: Some(b"www.example.com"), headers: &heads, body_budget: 2048, client: Some(b"192.0.2.7"), peer: Some(b"172.70.1.1"),
                cookie: Some(b"PHPSESSID=0ab1c2d3e4f5061728394a5b6c7d8e9f; _ga=GA1.2.1234567890.1700000000; _fbp=fb.1.1735600000000.123456789; \
                    sbjs_current=typ%3Dorganic%7C%7C%7Csrc%3Dgoogle; woocommerce_cart_hash=0a1b2c3d4e5f60718293a4b5c6d7e8f9; XSRF-TOKEN=eyJpdiI6InZhbHVlIn0%3D"),
                ..Asked::default()
            };
            run.extend(s.runs(&q).into_iter().map(|id| (id, raw.clone(), ua)));
        }
    }
    // a word of a list that stands in one by chance (`/wp-includes/`) is no harm; those on a
    // request as a whole need a word of their own
    // (Of these 88 before engine 23 and 144 with the rules on arguments, whose lists of words left the texts' 128 groups
    // no room to be split; 44 since the texts have 256. 340 and 449 are asked about any
    // real set of cookies: known, measured in BENCHMARKS.md, and not counted here)
    run.retain(|r| ![340, 449].contains(&r.0));
    assert!(run.len() <= 3 * uas.len() * paths.len() / 2, "{run:#?}");
    assert!(run.iter().all(|r| r.0 != 451), "{run:#?}");
    assert!(run.iter().all(|r| !WHOLE.contains(&&r.0.to_string()[..])), "{run:#?}");
}

/// Those on the query and the body (tests/body.rs).
const BODY: [&str; 25] = [
    "301", "303", "304", "305", "307", "309", "318", "319", "322", "323", "324", "325", "326", "327", "328", "330", "331", "334",
    "445", "601", "605", "606", "701", "702", "341",
];

/// Those on a request as a whole (tests/requests.rs, which has the requests that cost them most).
const WHOLE: [&str; 68] = [
    "329", "333", "338", "440", "530", "10004", "10005", "10006", "10007", "10008", "10009", "10010", "10011", "10013", "10017", "10018",
    "10019", "10020", "10025", "10026", "10029", "10030", "10034", "10036", "10037", "10042", "10043",
    "10001", "10002", "10003", "10014", "10016", "10021", "10022", "10024", "10027", "10028", "10031", "10033", "10038", "10039", "10040",
    "10041", "10044", "10045",
    "337", "418", "419", "420", "501", "502", "510", "511", "512", "531",
    "105", "340", "448", "449", "451", "452", "453", "454", "10046", "10047", "10048", "10049", "10050",
];

/// Every rule on a request answers the longest one CFM's edge takes (eight lines of 64 KB:
/// the request's own and seven headers; or 1,000 headers) with the most of a body CFM reads
/// (32 KB), whatever it is made of, and with a fifth of the budget left.
#[test]
fn the_budget() {
    const WORDS: [&str; 134] = [
        "a", "/", ".", "%", "%2", "%25", "%252", "(", "()", "() ", "() \t", "%28%29", "%28%29 ", "{", "charset", "charset=", "charset = \"",
        "boundary", "boundary=", ";boundary=", ";boundary=php2shel", ";boundary=nphp61", ";boundary=---", "poc boundary = ", "msie ",
        "msie 9", "trident/", "/.git", "/.env/passwd/old/backup.zip", "/config.ph", "/api", "data:", "data:a/", "data:a/b", ";base64", ",",
        " ", "\t", "application/a.", "wc-api", "&", "&wc-api=", "rest_route=&", "5", "sqlmap", "python-requests",
        "../", "o:1:\"", "%2541", "%25%32%35", "onload", "onload ", "<svg onload", "cmd=a&", "&system=", "a=1&", ";wget ", "|bash", "`id`", "`a",
        "system(", "'sys'.'tem'", "('a'.", "$a=", "$_GET[", "${@", "<?php ", "\"", "+", "+;", "/etc/passwd", "file:///", "{{7*7", "${7*", "$((6*",
        "bxss.me", "a.bxss.me", "debug=1&", "base64,eval(", "data:,", "=javascript:",
        "/**/", "/*", "/*!50000a*/", "'a'='a' or ", " and 123=12", "union select null ", "union/**/select ", "order by 1 ", "chr(1)||", "sleep ( 5 ",
        "://2130706433/", "://0x7f000001", "://0177.0.0.", "${jndi:", "${${env:a:-", "${lower:j}", "%24%7b", "touch ", ";tee a.php ", "wget a>",
        "=PHNjcmlwdD5h&", "=%50%48", "<!entity ", "<!doctype a system ", "get / http/1.", "\r\nset-cookie", "{\"a\":\"\\u003c", "\\u0024", "&_get[", "\u{3c0}", "ngrok.io/",
        "/wp-content/uploads/", "/.php", "/wp-content/cache/autoptimize/autoptimize_", "{{a.__class__", "{%__class_", "{|map('exec", "<%=exec", "${'.exec", "\n嘊location",
        "a=../&", "a=/etc/passw&", "{\"a\":\"../", "[\"", "\\u002e", "ppom[fields][a][b][org]=&", "generalsettings[][settings][f_list]=a&", "\"f_list\":\"a\\\\", "o:8:\\\"", "(select ", "case when ", "and exists(select", "ascii(substr(",
    ];
    let of = |id: &str| std::fs::read_to_string(format!("{}/tests/fixtures/rule-{id}.json", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let six = ["104", "336", "410", "413", "447", "602", "612"].map(of);
    // as CFM's file has them, and the other way round
    let query = ["101", "302", "306", "310", "312", "313", "314", "315", "316", "317", "320", "332", "335", "339", "801"].map(of);
    let (body, all) = (BODY.map(of), WHOLE.map(of));
    let mut rules: Vec<&str> = six.iter().map(|r| &r[..]).chain(RULES.iter().map(|r| r.1)).chain(query.iter().chain(&body).chain(&all).map(|r| &r[..])).collect();
    let on = |rules: &[&str]| RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(",")).as_bytes());
    let there = rules.clone();
    rules.reverse();
    let worst = std::thread::scope(|t| {
        let one = |n: usize| {
            let (there, back) = (&there, &rules);
            t.spawn(move || {
                let (s, back) = (on(there), on(back));
                assert_eq!(s.request.len(), 131, "{}", s.summary());
                let all = WORDS.iter().skip(n).step_by(4).map(|w| dearest(w, &s, &back));
                all.fold(Worst::default(), Worst::max)
            })
        };
        let each: Vec<_> = (0..4).map(one).collect();
        each.into_iter().map(|t| t.join().unwrap()).fold(Worst::default(), Worst::max)
    });
    let Worst { slow, dear } = worst;
    eprintln!("the slowest: {} us, {}; the dearest: {}, {}", slow.0, slow.1, dear.0, dear.1);
    assert!(dear.0 <= cfm_waf::request::BUDGET / 5 * 4, "{} for {}", dear.0, dear.1);
}

#[derive(Default)]
struct Worst {
    slow: (usize, String),
    dear: (usize, String),
}

impl Worst {
    fn max(self, o: Worst) -> Worst {
        Worst { slow: self.slow.max(o.slow), dear: self.dear.max(o.dear) }
    }
}

/// Requests made of `w`: how long the slowest took, and what the dearest needs.
///
/// The rules on arguments have a budget of their own, and may say no more when that is spent: it is no other's.
fn dearest(w: &str, s: &RuleSet, back: &RuleSet) -> Worst {
    let all_said = |a: &cfm_waf::Answer| a.unread.iter().all(|id| [105, 340, 341, 451, 452, 453, 10046, 10047, 10048, 10049, 10050].contains(id));
    // the least that answers everything, to 64 K, were no rule left out for what it needs
    let price = |q: &Asked, least: usize| {
        let all = |b: usize| [s, back].iter().all(|s| all_said(&s.ask_within(q, b)) && all_said(&s.ask_each(q, b)));
        let (mut no, mut yes) = (least >> 16, cfm_waf::request::BUDGET >> 16);
        // most need no more than the dearest so far
        if all(least) {
            return least;
        }
        while yes - no > 1 {
            let mid = (no + yes) / 2;
            if all(mid << 16) {
                yes = mid;
            } else {
                no = mid;
            }
        }
        yes << 16
    };
    let mut worst = Worst::default();
    let mut see = |q: &Asked, what: &dyn Fn() -> String| {
        let from = std::time::Instant::now();
        let a = s.ask(q);
        let took = from.elapsed().as_micros() as usize;
        assert!(all_said(&a) && a.faults.is_empty(), "{}: {:?}", what(), a.unread);
        let p = price(q, worst.dear.0);
        if p > worst.dear.0 {
            worst.dear = (p, what());
        }
        if took > worst.slow.0 {
            worst.slow = (took, what());
        }
    };
    let v = w.repeat(65_536 / w.len());
    let v = v.as_bytes();
    let half = &v[..v.len() / 2];
    // seven lines of it where each rule looks, then the same in lines that are no rule's
    for own in [
        &[&b"User-Agent"[..], b"Content-Type", b"Referer", b"Authorization", b"Host", b"Range", b"Transfer-Encoding"][..],
        &[&b"X-A"[..]; 7],
        &[&b"Content-Type"[..]; 7],
        &[&b"User-Agent"[..]; 7],
        &[&b"Authorization"[..]; 7],
    ] {
        let lines: Vec<(&[u8], &[u8])> = own.iter().map(|k| (*k, v)).collect();
        // with no User-Agent, rule 201 asks the rest
        let few: Vec<(&[u8], &[u8])> = lines.iter().filter(|l| l.0 != b"User-Agent").copied().collect();
        // the request's own line is a path, or half of it a query
        for (heads, at) in [(&lines, v.len()), (&few, v.len()), (&lines, v.len() / 2), (&few, v.len() / 2), (&lines, 0)] {
            let (path, query) = v.split_at(at);
            let q = Asked {
                method: b"POST", uri: Some(path), raw_uri: Some(v), query: Some(query), headers: heads,
                body: Some(half), body_budget: half.len(), ..Asked::default()
            };
            see(&q, &|| format!("{w} in {} {} {at}", String::from_utf8_lossy(own[1]), heads.len()));
        }
    }
    // cookies, and a JSON body whose values stand deep in it: what the rules on arguments read
    let (cookie, json) = (format!("a={w}; ").repeat(380_000 / (w.len() + 4)), format!(r#"{{"ppom": {{"fields": {{"{}": {{"org": ["{w}",{}"#, "k".repeat(225), "1,".repeat(15_000)));
    let q = Asked {
        method: b"POST", uri: Some(b"/xmlrpc.php"), raw_uri: Some(v), query: Some(v), cookie: Some(cookie.as_bytes()),
        headers: &[(b"Content-Type", b"application/json")], body: Some(json.as_bytes()), body_budget: json.len(), ..Asked::default()
    };
    see(&q, &|| format!("{w} in cookies and JSON"));
    // 1,000 short lines
    let short = &v[..v.len().min(400)];
    let names: Vec<Vec<u8>> = (0..1000).map(|i| format!("x-{}", i / 2).into_bytes()).collect();
    let many: Vec<(&[u8], &[u8])> = names.iter().map(|k| (&k[..], short)).collect();
    let q = Asked {
        method: b"POST", uri: Some(short), raw_uri: Some(short), headers: &many, body: Some(half), body_budget: half.len(), ..Asked::default()
    };
    see(&q, &|| format!("{w} in 1,000 lines"));
    worst
}
