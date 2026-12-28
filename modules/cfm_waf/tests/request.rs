//! The rules on a request without its body (`src/request.rs`): 104, 336, 410, 413,
//! 602 and 612 by hand, and with `CFM_WAF_LUA` (`make test-rust`) against the Lua
//! they were twins of (`frozen_request.lua`: CFM took it out), on made-up requests, and
//! `fixtures/request.tsv` (its answers, recorded; `CFM_WAF_LUA_RECORD=1` writes it anew) and
//! `fixtures/request_cfm.tsv` (the cases of CFM's own tests of that Lua); what a rule may read, tags by string, the budget, and a rule that panics.
use cfm_waf::{Answer, Asked, Request, RuleSet};
use lua::Gen;
use std::collections::BTreeMap;

#[allow(dead_code)]
mod lua;

const RULES: [(u32, &str); 6] = [
    (104, include_str!("fixtures/rule-104.json")),
    (336, include_str!("fixtures/rule-336.json")),
    (410, include_str!("fixtures/rule-410.json")),
    (413, include_str!("fixtures/rule-413.json")),
    (602, include_str!("fixtures/rule-602.json")),
    (612, include_str!("fixtures/rule-612.json")),
];

fn load(rules: &[&str]) -> RuleSet {
    let f = format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(","));
    RuleSet::load(f.as_bytes())
}

fn all() -> RuleSet {
    let s = load(&RULES.map(|r| r.1));
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    assert!(RULES.iter().all(|r| s.is_loaded(r.0)));
    assert_eq!((s.rules.len(), s.request.len()), (0, RULES.len()));
    s
}

/// A request: method, path, host, headers.
type Req<'a> = (&'a str, &'a [u8], &'a [u8], Vec<(&'a [u8], &'a [u8])>);

fn ask(s: &RuleSet, (method, uri, host, headers): &Req) -> Answer {
    let q = Asked {
        method: method.as_bytes(),
        uri: Some(uri),
        host: Some(host),
        headers,
        ..Asked::default()
    };
    let (a, each) = (s.ask(&q), s.ask_each(&q, cfm_waf::request::BUDGET));
    assert_eq!(format!("{:?}", a.hits), format!("{:?}", each.hits));
    a
}

/// Each rule's tag as the Lua says it.
fn tags(a: &Answer) -> BTreeMap<u32, String> {
    assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?}");
    let tag = |h: &cfm_waf::Hit| match h.id {
        410 | 413 => format!("{}:{}", h.tag, String::from_utf8_lossy(&h.value)),
        _ => h.tag.clone(),
    };
    a.hits.iter().map(|h| (h.id, tag(h))).collect()
}

fn of(s: &RuleSet, id: u32, r: &Req) -> String {
    tags(&ask(s, r)).remove(&id).unwrap_or("nil".into())
}

#[test]
fn secret_files() {
    let s = all();
    let t = |uri: &str| of(&s, 104, &("GET", uri.as_bytes(), b"a.gr", vec![]));
    for (uri, tag) in [
        ("/.git/HEAD", "GIT"),
        ("/a/.GIT/config", "GIT"),
        ("/.ssh/.git/x", "GIT"), // the first of the list, not of the path
        ("/x/.aws/credentials.json", "AWS"),
        ("/..;/proc/self/environ", "PROC_ENVIRON"),
        ("/wp-content/debug.log", "WP_DEBUG_LOG"),
        ("/.vscode/sftp.json", "SFTP_CONFIG"),
        ("/.env", "ENV"),
        ("/.env~", "ENV"),
        ("/a/ID_RSA", "SSH_KEY"),
        ("/.htpasswd~", "HTPASSWD"),
        ("/appsettings.json", "APPSETTINGS"),
        ("/appsettings.Production.json", "APPSETTINGS"),
        ("/docker-compose.yml", "DOCKER_COMPOSE"),
        ("/docker-compose.prod.yaml", "DOCKER_COMPOSE"),
        ("/knexfile", "BUILD_CONFIG"),
        ("/next.config.mjs", "BUILD_CONFIG"),
        ("/webpack.mix.js", "BUILD_CONFIG"),
        ("/db.sql", "SQL_DUMP"),
        ("/dump.sql.tar.gz", "SQL_DUMP"),
        ("/.env.production", "ENV"),
        ("/x.tfstate.backup", "TERRAFORM"),
        ("/my-credentials.json", "CREDENTIALS"),
        ("/wp-config.php", "WPCONFIG"),
        ("/wp-config.tfvars", "TERRAFORM"),
        ("/index.php.bak2", "PHP_BACKUP"),
        ("/index.php~", "PHP_BACKUP"),
        ("/index.php.swp", "PHP_BACKUP"),
        // none
        ("/", "nil"),
        ("/.env/", "nil"),
        ("/.env~~", "nil"),
        ("/blog/environment/", "nil"),
        ("/.env.example", "nil"),
        ("/.env.local.dist", "nil"),
        // a template stands down for every name it could also be
        ("/.env.sample.tfvars", "nil"),
        ("/.env.example.php.bak", "nil"),
        ("/wp-config-sample.php", "nil"),
        ("/config.json", "nil"),
        ("/shop.sql", "nil"),
        ("/next.config.json", "nil"),
        ("/cpsess123/.env", "nil"),
        ("/cloud/remote.php/dav/.env", "nil"),
        ("/remote.php", "nil"),
    ] {
        assert_eq!(t(uri), tag, "{uri}");
    }
    assert_eq!(of(&s, 104, &("PUT", b"/.env", b"a.gr", vec![])), "nil");
}

#[test]
fn names_and_hosts() {
    let s = all();
    let path = |id, uri: &[u8]| of(&s, id, &("GET", uri, b"a.gr", vec![]));
    assert_eq!(path(413, b"/x/C99.php"), "PATH:c99.php");
    assert_eq!(path(410, b"/x/C99.php"), "nil");
    assert_eq!(path(410, b"/shell.php?a=/b"), "PATH:shell.php");
    assert_eq!(path(410, b"/shell.php#x"), "PATH:shell.php");
    assert_eq!(path(410, b"?/shell.php"), "PATH:shell.php");
    assert_eq!(path(410, b"/a/Adminer.php"), "TOOL:adminer.php");
    assert_eq!(path(410, b"/shell.php/x"), "nil");
    for (host, hit) in [
        ("1.2.3.4", true),
        ("1.2.3.4:8080", true),
        ("001.2.3.255", true),
        ("[::1]:80", true),
        ("[2a01::1]", true),
        ("2a01::1", true),
        ("::", true),
        ("1.2.3.256", false),
        ("1.2.3.99999999999999999999", false),
        ("1.2.3", false),
        ("1.2.3.4.5", false),
        ("1.2.3.4:", false),
        ("a.gr", false),
        ("[::1", false),
        ("[a.gr]", false),
        ("fe80::1%eth0", false),
        ("", false),
    ] {
        let r = ("GET", &b"/"[..], &b""[..], vec![(&b"Host"[..], host.as_bytes())]);
        let want = if hit { "IP_HOST" } else { "nil" };
        assert_eq!(of(&s, 602, &r), want, "{host}");
    }
    let ua = |v: &str| {
        let r = ("GET", &b"/"[..], &b""[..], vec![(&b"user-AGENT"[..], v.as_bytes())]);
        of(&s, 336, &r)
    };
    assert_eq!(ua("Mozlila/5.0"), "UA_MOZLILA");
    assert_eq!(ua("PhpRegexScanner nemesiis"), "UA_NEMESIIS");
    assert_eq!(ua("Mozilla/5.0"), "nil");
}

const CHROME: &[u8] = b"Mozilla/5.0 (X11) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36";

#[test]
fn page_views_without_fetch_metadata() {
    let s = all();
    let t = |method: &'static str, uri: &[u8], ua: &[u8], more: &[(&[u8], &[u8])]| {
        let mut h = vec![(&b"Accept"[..], &b"Text/HTML,*/*"[..]), (b"User-Agent", ua)];
        h.extend(more);
        of(&s, 612, &(method, uri, b"a.gr", h))
    };
    let tell = "NO_FETCH_META_NO_ACCEPT_LANG";
    assert_eq!(t("GET", b"/a", CHROME, &[]), tell);
    assert_eq!(t("HEAD", b"/a", b"x firefox/90", &[]), tell);
    assert_eq!(t("GET", b"/a", b"chrome/x chrome/76", &[]), tell);
    assert_eq!(t("GET", b"/a", b"chrome/120 musical_ly gzip(gfe)", &[]), "NO_FETCH_META_IN_APP");
    assert_eq!(t("GET", b"/a", b"chrome/120 ,gzip(gfe)", &[]), "NO_FETCH_META_GFE");
    for ua in [
        &b"curl/8"[..],
        b"chrome/75 x",
        b"chrome/50 chrome/120", // the first number counts
        b"chrome/120 GPTBot",
        b"chrome/108.0.5359.98",
        b"",
    ] {
        assert_eq!(t("GET", b"/a", ua, &[]), "nil", "{ua:?}");
    }
    assert_eq!(t("POST", b"/a", CHROME, &[]), "nil");
    for uri in ["/robots.txt", "/ADS.txt", "/.well-known/x", "/blog/feed", "/feed/"] {
        assert_eq!(t("GET", uri.as_bytes(), CHROME, &[]), "nil", "{uri}");
    }
    // an empty one was sent too
    for h in ["Accept-Language", "sec-fetch-site", "Sec-Fetch-User"] {
        assert_eq!(t("GET", b"/a", CHROME, &[(h.as_bytes(), b"")]), "nil", "{h}");
    }
}

/// The strings a rule's twin has in its source: one the rule lacks shows too.
fn lua_strings(id: u32) -> Vec<String> {
    let src = include_str!("frozen_request.lua");
    let (from, to) = match id {
        104 => ("_M.detect_secret_file_path = (function()", "\nend)()"),
        336 => ("local SCANNER_UA = {", "\nend"),
        410 | 413 => ("local WEBSHELL_NAMES_KNOWN = {", "\nend"),
        612 => ("local CRAWLER_UA_TOKENS = {", "function _M.detect_ip_host"),
        _ => return Vec::new(),
    };
    let at = src.find(from).unwrap_or_else(|| panic!("{id}: no {from}"));
    let part = &src[at..at + src[at..].find(to).unwrap()];
    let code = part.lines().map(|l| l.split("--").next().unwrap());
    let words = code.flat_map(|l| l.split('"').skip(1).step_by(2));
    let out: Vec<String> = words.map(str::to_string).collect();
    assert!(out.len() >= 3, "{id}: {out:?}");
    out
}

/// Values as `lua_twins.lua` reads them: each behind its length, as a NUL may
/// stand in one.
fn lens(vs: &[&[u8]]) -> Vec<u8> {
    vs.iter().flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat()).collect()
}

/// Requests made of what the rules and the Lua look for.
#[test]
fn as_the_lua_says() {
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    // every string of the rules' own lists: a list that differs shows
    let theirs = RULES.map(|(id, _)| lua_strings(id));
    let mut lists = theirs.each_ref().map(|l| l.iter().map(|w| w.as_bytes()).collect::<Vec<_>>());
    for (l, (_, r)) in lists.iter_mut().zip(RULES) {
        l.extend(r.split('"').skip(1).step_by(2).map(str::as_bytes));
    }
    let glue: [&[u8]; 34] = [
        b"/", b"/", b"/", b".", b"~", b"?", b"#", b".php", b".sql", b".gz", b".tar", b".zip", b".js", b".mts",
        b".env.", b"example", b"template", b".json", b".yml", b".yaml", b"docker-compose", b"appsettings.",
        b"wp-config", b"knexfile", b"next.config", b"db", b"www", b"/cpsess1/", b"/remote.php/", b"feed", b"A",
        b"\n", b"\xce\xb1", b"-",
    ];
    let ua: [&[u8]; 12] = [
        b"Chrome/", b"chrome/", b"firefox/", b"7", b"89", b"90", b"120", b" ", b"Mozilla/5.0 ", b"x", b".0", b"/",
    ];
    let host: [&[u8]; 14] = [
        b"1.2.3.4", b"1.", b"2", b"255", b"256", b".", b":", b":80", b"[", b"]", b"::1", b"a.gr", b" ", b"g",
    ];
    let names: [&[u8]; 9] = [
        b"Host", b"User-Agent", b"user-agent", b"Accept", b"ACCEPT", b"Accept-Language", b"Sec-Fetch-Mode",
        b"X-A", b"host",
    ];
    let s = all();
    let mut asked = Vec::new();
    let mut said = Vec::new();
    let (mut hits, mut near) = (BTreeMap::new(), BTreeMap::new());
    for n in 0..60_000 {
        let id = RULES[n % RULES.len()].0;
        let own = &lists[n % RULES.len()];
        let join = |g: &mut Gen, ws: &[&[u8]], most: usize| {
            let k = g.next(most);
            (0..=k).flat_map(|_| {
                let w = if g.next(3) == 0 { g.of(own) } else { g.of(ws) };
                w.to_vec()
            }).collect::<Vec<u8>>()
        };
        let mut uri = join(&mut g, &glue, 4);
        if g.next(3) > 0 {
            uri.insert(0, b'/');
        }
        if matches!(id, 410 | 413) && g.next(3) == 0 {
            uri.extend([b"/", g.of(own)].concat());
        }
        // any byte, and a long one now and then
        if g.next(4) == 0 {
            let at = g.next(uri.len() + 1);
            uri.insert(at, g.next(256) as u8);
        }
        if g.next(400) == 0 {
            uri = uri.repeat(1 + g.next(3000));
        }
        let mut heads: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for _ in 0..g.next(3) {
            let k = if id == 612 && g.next(3) == 0 { g.of(own) } else { g.of(&names) }.to_vec();
            let v = match g.next(3) {
                0 => join(&mut g, &ua, 5),
                1 => join(&mut g, &host, 5),
                _ => Vec::new(),
            };
            heads.push((k, v));
        }
        // a request one of the rules is near to
        if id == 602 {
            heads.push((b"Host".to_vec(), join(&mut g, &host, 5)));
        }
        if id == 336 || id == 612 {
            let first = if g.next(2) == 0 { &b"Chrome/120 "[..] } else { b"" };
            heads.push((b"User-Agent".to_vec(), [first, &join(&mut g, &ua, 6)].concat()));
        }
        if id == 612 {
            let accept: [&[u8]; 5] = [b" Text/Html", b" Text/Html", b"text/html;q=0", b"", b"*/*"];
            for _ in 0..=g.next(2) {
                heads.push((b"Accept".to_vec(), g.of(&accept).to_vec()));
            }
        }
        let method = ["GET", "GET", "HEAD", "POST", "PUT"][g.next(5)];
        let mut told = lens(&[method.as_bytes(), &uri, b"a.gr"]);
        for (k, v) in &heads {
            told.extend(lens(&[k, v]));
        }
        let r = heads.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        let tag = of(&s, id, &(method, &uri, b"a.gr", r));
        *(if tag == "nil" { &mut near } else { &mut hits }).entry(id).or_insert(0) += 1;
        said.push(tag);
        asked.push((["rule_104", "rule_336", "rule_410", "rule_413", "rule_602", "rule_612"][n % 6], told));
    }
    // and every string of the lists where it counts: two of them as a file's name,
    // one as a path, a User-Agent's word, a header
    let mut add = |id: u32, uri: &[u8], h: Vec<(&[u8], &[u8])>| {
        let mut told = lens(&[b"GET", uri, b"a.gr"]);
        for (k, v) in &h {
            told.extend(lens(&[k, v]));
        }
        said.push(of(&s, id, &("GET", uri, b"a.gr", h)));
        asked.push((if id == 104 { "rule_104" } else { "rule_612" }, told));
    };
    for uri in ["/docker-compose.yml", "/a/Docker-Compose.prod-1.yaml", "/docker-compose.a.b.yml"] {
        add(104, uri.as_bytes(), vec![]);
    }
    for a in &lists[0] {
        add(104, &[b"/", *a, b"~"].concat(), vec![]);
        for b in lists[0].iter().chain(&[&b""[..]]) {
            add(104, &[b"/", *a, b].concat(), vec![]);
        }
    }
    for w in &lists[5] {
        let ua = [b"chrome/120 ", *w].concat();
        let view: Vec<(&[u8], &[u8])> = vec![(b"accept", b"text/html"), (b"user-agent", &ua)];
        add(612, b"/", view.clone());
        let plain = [view[0], (b"user-agent", b"chrome/120")];
        add(612, w, plain.to_vec());
        add(612, b"/", [&plain[..], &[(*w, b"")]].concat());
    }
    // both answers, of each rule: silence on both sides proves nothing
    for (id, _) in RULES {
        assert!(hits[&id] >= 300 && near[&id] >= 1000, "{id}: {hits:?} {near:?}");
    }
    let Some(lua) = lua::ask(&asked) else { return };
    for ((q, a), l) in asked.iter().zip(&said).zip(&lua) {
        assert_eq!(a, l, "{} {:?}", q.0, String::from_utf8_lossy(&q.1));
    }

    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A rule, a request in hex (its method, path and host, then each header's name\n\
             # and value, each behind its length and a `:`), the tag CFM's Lua says. Written\n\
             # by tests/request.rs (CFM_WAF_LUA_RECORD=1).\n",
        );
        let mut n: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for ((r, v), a) in asked.iter().zip(&lua) {
            let k = n.entry((r, a)).or_default();
            // 410's and 413's answer is the file's name: a line for each
            let most = match a.as_str() {
                "nil" => 80,
                a if a.starts_with("PATH:") || a.starts_with("TOOL:") => 3,
                "IP_HOST" => 60,
                _ => 15,
            };
            if *k < most && v.len() < 200 {
                *k += 1;
                f.push_str(&format!("{r}\t{}\t{a}\n", lua::hex(v)));
            }
        }
        let to = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/request.tsv");
        std::fs::write(to, f).unwrap();
    }
}

#[test]
fn recorded() {
    let s = all();
    let mut n = BTreeMap::new();
    let lines = include_str!("fixtures/request.tsv").lines();
    for l in lines.chain(include_str!("fixtures/request_cfm.tsv").lines()).filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('\t').collect();
        let v = lua::unhex(f[1]);
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut rest = &v[..];
        while !rest.is_empty() {
            let at = rest.iter().position(|&c| c == b':').unwrap();
            let len: usize = std::str::from_utf8(&rest[..at]).unwrap().parse().unwrap();
            parts.push(&rest[at + 1..at + 1 + len]);
            rest = &rest[at + 1 + len..];
        }
        let heads = parts[3..].chunks(2).map(|h| (h[0], h[1])).collect();
        let method = std::str::from_utf8(parts[0]).unwrap();
        let id = f[0].strip_prefix("rule_").unwrap().parse().unwrap();
        assert_eq!(of(&s, id, &(method, parts[1], parts[2], heads)), f[2], "{l}");
        *n.entry((id, f[2] == "nil")).or_insert(0) += 1;
    }
    assert!(n.len() == 2 * RULES.len() && n.values().all(|&n| n >= 30), "{n:?}");
}

fn why(rule: &str) -> String {
    load(&[rule]).not_loaded.first().map_or("loaded".into(), |n| n.1.clone())
}

#[test]
fn what_a_rule_may_say() {
    let r = |phase: &str, t: &str, m: &str| {
        why(&format!(r#"{{"id": 1, "tag": "T", "phase": "{phase}", "where": [{{"t": "{t}"}}], "match": [{m}]}}"#))
    };
    let eq = r#"{"op": "eq", "v": "x"}"#;
    for t in ["uri", "raw_uri", "query", "host", "cookie"] {
        assert_eq!(r("request", t, eq), "loaded", "{t}");
        assert_eq!(r("body", t, eq), format!("where.t {t}: not in phase body"));
    }
    for t in ["raw_head", "field", "body_status"] {
        assert_eq!(r("request", t, eq), format!("where.t {t}: not in phase request"));
    }
    let fault = r#"{"op": "check", "v": "test_fault"}"#;
    assert_eq!(r("request", "uri", fault), "loaded");
    assert_eq!(r("body", "raw_head", fault), "check: this one is only for phase request");
    let by_tag = |v: &str| r("request", "uri", &format!(r#"{{"op": "eq", "v": {v}}}"#));
    assert_eq!(by_tag(r#"{"A": ["x"], "B": "y"}"#), "loaded");
    for bad in [r#"{"a": ["x"]}"#, r#"{"": ["x"]}"#, r#"{"A": []}"#, "{}", r#"{"A": [1]}"#] {
        assert_ne!(by_tag(bad), "loaded", "{bad}");
    }
    let whole = r#"{"id": 1, "tag": "T", "scope": "whole", "where": [{"t": "raw"}], "tf": ["lowercase"], "match": [{"op": "pm", "v": {"A": ["xxxx"]}}]}"#;
    assert_ne!(why(whole), "loaded", "a search of the whole body names no tag");
    let not = r#"{"op": "pm", "v": {"A": ["x"]}, "negate": true}"#;
    assert_ne!(r("request", "uri", not), "loaded");
    let leg = r#"{"id": 1, "phase": "request", "legs": [{"tag": "T", "where": [{"t": "uri"}], "match": [{"op": "pm", "v": {"A": ["x"]}}]}]}"#;
    assert_eq!(why(leg), "legs: its strings name the tag, so the leg has none");
    let two = r#"{"op": "pm", "v": {"A": ["x"]}}, {"op": "eq", "v": {"B": ["x"]}}"#;
    assert_eq!(r("request", "uri", two), "match: strings by tag in one operator, not in two");
    let all_of = r#"{"id": 1, "tag": "T", "phase": "request", "where": [{"t": "uri"}], "match": [{"op": "pm", "v": "x"}], "all_of": [{"where": [{"t": "uri"}], "match": [{"op": "pm", "v": {"A": ["x"]}}]}]}"#;
    assert_eq!(why(all_of), "all_of: names no tag, so its strings have none");
    // a file that did not load answers nothing
    let none = RuleSet::load(b"x").ask(&Asked::default());
    assert!(none.hits.is_empty() && none.unread.is_empty() && none.faults.is_empty());
    // as many tags as a file may hold: refused before each is read against the rest
    let many: Vec<String> = (0..200_000).map(|i| format!(r#""T{i}":"x""#)).collect();
    let from = std::time::Instant::now();
    assert!(by_tag(&format!("{{{}}}", many.join(","))).contains("1 to 1024 strings"));
    assert!(from.elapsed().as_secs() < 5, "{:?}", from.elapsed());
    let head = r#"{"id": 1, "tag": "T", "phase": "request", "when": {"header_absent": ["a b"]}, "where": [{"t": "uri"}], "match": [{"op": "eq", "v": "x"}]}"#;
    assert_eq!(why(head), "when.header_absent: header names");
}

/// More different values than a request's rules share: the file still loads at once,
/// and the rules past them answer as the others do.
#[test]
fn more_values_than_are_shared() {
    let target = |n: usize| format!(r#"{{"t": "header", "key": "x{n}"}}"#);
    let rules: Vec<String> = (0..256).map(|r| {
        let leg = |l: usize| {
            let ts: Vec<String> = (0..16).map(|t| target(r * 256 + l * 16 + t)).collect();
            format!(r#"{{"where": [{}], "tf": ["lowercase"], "match": [{{"op": "eq", "v": "abc"}}]}}"#, ts.join(","))
        };
        let legs: Vec<String> = (0..16).map(leg).collect();
        format!(r#"{{"id": {}, "tag": "T", "phase": "request", "legs": [{}]}}"#, r + 1, legs.join(","))
    }).collect();
    let from = std::time::Instant::now();
    let s = load(&rules.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(from.elapsed().as_secs() < 5, "{:?}", from.elapsed());
    assert_eq!(s.request.len(), 256, "{}", s.summary().len());
    let headers: [(&[u8], &[u8]); 3] = [(b"X7", b"ABC"), (b"x300", b" abc "), (b"X65535", b"Abc")];
    let a = s.ask(&Asked { headers: &headers, ..Asked::default() });
    assert_eq!(a.hits.iter().map(|h| (h.id, &h.value[..])).collect::<Vec<_>>(), [(1, &b"abc"[..]), (2, b"abc"), (256, b"abc")]);
    assert!(a.unread.is_empty());
}

/// The first string in the file's order that is there, whatever the value's.
#[test]
fn tags_by_string() {
    let v = r#"{"A": ["bc"], "B": ["b", "a"], "C": ["abc"]}"#;
    let tag = |op: &str, uri: &[u8]| {
        let s = load(&[&format!(
            r#"{{"id": 1, "tag": "NONE", "phase": "request", "where": [{{"t": "uri"}}], "match": [{{"op": "{op}", "v": {v}}}]}}"#
        )]);
        let a = s.ask(&Asked { uri: Some(uri), ..Asked::default() });
        a.hits.first().map(|h| (h.tag.clone(), h.offset))
    };
    let is = |t: &str, at| Some((t.to_string(), at));
    assert_eq!(tag("pm", b"xabc"), is("A", 2));
    assert_eq!(tag("pm", b"xab"), is("B", 2), "b stands before a in the list");
    assert_eq!(tag("prefix", b"abcd"), is("B", 0));
    assert_eq!(tag("suffix", b"xabc"), is("A", 2));
    assert_eq!(tag("eq", b"abc"), is("C", 0));
    for op in ["pm", "prefix", "suffix", "eq"] {
        assert_eq!(tag(op, b"xyz"), None, "{op}");
    }
}

/// One id is one rule, whatever their phases; and neither phase answers for the
/// other.
#[test]
fn phases_apart() {
    let body = r#"{"id": 1, "tag": "B", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "x"}]}"#;
    let head = r#"{"id": 2, "tag": "R", "phase": "request", "where": [{"t": "uri"}], "match": [{"op": "pm", "v": "x"}]}"#;
    let s = load(&[body, head]);
    assert!(s.is_loaded(1) && s.is_loaded(2) && s.summary().contains("loaded=2"));
    let q = Asked { uri: Some(b"/x"), ..Asked::default() };
    assert_eq!(s.ask(&q).hits.iter().map(|h| h.id).collect::<Vec<_>>(), [2]);
    let (hits, nr) = s.eval(&Request {
        method: b"POST",
        headers: &[],
        raw: b"x",
        body_len: 1,
        body: cfm_waf::Body::Other,
        body_status: cfm_waf::BodyStatus::Ok,
        whole: None,
    });
    assert_eq!((hits.len(), hits[0].id, nr.len()), (1, 1, 0));
    assert_eq!(s.needs(b"GET", &[]).capture, 256);
    let twice = load(&[body, &head.replace("2", "1")]);
    assert!(!twice.is_loaded(2) && twice.not_loaded.len() == 1);
}

#[test]
fn what_was_not_said_matches_nothing() {
    let rule = |id, op: &str| {
        format!(r#"{{"id": {id}, "tag": "T", "phase": "request", "where": [{{"t": "raw_uri"}}], "match": [{op}]}}"#)
    };
    let s = load(&[
        &rule(1, r#"{"op": "pm", "v": "x", "negate": true}"#),
        &rule(2, r#"{"op": "pm", "v": "x"}"#),
    ]);
    let ids = |raw_uri| {
        let a = s.ask(&Asked { raw_uri, ..Asked::default() });
        a.hits.iter().map(|h| h.id).collect::<Vec<_>>()
    };
    assert_eq!(ids(None), []);
    assert_eq!(ids(Some(b"")), [1]);
    assert_eq!(ids(Some(b"/x")), [2]);
}

#[test]
fn the_budget() {
    let s = all();
    // the longest request there is: CFM's edge takes lines of 64 KB, 8 of them
    for (path, ua) in [
        ("a", "a"),
        ("A", "Chrome/"),
        ("/.env.", "chrome/120 "),
        ("/feed", "musical_ly"),
        ("/.ssh/", "mozlila"),
        ("wp-config.php~", "chrome/9"),
        ("/cpsess1", "gzip(gfe"),
        ("db.sql.", "1"),
        ("0wny.php1HTPASSWDp", "CHROME/108.0.5359.98"),
    ] {
        let (path, ua) = (path.repeat(65_536 / path.len()), ua.repeat(65_536 / ua.len()));
        let accept = "text/htm".repeat(8191) + "text/html";
        let mut many: Vec<(&[u8], &[u8])> = vec![(b"X-A", b"b"); 990];
        many.extend([
            (&b"User-Agent"[..], ua.as_bytes()),
            (b"Accept", accept.as_bytes()),
            (b"Host", path.as_bytes()),
        ]);
        let q = Asked { method: b"GET", uri: Some(path.as_bytes()), headers: &many, ..Asked::default() };
        assert!(s.ask(&q).unread.is_empty(), "{}", &path[..14]);
        // and the other lines nothing but white space, in place of the 990
        let tabs = vec![b'\t'; 65_536];
        let ua = [&tabs[..32_768], &ua.as_bytes()[32_768..]].concat();
        let lines: Vec<(&[u8], &[u8])> = vec![
            (b"X", &tabs), (b"X", &tabs), (b"X", &tabs), (b"X", &tabs),
            (b"User-Agent", &ua), (b"Accept", accept.as_bytes()), (b"Host", path.as_bytes()),
        ];
        let q = Asked { headers: &lines, ..q };
        let from = std::time::Instant::now();
        assert!(s.ask(&q).unread.is_empty(), "{}", &path[..14]);
        eprintln!("{}: {:?}", &path[..14], from.elapsed());
    }
    let long = [&[b'a'; 8192][..], b"/.git/x"].concat();
    let q = Asked { method: b"GET", uri: Some(&long), ..Asked::default() };
    let a = s.ask_each(&q, 1000);
    assert_eq!(a.unread, RULES.map(|r| r.0));
    assert!(a.hits.is_empty());
    // those that need something it does not have still say so
    let a = s.ask_within(&q, 1000);
    assert_eq!((a.unread, a.hits.len()), (vec![104], 0));
}

/// A rule that panics costs its own answer; three times, and it is not run again.
#[test]
fn a_fault() {
    // quiet for these alone: the other tests run beside it
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        if !i.to_string().contains("on purpose") {
            hook(i)
        }
    }));
    let rule = |id, op: &str| {
        format!(r#"{{"id": {id}, "tag": "T", "phase": "request", "where": [{{"t": "uri"}}], "match": [{op}]}}"#)
    };
    let rx = r#"{"op": "rx", "v": "a.l"}"#;
    let s = load(&[
        &rule(1, rx),
        &rule(2, &format!(r#"{rx}, {{"op": "check", "v": "test_fault"}}"#)),
        &rule(3, r#"{"op": "check", "v": "test_fault"}"#),
        &rule(4, rx),
    ]);
    let ask = |uri: &[u8]| {
        let a = s.ask(&Asked { uri: Some(uri), ..Asked::default() });
        (a.hits.iter().map(|h| h.id).collect::<Vec<_>>(), a.unread, a.faults)
    };
    assert_eq!(ask(b"/"), (vec![], vec![], vec![]));
    let both = |last| (vec![1, 4], vec![2, 3], vec![(2, last), (3, last)]);
    assert_eq!(ask(b"fault"), both(false));
    assert_eq!(ask(b"fault"), both(false));
    assert_eq!(ask(b"fault"), both(true));
    // gone, for every request; the others stay
    assert_eq!(ask(b"fault"), (vec![1, 4], vec![2, 3], vec![]));
    assert_eq!(ask(b"/"), (vec![], vec![2, 3], vec![]));
}
