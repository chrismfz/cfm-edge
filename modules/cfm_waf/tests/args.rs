//! The targets that are a list of arguments (`args`, `args_get`, `args_post`, `cookies`), and CFM's rules
//! that read them: 105, 340, 341, 452, 453 and 10046 to 10050. No Lua was ever behind these.

use std::io::Write;
use std::process::{Command, Stdio};

use cfm_waf::args::{cookies, json, of_form};
use cfm_waf::{Asked, RuleSet};

const RULES: [&str; 4] = [
    include_str!("fixtures/rule-105.json"),
    include_str!("fixtures/rule-10046.json"),
    include_str!("fixtures/rule-10047.json"),
    include_str!("fixtures/rule-10048.json"),
];
/// Those of 2026-12-31's second half: a serialized object, SQL, and one PrestaShop module.
const MORE: [&str; 6] = [
    include_str!("fixtures/rule-340.json"),
    include_str!("fixtures/rule-341.json"),
    include_str!("fixtures/rule-10049.json"),
    include_str!("fixtures/rule-10050.json"),
    include_str!("fixtures/rule-452.json"),
    include_str!("fixtures/rule-453.json"),
];

fn load(rules: &[&str]) -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "window": 32768, "rules": [{}]}}"#, rules.join(",")).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

#[derive(Clone, Copy, Default)]
struct Req<'a> {
    method: &'a str,
    uri: &'a str,
    query: &'a str,
    ct: &'a str,
    cookie: &'a str,
    body: &'a [u8],
    more: &'a [(&'a str, &'a str)],
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

fn form(body: &str) -> Req<'_> {
    Req { method: "POST", uri: "/wp-admin/admin-ajax.php", ct: FORM, body: body.as_bytes(), ..Req::default() }
}

fn as_json(body: &str) -> Req<'_> {
    Req { ct: JSON, uri: "/wp-json/a/v1/b", ..form(body) }
}

/// `<id>:<tag>` of each hit, `-` for none; `nr` where a rule could not say. The look at what can match
/// ([`cfm_waf`]'s gate) changes nothing.
fn ask(s: &RuleSet, r: Req) -> String {
    let mut headers: Vec<(&[u8], &[u8])> = r.more.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    if !r.ct.is_empty() {
        headers.push((b"Content-Type", r.ct.as_bytes()));
    }
    let q = Asked {
        method: r.method.as_bytes(),
        uri: Some(r.uri.as_bytes()),
        query: Some(r.query.as_bytes()),
        cookie: Some(r.cookie.as_bytes()),
        body: Some(r.body),
        body_budget: 8192,
        headers: &headers,
        ..Asked::default()
    };
    let (a, each) = (s.ask(&q), s.ask_each(&q, cfm_waf::request::BUDGET));
    assert!(a.faults.is_empty() && a.hits == each.hits && a.unread == each.unread, "{a:?}\n{each:?}");
    if !a.unread.is_empty() {
        return "nr".into();
    }
    let hits: Vec<String> = a.hits.iter().map(|h| format!("{}:{}", h.id, h.tag)).collect();
    if hits.is_empty() { "-".into() } else { hits.join(" ") }
}

fn told(all: &cfm_waf::args::List) -> String {
    let one = |(n, v): &(Vec<u8>, Vec<u8>)| format!("{}={}", String::from_utf8_lossy(n), String::from_utf8_lossy(v));
    all.told().iter().map(one).collect::<Vec<_>>().join("&")
}

#[test]
fn a_json_body_as_a_form_would_name_it() {
    for (body, want) in [
        (r#"{"a": 1, "b": "x"}"#, "a=1&b=x"),
        (r#"{"a": {"b": {"c": "d"}, "e": null}, "f": true}"#, "a[b][c]=d&a[e]=null&f=true"),
        (r#"{"a": ["x", "y", {"b": "z"}], "c": "w"}"#, "a[0]=x&a[1]=y&a[2][b]=z&c=w"),
        (r#"[{"a": "x"}, ["y", ["z"]], "w"]"#, "0[a]=x&1[0]=y&1[1][0]=z&2=w"),
        (r#"{"a": [], "b": {}, "c": [[], "x"]}"#, "c[1]=x"),
        (r#""x""#, "=x"),
        (r#"{"a": "\"\\\/\n\u0041\u03b1\ud83d\ude00"}"#, "a=\"\\/\nAα😀"),
        (r#"{"\u0061b": "x"}"#, "ab=x"),
        // an `a` twice is two arguments, whichever PHP keeps
        (r#"{"a": "x", "a": "y"}"#, "a=x&a=y"),
        // none of these is JSON to PHP: what stands in them is given all the same
        (r#"{"a": "x", "b": "y"#, "a=x&b=y"),
        (r#"{"a": "x",, 'b': y}"#, "a=x&='b'&=y"),
        ("\u{feff}{\"a\": \"x\"}", "a=x"),
        ("}]{\"a\": \"x\"", "a=x"),
        ("", ""),
        (r#"{"a": "\ud83d", "b": "\u00"}"#, "a=\u{fffd}&b=\\u00"),
        (r#"{"a": ".\./"}"#, "a=.\\./"),
    ] {
        assert_eq!(told(&json(body.as_bytes())), want, "{body}");
    }
    // deeper than PHP reads
    let deep = json(format!("{}\"x\"", "[".repeat(30_000)).as_bytes());
    assert!(deep.all.len() == 1 && deep.all[0].value == b"x" && deep.name_len(&deep.all[0]) <= 256);
    // a name has an end
    let long = format!(r#"{{"{}": [{}]}}"#, "a".repeat(3000), vec!["1"; 14000].join(","));
    assert!(json(long.as_bytes()).told().iter().all(|(n, _)| n.len() == 256));
}

#[test]
fn the_cookies_php_has() {
    let of = |s: &str| told(&cookies(s.as_bytes()));
    assert_eq!(of("a=1; b=%2e%2E/x;c=1+2;  d ; =x;a[b]=%zz"), "a=1&b=../x&c=1+2&d_=&a[b]=%zz");
    assert_eq!(of(""), "");
}

/// Forms and JSON made of pieces, as a real PHP reads them. Not set: no `php` here (`CFM_BODY_PHP`).
#[test]
fn as_a_real_php() {
    if std::env::var("CFM_BODY_PHP").is_err() {
        return;
    }
    const PIECES: [&str; 24] = ["a", "b", "[", "]", "[", "]", ".", " ", "_", "0", "1", "x[y]", "[]", "%5B", "%5d", "%20", "+", "%00", "é", "[ ]", "[ z]", "\t", "-", "[a][b]"];
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng >> 20) as usize % n
    };
    let names: Vec<String> = (0..4000).map(|_| (0..1 + below(6)).map(|_| PIECES[below(PIECES.len())]).collect()).collect();
    let mut docs = Vec::new();
    for _ in 0..1500 {
        fn value(below: &mut impl FnMut(usize) -> usize, deep: usize) -> String {
            let s = ["\"x\"", "\"\\u0041\\\"\\/\"", "\"\\n\\\\\"", "1", "-2.5e3", "true", "\"\"", "\"α\\ud83d\\ude00\""];
            match below(if deep > 4 { 1 } else { 3 }) {
                0 => s[below(s.len())].into(),
                1 => format!("[{}]", (0..below(4)).map(|_| value(below, deep + 1)).collect::<Vec<_>>().join(" , ")),
                _ => {
                    // no key twice: PHP keeps the last alone
                    let keys = ["a", "b\\u0062", "c d", "0"];
                    let n = below(5);
                    let some: Vec<String> = keys.iter().take(n).map(|k| format!("\"{k}\" : {}", value(below, deep + 1))).collect();
                    format!("{{{}}}", some.join(","))
                }
            }
        }
        docs.push(value(&mut below, 0));
    }
    // a name of its own each time, or PHP would keep the last; a value that is no text as its JSON
    let script = r#"
        function flat($v, $n, &$o) { if (is_array($v)) { foreach ($v as $k => $w) flat($w, $n === null ? "$k" : $n . "[$k]", $o); }
            else $o[] = ($n ?? '') . '=' . (is_string($v) ? $v : 'T'); }
        while (($l = fgets(STDIN)) !== false) { [$kind, $s] = explode(' ', rtrim($l, "\n"), 2); $s = base64_decode($s); $o = [];
            if ($kind === 'f') { $r = []; parse_str($s, $r); flat($r, null, $o); } else flat(json_decode($s, true), null, $o);
            echo bin2hex(implode("\x01", $o)), "\n"; }"#;
    let mut php = Command::new("php").args(["-n", "-r", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("php");
    let mut to = php.stdin.take().unwrap();
    let forms: Vec<String> = names.iter().map(|n| format!("{n}=v")).collect();
    let lines: Vec<String> = forms.iter().map(|f| ("f", f)).chain(docs.iter().map(|d| ("j", d))).map(|(k, s)| format!("{k} {}\n", base64(s.as_bytes()))).collect();
    std::thread::spawn(move || lines.iter().for_each(|l| to.write_all(l.as_bytes()).unwrap()));
    let out = php.wait_with_output().unwrap();
    let said: Vec<Vec<u8>> = String::from_utf8(out.stdout).unwrap().lines().map(|l| (0..l.len()).step_by(2).map(|i| u8::from_str_radix(&l[i..i + 2], 16).unwrap()).collect()).collect();
    assert_eq!(said.len(), forms.len() + docs.len());
    let join = |all: Vec<Vec<u8>>| all.join(&1u8);
    let (mut seen, mut same) = (0, 0);
    for (f, php) in forms.iter().zip(&said) {
        let ours = of_form(f.as_bytes());
        // `[]` is the next number, 0 of a variable of its own
        let ours = join(ours.into_iter().map(|(n, v)| [numbered(&n), v].join(&b'=')).collect());
        // of a name that PHP registers nothing under it does not matter what we call it
        if !php.is_empty() {
            seen += 1;
            assert_eq!(String::from_utf8_lossy(&ours), String::from_utf8_lossy(php), "{f:?}");
        }
    }
    for (d, php) in docs.iter().zip(&said[forms.len()..]) {
        let ours = json(d.as_bytes());
        let word = |v: &[u8]| if [&b"1"[..], b"-2.5e3", b"true"].contains(&v) { b"T".to_vec() } else { v.to_vec() };
        let ours = join(ours.told().into_iter().map(|(n, v)| [n, word(&v)].join(&b'=')).collect());
        assert_eq!(String::from_utf8_lossy(&ours), String::from_utf8_lossy(php), "{d}");
        same += 1;
    }
    assert!(seen > 2000 && same > 1000, "{seen} {same}");
}

/// A name with a 0 in each of its blank indexes; a `[` in one is its own.
fn numbered(name: &[u8]) -> Vec<u8> {
    // how many bytes of the index at hand were read
    let (mut out, mut inside) = (Vec::new(), None);
    for &c in name {
        if (c, inside) == (b']', Some(0)) {
            out.push(b'0');
        }
        inside = match inside {
            Some(n) => (c != b']').then_some(n + 1),
            None => (c == b'[').then_some(0),
        };
        out.push(c);
    }
    out
}

fn base64(v: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    v.chunks(3).map(|c| {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        (0..4).map(|i| if i <= c.len() { char::from(A[(n >> (18 - 6 * i) & 63) as usize]) } else { '=' }).collect::<String>()
    }).collect()
}

fn one(whr: &str, more: &str, op: &str) -> RuleSet {
    load(&[&format!(r#"{{"id": 1, "tag": "T", "phase": "request", "where": [{whr}], {more} "match": [{op}]}}"#)])
}

#[test]
fn which_arguments_a_target_reads() {
    let x = r#"{"op": "pm", "v": ["bad"]}"#;
    let (get, body) = (Req { method: "GET", uri: "/", query: "a=bad", ..Req::default() }, form("a=bad"));
    for (t, g, p) in [("args", "1:T", "1:T"), ("args_get", "1:T", "-"), ("args_post", "-", "1:T"), ("cookies", "-", "-")] {
        let s = one(&format!(r#"{{"t": "{t}"}}"#), "", x);
        assert_eq!((ask(&s, get), ask(&s, body)), (g.into(), p.into()), "{t}");
    }
    let keyed = one(r#"{"t": "args", "key": ["a", "re:^b\\[[0-9]+\\]$"], "not": "re:^b\\[7"}"#, "", x);
    for (b, want) in [
        ("a=bad", "1:T"), ("a%5Bx%5D=bad", "-"), ("A=bad", "-"), ("c=bad", "-"), ("+a=bad", "1:T"), ("b[3]=bad", "1:T"), ("b%5b3%5D=bad", "1:T"),
        ("b[7]=bad", "-"), ("b[7]=bad&b[8]=bad", "1:T"), ("b[x]=bad", "-"), ("c=1&a=fine&a=bad", "1:T"), ("a=b%61d", "1:T"), ("a=b%2561d", "-"),
    ] {
        assert_eq!(ask(&keyed, form(b)), want, "{b}");
    }
    assert_eq!(ask(&keyed, as_json(r#"{"b": [1, "bad"]}"#)), "1:T");
    assert_eq!(ask(&keyed, as_json(r#"{"c": {"a": "bad"}}"#)), "-");
    // a JSON body is read whatever the method, a form is a POST's alone
    assert_eq!(ask(&keyed, Req { method: "PUT", ..as_json(r#"{"a": "bad"}"#) }), "1:T");
    assert_eq!(ask(&keyed, Req { method: "PUT", ..body }), "-");
    let names = one(r#"{"t": "args_post", "part": "name"}"#, "", x);
    assert_eq!((ask(&names, form("bad=1")), ask(&names, body), ask(&names, form("a[bad]=1"))), ("1:T".into(), "-".into(), "1:T".into()));
    let cookie = one(r#"{"t": "cookies", "key": "a"}"#, "", x);
    for (c, want) in [("a=bad", "1:T"), ("b=bad", "-"), ("b=1; a=%62ad", "1:T"), ("a=b%41d", "-"), ("a=b", "-")] {
        assert_eq!(ask(&cookie, Req { cookie: c, ..get }), want, "{c}");
    }
}

/// The operators hold on one argument together, and one that is not there matches nothing.
#[test]
fn a_list_is_no_text() {
    let two = one(r#"{"t": "args"}"#, "", r#"{"op": "pm", "v": ["aa"]}, {"op": "pm", "v": ["bb"]}"#);
    assert_eq!((ask(&two, form("x=aa&y=bb")), ask(&two, form("x=aabb"))), ("-".into(), "1:T".into()));
    let not = one(r#"{"t": "args", "key": "n"}"#, "", r#"{"op": "rx", "v": "^[0-9]+$", "negate": true}"#);
    assert_eq!((ask(&not, form("a=1")), ask(&not, form("n=12")), ask(&not, form("n=1x"))), ("-".into(), "-".into(), "1:T".into()));
    let both = load(&[r#"{"id": 1, "tag": "T", "phase": "request", "where": [{"t": "args", "key": "action"}], "match": [{"op": "eq", "v": "go"}],
        "all_of": [{"where": [{"t": "args", "key": "f"}], "tf": ["lowercase"], "match": [{"op": "pm", "v": ["x"]}]}]}"#]);
    assert_eq!((ask(&both, form("action=go&f=aX")), ask(&both, form("action=go&g=x")), ask(&both, form("action=no&f=x"))), ("1:T".into(), "-".into(), "-".into()));
}

#[test]
fn what_is_no_target() {
    for (whr, why) in [
        (r#"{"t": "args", "key": []}"#, "key"), (r#"{"t": "args", "key": "re:("}"#, "key"), (r#"{"t": "args", "class": ["php"]}"#, "class"),
        (r#"{"t": "args", "part": "both"}"#, "part"), (r#"{"t": "uri", "not": "a"}"#, "not"), (r#"{"t": "json"}"#, "json"),
    ] {
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{{"id": 1, "tag": "T", "phase": "request", "where": [{whr}], "match": [{{"op": "pm", "v": "x"}}]}}]}}"#).as_bytes());
        assert!(s.not_loaded.len() == 1 && s.not_loaded[0].1.contains(why), "{whr}: {}", s.summary());
    }
    // and only of a request
    let s = RuleSet::load(br#"{"version": 1, "rules": [{"id": 1, "tag": "T", "where": [{"t": "args"}], "match": [{"op": "pm", "v": "x"}]}]}"#);
    assert!(s.not_loaded[0].1.contains("not in phase body"), "{}", s.summary());
}

#[test]
fn a_path_in_a_field() {
    let s = load(&RULES);
    for (tag, values) in [
        ("FILE", &["../wp-config.php", "../../../../wp-config.php", "..\\..\\configuration.php", "....//....//wp-config.php", "a/b/../../.env", "../../../etc/passwd", "../x/.htaccess", "../../WP-Config.php.bak", "/var/www/../wp-config.php"][..]),
        ("ABS", &["/etc/passwd", "/ETC/passwd", "file:///etc/passwd", "/home/a/public_html/wp-config.php", "/proc/self/environ", "c:\\www\\wp-config.php", "//etc//passwd"]),
        ("CLIMB", &["../../x", "../../../uploads/a.jpg", "a/../../../b", "..\\..\\x", "../../.ssh/known_hosts", "....//....//x"]),
    ] {
        for v in values {
            let encoded: String = v.bytes().map(|b| format!("%{b:02x}")).collect();
            let quoted = v.replace('\\', "\\\\");
            assert_eq!(ask(&s, form(&format!("action=a&file={encoded}"))), format!("105:{tag}"), "{v}");
            assert_eq!(ask(&s, form(&format!("file[x][]={}", v.replace('%', "%25")))), format!("105:{tag}"), "{v}");
            assert_eq!(ask(&s, as_json(&format!(r#"{{"a": [{{"f": "{quoted}"}}]}}"#))), format!("105:{tag}"), "{v}");
            assert_eq!(ask(&s, as_json(&format!(r#"{{"f": "{}"}}"#, quoted.replace('/', "\\/")))), format!("105:{tag}"), "{v}");
            let part = format!("--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{v}\r\n--B--\r\n");
            assert_eq!(ask(&s, Req { ct: "multipart/form-data; boundary=B", ..form(&part) }), format!("105:{tag}"), "{v}");
            let want = if tag == "ABS" { "-".into() } else { format!("105:COOKIE_{tag}") };
            assert_eq!(ask(&s, Req { method: "GET", uri: "/", cookie: &format!("a=1; lang={encoded}"), ..Req::default() }), want, "{v}");
        }
    }
    let nul = form("f=../../wp-config.php%00.jpg");
    assert_eq!(ask(&s, nul), "105:FILE");
}

/// What sites send with two dots in it.
#[test]
fn text_with_dots_is_no_path() {
    let s = load(&RULES);
    for v in [
        "Wait... what?", "a..b", "../", "../x.php", "./a/b", "see ../../readme for more", "<img src=\"../../a.png\">", "url(../../fonts/a.woff)",
        "@import '../../a.css';", "require('../../wp-config.php');", "../../a, ../../b", "https://a.gr/x/../y", "/etc/hosts", "wp-config.php", "the /etc/passwd file",
        "1/2/2026", "C:\\Users\\a", "/wp-content/uploads/a.jpg", "....", "...//", "",
        "../../2026", "../../....", ".../.../......", "..../..../....", "../../..", "../../", "https://a.gr/../../x", "...../settings.php",
    ] {
        let q: String = v.bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(ask(&s, form(&format!("content={q}"))), "-", "{v}");
        assert_eq!(ask(&s, Req { method: "GET", uri: "/", cookie: &format!("c={q}"), ..Req::default() }), "-", "{v}");
    }
    // the query is rule 101's
    assert_eq!(ask(&s, Req { method: "GET", uri: "/", query: "f=../../../wp-config.php", ..Req::default() }), "-");
}

#[test]
fn the_plugins() {
    let s = load(&RULES);
    let wbw = |v: &str| format!("action=x&generalSettings%5B0%5D%5Bid%5D=wpfAttribute&generalSettings[0][settings][f_list]={v}");
    for v in ["12", "pa_color", "pa_%25ce%25b1", "custom_meta_field_check", "", "a-b.c"] {
        assert_eq!(ask(&s, form(&wbw(v))), "-", "{v}");
        let doc = format!(r#"[{{"id":"wpfAttribute","settings":{{"f_enable":true,"f_list":"{v}","f_name":"it's (new)"}}}}]"#);
        let q: String = doc.bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(ask(&s, form(&format!("generalSettings={q}"))), "-", "{v}");
    }
    for v in ["1'", "a) or (1", "a+b", "a%2Cb", "a%2F**%2Fb", "a%60"] {
        assert_eq!(ask(&s, form(&wbw(v))), "10046:F_LIST", "{v}");
    }
    for v in ["1'", "a) or (1", "a b", "a\\\"b", "a\\u0027b", "a\\nb", "\\u0061b"] {
        let q: String = format!(r#"[{{"settings":{{"f_list" : "{v}"}}}}]"#).bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(ask(&s, form(&format!("generalSettings={q}"))), "10046:F_LIST", "{v}");
    }
    let ppom = |v: &str| format!("add-to-cart=5&ppom%5Bfields%5D%5Bphoto%5D%5Bo_1a%5D%5Borg%5D={v}");
    for (v, want) in [("me at the sea (1).jpg", "-"), ("a..b.pdf", "-"), ("x/y.jpg", "10047:FILE_PATH"), ("..", "10047:FILE_PATH"), ("a%5cb", "10047:FILE_PATH"), ("../../a.jpg", "105:CLIMB 10047:FILE_PATH")] {
        assert_eq!(ask(&s, form(&ppom(v))), want, "{v}");
    }
    assert_eq!(ask(&s, form("ppom[fields][note]=1/2 of it&ppom[fields][photo][o_1a][name]=a/b")), "-");
}

#[test]
fn a_guest_at_the_batch_route() {
    let s = load(&RULES);
    let body = r#"{"requests": [{"method": "POST", "path": "/wp/v2/posts"}]}"#;
    let batch = Req { uri: "/wp-json/batch/v1", ..as_json(body) };
    let hit = "10048:GUEST";
    assert_eq!(ask(&s, batch), hit);
    assert_eq!(ask(&s, Req { uri: "/index.php/wp-json/Batch/v1/", ..batch }), hit);
    assert_eq!(ask(&s, Req { uri: "/", query: "rest_route=/batch/v1", ..batch }), hit);
    assert_eq!(ask(&s, Req { uri: "/", ..form("rest_route=%2Fbatch%2Fv1&requests[0][path]=/a") }), hit);
    for r in [
        Req { cookie: "wordpress_logged_in_0a=x", ..batch }, Req { more: &[("X-WP-Nonce", "1a")], ..batch }, Req { more: &[("Authorization", "Basic YTpi")], ..batch },
        Req { query: "_wpnonce=1a", ..batch }, Req { method: "GET", body: b"", ..batch }, Req { uri: "/wp-json/wc/store/v1/batch", ..batch }, Req { uri: "/wp-json/acme-batch/v1", ..batch },
        Req { uri: "/wp-json/batch/v12", ..batch }, Req { uri: "/", query: "rest_route=/batch/v1/x", ..batch },
    ] {
        assert_eq!(ask(&s, r), "-", "{} {}", r.uri, r.query);
    }
}

/// Long bodies and cookies written against the patterns and the reader of JSON.
#[test]
fn what_it_costs_at_worst() {
    let s = load(&RULES);
    let long = |p: &str| p.repeat(32_000 / p.len());
    let bodies = [
        (FORM, long("a=../&")), (FORM, format!("a={}", long("../"))), (FORM, format!("a={}", long("../wp-confi"))), (FORM, format!("a=/{}", long("etc/passw"))),
        (FORM, long("ppom[fields][a][b][org]=..&")), (FORM, format!("generalSettings={}", long("\"f_list\":\"a\\\\"))), (FORM, long("generalSettings[][settings][f_list]=a&")),
        (JSON, long("[")), (JSON, long("[../")), (JSON, format!("{{\"{}\":[{}", "a".repeat(250), long("\"../\","))), (JSON, format!("\"{}", long("\\u002e"))), (JSON, format!("[{}", long("{\"a\":[1,"))),
    ];
    for (ct, body) in &bodies {
        let r = Req { ct, ..form(body) };
        let started = std::time::Instant::now();
        for _ in 0..20 {
            ask(&s, r);
        }
        // each is asked twice
        assert!(started.elapsed() < std::time::Duration::from_millis(600), "{ct} {}: {:?}", &body[..30], started.elapsed());
    }
    let cookie = format!("a={}", long("..%2f"));
    let started = std::time::Instant::now();
    (0..20).for_each(|_| drop(ask(&s, Req { method: "GET", uri: "/", cookie: &cookie, ..Req::default() })));
    assert!(started.elapsed() < std::time::Duration::from_millis(600), "{:?}", started.elapsed());
}

/// Whoever spends what the rules on arguments have takes nothing from the others, whatever their order.
#[test]
fn a_budget_of_their_own() {
    let other = r#"{"id": 1, "tag": "T", "phase": "request", "where": [{"t": "scan_all"}], "match": [{"op": "pm", "v": ["bad"]}]}"#;
    let s = load(&[RULES[0], RULES[1], RULES[2], RULES[3], other]);
    let body = format!(r#"{{"ppom": {{"fields": {{"{}": {{"org": ["../bad",{}"#, "k".repeat(225), "1,".repeat(15_000));
    let cookie = "a=..;".repeat(76_000);
    let query = "a&".repeat(32_000);
    let headers: [(&[u8], &[u8]); 1] = [(b"Content-Type", b"application/json")];
    let q = Asked { method: b"POST", uri: Some(b"/"), query: Some(query.as_bytes()), cookie: Some(cookie.as_bytes()), body: Some(body.as_bytes()), body_budget: 32_768, headers: &headers, ..Asked::default() };
    let started = std::time::Instant::now();
    let a = s.ask(&q);
    assert!(a.hits.iter().any(|h| h.id == 1) && !a.unread.contains(&1) && !a.unread.is_empty(), "{a:?}");
    eprintln!("{:?}, not said: {:?}", started.elapsed(), a.unread);
    // and a large one that somebody means is read
    let items: Vec<String> = (0..450).map(|i| format!(r#"{{"id": {i}, "name": "Item {i}", "price": "1.00", "meta": {{"a": [1, 2]}}}}"#)).collect();
    let items = format!(r#"{{"create": [{}], "f": "../../x"}}"#, items.join(","));
    assert!(items.len() > 28_000 && items.len() < 32_768, "{}", items.len());
    assert_eq!(ask(&s, as_json(&items)), "105:CLIMB");
}

/// What the look at what a rule cannot match without must not take for a sign of nothing.
#[test]
fn what_nobody_wrote() {
    let list = format!(r#"{{"x": [{}"bad"]}}"#, "1,".repeat(1000));
    let x = r#"{"op": "pm", "v": ["bad"]}"#;
    for key in [r#""x[1000]""#, r#""re:\\[1000\\]$""#] {
        assert_eq!(ask(&one(&format!(r#"{{"t": "args", "key": {key}}}"#), "", x), as_json(&list)), "1:T", "{key}");
    }
    assert_eq!(ask(&one(r#"{"t": "args", "part": "name"}"#, "", r#"{"op": "pm", "v": ["1000"]}"#), as_json(&list)), "1:T");
    assert_eq!(ask(&one(r#"{"t": "args"}"#, "", r#"{"op": "pm", "v": ["25abcdef"]}"#), as_json(r#"{"a": "%25abcdef"}"#)), "1:T");
    // patterns whose first letters tell nothing
    for (key, hit) in [("^a\\\\[?b", "ab"), ("^a|b$", "b"), ("^a\\\\[|c", "c"), ("^a$", "a"), ("^a\\\\[b", "a[b]"), ("^(?:a|b)\\\\[c", "b[c]")] {
        assert_eq!(ask(&one(&format!(r#"{{"t": "args", "key": "re:{key}"}}"#), "", x), form(&format!("{hit}=bad"))), "1:T", "{key}");
    }
}

fn encoded(v: &str) -> String {
    v.bytes().map(|b| format!("%{b:02x}")).collect()
}

/// The answer to a value in a form, in a JSON body with its quotes as `\\"` and as `\\u0022`, and in a part.
fn everywhere(s: &RuleSet, v: &str) -> String {
    let json = v.replace('\\', "\\\\");
    let part = format!("--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{v}\r\n--B--\r\n");
    let all = [
        ask(s, form(&format!("a=1&f={}", encoded(v)))),
        ask(s, as_json(&format!(r#"{{"a": [{{"f": "{}"}}]}}"#, json.replace('"', "\\\"")))),
        ask(s, as_json(&format!(r#"{{"f": "{}"}}"#, json.replace('"', "\\u0022")))),
        ask(s, Req { ct: "multipart/form-data; boundary=B", ..form(&part) }),
    ];
    assert!(all.iter().all(|a| *a == all[0]), "{v}: {all:?}");
    all[0].clone()
}

#[test]
fn a_php_object_in_a_field() {
    let s = load(&MORE);
    for v in [r#"O:8:"stdClass":0:{}"#, r#"a:1:{i:0;O:4:"Evil":1:{s:1:"a";i:1;}}"#, r#"O:+8:"stdClass":0:{}"#, r#"C:11:"ArrayObject":21:{x:i:0;a:0:{};m:a:0:{}}"#, r#"o:3:"a_b":0:{}"#] {
        assert_eq!(everywhere(&s, v), "340:BODY", "{v}");
        let get = Req { method: "GET", uri: "/", ..Req::default() };
        assert_eq!(ask(&s, Req { cookie: &format!("a=1; b={}", encoded(v)), ..get }), "340:COOKIE", "{v}");
    }
    let b64 = |v: &str| base64(v.as_bytes());
    let get = Req { method: "GET", uri: "/", ..Req::default() };
    for v in [r#"O:8:"stdClass":0:{}"#, r#"O:14:"Some\\Long\\Name":0:{}"#, r#"C:11:"ArrayObject":0:{}"#] {
        assert_eq!(ask(&s, Req { cookie: &format!("b={}", b64(v)), ..get }), "340:COOKIE_B64", "{v}");
    }
    // inside JSON that is a field itself, and behind the blanks that WordPress takes off
    for v in [r#"{"x":"O:8:\"stdClass\":0:{}"}"#, " O:8:\"stdClass\":0:{}"] {
        assert_eq!((everywhere(&s, v), ask(&s, Req { cookie: &format!("b={}", encoded(v)), ..get })), ("340:BODY".into(), "340:COOKIE".into()), "{v}");
    }
    for v in ["Tzo5k3Jd8sKq02LmPzXw", "Qzo0AbCdEfGhIjKlMnOp"] {
        assert_eq!(ask(&s, Req { cookie: &format!("b={v}"), ..get }), "-", "{v}");
    }
    // text, numbers, arrays without an object, times, and what looks like base64
    for v in [r#"a:2:{i:0;s:1:"a";i:1;b:1;}"#, "O:8", "CO:2:\"x\"", "photo:12:\"x\"", "ratio:16:9", r#"{"o":8,"c":"x"}"#, "C:\\x", "12:30:\"at noon\"", "PO: 12: \"abc\"", "Tzori", "s:8:\"O:1:x\";"] {
        assert_eq!(everywhere(&s, v), "-", "{v}");
        assert_eq!(ask(&s, Req { cookie: &format!("b={}", encoded(v)), ..get }), "-", "{v}");
    }
}

#[test]
fn sql_that_asks() {
    let s = load(&MORE);
    for (tag, values) in [
        ("TABLE", &["1 and (select user_pass from wp_users limit 1)='x'", "(SELECT GROUP_CONCAT(passwd) FROM ps_employee)", "1/**/or/**/(select/**/count(*)/**/from/**/information_schema.tables)>0", "(select option_value from `db`.`x_options` where 1)", "(select/***/a/***/from/***/oc_user)", "1 or (select a from #__users)=1"][..]),
        ("EXISTS", &["1 AND EXISTS(SELECT 1)", "a' or not exists (select id from t)", "1 and (exists/**/(select 1))", "1&&exists(select 1)", "if(exists((select 1)),1,2)"]),
        ("CASE", &["1,(case when 1=1 then 1 else 2 end)", "id AND CASE WHEN (2>1) THEN 1 ELSE 0 END", "(CASE 1 WHEN 1 THEN 2 END)", "1||case(1)when(1)then(2)else(3)end"]),
        ("CHAR", &["1 and ascii(substr(user(),1,1))>64", "ORD(MID(version(),1,1))=56", "substring((select 1),1,1)=1", "ascii/**/(substring('a',1,1))", "ascii((substr('a',1,1)))", "length(database())=8", "substr(user(),1,1)='r'"]),
        ("PREPARE", &["1;prepare`b`from@a;execute`b`", "1 ; PREPARE stmt FROM @a; EXECUTE stmt", "1;/**/prepare/**/s/**/from/**/0x73;/**/execute/**/s", "1;prepare b from concat('a','b');deallocate prepare b", "1; execute/**/immediate @a"]),
    ] {
        for v in values {
            assert_eq!(everywhere(&s, v), format!("341:{tag}"), "{v}");
            let q = format!("id={}", encoded(v));
            assert_eq!(ask(&s, Req { method: "GET", uri: "/", query: &q, ..Req::default() }), format!("341:{tag}"), "{v}");
        }
    }
    for v in [
        "In case you are late, when we close, then call at the end of the day", "Select a colour from the list (select one)", "Please select from the users list", "in that case (when it rains) then we end",
        "The case, when closed, then ends", "Does it exist? (Select one)", "substr", "the mid (selected) size", "ascii art", "order by phone; select express", "(select your size from our table)", "(select the data from MySQL and export it)", "$h .= ord(substr($hash, $i, 1));",
        "Leather phone cover, case included. When you open it, then slide the end cap", "Please check, case 12345: when I log in, then I get an error at the end",
        "Our return policy (case by case): when you send it back, then we refund at the end of the month", "Does (it) exist (select one)", "the length (user) of it", "Mix well; prepare the sauce from fresh tomatoes; execute immediately", "prepare a from 'b'", "Season the meat; prepare sauce from \"fresh\" tomatoes", "<p>First,&nbsp;prepare dough from \"00\" flour; then rest it</p>", "Stop the pump; execute immediate shutdown", "<option value=\"select\">when</option>",
    ] {
        assert_eq!(everywhere(&s, v), "-", "{v}");
    }
}

#[test]
fn a_popup_module() {
    let s = load(&MORE);
    let popup = |b: &str| ask(&s, Req { uri: "/en/module/advancedpopupcreator/popup", ..form(b) });
    // as the module's script sends them
    let own = "getPopup=1&availablePopups=1%2C2%2C13&event=1&fromController=product&id_product=5&referrer=https%253A%252F%252Fa.gr%252F%253Fq%253D%252522x%252522&responsiveWidth=1200";
    assert_eq!((popup(own), popup("availablePopups=3"), popup("availablePopups=&fromController=module-a_b-c&referrer=")), ("-".into(), "-".into(), "-".into()));
    for v in ["1) and 1=1", "1' or '1", "1)/**/and/**/1", "(1)", "x", "1%00"] {
        let b = format!("getPopup=1&availablePopups={}", if v.contains('%') { v.into() } else { encoded(v) });
        assert_eq!(popup(&b), "10049:POPUPS", "{v}");
        // where the shop has other addresses, or the module is named in the query or the body
        assert_eq!(ask(&s, Req { uri: "/el/popups", ..form(&b) }), "10049:POPUPS", "{v}");
        assert_eq!(ask(&s, Req { method: "GET", uri: "/index.php", query: &b, ..Req::default() }), "10049:POPUPS", "{v}");
    }
    for q in ["%22+or+1", "%2522+or+1"] {
        assert_eq!(popup(&format!("getPopup=1&availablePopups=1&referrer={q}")), "10049:REFERRER", "{q}");
    }
    let module = "fc=module&module=AdvancedPopupCreator&controller=popup&referrer=a%22";
    assert_eq!(ask(&s, Req { uri: "/index.php", ..form(module) }), "10049:REFERRER");
    // other software has fields of these names
    assert_eq!(ask(&s, form("referrer=%22a%22")), "-");
}

#[test]
fn a_checkout_module() {
    let s = load(&MORE);
    let checkout = |uri: &str, name: &str, method: &str| {
        let b = format!("ajax=true&method={method}&field_name={}&filled=true&use_for_invoice=true", encoded(name));
        ask(&s, Req { uri, ..form(&b) })
    };
    let (module, method) = ("/module/supercheckout/supercheckout", "updateCheckoutBehaviour");
    // the names the module's script sends, and what a shop's own fields may be called
    for v in ["email", "firstname_invoice", "payment_method", "delivery_option[6]", "custom_fields[field_12]", "quantity_12_0_5", "gdpr-1:a", "Όνομα", "it's"] {
        assert_eq!((checkout(module, v, method), checkout("/", v, method)), ("-".into(), "-".into()), "{v}");
    }
    for v in ["x\" or \"1\"=\"1", "x\"||(1)||\"", "x\";prepare`b`from@a;execute`b`;-- -", "x\\"] {
        assert!(checkout(module, v, method).contains("10050:FIELD_NAME"), "{v}");
        // where the shop has another address for it
        assert!(checkout("/", v, method).contains("10050:FIELD_NAME"), "{v}");
        // as PrestaShop reads the method's name
        for m in ["update%00CheckoutBehaviour", "update%5C0CheckoutBehaviour", "%00updateCheckoutBehaviou%5C000r"] {
            assert!(checkout("/", v, m).contains("10050:FIELD_NAME"), "{v} {m}");
        }
    }
    // the module's other methods, its settings and a page about it
    for (uri, m) in [(module, "saveCustomField"), ("/admin/index.php/improve/modules/manage/action/configure/supercheckout", ""), ("/blog/supercheckout-review", "send")] {
        assert_eq!(checkout(uri, "My \"best\" field", m), "-", "{uri}");
    }
    // other software has a field of this name
    assert_eq!(checkout("/wp-admin/admin-ajax.php", "My \"best\" field", "save"), "-");
}

#[test]
fn a_visitor_who_wants_a_role() {
    let s = load(&MORE);
    let (ajax, json) = ("/wp-admin/admin-ajax.php", encoded(r#"{"membership":"1","role":"administrator"}"#));
    let list = encoded(r#"[{"value":"x","field_name":"user_login"},{"value":"administrator","field_name":"role"}]"#);
    let of = [
        (ajax, format!("action=x&members_data={json}"), "452:PACKED"),
        (ajax, format!("action=x&form_data={list}"), "452:PACKED_VALUE"),
        (ajax, format!("action=x&form={}", encoded("login=x&role=administrator")), "452:PACKED"),
        ("/register/", "eael-user-name=x&role=administrator".into(), "452:ADMIN"),
        ("/register/", "eael-user-name=x&Ro+le=Administrator".into(), "452:TITLE"),
        (ajax, "acff%5Buser%5D%5Bfield_1%5D=administrator".into(), "452:ADMIN"),
        (ajax, "function=search_users&role=administrator&mainwpsignature=a".into(), "452:TOOL"),
        ("/join/", "_acf_form=1&acf%5Bfield_5f%5D=administrator".into(), "452:ADMIN"),
        ("/checkout/", "woocommerce-process-checkout-nonce=1&user_roles%5B%5D=administrator".into(), "452:ADMIN"),
        (ajax, "action=x&reg_role=shop_manager".into(), "452:STAFF"),
        ("/register/", "form_id=7&wp_capabilities%5Badministrator%5D=1".into(), "453:CAPS"),
        ("/register/", "form_id=7&wp_capabilities%5Badministrator%5D%5B%5D=1".into(), "453:CAPS"),
        ("/register/", "form_id=7&wp_user_level=10".into(), "453:LEVEL"),
        (ajax, "action=x&o%5Busers_can_register%5D=1".into(), "453:OPTION"),
    ];
    for (uri, b, want) in &of {
        assert_eq!(ask(&s, Req { uri, ..form(b) }), *want, "{b}");
        // the site's own administrator
        assert_eq!(ask(&s, Req { uri, cookie: "wp-settings-1=a; wordpress_logged_in_0a1b=admin%7C1", ..form(b) }), "-", "{b}");
    }
    let rest = as_json(r#"{"user": {"login": "x", "roles": ["administrator"]}}"#);
    assert_eq!(ask(&s, Req { uri: "/wp-json/x/v1/register", ..rest }), "452:ADMIN");
    let rest = as_json(r#"{"role": "administrator"}"#);
    assert_eq!(ask(&s, Req { uri: "/wp-json/wp/v2/users", more: &[("Authorization", "Basic eA==")], ..rest }), "452:SIGNED");
    // who logs in by that name, registers as a customer, writes about it, or uses other software
    for (uri, b) in [
        ("/wp-login.php", "log=administrator&pwd=x&wp-submit=Log+In"), (ajax, "action=x&role=customer&user_login=administrator2"),
        ("/wp-json/contact-form-7/v1/contact-forms/5/feedback", "_wpcf7=5&your-message=the+role+of+administrator&your-role=Editor-in-chief"),
        ("/careers/", "_wpnonce=1&role=Network+administrator"), ("/admin/users", "_token=a&_method=PUT&role=administrator"),
        ("/administrator/index.php", "jform%5Bgroups%5D%5B%5D=8&task=user.apply"),
        ("/wp-login.php", "log=n&pwd=x&redirect_to=https%3A%2F%2Fa.example%2Fwp-admin%2Fusers.php%3Frole%3Dadministrator"),
        ("/user/5/edit", "form_id=user_form&roles%5Badministrator%5D=administrator"), ("/users", "new_user_level=2"),
        ("/settings", "settings%5Bdefault_role%5D=user"), ("/admin/users.php", "action=save_user&role=administrator"),
    ] {
        assert_eq!(ask(&s, Req { uri, ..form(b) }), "-", "{b}");
    }
}

/// With all of CFM's rules on arguments: a shop's large JSON, a form of 1,000 fields and a long article are read to their ends.
#[test]
fn what_people_send_is_read() {
    let s = load(&[&RULES[..], &MORE[..]].concat());
    let items: Vec<String> = (0..430).map(|i| format!(r#"{{"id": {i}, "name": "Select when {i}", "price": "1.00", "meta": {{"a": [1, 2]}}}}"#)).collect();
    let fields: Vec<String> = (0..1000).map(|i| format!("field[{i}][when]=select+{i}")).collect();
    let text = "In that case, when you select one (select two) from the list of users, then ask: ascii or not? ".repeat(330);
    for r in [as_json(&format!(r#"{{"create": [{}]}}"#, items.join(","))), form(&fields.join("&")), form(&format!("content={}", text.replace(' ', "+")))] {
        assert!(r.body.len() > 20_000, "{}", r.body.len());
        let started = std::time::Instant::now();
        assert_eq!(ask(&s, r), "-");
        eprintln!("{} bytes, twice: {:?}", r.body.len(), started.elapsed());
    }
}
