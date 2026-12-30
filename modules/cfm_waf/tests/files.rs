//! What CFM's Lua asks of the uploaded files of a request with a hit (`src/files.rs`), and the
//! leave of rule 333 for WP All Import's upload (`src/objects.rs`): by hand, and with
//! `CFM_WAF_LUA` (`make test-rust`) on made-up requests against the Lua they replaced
//! (`frozen_fields.lua`).
use cfm_waf::{files, Asked, RuleSet};
use lua::Gen;

#[allow(dead_code)]
mod lua;

#[derive(Clone, Debug)]
struct Req {
    method: &'static str,
    /// as sent, with the query
    raw: String,
    cookie: String,
    nonce: Option<String>,
    ct: String,
    body: Vec<u8>,
}

impl Req {
    fn query(&self) -> &str {
        self.raw.split_once('?').map_or("", |(_, q)| q)
    }

    fn with<T>(&self, f: impl FnOnce(&Asked) -> T) -> T {
        let mut headers = vec![(&b"Content-Type"[..], self.ct.as_bytes()), (b"Cookie", self.cookie.as_bytes())];
        headers.extend(self.nonce.iter().map(|n| (&b"X-WP-Nonce"[..], n.as_bytes())));
        f(&Asked {
            method: self.method.as_bytes(),
            uri: Some(self.raw.split('?').next().unwrap().as_bytes()),
            raw_uri: Some(self.raw.as_bytes()),
            query: Some(self.query().as_bytes()),
            host: Some(b"www.example.com"),
            cookie: Some(self.cookie.as_bytes()),
            body: Some(&self.body),
            body_budget: 32768,
            headers: &headers,
            ..Asked::default()
        })
    }

    fn media(&self) -> bool {
        self.with(files::wordpress_media)
    }
}

const PARTS: &str = "multipart/form-data; boundary=b";
const LOGIN: &str = "wordpress_logged_in_0a=admin";

/// (field, file name, content) each.
fn body(parts: &[(&str, Option<&str>, &str)]) -> Vec<u8> {
    let one = |(name, file, content): &(&str, Option<&str>, &str)| {
        let file = file.map_or(String::new(), |f| format!("; filename=\"{f}\""));
        format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\r\n{content}\r\n")
    };
    (parts.iter().map(one).collect::<String>() + "--b--\r\n").into_bytes()
}

fn rest(raw: &str, parts: &[(&str, Option<&str>, &str)]) -> Req {
    let nonce = Some("0a1b2c3d4e".to_string());
    Req { method: "POST", raw: raw.into(), cookie: LOGIN.into(), nonce, ct: PARTS.into(), body: body(parts) }
}

const FILE: (&str, Option<&str>, &str) = ("file", Some("a-150x150.jpg"), "x");
const FORM: [(&str, Option<&str>, &str); 2] = [("_wpnonce", None, "0a"), ("async-upload", Some("a.WEBP"), "x")];

#[test]
fn wordpress_media() {
    for raw in ["/wp-json/wp/v2/media", "/wp-json/wp/v2/media?_locale=user", "/wp-json/wp/v2/media/7/sideload", "/a/wp-json/wp/v2/media", "/a/b-c_1/wp-json/wp/v2/media/123/sideload"] {
        assert!(rest(raw, &[("post", None, "1"), FILE]).media(), "{raw}");
    }
    for raw in [
        "/wp-json/wp/v2/media/", "/wp-json/wp/v2/media/7", "/wp-json/wp/v2/media/7/sideload/", "/wp-json/wp/v2/media/a/sideload", "/wp-json/wp/v2/media//sideload",
        "/wp-json/wp/v2/mediax", "/a/b/c/wp-json/wp/v2/media", "//wp-json/wp/v2/media", "/a//wp-json/wp/v2/media", "/a.b/wp-json/wp/v2/media", "/index.php/wp-json/wp/v2/media",
        "/%61/wp-json/wp/v2/media", "/../wp-json/wp/v2/media", "/wp-json/wp/v2/posts", "/", "", "wp-json/wp/v2/media", "/WP-JSON/wp/v2/media",
        "/wp-json/wp/v2/media?rest_route=/x", "/wp-json/wp/v2/media?rest.route=/x", "/wp-json/wp/v2/media?a=1&+rest%5froute[]=/x", "/wp-json/wp/v2/media?Rest_Route=/x",
    ] {
        assert!(!rest(raw, &[FILE]).media(), "{raw}");
    }
    let to = "/wp-json/wp/v2/media";
    for parts in [
        &[][..], &[("a", None, "1")], &[("files", Some("a.jpg"), "x")], &[FILE, ("other", Some("a.jpg"), "x")], &[FILE, ("file", Some("a.php"), "x")],
        &[("file", Some("a"), "x")], &[("file", Some("a.jpg.txt"), "x")], &[("file", Some(""), "x")], &[("file", Some("a.jpg "), "x")], &[FILE, ("rest_route", None, "/x")], &[("rest route", None, "/x"), FILE],
    ] {
        assert!(!rest(to, parts).media(), "{parts:?}");
    }
    // the names PHP makes a route of, in the address and in the body
    for name in ["rest_route", "rest.route", "rest route", "rest[route", "rest_route[]", " rest_route", "REST_ROUTE"] {
        assert!(!rest(to, &[FILE, (name, None, "/x")]).media(), "{name}");
        let sent: String = name.bytes().map(|b| format!("%{b:02x}")).collect();
        assert!(!rest(&format!("{to}?a=b&{sent}=x"), &[FILE]).media(), "{name}");
    }
    assert!(rest(to, &[("image_size[0]", None, "a"), FILE, ("image_size[1]", None, "b"), ("rest_routes", None, "/")]).media());
    for field in ["file[]", "FILE", "files", "up", ""] {
        assert!(!rest(to, &[(field, Some("a.jpg"), "x")]).media() && !rest(to, &[(field, Some("a.jpg"), "x"), FILE]).media(), "{field}");
    }
    let r = rest(to, &[FILE, ("file", Some("b.rtf"), "x")]);
    assert!(r.media());
    // a file with no field at all, and one longer than what the edge read
    let edit = |from: &str, to: &str| Req { body: String::from_utf8(r.body.clone()).unwrap().replacen(from, to, 1).into(), ..r.clone() };
    assert!(!edit("name=\"file\"; ", "").media() && edit("\r\n--b--\r\n", &"y".repeat(40)).media());
    for nonce in [None, Some(""), Some("0a1g"), Some("0a 1")] {
        assert!(!Req { nonce: nonce.map(Into::into), ..r.clone() }.media(), "{nonce:?}");
    }
    assert!(!Req { cookie: "wordpress_test=1".into(), ..r.clone() }.media());
    assert!(!Req { ct: "multipart/mixed; boundary=b".into(), ..r.clone() }.media());
    assert!(!Req { method: "PUT", ..r }.media());
    // the form's page: no header, a field
    let form = |raw: &str, parts: &[_]| Req { nonce: None, ..rest(raw, parts) };
    assert!(form("/wp-admin/async-upload.php", &FORM).media() && form("/x/wp-admin/async-upload.php?a=1", &FORM).media());
    assert!(!form("/wp-admin/async-upload.php", &FORM[1..]).media());
    assert!(!form("/wp-admin/async-upload.php?rest_route=/x", &FORM).media());
    assert!(!form("/wp-admin/async-upload.php", &[FORM[0], FILE]).media());
    assert!(!form("/wp-admin/async-upload.php/x", &FORM).media());
}

/// Parts inside one another, more than the reader follows: what it did not see is no photo.
#[test]
fn parts_without_end() {
    let part = "--b\nContent-Disposition: form-data; name=\"file\"; filename=\"a.jpg\"\n";
    let of = |n: usize| {
        let mut r = rest("/wp-json/wp/v2/media", &[("MAX_FILE_SIZE", None, "1"), FILE]);
        r.body.truncate(r.body.len() - b"--b--\r\n".len());
        r.body.extend(part.repeat(n).bytes().chain(*b"\nx\r\n--b--\r\n"));
        r
    };
    assert!(of(1).media() && !of(400).media());
}

/// Two lines of the nonce, one of them none.
#[test]
fn every_nonce_line() {
    let r = rest("/wp-json/wp/v2/media", &[FILE]);
    r.with(|q| {
        for (second, is) in [(&b"ff"[..], true), (b"zz", false), (b"", false)] {
            let headers: Vec<_> = q.headers.iter().copied().chain([(&b"x-wp-nonce"[..], second)]).collect();
            assert_eq!(files::wordpress_media(&Asked { headers: &headers, ..*q }), is, "{second:?}");
        }
    });
}

#[test]
fn names() {
    let of = |f: &dyn Fn(&Asked) -> Option<Vec<u8>>, r: &Req| r.with(f).map(|n| String::from_utf8(n).unwrap());
    let refused = |r: &Req| of(&|q| files::refused(q).map(|n| n.into_owned()), r);
    let zipped = |r: &Req| of(&|q| files::zipped(q).map(|n| n.into_owned()), r);
    let r = rest("/", &[("a", Some("ok.txt"), "one"), ("b", Some("Shell.pHp5"), "two"), ("c", None, "three")]);
    assert_eq!(refused(&r).as_deref(), Some("Shell.pHp5"));
    let raw = |cd: &str| Req { body: format!("--b\r\nContent-Disposition: form-data; name=f; {cd}\r\n\r\nx\r\n--b--").into_bytes(), ..r.clone() };
    for (cd, want) in [
        ("filename='a.phar'", Some("a.phar")),
        ("filename=a.pht;x", Some("a.pht")),
        ("filename*=UTF-8''a%2ephp", Some("UTF-8''a%2ephp")),
        ("filename=\"a\" b.php", Some("\"a\" b.php")),
        ("filename=\"a.jpg\"", None),
        ("x", None),
        // as only PHP reads it: the quote is escaped
        ("filename=\"a\\\".php\"", Some(".php")),
    ] {
        let got = refused(&raw(cd));
        match want {
            Some(".php") => assert!(got.is_some_and(|g| g.contains(".php")), "{cd}"),
            _ => assert_eq!(got.as_deref(), want, "{cd}"),
        }
    }
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend([0; 22]);
    zip.extend([9, 0, 0, 0]);
    zip.extend(b"X/a.Phtml");
    let z = Req { body: zip, ..r.clone() };
    assert_eq!((zipped(&z).as_deref(), zipped(&r)), (Some("X/a.Phtml"), None));
    // the file a byte is in
    let find = |w: &str| r.body.windows(w.len()).position(|x| x == w.as_bytes()).unwrap();
    let at = |o: usize| of(&|q| files::at(q, o), &r);
    assert_eq!(at(find("one")).as_deref(), Some("ok.txt"));
    assert_eq!(at(find("two") + 2).as_deref(), Some("Shell.pHp5"));
    for o in [0, find("two") - 3, find("three"), r.body.len(), usize::MAX] {
        assert_eq!(at(o), None, "{o}");
    }
}

const OBJECT: &str = "O:8:\"stdClass\":0:{}";
const IMPORT: &str = "/wp-admin/admin.php?page=pmxi-admin-settings&action=upload";

fn hits_333(s: &RuleSet, r: &Req) -> bool {
    let a = r.with(|q| s.ask(q));
    assert!(a.unread.is_empty());
    !a.hits.is_empty()
}

fn rule_333() -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, include_str!("fixtures/rule-333.json")).as_bytes());
    assert!(s.error.is_none() && s.is_loaded(333));
    s
}

#[test]
fn an_import_of_a_shop() {
    let s = rule_333();
    let csv = ("async-upload", Some("a.csv"), OBJECT);
    let hit = |raw: &str, parts: &[_]| hits_333(&s, &rest(raw, parts));
    for raw in [IMPORT, "/shop/wp-admin/admin.php?action=upload&page=pmxi-admin-settings&x=1"] {
        assert!(!hit(raw, &[("name", None, "a.csv"), csv]), "{raw}");
        assert!(hit(raw, &[("name", None, OBJECT), csv]) && hit(raw, &[csv, ("name", None, "Tzo4OiJzdGRDbGFzcyI6MDp7fQ==")]), "{raw}");
        assert!(hit(raw, &[("f", Some("O:8:'"), OBJECT), ("f", Some("O:1:%22"), "x")]) && hit(raw, &[("a", None, OBJECT)]), "{raw}");
        assert!(hit(&format!("{raw}&q=O:8:%22"), &[csv]), "{raw}");
    }
    for raw in [
        "/a/b/wp-admin/admin.php?page=pmxi-admin-settings&action=upload", "//wp-admin/admin.php?page=pmxi-admin-settings&action=upload", "/a.php/wp-admin/admin.php?page=pmxi-admin-settings&action=upload",
        "/wp-admin/admin.php/x?page=pmxi-admin-settings&action=upload", "/wp-admin/admin-ajax.php?page=pmxi-admin-settings&action=upload",
        "/wp-admin/admin.php?page=pmxi-admin-settings", "/wp-admin/admin.php?page=pmxi-admin-settings&action=upload&action=x", "/wp-admin/admin.php?page=x&action=upload&y=pmxi-admin-settings",
        "/wp-admin/admin.php?page=pmxi-admin-settings&action=upload&p%61ge=x",
    ] {
        assert!(hit(raw, &[csv]), "{raw}");
    }
    assert!(hits_333(&s, &Req { method: "PUT", ..rest(IMPORT, &[csv]) }));
    // a file longer than what the edge read, and a body that is none of parts
    let mut long = rest(IMPORT, &[("name", None, "a.csv"), csv]);
    long.body.truncate(long.body.len() - b"\r\n--b--\r\n".len());
    assert!(!hits_333(&s, &long));
    assert!(hits_333(&s, &Req { ct: "application/x-www-form-urlencoded".into(), body: format!("a={OBJECT}").into(), ..long.clone() }));
    // without a login it is rule 329's, and no upload of the plugin's
    let s329 = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, include_str!("fixtures/rule-329.json")).as_bytes());
    assert!(hits_333(&s329, &Req { cookie: "a=1".into(), ..long.clone() }) && !hits_333(&s329, &long));
    // what comes behind another application's route
    for raw in ["/customer/address_file/upload/wp-admin/admin.php", "/index.php/wp-admin/admin.php"] {
        assert!(hits_333(&s, &Req { raw: IMPORT.replace("/wp-admin/admin.php", raw), ..long.clone() }), "{raw}");
    }
}

fn made(g: &mut Gen) -> Req {
    let mut one = |usual: &[&str], odd: &[&str]| -> String { if g.next(5) > 0 { usual[g.next(usual.len())] } else { odd[g.next(odd.len())] }.to_string() };
    let import = one(&["", "", "1"], &["1"]) == "1";
    let dir = one(&["", "", "/a", "/a/b_-1"], &["/a/b/c", "/", "/a.b", "/%61", "//a"]);
    let to = match import {
        true => one(&["/wp-admin/admin.php"], &["/wp-admin/admin.php/", "/wp-admin/admin-ajax.php"]),
        false => one(&["/wp-json/wp/v2/media", "/wp-json/wp/v2/media/41/sideload", "/wp-admin/async-upload.php"], &["/wp-json/wp/v2/media/", "/wp-json/wp/v2/media/x/sideload", "/x"]),
    };
    let query = match import {
        true => one(&["?page=pmxi-admin-settings&action=upload", "?action=upload&&pa%67e=pmxi-admin-settings"], &["?page=pmxi-admin-settings", "", "?page=pmxi-admin-settings&action=upload&action=", "?page[]=pmxi-admin-settings&Action=upload", "?page=pmxi-admin-settings&action=upload&x=C:1:%22"]),
        false => one(&["", "?a=1"], &["?rest_route=/", "?rest%20route=/", "?rest_routes=/", "?REST.ROUTE", "?[rest_route=", "?&=&rest_route"]),
    };
    let field = if to.ends_with("async-upload.php") || import { "async-upload" } else { "file" };
    let mut body = String::new();
    for _ in 0..g.next(4) + 1 {
        let mut one = |usual: &[&str], odd: &[&str]| -> String { if g.next(7) > 0 { usual[g.next(usual.len())] } else { odd[g.next(odd.len())] }.to_string() };
        let object = [OBJECT, "x"];
        let head = match one(&["file", "nonce", "file", "text"], &["odd"]).as_str() {
            "file" => format!("form-data; name=\"{}\"; filename=\"{}\"", one(&[field], &["other", "file", "file[]", ""]), one(&["a.jpg", "b.PDF", "c.x.png", "d.rtf"], &["a.php", "a", "", "a.jpg.", "O:1:%22.jpg", "a.jpg\\\"", "é.jpg"])),
            "nonce" => "form-data; name=\"_wpnonce\"".into(),
            "text" => format!("form-data; name=\"{}\"", one(&["name", "post"], &["rest_route", "rest.route", "Rest_route[]", "MAX_FILE_SIZE"])),
            _ => one(&["form-data", "form-data; filename=\"a.jpg\"", "form-data; name=file; filename=a.jpg", "attachment;name='file';filename='a.jpg'"], &["x\r\nX: y", ""]),
        };
        let text = if head.contains("filename") { one(&[OBJECT, "GIF89a <?=x"], &object) } else { one(&["0a", "12"], &object) };
        body += &format!("--b\r\nContent-Disposition: {head}\r\n\r\n{text}{}", one(&["\r\n"], &["\n", "", "\r\n\r\n"]));
    }
    let mut one = |usual: &[&str], odd: &[&str]| -> String { if g.next(6) > 0 { usual[g.next(usual.len())] } else { odd[g.next(odd.len())] }.to_string() };
    body += &one(&["--b--\r\n"], &["", "--b", "--b\r\n\r\n"]);
    let nonce = one(&["0a1b2c"], &["-", "0x", ""]);
    Req {
        method: if one(&["POST"], &["PUT"]) == "PUT" { "PUT" } else { "POST" },
        raw: format!("{dir}{to}{query}"),
        cookie: if import { LOGIN.into() } else { one(&[LOGIN, "a=1; WordPress_Logged_In_x=1"], &["a=1", ""]) },
        nonce: (nonce != "-").then_some(nonce),
        ct: one(&[PARTS], &["multipart/form-data", "multipart/form-data; boundary=\"b\"", "text/plain; boundary=b", "Multipart/Form-Data;boundary=b;x"]),
        body: body.into_bytes(),
    }
}

/// On made-up requests: the leave of 415 as `upload_chance_let_go` gave it, that of 333 as
/// `is_wp_all_import_upload` did.
#[test]
fn as_the_lua_says() {
    let n = std::env::var("CFM_WAF_LUA_N").ok().and_then(|n| n.parse().ok()).unwrap_or(4000);
    let mut g = Gen(0x415_333);
    let made: Vec<Req> = (0..n).map(|_| made(&mut g)).collect();
    let asked = made.iter().map(|r| {
        let of = [r.method.to_lowercase().as_bytes(), r.raw.as_bytes(), r.query().as_bytes(), r.cookie.as_bytes(), r.nonce.as_deref().unwrap_or("-").as_bytes(), r.ct.as_bytes(), &r.body]
            .map(|v| [format!("{}:", v.len()).as_bytes(), v].concat());
        ("leaves", of.concat())
    });
    let Some(said) = lua::ask(&asked.collect::<Vec<_>>()) else { return };
    let s = rule_333();
    let any = |r: &Req| r.raw.contains("C:1:%22") || r.body.windows(4).any(|w| matches!(w, b"O:8:" | b"O:1:"));
    let mut seen = [[0; 2]; 2];
    for (r, lua) in made.iter().zip(&said) {
        let ours = r.media();
        // chance is a hit of a POST's (415's `when`); a type that is no form PHP reads has no leave here
        let theirs = lua.starts_with('1') && r.method == "POST" && !r.ct.starts_with("text/");
        assert_eq!(ours, theirs, "415: {r:?}\n{}", String::from_utf8_lossy(&r.body));
        seen[0][usize::from(ours)] += 1;
        if any(r) && r.cookie == LOGIN {
            let (hit, let_go) = (hits_333(&s, r), lua.ends_with('1'));
            assert_eq!(hit, !let_go, "333: {r:?}\n{}", String::from_utf8_lossy(&r.body));
            seen[1][usize::from(let_go)] += 1;
        }
    }
    assert!(seen.iter().flatten().all(|&k| k * 60 > n), "{seen:?} of {n}");
}
