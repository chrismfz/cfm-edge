//! `cases.txt`: the rules as questions and answers, first given by CFM's Lua (its edge-native/0015-site-cache-rules); CFM has the
//! same file (scripts/tests/fixtures/site_cache_cases.txt). CACHE_CASES names another file of the same form.
//!
//! A line: fields with a TAB between, %XX for a byte that is not printable or is a %, the last one the answer.
//!   page    policy method path args host cookie authorization range accept flags   ok | why
//!   set     policy edge line                                                        tracking | edge | site:<name or ?>
//!   open    as set, where nothing is hidden from the site
//!   back    as set, of a site the visitor's consent was hidden from
//!   send    cookie                                                                  what goes to the site for a page that is stored | as it is
//!   store   status length cache-control x-accel-expires x-accel-buffering vary session cookie-why    ok | why
//!   key     name                                                                    the name as `key` has it
//!   lifetime  ttl in s                                                               how long a page is good for, in s
//! policy: letters s (strict), r (the "recently viewed" cookie is ignored), and a=name / t=name, with a comma between; flags: f (a fragment header), c (a credential one), h (what is hidden from the site is).
use cfm_cache::{Answer, Line, Policies, Request, key, lifetime, page, set_cookie, store, for_everyone};

#[path = "../../cfm_waf/src/sha256.rs"]
#[allow(dead_code)]
mod sha256;

fn dec(s: &str) -> Vec<u8> {
    let (b, mut o, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'%' {
            o.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    o
}

fn enc(b: &[u8]) -> String {
    b.iter().map(|&c| if (32..127).contains(&c) && c != b'%' { (c as char).to_string() } else { format!("%{c:02X}") }).collect()
}

fn sum(_: &[u8]) -> Option<[u8; 32]> {
    Some([0xab; 32])
}

fn file(rest: &[u8]) -> Vec<u8> {
    [b"CFMCACHE1 3 1700000000 ", "ab".repeat(32).as_bytes(), b"\n", rest].concat()
}

fn open(rest: &[u8]) -> Result<Policies, String> {
    Policies::open(&file(rest), sum)
}

fn policies(s: &[u8]) -> Policies {
    let (mut strict, mut rows) = (0, Vec::new());
    for w in s.split(|&c| c == b',').filter(|w| !w.is_empty()) {
        match w {
            b"s" => strict = 1,
            b"r" => rows.extend(b"r 1\n"),
            [k, b'=', name @ ..] => rows.extend([&[*k, b' '], name, b"\n"].concat()),
            _ => panic!("policy"),
        }
    }
    open(&[format!("h a.test 7 1 30 {strict}\n").as_bytes(), &rows, b"end 1\n"].concat()).unwrap()
}

fn answer(f: &[Vec<u8>]) -> String {
    let ok = |r: Result<(), String>| r.err().unwrap_or("ok".into());
    match f[0].as_slice() {
        b"page" => {
            let ps = policies(&f[1]);
            ok(page(ps.of(b"a.test").unwrap(), &Request {
                method: &f[2], path: &f[3], args: &f[4], host: &f[5], cookie: &f[6], authorization: &f[7], range: &f[8],
                accept: &f[9], fragment: f[10].contains(&b'f'), credential: f[10].contains(&b'c'), hidden: f[10].contains(&b'h'),
            }))
        }
        b"set" | b"back" | b"open" => match set_cookie(&f[3], &f[2], policies(&f[1]).of(b"a.test").unwrap(), f[0] != b"open", f[0] == b"back") {
            Line::Tracking => "tracking".into(),
            Line::Edge => "edge".into(),
            Line::Site(n) => format!("site:{}", n.map_or("?".into(), |n| enc(&n))),
        },
        b"store" => {
            let cookie = f[8].strip_prefix(b"setcookie:").map(|n| Line::Site((n != b"?").then(|| n.to_vec())));
            ok(store(&Answer {
                status: std::str::from_utf8(&f[1]).unwrap().parse().unwrap(), length: &f[2], cache_control: &f[3],
                accel_expires: &f[4], accel_buffering: &f[5], vary: &f[6], session: !f[7].is_empty(), cookie: cookie.as_ref(),
            }))
        }
        b"send" => for_everyone(&f[1]).map_or("as it is".into(), |c| enc(&c)),
        b"key" => enc(&key(&f[1])),
        b"lifetime" => lifetime(std::str::from_utf8(&f[1]).unwrap().parse().unwrap()).to_string(),
        k => panic!("{k:?}"),
    }
}

#[test]
fn as_the_lua() {
    let path = std::env::var("CACHE_CASES").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/cases.txt").into());
    let (mut n, mut bad) = (0, 0);
    for line in std::fs::read_to_string(path).unwrap().lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let (ask, want) = line.rsplit_once('\t').unwrap();
        let got = answer(&ask.split('\t').map(dec).collect::<Vec<_>>());
        n += 1;
        // the log's length limits are the callers'
        if got != want {
            bad += 1;
            if bad < 20 {
                eprintln!("{line}\n   here: {got}");
            }
        }
    }
    assert!(n > 150, "{n} cases");
    assert_eq!(bad, 0, "of {n}");
}

#[test]
fn hosts() {
    let p = open(b"h *.example.com 1 1 - 0\nh *.shop.example.com 2 1 60 0\nh off.example.com 3 0 - 0\nh a.test 4 0 5 1\na X%5D\nt foo*\nh new.example.com 5 1 60 0\nz 1\na b\nend 5\n").unwrap();
    let v = |h: &str| p.of(h.as_bytes()).map(|p| p.version);
    assert_eq!(v("A.example.com:443"), Some(1));
    assert_eq!(v("a.b.example.com."), Some(1));
    assert_eq!(v("x.shop.example.com"), Some(2));
    assert_eq!(v("shop.example.com"), Some(1));
    assert_eq!(v("off.example.com"), Some(3));
    assert_eq!(v("example.com"), None);
    assert_eq!(v("badexample.com"), None);
    assert_eq!((v(""), v("."), v("*"), v("com")), (None, None, None, None));
    // a line this build does not know: the host keeps its version and caches nothing
    let new = p.of(b"new.example.com").unwrap();
    assert!(!new.asset && new.page.is_none() && new.version == 5);
    assert_eq!(p.counts(), [2, 2, 2, 1, 0, 0]);
    assert_eq!((p.seq(), p.written(), p.version(2).unwrap().page), (3, 1_700_000_000, Some(60)));
}

/// CFM's daemon wrote the file, and says whose policy a host has (its
/// internal/webdetector/edge_cache_test.go); a real checksum, of its own.
#[test]
fn as_the_daemon() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/");
    let file = std::fs::read(format!("{dir}site_cache.policy")).unwrap();
    let p = Policies::open(&file, |b| Some(sha256::digest(b))).unwrap();
    let mut n = 0;
    for l in std::fs::read_to_string(format!("{dir}site_cache.hosts")).unwrap().lines() {
        let (host, rest) = l.split_once('\t').unwrap();
        let (path, want) = rest.split_once('\t').unwrap();
        let got = p.of(host.as_bytes()).map_or("none".into(), |p| {
            format!("{} {} {} {} {}", p.version_of(&dec(path)), p.asset as u8, p.page.map_or("-".into(), |t| format!("{}{t}", if p.trial { "trial:" } else { "" })), p.old, p.page_version_of(&dec(path))) + if p.viewed { " viewed" } else { "" }
        });
        assert_eq!(got, want, "{host} {path}");
        n += 1;
    }
    assert!(n > 20);
}

#[test]
fn purged_paths() {
    let p = open(b"h a.test 10 1 60 0\np 12 /shop/*\np 11 /shop/x\np 13 /a%20b%2A\np 9 /old\np 14 /\nh b.test 11 1 - 0\np 20 /*\nend 2\n").unwrap();
    let a = p.of(b"a.test").unwrap();
    for (path, v) in [("/", 14), ("/x", 10), ("/shop", 10), ("/shop/", 12), ("/shop/x", 12), ("/a b*", 13), ("/a b", 10), ("/old", 10), ("", 10)] {
        assert_eq!(a.version_of(path.as_bytes()), v, "{path}");
    }
    assert_eq!(p.of(b"b.test").unwrap().version_of(b"/any"), 20);
    // the answer's policy is found by a path's version too
    assert_eq!((p.version(13).unwrap().version, p.version(20).unwrap().version, p.version(99)), (10, 11, None));
    for l in ["p 1", "p x /a", "p 1 a", "p 1 *", "p 1 /%2", "p 1 /%zz", "p  /a"] {
        let p = open(format!("h a.test 1 1 60 0\n{l}\nend 1\n").as_bytes()).unwrap();
        assert!(p.of(b"a.test").unwrap().page.is_none() && p.counts()[3] == 1, "{l:?}");
    }
}

#[test]
fn a_name_that_is_none() {
    for l in ["a ", "t ab*", "t a b", "t x;*"] {
        let p = open(format!("h a.test 1 1 60 0\n{l}\nend 1\n").as_bytes()).unwrap();
        assert!(p.of(b"a.test").unwrap().page.is_none() && p.counts()[3] == 1, "{l:?}");
    }
}

#[test]
fn refuses() {
    for bad in [
        "", "end 0", "end 1\n", "end 0\n\n", "end 0\nend 0\n", "a x\nend 0\n", "h a.test 1 1 - 0\n",
        "h a.test 1 1 - 0\nh a.test 2 1 - 0\nend 2\n", "h a.test 1 1 - 0\nh a.test 2 1 - 0\nend 1\n", "h A.test 1 1 - 0\nend 1\n", "h a.test:80 1 1 - 0\nend 1\n",
        "h a.*.test 1 1 - 0\nend 1\n", "h *.*.test 1 1 - 0\nend 1\n", "h  1 1 - 0\nend 1\n", "h *. 1 1 - 0\nend 1\n", "h a.test 1 2 - 0\nend 1\n",
        "h a.test 1 1 x 0\nend 1\n", "h a.test -1 1 - 0\nend 1\n", "h a.test 1 1 - 0 0\nend 1\n", "h a.test 1 1 -\nend 1\n",
        "h a.test 1 1 - 0\n\nend 1\n",
        "h a.test 1 1 - 0\nQ x\nend 1\n",
    ] {
        assert!(open(bad.as_bytes()).is_err(), "{bad:?}");
    }
    assert!(open(b"end 0\n").is_ok());
    let mut f = file(b"end 0\n");
    f[30] ^= 1;
    assert!(Policies::open(&f, sum).is_err());
    assert!(Policies::open(&file(b"end 0\n"), |_| None).is_err());
}

#[test]
fn old_copies_and_the_pages_version() {
    let p = open(b"h a.test 10 1 60 0\no 3600\nv 12\np 11 /x\np 13 /y\nh b.test 9 1 60 0\no 999999\nh c.test 8 1 60 0\no x\nend 3\n").unwrap();
    let a = p.of(b"a.test").unwrap();
    assert_eq!((a.old, a.version_of(b"/"), a.page_version_of(b"/")), (3600, 10, 12));
    assert_eq!((a.version_of(b"/x"), a.page_version_of(b"/x"), a.page_version_of(b"/y")), (11, 12, 13));
    assert_eq!(p.version(12).unwrap(), a);
    assert!(p.version(0).is_none()); // most sites' pages have none of their own
    assert_eq!((p.of(b"b.test").unwrap().old, p.of(b"b.test").unwrap().page_version_of(b"/")), (86400, 9));
    assert!(p.of(b"c.test").unwrap().page.is_none());
}

#[test]
fn what_changes_a_site() {
    use cfm_cache::{Done, Wrote, wrote};
    const IN: &str = "x=1; wordpress_logged_in_0a=chris%7C1";
    const SHOP: &str = "wp_woocommerce_session_0a=t";
    // method, path, query, cookie, authorization, status, location
    for (want, m, path, args, cookie, auth, status, location) in [
        ("saved", "POST", "/wp-admin/post.php", "", IN, "", 302, "https://a.test/wp-admin/post.php?post=1&message=1"),
        ("saved", "POST", "/blog/wp-admin/network/options.php", "", IN, "", 302, "x"),
        ("saved", "POST", "/wp-admin/post.php", "", "wordpress_sec_1=a", "", 200, ""),
        ("no", "GET", "/wp-admin/post.php", "", IN, "", 200, ""),
        ("no", "POST", "/wp-admin/post.php", "", IN, "", 302, "https://a.test/wp-login.php?reauth=1"),
        ("no", "POST", "/wp-admin/post.php", "", "a=wordpress_logged_in_", "", 302, "x"),
        ("no", "POST", "/wp-admin/post.php", "", IN, "", 403, ""),
        ("no", "POST", "/wp-admin/post.php", "", IN, "", 500, ""),
        ("no", "POST", "/wp-admin/admin-ajax.php", "", IN, "", 200, ""),
        ("no", "POST", "/wp-admin/admin-post.php", "", IN, "", 302, "x"),
        ("no", "POST", "/wp-login.php", "", "", "", 302, "x"),
        ("no", "POST", "/contact/", "", IN, "", 200, ""),
        ("saved", "POST", "/wp-json/wp/v2/posts/7", "_locale=user", IN, "", 200, ""),
        ("saved", "DELETE", "/wp-json/wp/v2/posts/7", "", "", "Basic x", 200, ""),
        ("saved", "PUT", "/wp-json/wc/v3/products/9", "consumer_key=ck_1&consumer_secret=cs_1", "", "", 200, ""),
        ("saved", "POST", "/wp-json/wc/v3/products/batch", "", "", "Basic x", 200, ""),
        ("saved", "POST", "/index.php", "rest_route=%2Fwp%2Fv2%2Fposts%2F7", IN, "", 201, ""),
        ("no", "PUT", "/wp-json/wc/v3/products/9", "", "", "", 200, ""),
        ("no", "PUT", "/wp-json/wc/v3/products/9", "", "", "Basic x", 401, ""),
        ("no", "POST", "/wp-json/wp/v2/posts/7/autosaves", "", IN, "", 200, ""),
        ("no", "POST", "/wp-json/wp/v2/users/me", "", IN, "", 200, ""),
        ("no", "POST", "/wp-json/contact-form-7/v1/contact-forms/1/feedback", "", IN, "", 200, ""),
        ("no", "POST", "/wp-json/wc/store/v1/cart/add-item", "", SHOP, "", 201, ""),
        ("ordered", "POST", "/wp-json/wc/store/v1/checkout", "", SHOP, "", 200, ""),
        ("ordered", "POST", "/", "wc-ajax=checkout", SHOP, "", 200, ""),
        ("ordered", "POST", "/", "a=b&wc-ajax=checkout", SHOP, "", 200, ""),
        ("no", "POST", "/", "wc-ajax=checkout", "", "", 200, ""),
        ("no", "POST", "/", "wc-ajax=update_order_review", SHOP, "", 200, ""),
        ("no", "POST", "/", "xwc-ajax=checkout", SHOP, "", 200, ""),
        ("no", "", "", "", "", "", 0, ""),
    ] {
        let d = Done {
            method: m.as_bytes(),
            path: path.as_bytes(),
            args: args.as_bytes(),
            cookie: cookie.as_bytes(),
            authorization: auth.as_bytes(),
            status,
            location: location.as_bytes(),
        };
        let got = match wrote(&d) {
            Wrote::No => "no",
            Wrote::Saved => "saved",
            Wrote::Ordered => "ordered",
        };
        assert_eq!(got, want, "{d:?}");
    }
}

#[test]
fn a_trial() {
    let p = open(b"h a.test 10 1 3600 0\nm 1\na mine\nh b.test 9 1 60 0\nm 0\nh c.test 8 1 60 0\nend 3\n").unwrap();
    let a = p.of(b"a.test").unwrap();
    let ask = |cookie: &str, method: &str| {
        page(a, &Request { method: method.as_bytes(), path: b"/x", host: b"a.test", cookie: cookie.as_bytes(), ..Default::default() })
    };
    // never yes, whatever is asked; what keeps a page out has its own name
    assert_eq!(ask("", "GET"), Err("trial".into()));
    assert_eq!(ask("_ga=1", "HEAD"), Err("trial".into()));
    assert_eq!(ask("PHPSESSID=1", "GET"), Err("auth:PHPSESSID".into()));
    assert_eq!(ask("mine=1", "GET"), Err("auth:mine".into()));
    assert_eq!(ask("", "POST"), Err("method".into()));
    assert!(a.asset, "its static files are cached as ever");
    // another word than 1 is a newer daemon's: nothing is cached
    let b = p.of(b"b.test").unwrap();
    assert!(!b.trial && b.page.is_none() && !b.asset);
    assert_eq!(p.counts(), [2, 1, 1, 1, 1, 0]);
}

#[test]
fn recently_viewed() {
    let p = open(b"h a.test 10 0 60 0\nr 1\nh b.test 9 1 60 0\nr 0\nh c.test 8 0 60 0\nm 1\nr 1\nend 3\n").unwrap();
    assert_eq!(p.counts(), [0, 1, 1, 1, 1, 2]);
    assert!(p.of(b"b.test").unwrap().page.is_none(), "another word than 1 is a newer daemon's");
    let q = Request { method: b"GET", path: b"/x", host: b"a.test", cookie: b"woocommerce_recently_viewed=7%7C9", hidden: true, ..Default::default() };
    assert_eq!(page(p.of(b"a.test").unwrap(), &q), Ok(()));
    assert_eq!(page(p.of(b"c.test").unwrap(), &q), Err("trial".into()));
}
