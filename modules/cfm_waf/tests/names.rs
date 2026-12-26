//! Rules 401 and 414 (`src/names.rs`) against the Lua they are twins of: cases
//! worked out by hand, `fixtures/names.tsv` (CFM's Lua, recorded), and with
//! `CFM_WAF_LUA` (`make test-rust`) the Lua itself on made-up requests. Always
//! the whole rule, on a body as the module gives it. `CFM_WAF_LUA_RECORD=1`
//! writes `fixtures/names.tsv` anew.
use lua::{hex, unhex, Gen};
use std::collections::BTreeMap;
use twins::{told, untold, Rule, Twins};

mod lua;
mod twins;

const RULES: [Rule; 2] = [
    ("rule_401", include_str!("fixtures/rule-401.json")),
    ("rule_414", include_str!("fixtures/rule-414.json")),
];
const PARTS: &str = "multipart/form-data; boundary=b";

/// One part, whose Content-Disposition goes on with `cd`.
fn part(cd: &[u8], content: &[u8]) -> Vec<u8> {
    let head = &b"--b\r\nContent-Disposition: form-data; name=\"f\"; "[..];
    [head, cd, b"\r\n\r\n", content, b"\r\n--b--\r\n"].concat()
}

fn of_name(t: &Twins, cd: &str) -> String {
    t.ask("rule_401", &[PARTS], &part(cd.as_bytes(), b"x"))
}

#[test]
fn names() {
    let t = Twins::new(&RULES);
    for (name, kind) in [
        ("a.PHP", "PHP"),
        ("a.php5", "PHP"),
        ("a.php56.jpg", "PHP"),
        ("a.php ", "PHP"),
        ("a.phtm", "PHTML"),
        ("a.phtml-", "PHTML"),
        ("a.pht", "PHT"),
        ("a.phar.gz", "PHAR"),
        ("a.asp", "ASP"),
        ("a.aspx.txt", "ASP"),
        ("a.asax", "ASA"),
        ("a.asmx", "ASMX"),
        ("a.ascx", "ASCX"),
        ("a.jspx", "JSP"),
        ("a.cer", "CER"),
        ("a.cdx", "CDX"),
        ("a.war", "WAR"),
        ("a.class", "CLASS"),
        ("a.exe", "EXE"),
        ("a.sh", "SH"),
        ("a.cgi", "CGI"),
        ("a.pl", "PL"),
        (".user.ini", "USER_INI"),
        ("a/user.ini.bak", "USER_INI"),
        ("PHP.ini", "PHP_INI"),
        ("x.htaccess", "HTACCESS"),
        (".htpasswd.1", "HTPASSWD"),
        (".env", "ENV"),
        (".env.local", "ENV"),
        ("web.config", "WEB_CONFIG"),
        // decoded: once more for a name that is one, not for an extension
        ("a%2f.env", "ENV"),
        ("%2Ehtaccess", "HTACCESS"),
        (".htaccess%41", "HTACCESS"),
        ("a%2ephp.htpasswd", "HTPASSWD"),
        ("a&#46;php", "PHP"),
        ("a.p&#104;p", "PHP"),
        ("a.p&#0000104;p", "PHP"),
        ("a.p&#300;hp", "PHP"),
        ("a.p&#99999999999999999999;hp", "PHP"),
        // the first that is asked for, not the first in the name
        ("a.sh.php", "PHP"),
        ("a.pht.php", "PHP"),
        ("a.php.htaccess", "HTACCESS"),
        ("a.exe.sh", "SH"),
    ] {
        let hit = format!("UPLOAD_FNAME_{kind}");
        for cd in [
            format!("filename=\"{name}\""),
            format!("FileName = '{name}'"),
            format!("filename\t=\r\n \"{name}\""),
        ] {
            assert_eq!(of_name(&t, &cd), hit, "{cd}");
        }
    }
    for name in [
        "a.png",
        "a",
        "",
        "php",
        "a.php5x",
        "a.phpx",
        "a.phtmlx",
        "a.phar5",
        "company.pharma.pdf",
        "trip.aspen.jpg",
        "vendor.jspdf.min.js",
        "x.cert",
        "a.war.txt",
        "a.sh.txt",
        "a.shtml",
        "superuser.ini",
        "myphp.ini",
        "a.environment",
        "a.x.env",
        "website.config",
        "1web.config",
        "a%2ephp",
        "a%%2ephp",
        "a.%70hp",
        "a.p&#104p",
        "a.p&#;hp",
        "a.p&#104;",
        "a.&#80;hp",
        "\u{3b1}.\u{3b2}",
    ] {
        assert_eq!(
            of_name(&t, &format!("filename=\"{name}\"")),
            "nil",
            "{name}"
        );
    }
}

#[test]
fn where_a_name_stands() {
    let t = Twins::new(&RULES);
    for (cd, kind) in [
        // the readings, one after the other: the last to be tried hits first
        ("filename=\"a.sh\"; filename='a.php'", "SH"),
        ("filename=a.sh; filename='a.php'", "PHP"),
        ("filename=a.sh;", "SH"),
        ("filename=a.sh\"", "SH"),
        ("filename*=UTF-8''a%2ephp", "PHP"),
        ("filename * = a%2ephp;x", "PHP"),
        ("filename*=UTF-8'en'x'a.sh", "SH"),
        ("filename*=UTF-8'a.php", "PHP"),
        ("filename=x; filename*=''a.jsp", "JSP"),
        ("filename=\"a\\\".php\"", "PHP"),
        ("filename=\"a.php", "PHP"),
        ("filename=\"a b.php;", "PHP"),
        ("filename*=\"a b.php;", "PHP"),
        ("filename*=a+b.php", "PHP"),
        // only PHP's reader puts these together
        ("filename=\"shell.p\r\nhp\"", "PHP"),
        ("file\r\nname=\"shell.php\"", "PHP"),
        ("filename=\"\r\n\"; x=\"a.php\"", "nil"),
        ("filenames=\"a.php\"", "nil"),
        ("filename\"a.php\"", "nil"),
        ("filename**=a.php", "nil"),
        ("file name=\"a.php\"", "nil"),
    ] {
        let kind = match kind {
            "nil" => "nil".into(),
            k => format!("UPLOAD_FNAME_{k}"),
        };
        assert_eq!(of_name(&t, cd), kind, "{cd}");
    }
    // the body is not a form's: the Lua reads no name in it either
    let b = part(b"filename=\"a.php\"", b"");
    for ct in ["", "application/x-www-form-urlencoded", "text/plain"] {
        assert_eq!(t.ask("rule_401", &[ct], &b), "nil");
    }
    // as far as the bytes read go
    let far = |n: usize| [&vec![b'.'; n][..], b"filename=\"a.php\""].concat();
    assert_eq!(
        t.ask("rule_401", &[PARTS], &far(32768 - 16)),
        "UPLOAD_FNAME_PHP"
    );
    assert_eq!(t.ask("rule_401", &[PARTS], &far(32768 - 12)), "nil");
}

/// Where the Lua has a hit and the engine has none, or cannot say (NATIVE-WAF.md
/// "Rules 401 and 414"): names only PHP's reader puts together.
#[test]
fn where_the_twins_part() {
    let t = Twins::new(&RULES);
    let folded = |name: &str, more: &str| {
        let head =
            format!("--b\r\nContent-Disposition: form-data; name={name}; file\r\nname=\"a.php\"");
        format!("{head}{more}\r\n\r\nx\r\n--b--\r\n").into_bytes()
    };
    let ask = |b: &[u8]| t.ask("rule_401", &[PARTS], b);
    assert_eq!(ask(&folded("f", "")), "UPLOAD_FNAME_PHP");
    // PHP names a file whose part has no name; it stores none of a part whose name
    // is empty, or one it refuses, nor any behind that
    let anonymous = folded("f", "");
    let anonymous = String::from_utf8(anonymous)
        .unwrap()
        .replace(" name=f;", "");
    assert_eq!(ask(anonymous.as_bytes()), "UPLOAD_FNAME_PHP");
    let refused = part(b"filename=\"a.png\"", b"x");
    let refused = String::from_utf8(refused)
        .unwrap()
        .replace("\"f\"", "\"f]\"");
    let refused = refused.replace("--b--\r\n", "");
    assert_eq!(ask(&[refused.as_bytes(), &folded("f", "")].concat()), "nil");
    for name in ["", "\"\"", "\"f]\""] {
        assert_eq!(ask(&folded(name, "")), "nil", "{name}");
    }
    // the part's headers go on past the bytes read
    let long = |n: usize| folded("f", &format!("\r\nX: {}", "a".repeat(4000)).repeat(n));
    assert_eq!(ask(&long(8)), "UPLOAD_FNAME_PHP");
    assert_eq!(ask(&long(9)), "nil");
    // behind the 20 files PHP reads by default: the module knows no such number
    let many = part(b"filename=\"a.png\"", b"x").repeat(25);
    let many = String::from_utf8(many).unwrap().replace("--b--", "");
    assert_eq!(
        ask(&[many.as_bytes(), &folded("f", "")].concat()),
        "UPLOAD_FNAME_PHP"
    );
    // a line that looks like the boundary, straight behind a part's empty content
    let glued = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\n\r\n--b\r\n\r\n--b--\r\n";
    assert_eq!(ask(glued), "nr");
    // a body cut in a header is read as far as it goes
    let cut = part(b"filename=\"a.php\"\r\nContent-Ty", b"");
    let end = cut.windows(10).position(|w| w == b"Content-Ty").unwrap() + 10;
    assert_eq!(ask(&cut[..end]), "UPLOAD_FNAME_PHP");
}

/// A zip's local header, or its central one.
fn header(central: bool, name: &[u8], len: usize) -> Vec<u8> {
    let (sig, at, whole) = if central {
        (b"PK\x01\x02", 28, 46)
    } else {
        (b"PK\x03\x04", 26, 30)
    };
    let mut h = vec![0u8; whole];
    h[..4].copy_from_slice(sig);
    h[at..at + 2].copy_from_slice(&(len as u16).to_le_bytes());
    h.extend_from_slice(name);
    h
}

#[test]
fn zips() {
    let t = Twins::new(&RULES);
    let ask = |zip: &[u8]| t.ask("rule_414", &[PARTS], &part(b"filename=\"a.zip\"", zip));
    for (name, kind) in [
        ("a/Icon.PHP", "ZIP_PHP"),
        ("a.php7", "ZIP_PHP"),
        ("a.php.txt", "ZIP_PHP"),
        ("a.phtml", "ZIP_PHTML"),
        ("a.pht", "ZIP_PHT"),
        ("a.phar", "ZIP_PHAR"),
        ("a.phps", "ZIP_PHPS"),
        (".htaccess", "ZIP_HTACCESS"),
        ("b/.user.ini", "ZIP_USERINI"),
        ("a.phps/b.php", "ZIP_PHP"),
        ("user.ini", "nil"),
        ("a.phpx", "nil"),
        ("a.php5s", "nil"),
        ("fonts/a.woff", "nil"),
    ] {
        for central in [false, true] {
            let zip = [
                header(central, name.as_bytes(), name.len()),
                b"rest".to_vec(),
            ];
            assert_eq!(ask(&zip.concat()), kind, "{name}");
        }
    }
    // the length says where the name ends
    assert_eq!(ask(&header(false, b"a.phpx", 5)), "ZIP_PHP");
    assert_eq!(ask(&header(false, b"a.php56", 6)), "ZIP_PHP");
    assert_eq!(ask(&header(false, b"a.php", 4)), "nil");
    assert_eq!(ask(&header(false, b"a.php", 0)), "nil");
    let long = |n: usize| [&vec![b'a'; n - 4][..], b".php"].concat();
    assert_eq!(ask(&header(false, &long(512), 512)), "ZIP_PHP");
    assert_eq!(ask(&header(false, &long(513), 513)), "nil");
    // it is not all in the bytes read
    assert_eq!(ask(&header(false, b"a.php", 500)), "nil");
    // the local headers are read first
    let two = [header(true, b"a.php", 5), header(false, b"a.phar", 6)].concat();
    assert_eq!(ask(&two), "ZIP_PHAR");
    assert_eq!(ask(b"pk\x03\x04"), "nil");
}

#[rustfmt::skip]
const PIECES: &[&[u8]] = &[
    b".php", b".PHP5", b".php56", b".phtml", b".phtm", b".pht", b".phar", b".phps", b".asp", b".aspx", b".asa",
    b".asax", b".asmx", b".ascx", b".jsp", b".jspx", b".cer", b".cdx", b".war", b".class", b".exe", b".sh", b".cgi",
    b".pl", b"user.ini", b".user.ini", b"php.ini", b".htaccess", b".htpasswd", b".env", b"web.config", b".jpg",
    b".zip", b".", b"a", b"x", b"5", b"s", b"-", b"_", b"/", b"\\", b" ", b"%2e", b"%2E", b"%2f", b"%41", b"%", b"&#46;",
    b"&#104;", b"&#80;", b"&#200;", b"&#", b";", b"'", b"\xce", b"\0", b"p", b"hp", b"ini",
];

fn name(g: &mut Gen, most: usize) -> Vec<u8> {
    (0..g.next(most + 1))
        .flat_map(|_| g.of(PIECES).to_vec())
        .collect()
}

/// A multipart request that says what a file is called, in one of the ways there
/// are, some of them wrong.
fn named(g: &mut Gen) -> Vec<u8> {
    let mut b = Vec::new();
    for _ in 0..1 + g.next(3) {
        b.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"f\"");
        for _ in 0..g.next(3) {
            b.extend_from_slice(g.of(&[b"; ", b";", b" ", b"\r\n ", b"\r\n", b"; x="]));
            b.extend_from_slice(g.of(&[
                b"filename",
                b"filename",
                b"filename",
                b"FileName",
                b"file\r\nname",
                b"xfilename",
                b"name",
            ]));
            b.extend_from_slice(g.of(&[
                b"=",
                b"=",
                b"=",
                b" = ",
                b"\t=\r\n ",
                b"*=",
                b"*=",
                b" * =",
                b"**=",
                b"",
            ]));
            let (open, close): (&[u8], &[u8]) = [
                (&b"\""[..], &b"\""[..]),
                (b"\"", b"\""),
                (b"\"", b"\""),
                (b"'", b"'"),
                (b"", b""),
                (b"\"", b""),
                (b"UTF-8''", b""),
                (b"UTF-8'en'", b"'"),
                (b"\"a\\\"", b"\""),
                (b"", b"\""),
            ][g.next(10)];
            b.extend_from_slice(open);
            b.extend(name(g, 3));
            if g.next(12) == 0 {
                b.extend_from_slice(g.of(&[b"\r\n", b"\r\nhp", b"\n", b"\\", b"\\\""]));
            }
            b.extend_from_slice(close);
        }
        b.extend_from_slice(g.of(&[
            b"\r\n\r\n",
            b"\r\n\r\n",
            b"\r\nContent-Type: a\r\n\r\n",
            b"\n\n",
            b"\r\n",
        ]));
        if g.next(5) == 0 {
            b.extend_from_slice(b"filename=");
            b.extend(name(g, 3));
        }
        b.extend_from_slice(b"\r\n");
    }
    if g.next(8) > 0 {
        b.extend_from_slice(b"--b--\r\n");
    }
    b
}

fn zipped(g: &mut Gen) -> Vec<u8> {
    let mut z = Vec::new();
    for _ in 0..1 + g.next(4) {
        let n = name(g, 3);
        let len = match g.next(6) {
            0 => g.next(n.len() + 3),
            1 => g.next(40),
            _ => n.len(),
        };
        let mut h = header(g.next(2) == 0, &n, len);
        match g.next(12) {
            0 => h.truncate(g.next(h.len()) + 1),
            1 => h[0] = b'p',
            _ => {}
        }
        z.extend(h);
        z.extend(name(g, 1));
    }
    part(b"filename=\"a.zip\"", &z)
}

fn request(g: &mut Gen, rule: &str) -> (Vec<&'static str>, Vec<u8>) {
    let mut b = if rule == "rule_401" {
        named(g)
    } else {
        zipped(g)
    };
    // what matters around the last byte that is read, now and then
    if g.next(300) == 0 {
        let pad = 32768 - g.next(b.len() + 1);
        b.splice(..0, std::iter::repeat_n(b'.', pad));
    }
    let cts: &[&str] = match g.next(40) {
        0 => &["multipart/form-data"],
        1 => &["Multipart/Form-Data; boundary=b", "text/plain"],
        2 => &["text/plain"],
        3 => &["x; multipart/form-data; boundary=b"],
        _ => &[PARTS],
    };
    (cts.to_vec(), b)
}

/// Whether the two say the same, or differ as NATIVE-WAF.md says they may.
fn same(t: &Twins, rule: &str, value: &[u8], lua: &str) -> bool {
    let (cts, body) = untold(value);
    let got = t.ask(rule, &cts, body);
    if got == lua {
        return true;
    }
    let text = format!(
        "{rule} {cts:?} {:?}: {got}, the Lua {lua}",
        String::from_utf8_lossy(&body[body.iter().take_while(|&&b| b == b'.').count()..])
    );
    // the name PHP stores is what stands behind the last slash, where the Lua
    // reads all of it (no request here has a slash anywhere else); a part whose
    // name is empty, which PHP does not store; PHP reads no form in a type that only
    // mentions one; a body the scanner could not read as PHP does for sure
    let slash = body.iter().any(|b| matches!(b, b'/' | b'\\'));
    let tight: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| !b" \t".contains(b))
        .collect();
    let unnamed = tight.windows(6).enumerate().any(|(i, w)| {
        w.eq_ignore_ascii_case(b"name=;") && !tight[..i].to_ascii_lowercase().ends_with(b"file")
    });
    let known = slash || unnamed || cts[0].starts_with("x;") || got == "nr";
    assert!(rule == "rule_401" && known, "{text}");
    println!("{text}");
    false
}

#[test]
fn recorded() {
    let t = Twins::new(&RULES);
    let mut n = BTreeMap::new();
    let lines = include_str!("fixtures/names.tsv").lines();
    for l in lines.filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('\t').collect();
        assert!(same(&t, f[0], &unhex(f[1]), f[2]));
        *n.entry((f[0], f[2] == "nil")).or_insert(0) += 1;
    }
    assert!(n.len() == 4 && n.values().all(|&n| n >= 100), "{n:?}");
}

#[test]
fn lua_itself() {
    let t = Twins::new(&RULES);
    let mut g = Gen(0x401);
    let sent: Vec<_> = (0..120_000)
        .map(|i| (RULES[i % 2].0, request(&mut g, RULES[i % 2].0)))
        .map(|(rule, (cts, b))| (rule, told(&cts, &b)))
        .collect();
    // CFM hands its Lua the body's first bytes, as many as the module keeps
    let read = |v: &[u8]| {
        let (cts, b) = untold(v);
        told(&cts, &b[..b.len().min(32768)])
    };
    let asked: Vec<_> = sent.iter().map(|(r, v)| (*r, read(v))).collect();
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = BTreeMap::new();
    let mut other = 0;
    let mut agreed = Vec::new();
    for ((rule, v), lua) in sent.iter().zip(&answers) {
        if same(&t, rule, v, lua) {
            agreed.push((*rule, v, lua));
        } else {
            other += 1;
        }
        *n.entry((*rule, lua.clone())).or_insert(0) += 1;
    }
    println!("{n:?}, {other} differ");
    // every kind each can say, and `nil`
    assert_eq!(n.keys().filter(|k| k.0 == "rule_401").count(), 24, "{n:?}");
    assert_eq!(n.keys().filter(|k| k.0 == "rule_414").count(), 8, "{n:?}");
    assert!(n.values().all(|&n| n >= 100), "{n:?}");
    assert!(other < 200, "{other}");

    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A rule, a request in hex (its Content-Type lines, each with a \\n behind it, a \\0,\n\
             # its body), the kind of name CFM's Lua says. Written by tests/names.rs\n\
             # (CFM_WAF_LUA_RECORD=1).\n",
        );
        let mut n = std::collections::HashMap::new();
        for (r, v, a) in agreed {
            let k: &mut usize = n.entry((r, a)).or_default();
            let most = if a == "nil" { 120 } else { 20 };
            if *k < most && v.len() < 400 {
                *k += 1;
                f.push_str(&format!("{r}\t{}\t{a}\n", hex(v)));
            }
        }
        let to = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/names.tsv");
        std::fs::write(to, f).unwrap();
    }
}

/// What a check says of a value's first bytes: a name may go on.
#[test]
fn a_cut_value() {
    let check = |n: &str| cfm_waf::checks::lookup(n).unwrap();
    assert!(check("upload_filename").of(b"a.php", &[]).is_some());
    assert!(check("upload_filename").of(b"a.phpx", &[]).is_none());
    assert!(!check("upload_filename").settled);
    assert!(!check("multipart_filenames").settled);
    assert!(check("zip_php_entry").settled);
}

/// A value costs what it is long, whatever is in it (as in `score.rs`).
#[test]
fn a_value_costs_its_length() {
    let mut values: Vec<Vec<u8>> = [
        &b"filename="[..],
        b"filename=\"",
        b"filename='",
        b"filename*=",
        b"filename*='",
        b"filename=a",
        b"filename=\"a\"",
        b"filename = ",
        b"filename*",
        b"filename ",
        b"filename=\"a.php5x",
        b".",
        b".p",
        b".php",
        b".php5",
        b"%",
        b"%2e",
        b"&#",
        b"&#1",
        b"&#46;",
        b"filename=\r\n",
        b"PK\x03\x04",
        b"PK\x01\x02",
        b"PK",
        b"PK\x03\x04.php5x",
        b"user.ini",
    ]
    .iter()
    .map(|s| s.repeat((1 << 20) / s.len()))
    .collect();
    for head in [
        &b"filename"[..],
        b"filename=",
        b"filename*=",
        b"&#",
        b".php",
        b"filename=\"",
    ] {
        for fill in [b" ", b"\t", b"5", b".", b"'"] {
            values.push([&head.repeat(1 << 14)[..], &fill.repeat(1 << 20), head].concat());
            values.push([head, &fill.repeat(60)].concat().repeat(1 << 13));
        }
    }
    // every reading over the same bytes
    let nested = b"filename='filename=\"filename*=filename=%";
    for fill in [&b"."[..], b".p", b".ph", b"5", b"&#1"] {
        let fill = fill.repeat((1 << 20) / fill.len());
        values.push([&nested[..], &fill, b"\"'"].concat());
    }
    // headers inside each other's names, every one of them 512 bytes long
    for fill in [
        &b".php5x"[..],
        b".phpx",
        b"......",
        b"555555",
        b".user.",
        b"php555",
    ] {
        for sig in [b"PK\x03\x04", b"PK\x01\x02"] {
            let one = [&sig[..], fill, b"\0\x02\0\x02"].concat();
            values.push(one.repeat((1 << 20) / one.len()));
            values.push(
                [&b"."[..], &b"php"[..], &one[..]]
                    .concat()
                    .repeat((1 << 20) / 18),
            );
        }
    }
    for v in values {
        for name in ["multipart_filenames", "upload_filename", "zip_php_entry"] {
            let c = cfm_waf::checks::lookup(name).unwrap();
            let t = std::time::Instant::now();
            std::hint::black_box(c.of(&v, &[]));
            let took = t.elapsed();
            let ns = took.as_nanos() as f64 / v.len() as f64;
            println!(
                "{ns:.1} ns a byte: {name} {:?}",
                String::from_utf8_lossy(&v[..12])
            );
            assert!(took.as_secs() < 3, "{name} on {:?}..: {took:?}", &v[..12]);
        }
    }
}
