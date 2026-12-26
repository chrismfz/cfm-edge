//! Rules 402's and 415's checks against the Lua they are twins of: cases with an answer
//! CFM's own tests give, `fixtures/checks.tsv` (CFM's Lua, recorded), and with
//! `CFM_WAF_LUA` (`make test-rust`) the Lua itself on made-up values, the whole
//! rules too. `CFM_WAF_LUA_RECORD=1` writes `fixtures/checks.tsv` anew.
use cfm_body::markers::Needles;
use cfm_body::{Limits, Policy, Scanner};
use cfm_waf::{checks, Body, BodyStatus, Part, Request, RuleSet};
use lua::{hex, unhex, Gen};

mod lua;

const R402: &str = include_str!("fixtures/rule-402.json");
const R415: &str = include_str!("fixtures/rule-415.json");

fn check(name: &str, value: &[u8]) -> &'static str {
    let c = checks::lookup(name).unwrap_or_else(|| panic!("no {name}"));
    ["0", "1"][usize::from(c.of(value, &[]).is_some())]
}

/// `scripts/tests/cfm_waf_upload_hardening_test.lua`'s.
#[test]
fn php_short_echo_cases() {
    let long = |a: &str, b: &str, c: &str| format!("<?=1{a}{b}{c}");
    let code = [
        "<?=\\strtoupper(\"ok1\")?>",
        "<?=/**/strtoupper(\"ok2\")?>",
        "<?=#x\rstrtoupper(\"ok3\")?>",
        "<?=print`echo ok5`?>",
        "<?=\tnew arrayobject([1])?>",
        "<?=system/**/(\"id\")?>",
        "<?=@$_get[0]?>",
        "<?=~system('id')?>",
        "<?=0?system('id'):1?>",
        "<?=system//x\n('id')?>",
        "<?=1??system('id')?>",
        "<?=1 and system('id')?>",
        "<?=0x1?system('id'):1?>",
        "<?=closure::fromcallable('system')('id')?>",
        "<?=<<<a\n{${system('id')}}\na\n?>",
        "<?=1# ?><?=/* */system('echo pwned')?>\n/* q */ x",
        "<?=1;system('id');?>",
        "<?=.5?system('id'):1?>",
        "<?=1_0|system('id')?>",
        "<?=#[a]function(){}and system('id')?>",
        "<?=_(system('id'))?>",
        "<?=!\"{${system('id')}}\"?>",
        "<?=1;'';system('id');",
        "<?=_('').system('id')?>",
        "<?=php_eol.(string)system('id')?>",
        "<?=php_eol.[1][0].system('id')?>",
        "<?=php_eol.//x\nsystem('id')?>",
        "<?=1|<<<a\n{${system('id')}}\na;\n",
        "<?=1;goto a;a:system('id');",
        &long(&"+1".repeat(30), "+system('id')", "?>"),
        &long("+", &"(".repeat(30), "system('id')"),
    ];
    let text = [
        "",
        "a<?=b",
        "<?=9",
        "data<?\0=",
        "<?=\x0c$x",
        "the login page shows <?= __('login') ?> literally",
        "<?=_e('x')?> and <?= _('y') ?>",
        "<a href=\"<?= base_url ?>\">home</a>",
        "<p><?= site_name ?> ($5)</p>",
        "total: <?= 3 ?>\"",
        "see <?= php_version ?> [docs]",
        "<?= debug ? \"on\" : \"off\" ?>",
        "<?= env == \"prod\" ? \"min\" : \"dev\" ?>.js",
        "<?= user.name || \"anon\" ?>",
        "<?= x;\n?>",
        "<?= 5 - (2 ?>",
        // the open tag alone is rule 415's
        "<? system($x) ?>",
    ];
    for (all, want) in [(&code[..], "1"), (&text[..], "0")] {
        for v in all {
            assert_eq!(check("php_short_echo", v.as_bytes()), want, "{v:?}");
        }
    }
}

#[test]
fn php_opener_loose_cases() {
    for (v, want) in [
        ("", "0"),
        ("<", "0"),
        ("<?", "1"),
        ("<?`$_get[c]`;", "1"),
        ("<?xml version=\"1.0\"?>", "0"),
        ("<?xml version=\"1.0\"?> <?$x", "1"),
        ("<?xml:system($_get[c]);", "1"),
        ("<?xml and-a==1;", "1"),
        ("<?xml a=>1", "1"),
        ("<?xml a", "1"),
        ("<?xml a=", "0"),
        ("<?xml\x0b\n a:b-c = 'x'?>", "0"),
        ("<?xml-stylesheet href='a'?>", "0"),
        ("<?xpacket begin=''?><?mso-application progid='w'?>", "0"),
        ("<?xmlrpc a='1'?>", "1"),
        ("<script language=php>", "1"),
        ("<script\x0clanguage\n=\t'php'>", "1"),
        ("<script language=\"javascript\">", "0"),
        ("<script <script language=\"php", "1"),
        ("<scriptlanguage=php>", "0"),
        ("<script", "0"),
    ] {
        assert_eq!(check("php_opener_loose", v.as_bytes()), want, "{v:?}");
    }
}

/// `scripts/tests/cfm_waf_php_body_deep_test.lua`'s and the edges of each reading.
#[test]
fn php_short_tag_cases() {
    // code, wherever it stands
    let code: [&[u8]; 20] = [
        b"<? echo $a; ?>",
        b"<?$a=$_cookie;$a[0]($a[1]);",
        b"<? /**/ $a=$_cookie;$a[0]($a[1]);",
        b"<?=`{${'http_x'}}`;$h=getallheaders();echo`{$h['x']}`?>",
        b"<?$c=getenv('http_x');echo`$c`;?>",
        b"<? include $_get[f]; ?>",
        b"<?=__('login')?>",
        b"<? ;{;} system(1);",
        b"<?/**/abc(1);",
        b"<?if($x){}",
        b"<?ab /**/ (1);<?abc /**/ (1);",
        b"<?@system(1);",
        b"<?\\system(1);",
        b"<?#x\nab(1);<?#x\nabc(1);",
        b"<? $$a=f();",
        b"<? $\x80=f();",
        b"<?$a-f();",
        b"<?die;f()",
        b"<? x(1);",
        b"<??><? a();",
    ];
    // no opener's, whatever stands around it
    let none: [&[u8]; 16] = [
        b"",
        b"<?",
        b"<? ",
        b"<?;",
        b"<?;}/*",
        b"<?xml version=\"1.0\"?>",
        b"<?ab(1);",
        b"<?$a+1;",
        b"<?$$a;f()",
        b"<?$\x80a=1;",
        b"<? $1;f()",
        b"<? a b()",
        b"<? 1+system(1)",
        b"<?\x0c$a;",
        b"<?= 3 ?>",
        b"<?/* echo 1;",
    ];
    // read as code, but by chance in a file that says it is binary
    let chance: [&[u8]; 6] = [
        b"<?buh(8n\x8f\xc8",
        b"<?=(\x8f[2\xc8",
        b"<?g7x(\x90\x91",
        b"<?$ey`:\x96\x97",
        b"<?=v;}hz\xc8",
        b"<? echo $a; ?>",
    ];
    for (all, want) in [(&code[..], "1"), (&chance[..], "1"), (&none[..], "0")] {
        for v in all {
            let text = String::from_utf8_lossy(v);
            assert_eq!(check("php_short_tag", v), want, "{text:?}");
            assert_eq!(check("php_short_tag_code", v), want, "{text:?}");
        }
    }
    #[rustfmt::skip]
    let magic: [&[u8]; 16] = [
        b"%pdf-", b"\xff\xd8\xff", b"\x89png", b"gif8", b"riff", b"ii*\0", b"mm\0*", b"\0\0\x01\0",
        b"\xd0\xcf\x11\xe0", b"{\\rtf", b"id3", b"flac", b"oggs", b"\x1ae\xdf\xa3", b"\0\0\0\x18ftyp",
        b"abcdftyp",
    ];
    for m in magic {
        for v in chance {
            assert_eq!(
                check("php_short_tag_code", &[m, v].concat()),
                "0",
                "{m:?} {v:?}"
            );
            assert_eq!(
                check("php_short_tag_code", &[m, v, b"<?f();"].concat()),
                "1"
            );
            // one byte before them, and they say nothing
            assert_eq!(check("php_short_tag_code", &[b".", m, v].concat()), "1");
        }
    }
    let gif = |v: &[u8]| check("php_short_tag_code", &[b"gif8<?ab1(\x80", v].concat());
    // what a statement has to have: an end, and something that runs
    for (v, want) in [
        ("<?a;", "0"),
        ("<?a(", "0"),
        ("<?a(;", "1"),
        ("<?a(?>", "1"),
        ("<?`;", "1"),
        ("<?include;", "1"),
        ("<?require;", "1"),
        ("<?a(\t\r\n;", "1"),
        ("<?a(\x0b;", "0"),
        ("<?a(\x7f;", "0"),
        ("<?a?>(", "0"),
    ] {
        assert_eq!(gif(v.as_bytes()), want, "{v:?}");
    }
    // 256 bytes behind the opener are read
    for (n, want) in [(254, "1"), (255, "0")] {
        assert_eq!(gif(format!("<?({};", "a".repeat(n)).as_bytes()), want);
    }
    // and 64 openers, the one in front among them
    for (n, want) in [(63, "0"), (64, "1")] {
        assert_eq!(gif("<?1".repeat(n).as_bytes()), want);
    }
}

const CHECKS: [&str; 4] = [
    "php_short_echo",
    "php_opener_loose",
    "php_short_tag",
    "php_short_tag_code",
];

#[rustfmt::skip]
const ECHO: &[&[u8]] = &[
    b"<?=", b"<?=", b"<?=", b"<?", b"?>", b"?", b">", b"$", b"$x", b"`", b"'", b"'", b"\"", b"\"",
    b"\\", b"\\'", b"{$", b"${", b"(", b")", b"[", b"]", b"(int)", b"( string\t)", b"(foo)", b"1",
    b".5", b"0x1f", b".", b"a", b"php_eol", b"_", b"__(", b"_x::", b"::", b"system(", b"echo",
    b"new", b"include_once", b"and", b"xor ", b"or", b"+", b"-", b"!", b"~", b"*", b"/", b"||",
    b"&&", b"==", b",", b";", b":", b"%", b"<<<", b"<<<\t'a", b"/*", b"*/", b"/**/", b"//", b"#",
    b"#[", b"\n", b"\r", b" ", b"\t", b" ", b"@", b"\\a", b"\x0b", b"\0", b"\xff", b"1+", b"a.",
];
#[rustfmt::skip]
const LOOSE: &[&[u8]] = &[
    b"<?", b"<?xml", b"<?xml ", b"<?xml-stylesheet ", b"<?xpacket\t", b"<?mso-application\n",
    b"a", b"a=", b"b-c:d", b" ", b"\t", b"\x0b", b"\x0c", b"=", b"==", b"=>", b"?>", b"1", b"_x=",
    b"<script", b"<script ", b"language", b"language=", b"php", b"'php", b"\"php", b"'", b"\"",
    b"\0", b"\xff", b":", b"-",
];

#[rustfmt::skip]
const TAG: &[&[u8]] = &[
    b"<?", b"<?", b"<?", b"<?", b"<?=", b"?>", b"$", b"$x", b"$xy", b"$x=", b"$_", b"$$", b"$\x80", b"a", b"ab",
    b"abc", b"abc(", b"a(", b"(", b"if", b"for ", b"while(", b"foreach", b"switch(", b"echo", b"print ", b"include",
    b"include_once", b"require", b"exit", b"_(", b"__(", b";", b";", b";", b"{", b"}", b" ", b" ", b"\t", b"\r",
    b"\n", b"@", b"\\", b"/*", b"*/", b"/**/", b"//", b"#", b"#[", b"`", b"1", b"=", b"-", b"[", b"\x0b",
    b"\x0c", b"\0", b"\x7f", b"\xff", b"\xff", b"~", b"'x'", b"xml ",
];
const HEADS: &[&[u8]] = &[
    b"%pdf-",
    b"\xff\xd8\xff",
    b"\x89png",
    b"gif8",
    b"riff",
    b"....ftyp",
    b"id3",
    b"gif9",
    b"",
];

/// Most of them start where the check does.
fn value(g: &mut Gen, name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    if let Some(i) = CHECKS[2..].iter().position(|c| *c == name) {
        if i == 1 {
            v.extend_from_slice(g.of(HEADS));
        }
        // a value of many openers, or of long statements, now and then
        let n = [1, 1, 1, 1, 1, 1, 1, 30][g.next(8)] * (1 + g.next(8));
        for _ in 0..n {
            if g.next(3) > 0 {
                v.extend_from_slice(b"<?");
            }
            for _ in 0..g.next(5) {
                v.extend_from_slice(g.of(TAG));
            }
            if g.next(12) == 0 {
                v.extend(std::iter::repeat_n(b"a(\t"[g.next(3)], 240 + g.next(20)));
            }
        }
        return v;
    }
    let words = [ECHO, LOOSE][usize::from(name == CHECKS[1])];
    if name == CHECKS[0] && g.next(4) > 0 {
        v.extend_from_slice(b"<?=");
    }
    // past what an expression's steps reach, now and then
    let n = if g.next(20) == 0 { 90 } else { 14 };
    for _ in 0..g.next(n) {
        // values that are never code keep an expression going
        let w = if n == 90 && g.next(8) > 0 {
            g.of(&[
                b"1+", b"a.", b"!", b"(1", b")", b"/**/", b" ", b"''.", b"\"a\".",
            ])
        } else {
            g.of(words)
        };
        v.extend_from_slice(w);
    }
    v
}

#[test]
fn recorded() {
    let mut n = [[0; 2]; 4];
    for l in include_str!("fixtures/checks.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = l.split('\t').collect();
        let v = unhex(f[1]);
        assert_eq!(
            check(f[0], &v),
            f[2],
            "{} {:?}",
            f[0],
            String::from_utf8_lossy(&v)
        );
        n[CHECKS.iter().position(|c| *c == f[0]).unwrap()][usize::from(f[2] == "1")] += 1;
    }
    assert!(n.iter().flatten().all(|&n| n >= 100), "{n:?}");
}

#[test]
fn lua_itself() {
    let mut g = Gen(0x402);
    // each word and cast, and how far an expression is read
    let mut fixed = Vec::new();
    for w in "echo print new eval include include_once require require_once exit die clone throw \
              ech echoo int integer string bool boolean float double real array object binary unset \
              null"
        .split_whitespace()
    {
        fixed.push(format!("<?=1+{w} 1"));
        fixed.push(format!("<?=1+({w})f()"));
        fixed.push(format!("<?=1+({w}) 1"));
        fixed.push(format!("<?=1+( {w}\t)1 1"));
    }
    for n in 18..30 {
        fixed.push(format!("<?=1{} ?>", "+1".repeat(n)));
        fixed.push(format!("<?={}1 ?>", "!(".repeat(n / 2)));
    }
    let asked: Vec<_> = fixed
        .into_iter()
        .map(|v| (CHECKS[0], v.into_bytes()))
        .chain((0..600_000).map(|i| {
            let c = match i {
                0..300_000 => CHECKS[usize::from(i % 4 == 0)],
                _ => CHECKS[2 + i % 2],
            };
            (c, value(&mut g, c))
        }))
        .collect();
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = [[0; 2]; 4];
    for ((c, v), lua) in asked.iter().zip(&answers) {
        assert_eq!(check(c, v), lua, "{c} on {:?}", String::from_utf8_lossy(v));
        n[CHECKS.iter().position(|k| k == c).unwrap()][usize::from(lua == "1")] += 1;
    }
    // neither answer is rare
    assert!(n.iter().flatten().all(|&n| n > 10_000), "{n:?}");

    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A check, a value in hex, CFM's Lua's answer.\n\
             # Written by tests/checks.rs (CFM_WAF_LUA_RECORD=1).\n",
        );
        let mut seen = std::collections::HashSet::new();
        let mut n = std::collections::HashMap::new();
        for ((c, v), a) in asked.iter().zip(&answers) {
            let k = n.entry((c, a)).or_insert(0);
            if *k < 200 && v.len() < 120 && seen.insert((c, v)) {
                *k += 1;
                f.push_str(&format!("{c}\t{}\t{a}\n", hex(v)));
            }
        }
        let to = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/checks.tsv");
        std::fs::write(to, f).unwrap();
    }
}

/// A rule on a body as the module gives it: the scanner's parts, the raw
/// window. The hit's tag, `nil`, or `nr` (it could not say).
fn answer(set: &RuleSet, needles: &Needles, body: &[u8]) -> String {
    let ct = b"multipart/form-data; boundary=b";
    let mut s = Scanner::new(needles, ct, Limits::default(), Policy::default()).with_ranges(32768);
    s.feed(body);
    let f = s.finish();
    let parts: Vec<Part> = f
        .ranges
        .iter()
        .map(|r| Part {
            file: r.file,
            name: &r.name,
            filename: &r.filename,
            ct: &r.ct,
            class: r.class.name(),
            start: r.start as usize,
            end: r.end as usize,
        })
        .collect();
    let (hits, nr) = set.eval(&Request {
        method: b"POST",
        headers: &[(b"Content-Type", ct)],
        raw: &body[..body.len().min(32768)],
        body_len: body.len() as u64,
        body: if f.glued {
            Body::SomeParts(&parts)
        } else {
            Body::Parts(&parts)
        },
        body_status: BodyStatus::Ok,
        whole: None,
    });
    assert!(nr.is_empty() || f.glued && hits.is_empty(), "{nr:?}");
    let none = if nr.is_empty() { "nil" } else { "nr" };
    hits.first().map_or(none.into(), |h| h.tag.clone())
}

fn rules(rule: &str) -> RuleSet {
    let file = format!(r#"{{"version": 1, "engine_min": 1, "window": 32768, "rules": [{rule}]}}"#);
    let set = RuleSet::load(file.as_bytes());
    assert!(
        set.error.is_none() && set.not_loaded.is_empty(),
        "{}",
        set.summary()
    );
    set
}

/// Bodies whose parts PHP stores: on those the two agree on every one, but where
/// the scanner says a part may hide in another, which is never a miss. (Where
/// they need not agree: NATIVE-WAF.md, "Where the twins can disagree".)
#[test]
fn rule_402_is_the_luas() {
    let (set, needles) = (rules(R402), Needles::new());
    let mut g = Gen(0x40_2402);
    #[rustfmt::skip]
    let words: &[&[u8]] = &[
        b"<?PHP", b"<?php", b"<?=$x", b"<?= 1 ?>", b"<?=system('id')", b"<JSP:x", b"push graphic-context",
        b"push ", b"$_GET", b"$_post", b"$_Cookie[1]", b"$_server", b"$_FILES", b"$_request", b"$_env",
        b"<? ", b"<?`", b"<?xml version='1'?>", b"<?xpacket a", b"<script language='php'>", b"<script ",
        b"\r\n", b"\r\n--b\r\n", b"--b", b"\xff\xd8\xff", b"PK\x03\x04", b"GIF89a", b"a", b"\0", b"url%(",
    ];
    let mut asked = Vec::new();
    for _ in 0..60_000 {
        let mut b = Vec::new();
        // the bytes that matter around the 2 KB that are read, or in the first part
        let mut pad = [0, 0, 1700 + g.next(400), 600][g.next(4)];
        for i in 0..1 + g.next(4) {
            let head = match g.next(3) {
                0 => format!("name=\"n{i}\""),
                k => format!("name=\"f{i}\"; filename=\"{}\"", ["a.jpg", "x.PHP"][k - 1]),
            };
            b.extend_from_slice(
                format!("--b\r\nContent-Disposition: form-data; {head}\r\n\r\n").as_bytes(),
            );
            b.extend(std::iter::repeat_n(b'.', std::mem::take(&mut pad)));
            for _ in 0..g.next(6) {
                b.extend_from_slice(g.of(words));
            }
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice([&b"--b--\r\n"[..], b"--b--", b""][g.next(3)]);
        asked.push(("rule_402", b));
    }
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = std::collections::BTreeMap::new();
    for ((_, b), lua) in asked.iter().zip(&answers) {
        let got = answer(&set, &needles, b);
        if got != "nr" {
            assert_eq!(&got, lua, "{:?}", String::from_utf8_lossy(b));
        }
        *n.entry(got).or_insert(0) += 1;
    }
    assert!(n.len() == 6 && n.values().all(|&n| n > 500), "{n:?}");
}

#[test]
fn rule_402_legs() {
    let (set, needles) = (rules(R402), Needles::new());
    let file = |pad: usize, content: &str| {
        let head = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\n\r\n";
        let b = format!("{head}{}{content}\r\n--b--\r\n", ".".repeat(pad));
        answer(&set, &needles, b.as_bytes())
    };
    for (content, tag) in [
        ("<?PHP x", "UPLOAD_PHP_TAG"),
        ("<?=$_GET[1]", "UPLOAD_PHP_TAG"),
        ("<JSP:useBean", "UPLOAD_JSP_TAG"),
        ("<? eval($_POST[1])", "UPLOAD_PHP_SUPERGLOBAL"),
        ("push graphic-context", "UPLOAD_IMAGEMAGICK_MVG"),
        ("<?xml version='1.0'?> $_GET", "nil"),
        ("<? $_env", "nil"),
        ("<?= 3 ?>", "nil"),
    ] {
        assert_eq!(file(0, content), tag, "{content}");
        assert_eq!(file(2048, content), "nil", "{content}");
    }
    // a field is no file
    let b = b"--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n<? $_GET[1]\r\n--b--\r\n";
    assert_eq!(answer(&set, &needles, b), "nil");
}

/// Rule 415 on bodies whose parts PHP stores. On one file it says what the Lua
/// says, tag for tag, where chance counts and where it does not. (`_CHANCE`: the
/// Lua's gate decides whether it counts.) On more of them it hits when the Lua
/// does: the Lua reads file by file, a rule leg by leg, so the tag may be the
/// other one's.
#[test]
fn rule_415_is_the_luas() {
    let (set, needles) = (rules(R415), Needles::new());
    let mut g = Gen(0x41_5415);
    #[rustfmt::skip]
    let words: &[&[u8]] = &[
        b"<?PHP", b"<?=$x", b"<?= 1 ?>", b"<?=system('id')", b"<JSP:x", b"<jsp:", b"<? ", b"<?", b"<?$a=f();", b"<?abc(",
        b"<?ABC(\xff", b"<?Echo ", b"<?xml version='1'?>", b"\r\n", b"\r\n--b\r\n", b"--b", b"\xff", b"\xff", b";",
        b"a", b"\0", b"(", b"include 'x'",
    ];
    let mut asked = Vec::new();
    for i in 0..16_000 {
        let mut b = Vec::new();
        // the bytes that matter around the 16 KB that are read, or in the first file
        let mut pad = [0, 0, 16000 + g.next(420), 600][g.next(4)];
        let files = if i % 2 == 0 { 1 } else { 2 + g.next(3) };
        for i in 0..files {
            if g.next(3) == 0 {
                b.extend_from_slice(
                    b"--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n<?php <jsp:\r\n",
                );
            }
            b.extend_from_slice(
                format!("--b\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"a.jpg\"\r\n\r\n").as_bytes(),
            );
            b.extend_from_slice(g.of(&[b"%PDF-1", b"\xff\xd8\xff", b"GIF89a", b"text"]));
            b.extend(std::iter::repeat_n(b'.', std::mem::take(&mut pad)));
            for _ in 0..g.next(5) {
                b.extend_from_slice(g.of(words));
            }
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice([&b"--b--\r\n"[..], b"--b--", b""][g.next(3)]);
        asked.push(("rule_415", b.clone()));
        asked.push(("rule_415_waived", b));
    }
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = std::collections::BTreeMap::new();
    for (i, (two, lua)) in asked.chunks(2).zip(answers.chunks(2)).enumerate() {
        let b = &two[0].1;
        let got = answer(&set, &needles, b);
        let text = String::from_utf8_lossy(b);
        *n.entry(got.clone()).or_insert(0) += 1;
        if got == "nr" {
            continue;
        }
        let chance = got == "UPLOAD_PHP_TAG_CHANCE";
        let waived = if chance { "nil" } else { &got };
        assert_eq!(got == "nil", lua[0] == "nil", "{text:?}");
        assert_eq!(waived == "nil", lua[1] == "nil", "{text:?}");
        // `<jsp:` behind a chance opener: the Lua names the opener
        if i % 2 == 0 {
            assert_eq!(waived, lua[1], "{text:?}");
            if got != "UPLOAD_JSP_TAG_DEEP" {
                assert_eq!(
                    chance || lua[0] == got,
                    lua[0] != "UPLOAD_JSP_TAG_DEEP",
                    "{text:?}"
                );
            }
        }
    }
    assert!(n.len() == 5 && n.values().all(|&n| n > 300), "{n:?}");
}

#[test]
fn rule_415_legs() {
    let (set, needles) = (rules(R415), Needles::new());
    let file = |pad: usize, content: &[u8]| {
        let head = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\n\r\n";
        let mut b = format!("{head}GIF89a{}", ".".repeat(pad)).into_bytes();
        b.extend_from_slice(content);
        b.extend_from_slice(b"\r\n--b--\r\n");
        answer(&set, &needles, &b)
    };
    let cases: [(&[u8], &str); 7] = [
        (b"<?PHP x", "UPLOAD_PHP_TAG_DEEP"),
        (b"<?=$_GET[1]?>(", "UPLOAD_PHP_TAG_CHANCE"),
        (b"<? eval($_POST[1]);", "UPLOAD_PHP_TAG_DEEP"),
        (b"<?ABC(\xff", "UPLOAD_PHP_TAG_CHANCE"),
        (b"<?ABC(\xff<JSP:useBean", "UPLOAD_JSP_TAG_DEEP"),
        (b"<?xml version='1.0'?>", "nil"),
        (b"<?= 3 ?>", "nil"),
    ];
    for (content, tag) in cases {
        assert_eq!(file(0, content), tag, "{content:?}");
        assert_eq!(file(9000, content), tag, "{content:?}");
        assert_eq!(file(16384, content), "nil", "{content:?}");
    }
    // a field is no file
    let b = b"--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n<?php\r\n--b--\r\n";
    assert_eq!(answer(&set, &needles, b), "nil");
}

/// What a check says of a value's first bytes, and what it pays.
#[test]
fn a_cut_value_and_the_budget() {
    let rule = |id: u32, check: &str, negate: bool| {
        format!(
            r#"{{"id": {id}, "tag": "T{id}", "where": [{{"t": "field"}}], "match": [{{"op": "check", "v": "{check}", "negate": {negate}}}]}}"#
        )
    };
    let rules: Vec<_> = (0..8)
        .map(|i| rule(1 + i, CHECKS[i as usize / 2], i % 2 == 1))
        .collect();
    let file = format!(
        r#"{{"version": 1, "window": 9, "rules": [{}]}}"#,
        rules.join(",")
    );
    let set = RuleSet::load(file.as_bytes());
    assert_eq!(set.rules.len(), 8, "{}", set.summary());
    let ask = |body: &[u8], budget: usize| {
        let (hits, nr) = set.eval_within(
            &Request {
                method: b"POST",
                headers: &[],
                raw: &body[..body.len().min(9)],
                body_len: body.len() as u64,
                body: Body::Form,
                body_status: BodyStatus::Ok,
                whole: None,
            },
            budget,
        );
        let hits: Vec<_> = hits.into_iter().map(|h| h.tag).collect();
        (hits.join(" "), nr)
    };
    let all = 1 << 20;
    // `a=` and a value of seven bytes, all of it
    assert_eq!(ask(b"a=<?=$b?>", all), ("T1 T3 T5 T7".into(), vec![]));
    assert_eq!(ask(b"a=<?xml a", all), ("T2 T3 T6 T8".into(), vec![]));
    assert_eq!(ask(b"a=1234567", all), ("T2 T4 T6 T8".into(), vec![]));
    // cut there: code as far as it goes, and a negation says nothing
    assert_eq!(
        ask(b"a=<?=$b?>.", all),
        ("T1 T3 T5 T7".into(), vec![2, 4, 6, 8])
    );
    assert_eq!(
        ask(b"a=<?xml a='b'?>", all),
        ("T3".into(), vec![2, 4, 6, 8])
    );
    assert_eq!(ask(b"a=1234567.", all), ("".into(), vec![2, 4, 6, 8]));
    // ten times its bytes, but once for the second
    let need = |id| {
        (0..all)
            .find(|&b| !ask(b"a=1234567", b).1.contains(&id))
            .unwrap()
    };
    assert!(need(2) - need(1) > 70, "{} {}", need(1), need(2));
    assert!(need(4) - need(3) < 60, "{} {}", need(3), need(4));
    assert!(need(6) - need(5) > 70, "{} {}", need(5), need(6));
    assert!(need(8) - need(7) > 70, "{} {}", need(7), need(8));
}

/// A worker serves nobody else while a check reads a value, so what one costs
/// is the value's length whatever is in it. Each value here is half openers and
/// half what every one of them comes to. Each table `php.rs` keeps has a value
/// that takes over 10 s without it.
#[test]
fn a_value_costs_its_length() {
    const HALF: usize = 1 << 19;
    let fill = |s: &str| s.repeat(HALF / s.len());
    let values = [
        ("<?=/*", "*/", " ", ""),  // blanks behind a comment
        ("<?=/*", "", " ", ""),    // a comment without its end
        ("<?=#", "", " ", ""),     // a line comment without its end
        ("<?=!'", "", "a", ""),    // a string without its end
        ("<?=1/*", "*/", ")", ""), // closing brackets
        ("<?=1/*", "*/", "]", ""),
        ("<?=!\\'", "", "\\\"", ""), // quotes behind backslashes
        ("<?=!\\\"", "", "$", "\""), // `$`, none of them a value
        ("<?=1/*", "*/", "+1", ""),  // operands
        ("<?=1/*", "*/", "a", ""),
        ("<?=/*", "*/", "a", ""), // one long name
        ("<?xml ", "", " ", ""),  // an attribute that does not come
        ("<script ", "", " ", ""),
        ("<?/*", "*/", ";", ""), // rule 415's: what stands behind a comment
        ("<?/*", "*/", "a", ""),
        ("<?;/*", "*/", "a", ""),
        ("<? #", "", " ", ""),
    ];
    for (opener, then, tail, end) in values {
        let v = [&fill(opener), then, &fill(tail), end].concat();
        for name in CHECKS {
            let t = std::time::Instant::now();
            check(name, v.as_bytes());
            let took = t.elapsed();
            println!("{name} {opener:?} {tail:?} {took:?}");
            assert!(
                took.as_secs() < 3,
                "{name} on {opener:?}.. {tail:?}..: {took:?}"
            );
        }
    }
}
