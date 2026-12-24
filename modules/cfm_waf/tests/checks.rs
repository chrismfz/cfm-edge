//! Rule 402's checks against the Lua they are twins of: cases with an answer
//! CFM's own tests give, `fixtures/checks.tsv` (CFM's Lua, recorded), and with
//! `CFM_WAF_LUA` (`make test-rust`) the Lua itself on made-up values, the whole
//! rule too. `CFM_WAF_LUA_RECORD=1` writes `fixtures/checks.tsv` anew.
use cfm_body::markers::Needles;
use cfm_body::{Limits, Policy, Scanner};
use cfm_waf::{checks, Body, BodyStatus, Part, Request, RuleSet};
use lua::{hex, unhex, Gen};

mod lua;

const RULE: &str = include_str!("fixtures/rule-402.json");

fn check(name: &str, value: &[u8]) -> &'static str {
    let c = checks::lookup(name).unwrap_or_else(|| panic!("no {name}"));
    ["0", "1"][usize::from((c.run)(value).is_some())]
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

const CHECKS: [&str; 2] = ["php_short_echo", "php_opener_loose"];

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

/// Half of them start where the check does.
fn value(g: &mut Gen, name: &str) -> Vec<u8> {
    let words = [ECHO, LOOSE][usize::from(name == CHECKS[1])];
    let mut v = Vec::new();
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
    let mut n = [[0; 2]; 2];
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
        .chain((0..300_000).map(|i| {
            let c = CHECKS[usize::from(i % 4 == 0)];
            (c, value(&mut g, c))
        }))
        .collect();
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = [[0; 2]; 2];
    for ((c, v), lua) in asked.iter().zip(&answers) {
        assert_eq!(check(c, v), lua, "{c} on {:?}", String::from_utf8_lossy(v));
        n[usize::from(*c == CHECKS[1])][usize::from(lua == "1")] += 1;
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

/// Rule 402 on a body as the module gives it: the scanner's parts, the raw
/// window. The hit's tag, `nil`, or `nr` (it could not say).
fn rule_402(set: &RuleSet, needles: &Needles, body: &[u8]) -> String {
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

fn rules() -> RuleSet {
    let file = format!(r#"{{"version": 1, "engine_min": 1, "window": 32768, "rules": [{RULE}]}}"#);
    let set = RuleSet::load(file.as_bytes());
    assert!(set.is_loaded(402), "{}", set.summary());
    set
}

/// Bodies whose parts PHP stores: on those the two agree on every one, but where
/// the scanner says a part may hide in another, which is never a miss. (Where
/// they need not agree: NATIVE-WAF.md, "Where the twins can disagree".)
#[test]
fn rule_402_is_the_luas() {
    let (set, needles) = (rules(), Needles::new());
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
        let got = rule_402(&set, &needles, b);
        if got != "nr" {
            assert_eq!(&got, lua, "{:?}", String::from_utf8_lossy(b));
        }
        *n.entry(got).or_insert(0) += 1;
    }
    assert!(n.len() == 6 && n.values().all(|&n| n > 500), "{n:?}");
}

#[test]
fn rule_402_legs() {
    let (set, needles) = (rules(), Needles::new());
    let file = |pad: usize, content: &str| {
        let head = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\n\r\n";
        let b = format!("{head}{}{content}\r\n--b--\r\n", ".".repeat(pad));
        rule_402(&set, &needles, b.as_bytes())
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
    assert_eq!(rule_402(&set, &needles, b), "nil");
}

/// What a check says of a value's first bytes, and what it pays.
#[test]
fn a_cut_value_and_the_budget() {
    let rule = |id: u32, check: &str, negate: bool| {
        format!(
            r#"{{"id": {id}, "tag": "T{id}", "where": [{{"t": "field"}}], "match": [{{"op": "check", "v": "{check}", "negate": {negate}}}]}}"#
        )
    };
    let rules: Vec<_> = (0..4)
        .map(|i| rule(1 + i, CHECKS[i as usize / 2], i % 2 == 1))
        .collect();
    let file = format!(
        r#"{{"version": 1, "window": 9, "rules": [{}]}}"#,
        rules.join(",")
    );
    let set = RuleSet::load(file.as_bytes());
    assert_eq!(set.rules.len(), 4, "{}", set.summary());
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
    assert_eq!(ask(b"a=<?=$b?>", all), ("T1 T3".into(), vec![]));
    assert_eq!(ask(b"a=<?xml a", all), ("T2 T3".into(), vec![]));
    assert_eq!(ask(b"a=1234567", all), ("T2 T4".into(), vec![]));
    // cut there: code as far as it goes, and a negation says nothing
    assert_eq!(ask(b"a=<?=$b?>.", all), ("T1 T3".into(), vec![2, 4]));
    assert_eq!(ask(b"a=<?xml a='b'?>", all), ("T3".into(), vec![2, 4]));
    assert_eq!(ask(b"a=1234567.", all), ("".into(), vec![2, 4]));
    // ten times its bytes for the first, once for the second
    let need = |id| {
        (0..all)
            .find(|&b| !ask(b"a=1234567", b).1.contains(&id))
            .unwrap()
    };
    assert!(need(2) - need(1) > 70, "{} {}", need(1), need(2));
    assert!(need(4) - need(3) < 60, "{} {}", need(3), need(4));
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
