//! Rules 403, 404, 405, 412, 417 and 439 (`src/score.rs`) against the Lua they
//! are twins of: cases worked out by hand, `fixtures/score.tsv` (CFM's Lua,
//! recorded), and with `CFM_WAF_LUA` (`make test-rust`) the Lua itself on made-up
//! requests. Always the whole rule, on a body as the module gives it.
//! `CFM_WAF_LUA_RECORD=1` writes `fixtures/score.tsv` anew.
use cfm_body::markers::Needles;
use cfm_body::{Encoding, Limits, Policy, Scanner};
use cfm_waf::{Body, BodyStatus, Part, Request, RuleSet};
use lua::{hex, unhex, Gen};

mod lua;

const RULES: [(&str, &str); 6] = [
    ("rule_403", include_str!("fixtures/rule-403.json")),
    ("rule_404", include_str!("fixtures/rule-404.json")),
    ("rule_405", include_str!("fixtures/rule-405.json")),
    ("rule_412", include_str!("fixtures/rule-412.json")),
    ("rule_417", include_str!("fixtures/rule-417.json")),
    ("rule_439", include_str!("fixtures/rule-439.json")),
];
const FORM: &str = "application/x-www-form-urlencoded";
const PARTS: &str = "multipart/form-data; boundary=b";

struct Twins {
    sets: Vec<RuleSet>,
    needles: Needles,
}

impl Twins {
    fn new() -> Twins {
        let load = |(_, rule): &(&str, &str)| {
            let f = format!(r#"{{"version": 1, "window": 32768, "rules": [{rule}]}}"#);
            let set = RuleSet::load(f.as_bytes());
            assert!(
                set.error.is_none() && set.not_loaded.is_empty(),
                "{}",
                set.summary()
            );
            set
        };
        Twins {
            sets: RULES.iter().map(load).collect(),
            needles: Needles::new(),
        }
    }

    /// The hit's tag, as the Lua says it; `nil`, or `nr` (it could not say).
    fn ask(&self, name: &str, cts: &[&str], body: &[u8]) -> String {
        let set = &self.sets[RULES.iter().position(|r| r.0 == name).unwrap()];
        // the lines joined, as the module gives them to the scanner
        let trimmed: Vec<&str> = cts.iter().map(|c| c.trim_matches([' ', '\t'])).collect();
        let ct = trimmed.join(", ");
        let mut s = Scanner::new(
            &self.needles,
            ct.as_bytes(),
            Limits::default(),
            Policy::default(),
        )
        .with_ranges(32768);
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
        let headers: Vec<(&[u8], &[u8])> = cts
            .iter()
            .map(|c| (&b"Content-Type"[..], c.as_bytes()))
            .collect();
        let (hits, nr) = set.eval(&Request {
            method: b"POST",
            headers: &headers,
            raw: &body[..body.len().min(32768)],
            body_len: body.len() as u64,
            body: match f.enc {
                Encoding::Multipart if f.glued => Body::SomeParts(&parts),
                Encoding::Multipart => Body::Parts(&parts),
                Encoding::Urlencoded => Body::Form,
                Encoding::Raw => Body::Other,
            },
            body_status: BodyStatus::Ok,
            whole: None,
        });
        assert!(
            nr.is_empty() || f.glued && hits.is_empty(),
            "{name} {nr:?} {:?}",
            String::from_utf8_lossy(body)
        );
        match (hits.first(), nr.is_empty()) {
            (Some(h), _) => as_the_lua(&h.tag),
            (None, true) => "nil".into(),
            (None, false) => "nr".into(),
        }
    }
}

/// `OBFUSCATED_<bits>` spelled as the Lua spells it, which is what CFM's side
/// has to do with it too.
fn as_the_lua(tag: &str) -> String {
    let Some(bits) = tag.strip_prefix("OBFUSCATED_") else {
        return tag.into();
    };
    let bits = u32::from_str_radix(bits, 16).unwrap();
    #[rustfmt::skip]
    let signals = [
        ("LONG_B64", 2), ("B64_600", 1), ("BASE64_DECODE", 2), ("GZ", 2), ("ROT13", 1), ("HEX2BIN", 2),
        ("PREG_EVAL", 3), ("CHR_STORM", 2), ("ATOB", 2), ("NEW_FUNCTION", 3), ("FROMCHARCODE", 2),
        ("TEXTDECODER", 1), ("UINT8ARRAY", 1), ("XOR_LOOP", 3), ("EVAL", 3), ("HEX_STORM", 2),
    ];
    let on: Vec<_> = (0..16).filter(|i| bits >> i & 1 == 1).collect();
    let names: Vec<&str> = on.iter().map(|&i| signals[i].0).collect();
    let score: u32 = on.iter().map(|&i| signals[i].1).sum();
    format!("OBFUSCATED:{}:score={score}", names.join("+"))
}

fn part(head: &str, content: &str) -> Vec<u8> {
    format!("--b\r\nContent-Disposition: form-data; {head}\r\n\r\n{content}\r\n--b--\r\n").into()
}

#[test]
fn rule_404_cases() {
    let t = Twins::new();
    for (body, tag) in [
        ("<?php eval($_POST[1]);", "RAW_EVAL_POST"),
        ("x=<?php+system+($_GET[1]);", "RAW_SYSTEM_GET"),
        (
            "x=%3C%3fPHP%20passthru(%2524_Request",
            "RAW_PASSTHRU_REQUEST",
        ),
        ("<?= shell_exec(1)", "RAW_SHELL_EXEC"),
        ("$_cookie; proc_open (", "RAW_PROC_OPEN"),
        ("<?php include+@$_SERVER[1]", "RAW_DYN_INCLUDE"),
        ("<?php require_once(+@$_SERVER[1]", "RAW_DYN_REQUIRE_ONCE"),
        ("<?php /* B374k */", "RAW_WS_B374K"),
        ("<?php wso 4.", "RAW_WS_WSO"),
        // a method, a static call and a declaration are no calls; these are
        ("<?php $a--->exec($_GET", "RAW_EXEC"),
        ("<?php ::exec(", "RAW_EXEC"),
        ("<?php function\nexec(", "RAW_EXEC"),
        ("<?php $db->exec(; exec(", "RAW_EXEC"),
        ("<?php $db->exec(", "nil"),
        ("<?php $db?->exec(", "nil"),
        ("<?php a::exec(", "nil"),
        ("<?php function \t& exec(", "nil"),
        ("<?php myexec(", "nil"),
        ("<?php include 'x.php'; $_POST", "nil"),
        ("<?php $_POST", "nil"),
        ("eval(", "nil"),
        ("", "nil"),
    ] {
        assert_eq!(t.ask("rule_404", &[FORM], body.as_bytes()), tag, "{body}");
        // `+` is no space in another body
        let tag = if body.contains('+') && tag != "RAW_PASSTHRU_REQUEST" {
            "nil"
        } else {
            tag
        };
        for ct in ["", "text/plain", "Application/JSON; x=1"] {
            assert_eq!(
                t.ask("rule_404", &[ct], body.as_bytes()),
                tag,
                "{ct} {body}"
            );
        }
        for ct in [
            PARTS,
            "image/png",
            "application/octet-stream",
            "application/vnd.x+json",
        ] {
            assert_eq!(
                t.ask("rule_404", &[ct], body.as_bytes()),
                "nil",
                "{ct} {body}"
            );
        }
    }
    let far = |n: usize| [&vec![b'.'; n][..], b"<?php eval("].concat();
    assert_eq!(t.ask("rule_404", &[FORM], &far(2048 - 11)), "RAW_EVAL");
    assert_eq!(t.ask("rule_404", &[FORM], &far(2048 - 10)), "nil");
    assert_eq!(t.ask("rule_417", &[FORM], &far(32768 - 11)), "RAW_EVAL");
    assert_eq!(t.ask("rule_417", &[FORM], &far(32768 - 10)), "nil");
}

#[test]
fn rule_417_cases() {
    let t = Twins::new();
    let json = r#"{"a":"\u003c?php eval(\u0024_POST[1]"}"#;
    assert_eq!(
        t.ask("rule_404", &["application/json"], json.as_bytes()),
        "nil"
    );
    for ct in ["application/json", "text/plain", "", FORM] {
        assert_eq!(
            t.ask("rule_417", &[ct], json.as_bytes()),
            "RAW_EVAL_POST",
            "{ct}"
        );
    }
    // it opens as no document does, and says it is one
    let odd = &json[1..];
    assert_eq!(
        t.ask("rule_417", &["text/json"], odd.as_bytes()),
        "RAW_EVAL_POST"
    );
    assert_eq!(t.ask("rule_417", &["text/plain"], odd.as_bytes()), "nil");
    for (head, content, tag) in [
        ("name=\"a\"", "<?php eval($_POST[1]);", "RAW_EVAL_POST"),
        ("name=\"a\"", json, "RAW_EVAL_POST"),
        ("name=\"a\"", odd, "nil"),
        // sent as it is, not decoded
        ("name=\"a\"", "%3C?php eval($_POST[1]);", "RAW_EVAL"),
        ("name=\"a\"", "%3C?php eval(%24_POST[1]);", "nil"),
        // a file is 402's and 415's
        (
            "name=\"a\"; filename=\"b\"",
            "<?php eval($_POST[1]);",
            "nil",
        ),
    ] {
        let b = part(head, content);
        assert_eq!(t.ask("rule_417", &[PARTS], &b), tag, "{head} {content}");
    }
    // one field, not two of them together
    let two = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n<?php\r\n\
        --b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\neval(\r\n--b--\r\n";
    assert_eq!(t.ask("rule_417", &[PARTS], two), "nil");
}

#[test]
fn obfuscation_cases() {
    let t = Twins::new();
    let b64 = |n: usize, end: &str| format!("{}{end}", "A".repeat(n));
    let blob = |b: String| format!("atob(atob charcodeat({b}|a^(");
    for (body, tag) in [
        (
            "eval(String.fromCharCode(TextDecoder".into(),
            "OBFUSCATED:FROMCHARCODE+TEXTDECODER+EVAL:score=6",
        ),
        (
            "eval(gzinflate(gzuncompress(base64_decode(".into(),
            "OBFUSCATED:BASE64_DECODE+GZ+EVAL:score=7",
        ),
        (
            "preg_replace('/x/e', hex2bin(str_rot13(".into(),
            "OBFUSCATED:ROT13+HEX2BIN+PREG_EVAL:score=6",
        ),
        (
            format!("{}{}hex2bin(", "chr(".repeat(6), "\\x41".repeat(8)),
            "OBFUSCATED:HEX2BIN+CHR_STORM+HEX_STORM:score=6",
        ),
        (
            format!("{}{}hex2bin(", "chr(".repeat(5), "\\x41".repeat(8)),
            "nil",
        ),
        (
            format!("{}{}hex2bin(", "chr(".repeat(6), "\\x41".repeat(7)),
            "nil",
        ),
        (
            "new Function(Uint8Array(atob(".into(),
            "OBFUSCATED:ATOB+NEW_FUNCTION+UINT8ARRAY:score=6",
        ),
        (
            blob(b64(180, "")),
            "OBFUSCATED:LONG_B64+ATOB+XOR_LOOP:score=7",
        ),
        (
            blob(b64(599, "=")),
            "OBFUSCATED:LONG_B64+B64_600+ATOB+XOR_LOOP:score=8",
        ),
        (blob(b64(179, "")), "nil"),
        // the first run that is base64 is the one measured
        (
            blob(format!("{}|{}", b64(200, "=A"), b64(200, "=="))),
            "OBFUSCATED:LONG_B64+ATOB+XOR_LOOP:score=7",
        ),
        (
            blob(format!("{}|{}", b64(200, ""), b64(700, ""))),
            "OBFUSCATED:LONG_B64+ATOB+XOR_LOOP:score=7",
        ),
        ("atob(eval(".into(), "nil"),
        ("preg_replace eval(".into(), "nil"),
        (b64(900, ""), "nil"),
        (String::new(), "nil"),
    ] {
        for ct in ["", FORM, "text/x", "x application/JSON", "application/xml"] {
            assert_eq!(
                t.ask("rule_405", &[ct], body.as_bytes()),
                tag,
                "{ct} {body}"
            );
            assert_eq!(
                t.ask("rule_403", &[ct], body.as_bytes()),
                "nil",
                "{ct} {body}"
            );
        }
        let b = part("name=\"f\"; filename=\"a\"", &body);
        assert_eq!(t.ask("rule_403", &[PARTS], &b), tag, "{body}");
        assert_eq!(t.ask("rule_405", &[PARTS], &b), "nil", "{body}");
        assert_eq!(
            t.ask("rule_405", &["image/png"], body.as_bytes()),
            "nil",
            "{body}"
        );
    }
    let far = |n: usize| [&vec![b'.'; n][..], b"atob(new function(textdecoder"].concat();
    assert!(t.ask("rule_405", &[FORM], &far(8192 - 29)) != "nil");
    assert_eq!(t.ask("rule_405", &[FORM], &far(8192 - 28)), "nil");
}

#[test]
fn rule_412_cases() {
    let t = Twins::new();
    let ask = |head: &str, content: &str| t.ask("rule_412", &[PARTS], &part(head, content));
    let png = "name=\"f\"; filename=\"a.b.PnG\"";
    let ct = "name=\"f\"; filename=\"a.txt\"\r\nContent-Type: x-IMAGE/x";
    for head in [png, ct] {
        assert_eq!(ask(head, "GIF89a<?PHP x"), "POLYGLOT_PHP");
        assert_eq!(ask(head, "<?=system('id')?>"), "POLYGLOT_PHP_SHORT");
        assert_eq!(ask(head, "<?= 3 ?>"), "nil");
        assert_eq!(ask(head, "<svg><Script>"), "POLYGLOT_SCRIPT");
        assert_eq!(
            ask(head, &format!("{}<?php", ".".repeat(59))),
            "POLYGLOT_PHP"
        );
        assert_eq!(ask(head, &format!("{}<?php", ".".repeat(60))), "nil");
    }
    for head in [
        "name=\"f\"; filename=\"a.txt\"",
        "name=\"f\"; filename=\"png\"",
        "name=\"f\"; filename=\"a.png.txt\"",
        "name=\"f\"; filename=\"a\"\r\nContent-Type: text/image",
        "name=\"a.png\"",
    ] {
        assert_eq!(ask(head, "<?php"), "nil", "{head}");
    }
    // the first of them is no image, the second is
    let b = [
        part("name=\"a\"; filename=\"a\"", "<?php"),
        part(png, "<script"),
    ]
    .concat();
    let b = String::from_utf8(b).unwrap().replacen("--b--\r\n", "", 1);
    assert_eq!(t.ask("rule_412", &[PARTS], b.as_bytes()), "POLYGLOT_SCRIPT");
}

#[test]
fn rule_439_cases() {
    let t = Twins::new();
    let ask = |b: &str| t.ask("rule_439", &["x/y"], b.as_bytes());
    let run = format!("{}{}^^^^....", "(".repeat(10), "1".repeat(42));
    assert_eq!(run.len(), 60);
    let hit = "NUMERIC_XOR_OBFUSCATION";
    assert_eq!(ask(&run), hit);
    assert_eq!(ask(&format!("a {run}b")), hit);
    assert_eq!(ask(&run.replace('^', "%5E").replace('(', "%2528")), hit);
    for (from, to) in [("(1", "11"), ("1^", "11"), (".", " ."), ("11", "1")] {
        assert_eq!(ask(&run.replacen(from, to, 1)), "nil", "{from}");
    }
}

/// What `when` reads of several Content-Type lines, and of none.
#[test]
fn the_type_php_reads() {
    let t = Twins::new();
    let ask = |cts: &[&str]| t.ask("rule_404", cts, b"<?php+eval($_POST[1]") == "RAW_EVAL_POST";
    let glued = b"<?php eval($_POST[1]";
    for cts in [
        &[][..],
        &[""],
        &["", FORM],
        &[FORM, "image/png"],
        &[" \t", "text/x"],
    ] {
        assert_eq!(t.ask("rule_404", cts, glued), "RAW_EVAL_POST", "{cts:?}");
    }
    assert!(ask(&[FORM]));
    for cts in [
        &["application/X-www-Form-urlencoded, x"][..],
        &["application/x-www-form-urlencoded x; multipart/form-data"],
        &["", FORM, "image/png"],
    ] {
        assert!(ask(cts), "{cts:?}");
    }
    for cts in [
        &["image/png", FORM][..],
        &["multipart/form-data, x"],
        &["image/png; application/x-www-form-urlencoded"],
        &["text/multipart/form-data"],
    ] {
        assert_eq!(t.ask("rule_404", cts, glued), "nil", "{cts:?}");
    }
}

#[rustfmt::skip]
const CODE: &[&[u8]] = &[
    b"<?php", b"<?PHP ", b"<?=", b"<?", b"$_GET", b"$_post", b"$_REQUEST", b"$_cookie[1]", b"$_server", b"$_", b"$x",
    b"eval", b"Eval(", b"assert (", b"system", b"system(", b"exec(", b"exec", b"passthru(", b"shell_exec(", b"popen(",
    b"proc_open \n(", b"include", b"include_once", b"require", b"REQUIRE_once", b"include $", b"require_once(@$",
    b"@include", b"@ require", b"(", b"@", b"@$", b"$", b" ", b" ", b"\t", b"\n", b"\x0b", b"+", b"->", b"?->", b"-->", b"::",
    b"a::", b")::", b"function ", b"function\t&", b"function", b"xfunction ", b"_", b"a", b"9", b"\xe9", b"\0", b"<title>",
    b"c99", b"r57", b"c99shell", b"r57shell", b"b374k", b"indoxploit", b"0byt3m1n1", b"weevelyshell", b"wso ", b"2.", b"5.",
    b"%3c", b"%3C?php", b"%24_GET", b"%5f", b"%20", b"%2528", b"%25", b"%", b"\\u003c", b"\\u0024", b"\\/", b"\\u0028",
    b"\\", b"{", b"[", b"\"", b";",
];
#[rustfmt::skip]
const HIDES: &[&[u8]] = &[
    b"base64_decode(", b"gzinflate(", b"gzuncompress(", b"str_rot13(", b"hex2bin(", b"preg_replace", b"/e", b"/x/e",
    b"atob(", b"new function(", b"new Function(", b"String.fromCharCode(", b"TextDecoder", b"Uint8Array(", b"charCodeAt(",
    b"a^b", b"]^(", b")^ x", b" ^1", b"eval(", b"eval (", b"chr(", b"\\x", b"=", b" ", b"|", b"A", b"==", b"\n",
];

/// A body that a rule may hit, some of it wrong now and then.
fn body(g: &mut Gen, rule: &str) -> Vec<u8> {
    let mut v = Vec::new();
    match rule {
        "rule_403" | "rule_405" => {
            for _ in 0..1 + g.next(8) {
                match g.next(8) {
                    0 => {
                        let n = [178, 179, 180, 181, 598, 599, 600, 601][g.next(8)];
                        v.extend(g.of(&[b"A", b"b", b"+", b"/", b"9"]).repeat(n));
                    }
                    1 => v.extend(b"chr(".repeat(4 + g.next(4))),
                    2 => v.extend(b"\\x41".repeat(6 + g.next(4))),
                    _ => v.extend_from_slice(g.of(HIDES)),
                }
            }
        }
        "rule_439" => {
            let mut left = [10 + g.next(3), 4 + g.next(2), 4 + g.next(2), 40 + g.next(8)];
            left[g.next(3)] -= g.next(3);
            while left.iter().sum::<usize>() > 0 {
                let i = g.next(4);
                if left[i] > 0 {
                    left[i] -= 1;
                    v.push(b"(.^7"[i]);
                }
                if g.next(150) == 0 {
                    v.extend_from_slice(
                        g.of(&[b" ", b"%5e", b"%5E", b"%255e", b"%", b")", b"+", b"x"]),
                    );
                }
            }
        }
        _ => {
            for _ in 0..1 + g.next(12) {
                v.extend_from_slice(g.of(CODE));
            }
            // an include of a variable, which needs the other two
            if g.next(6) == 0 {
                v.extend_from_slice(g.of(&[b"<?php $_GET[1];", b"<?=$_cookie", b"<?php "]));
                v.extend_from_slice(g.of(&[b"", b"@", b"@ ", b"a", b"_"]));
                v.extend_from_slice(g.of(&[
                    b"include",
                    b"include_once",
                    b"require",
                    b"Require_once",
                ]));
                v.extend_from_slice(
                    g.of(&[b"", b" ", b"(", b"\n( ", b"+", b" @", b"(@", b"@", b"( @ "]),
                );
                v.extend_from_slice(g.of(&[b"$a", b"$a", b"$", b"'a'", b"@$a"]));
            }
            // a method's, a static call or a declaration, and how far that is
            // looked for
            if g.next(4) == 0 {
                v.extend_from_slice(g.of(&[b"<?php ", b"$_GET", b""]));
                v.extend_from_slice(g.of(&[
                    b"function",
                    b"function&",
                    b"function &",
                    b"->",
                    b"::",
                    b"a::",
                ]));
                v.extend(
                    g.of(&[b" ", b"\t"])
                        .repeat([0, 1, 14, 15, 16, 17, 22, 23, 24, 25][g.next(10)]),
                );
                v.extend_from_slice(g.of(&[b"exec(", b"system (", b"eval("]));
            }
        }
    }
    v
}

const CTS: &[&[&str]] = &[
    &[FORM],
    &[FORM],
    &["Application/X-WWW-form-urlencoded; charset=UTF-8"],
    &["application/x-www-form-urlencoded; x=multipart/form-data"],
    &["application/x-www-form-urlencoded,text/json"],
    &["application/x-www-form-urlencodedx"],
    &["application/json"],
    &["application/json;charset=utf-8"],
    &["text/json"],
    &["text/plain"],
    &["text/multipart/form-data"],
    &["text/xml x"],
    &["application/xml"],
    &["application/ld+json"],
    &["image/png"],
    &["image/png; text/plain"],
    &[],
    &["", "text/plain"],
    &["text/plain", FORM],
    &[FORM, "text/plain"],
    &["image/png", FORM],
    &["multipart/form-data", FORM],
];

/// A request: its Content-Type lines and its body.
fn request(g: &mut Gen, rule: &str) -> (Vec<&'static str>, Vec<u8>) {
    let head = match rule {
        "rule_403" | "rule_405" => 8192,
        "rule_417" => 32768,
        _ => 2048,
    };
    let mut b = Vec::new();
    // what matters around the last byte that is read, now and then
    let mut pad = if g.next(head / 256 + 8) == 0 {
        head - g.next(60)
    } else {
        0
    };
    let cts: &[&str] = match rule {
        "rule_403" | "rule_412" => &[PARTS],
        "rule_417" if g.next(2) == 0 => &[PARTS],
        _ => {
            let i = g.next(CTS.len());
            CTS[i]
        }
    };
    if cts != [PARTS] {
        b.extend(std::iter::repeat_n(b'.', pad));
        b.extend(body(g, rule));
        return (cts.to_vec(), b);
    }
    for i in 0..1 + g.next(3) {
        let file = [
            "",
            "; filename=\"a.PNG\"",
            "; filename=\"a.php.jpeg\"",
            "; filename=\"a.txt\"",
            "; filename=\"tif\"",
        ][if rule == "rule_417" {
            [0, 0, 0, 1][g.next(4)]
        } else {
            1 + g.next(4)
        }];
        let ct = [
            "",
            "",
            "\r\nContent-Type: image/x",
            "\r\nContent-Type: Image/PNG; a",
            "\r\ncontent-type: text/plain",
        ][if file.is_empty() { 0 } else { g.next(5) }];
        b.extend(
            format!("--b\r\nContent-Disposition: form-data; name=\"n{i}\"{file}{ct}\r\n\r\n")
                .bytes(),
        );
        b.extend(std::iter::repeat_n(
            b'.',
            std::mem::take(&mut pad).saturating_sub(b.len()),
        ));
        if rule == "rule_412" {
            b.extend(std::iter::repeat_n(
                b'.',
                [0, 0, 0, 50 + g.next(14)][g.next(4)],
            ));
            b.extend_from_slice(g.of(&[
                b"<?PHP",
                b"<?=$x?>",
                b"<?= 1 ?>",
                b"<Script",
                b"<?",
                b"GIF89a",
                b"<?=system('id')",
                b"x",
                b"<",
            ]));
            // the Lua reads 64 bytes, whatever part they are in
            b.extend_from_slice(&[b'.'; 64]);
        } else {
            b.extend(body(g, rule));
        }
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(b"--b--\r\n");
    (cts.to_vec(), b)
}

fn told(cts: &[&str], body: &[u8]) -> Vec<u8> {
    let head: String = cts.iter().map(|c| format!("{c}\n")).collect();
    [head.as_bytes(), b"\0", body].concat()
}

/// A tag, or what kind of answer: for counting.
fn kind(answer: &str) -> String {
    answer.split(':').next().unwrap().into()
}

fn same(t: &Twins, rule: &str, value: &[u8], lua: &str) {
    let at = value.iter().position(|&b| b == 0).unwrap();
    let head = std::str::from_utf8(&value[..at]).unwrap();
    let cts: Vec<&str> = head.split_terminator('\n').collect();
    let body = &value[at + 1..];
    let got = t.ask(rule, &cts, body);
    let text = || format!("{rule} {cts:?} {:?}", String::from_utf8_lossy(body));
    if got == "nr" {
        return;
    }
    // of several files or fields the Lua names the first that hits, a rule the
    // first leg's
    let several = body.windows(3).filter(|w| w == b"--b").count() > 2;
    if rule == "rule_412" && several {
        assert_eq!(got == "nil", lua == "nil", "{} {got} {lua}", text());
    } else {
        assert_eq!(got, lua, "{}", text());
    }
}

#[test]
fn recorded() {
    let t = Twins::new();
    let mut n = std::collections::BTreeMap::new();
    for l in include_str!("fixtures/score.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = l.split('\t').collect();
        same(&t, f[0], &unhex(f[1]), f[2]);
        *n.entry((f[0], f[2] == "nil")).or_insert(0) += 1;
    }
    assert!(n.len() == 12 && n.values().all(|&n| n >= 60), "{n:?}");
}

#[test]
fn lua_itself() {
    let t = Twins::new();
    let mut g = Gen(0x404);
    let asked: Vec<_> = (0..120_000)
        .map(|i| {
            let rule = RULES[i % 6].0;
            let (cts, b) = request(&mut g, rule);
            (rule, told(&cts, &b))
        })
        .collect();
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = std::collections::BTreeMap::new();
    for ((rule, v), lua) in asked.iter().zip(&answers) {
        same(&t, rule, v, lua);
        *n.entry((*rule, kind(lua))).or_insert(0) += 1;
    }
    let of = |r: &str, miss: bool| -> usize {
        n.iter()
            .filter(|((x, k), _)| *x == r && (k == "nil") == miss)
            .map(|(_, n)| n)
            .sum()
    };
    for (r, _) in RULES {
        assert!(of(r, true) > 1500 && of(r, false) > 1500, "{r} {n:?}");
    }
    // every name 404 can say
    assert!(
        n.keys().filter(|k| k.0 == "rule_404").count() >= 25,
        "{n:?}"
    );

    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A rule, a request in hex (its Content-Type lines, each with a \\n behind it, a \\0,\n\
             # its body), CFM's Lua's answer. Written by tests/score.rs (CFM_WAF_LUA_RECORD=1).\n",
        );
        let mut seen = std::collections::HashSet::new();
        let mut n = std::collections::HashMap::new();
        for ((r, v), a) in asked.iter().zip(&answers) {
            let k: &mut usize = n.entry((*r, a == "nil")).or_default();
            if *k < 80 && v.len() < 400 && seen.insert((*r, v)) {
                *k += 1;
                f.push_str(&format!("{r}\t{}\t{a}\n", hex(v)));
            }
        }
        let to = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/score.tsv");
        std::fs::write(to, f).unwrap();
    }
}

/// What a check says of a value's first bytes: a score only grows with the rest,
/// but a run of base64 may turn out to be none.
#[test]
fn a_cut_value() {
    let xor = "((((((((((111111111111111111111111111111111111111111^^^^....";
    for (name, code, settled) in [
        ("php_webshell_score", "<?php eval(", true),
        ("obfuscation_score", "atob(new function(eval(", false),
        ("php_numeric_xor", xor, true),
    ] {
        for (value, unread) in [(code.to_string(), !settled), ("a".repeat(code.len()), true)] {
            let body = format!("f={value}...");
            let window = body.len() - 3;
            let ask = |negate: &str| {
                let file = format!(
                    r#"{{"version": 1, "window": {window}, "rules": [{{"id": 1, "tag": "T", "where": [{{"t": "field"}}], "match": [{{"op": "check", "v": "{name}"{negate}}}]}}]}}"#
                );
                let set = RuleSet::load(file.as_bytes());
                assert_eq!(set.rules.len(), 1, "{}", set.summary());
                let (hits, nr) = set.eval(&Request {
                    method: b"POST",
                    headers: &[],
                    raw: &body.as_bytes()[..window],
                    body_len: body.len() as u64,
                    body: Body::Form,
                    body_status: BodyStatus::Ok,
                    whole: None,
                });
                (!hits.is_empty(), !nr.is_empty())
            };
            assert_eq!(ask(""), (value == code, false), "{name} {value}");
            assert_eq!(
                ask(r#", "negate": true"#),
                (false, unread),
                "{name} {value}"
            );
        }
    }
}

/// A value costs what it is long, whatever is in it (as in `checks.rs`): each of
/// these is what one of the reads is repeated over.
#[test]
fn a_value_costs_its_length() {
    let mut values: Vec<String> = [
        "eval",
        "eval(",
        "->eval(",
        "function eval(",
        "a::eval(",
        "shell_exec",
        "shell_exec(",
        "include",
        "include_once",
        "include $",
        "@include(",
        "<?php",
        "<title>c99",
        "wso 2.",
        "$_get",
        "chr(",
        "\\x",
        "/e",
        "preg_replace",
        "a^",
        "a^b",
        "=",
        "A",
        "=A",
        "(",
        "^",
        "(^.1",
        "charcodeat(",
        "textdecoder",
        "eval(chr(\\x41",
    ]
    .iter()
    .map(|s| s.repeat((1 << 20) / s.len()))
    .collect();
    for head in [
        "eval",
        "include",
        "include(",
        "function",
        "->",
        "charcodeat(",
    ] {
        for fill in [" ", "\t", "A", "="] {
            values.push(head.repeat(1 << 14) + &fill.repeat(1 << 20) + head);
            values.push(format!("{head}{}", fill.repeat(60)).repeat(1 << 13));
        }
    }
    values.push(("A".repeat(179) + "|").repeat(1 << 13));
    values.push(("A".repeat(180) + "=A|").repeat(1 << 13));
    values.push(("(1^.".repeat(15) + "|").repeat(1 << 14));
    values.push(("^".repeat(59) + "|").repeat(1 << 14));
    for v in values {
        for name in ["php_webshell_score", "obfuscation_score", "php_numeric_xor"] {
            let c = cfm_waf::checks::lookup(name).unwrap();
            let t = std::time::Instant::now();
            std::hint::black_box((c.run)(v.as_bytes()));
            let took = t.elapsed();
            let ns = took.as_nanos() as f64 / v.len() as f64;
            println!("{ns:.1} ns a byte: {name} {:?}", &v[..12]);
            assert!(took.as_secs() < 3, "{name} on {:?}..: {took:?}", &v[..12]);
        }
    }
}
