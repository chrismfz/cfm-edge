//! Rules 431 and 436 (`src/hidden.rs`) against the Lua they are twins
//! of: cases worked out by hand, `fixtures/hidden.tsv` (CFM's
//! Lua, recorded), and with `CFM_WAF_LUA` (`make test-rust`) the Lua itself on
//! made-up values, the whole rules too. `CFM_WAF_LUA_RECORD=1` writes
//! `fixtures/hidden.tsv` anew.
use cfm_waf::{checks, Body, BodyStatus, Request, RuleSet};
use lua::{hex, unhex, Gen};

mod lua;

const CHECKS: [&str; 2] = ["php_char_pool", "php_decode_chain"];
/// The first bytes the rules read.
const HEAD: usize = 2048;

/// The answer on a value as its rule gives it: lowercased or not.
fn check(name: &str, value: &[u8]) -> &'static str {
    let c = checks::lookup(name).unwrap_or_else(|| panic!("no {name}"));
    let low = value.to_ascii_lowercase();
    let v = match name {
        "php_decode_chain" => &low,
        _ => value,
    };
    ["0", "1"][usize::from(c.of(v, &[]).is_some())]
}

fn cases(name: &str, code: &[String], none: &[String]) {
    for (all, want) in [(code, "1"), (none, "0")] {
        for v in all {
            assert_eq!(check(name, v.as_bytes()), want, "{v:?}");
        }
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn char_pool_cases() {
    cases(
        CHECKS[0],
        &strings(&[
            "$f = $t[61].$t[7].$t[34];",
            "$t_oH[6].$t_oH[7].$t_oH[34]",
            "$t[1] \t.\x0b\x0c\r\n$t[2]. $t[3]",
            "$9[0].$9[0].$9[0]",
            "$$t[1].$t[2].$t[3]",
            "$a[1].$t[1].$t[2].$t[3]",
            "$t[1].$t[2].$a[1].$a[2].$a[3]",
        ]),
        &strings(&[
            "",
            "$",
            "$t[1].$t[2]",
            "$t[1].$t[2].",
            "$t[1].$t[2].$",
            "$t[1].$t[2].$t",
            "$t[1].$t[2].$t[",
            "$t[1].$t[2].$t[3",
            "$t[1].$t[2].$T[3]",
            "$t[1].$t[2].$tt[3]",
            "$tt[1].$t[2].$t[3]",
            "$t[1].$t[2].$t[]",
            "$t[1].$t[a].$t[3]",
            "$t[1].$t[2]+$t[3]",
            "$t [1].$t[2].$t[3]",
            "$t[1].$ t[2].$t[3]",
            "$[1].$[2].$[3]",
        ]),
    );
}

#[test]
fn decode_chain_cases() {
    let far = |n: usize| format!("strrev({}hex2bin(gzdecode(", " ".repeat(n));
    cases(
        CHECKS[1],
        &[
            strings(&[
                "eval(gzinflate(base64_decode(strrev($p))))",
                "GZINFLATE \x0b(Base64_Decode\t(STR_rot13\n(",
                "gzuncompress(convert_uudecode(bzdecompress(",
                "my_strrev(hex2bin(gzdecode(",
                "strrev strrev(hex2bin(gzdecode(",
            ]),
            // the last one starts 300 bytes behind the first
            vec![far(300 - 15), format!("{} strrev(", far(300 - 15))],
            // the first call of each counts
            vec![format!(
                "strrev({}{}",
                " ".repeat(400),
                "hex2bin(gzdecode(gzinflate("
            )],
        ]
        .concat(),
        &[
            strings(&[
                "",
                "strrev(hex2bin(",
                "strrev(strrev(strrev(",
                "strrev(hex2bin(gzdecode",
                "strrev(hex2bin(gzdecode ",
                "strrev(hex2bin(gzdecode_(",
                "strrev(hex2bin(unpack(",
                "strrev, hex2bin, gzdecode",
            ]),
            vec![far(301 - 15), {
                let gap = " ".repeat(400);
                format!("strrev({gap}hex2bin(strrev(gzdecode(")
            }],
        ]
        .concat(),
    );
}

#[rustfmt::skip]
const NOISE: &[&[u8]] = &[
    b"$", b"$a", b"$b", b"$A", b"$a_", b"$9", b"$a(", b"$a[1]", b".", b"=", b"(", b")", b"[", b"]", b"'", b"\"", b";",
    b"@", b" ", b"\t", b"\n", b"\x0b", b"\x0c", b"\r", b"\0", b"\x80", b"\xff", b">", b"->", b"1", b"a", b"_", b"eval",
    b"eval(", b"assert(", b"call_user_func(", b"strrev(", b"hex2bin", b"'s'.'y'", b"$a='s'.'y';", b"&", b"%24",
];
#[rustfmt::skip]
const VARS: &[&[u8]] = &[b"$a", b"$a", b"$a", b"$a", b"$a", b"$b", b"$A", b"$a_1", b"$9", b"$", b"$\xe9"];
const BLANKS: &[&[u8]] = &[
    b"", b"", b"", b"", b" ", b"\t ", b"\n", b"\r\n", b"\x0b", b"\x0c", b"\0",
];

/// The shape a check looks for as a list of what it is made of, some of it
/// wrong now and then, with noise around it.
fn value(g: &mut Gen, name: &str) -> Vec<u8> {
    let mut v: Vec<Vec<u8>> = Vec::new();
    let mut p = |s: &[u8]| v.push(s.to_vec());
    match name {
        "php_char_pool" => {
            let var: &[u8] = g.of(VARS);
            for i in 0..3 + g.next(2) {
                if i > 0 {
                    p(g.of(BLANKS));
                    p(b".");
                    p(g.of(BLANKS));
                }
                let same = g.next(10) > 0;
                p(if same { var } else { g.of(VARS) });
                let odd = g.next(12) == 0;
                p(if odd {
                    g.of(&[b"[]", b"[a]", b"[", b"[1", b"[1 ]"])
                } else {
                    g.of(&[b"[1]", b"[61]", b"[007]"])
                });
            }
        }
        _ => {
            for _ in 0..2 + g.next(4) {
                #[rustfmt::skip]
                let d: &[u8] = g.of(&[
                    b"base64_decode", b"gzinflate", b"gzuncompress", b"gzdecode", b"str_rot13", b"strrev", b"hex2bin",
                    b"convert_uudecode", b"bzdecompress", b"Base64_DECODE", b"StrRev", b"unpack", b"gzdeflate",
                ]);
                p(d);
                p(g.of(BLANKS));
                p(g.of(&[b"(", b"(", b"(", b"(", b"_("]));
                // around the 300 bytes three of them may take
                let gap = [0, 0, 5, 120 + g.next(30), 250 + g.next(50)][g.next(5)];
                p(&b".".repeat(gap));
            }
        }
    }
    // something out of place
    for _ in 0..[0, 0, 0, 1, 2][g.next(5)] {
        let at = g.next(v.len());
        match g.next(3) {
            0 => v[at].clear(),
            1 => v[at] = g.of(NOISE).to_vec(),
            _ => v.insert(at, g.of(NOISE).to_vec()),
        }
    }
    let noise = |g: &mut Gen| -> Vec<u8> {
        let n = [0, 0, 1, 3, 12][g.next(5)];
        (0..n).flat_map(|_| g.of(NOISE).to_vec()).collect()
    };
    [noise(g), v.concat(), noise(g)].concat()
}

fn hits(answer: &str) -> usize {
    usize::from(answer == "1")
}

#[test]
fn recorded() {
    let mut n = [[0; 2]; 2];
    for l in include_str!("fixtures/hidden.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = l.split('\t').collect();
        let v = unhex(f[1]);
        let text = String::from_utf8_lossy(&v);
        assert_eq!(check(f[0], &v), f[2], "{} {text:?}", f[0]);
        n[CHECKS.iter().position(|c| *c == f[0]).unwrap()][hits(f[2])] += 1;
    }
    assert!(n.iter().flatten().all(|&n| n >= 100), "{n:?}");
}

#[test]
fn lua_itself() {
    let mut g = Gen(0x431);
    let asked: Vec<_> = (0..300_000)
        .map(|i| {
            let c = CHECKS[i % 2];
            let mut v = value(&mut g, c);
            // the Lua reads no further
            v.truncate(HEAD);
            (c, v)
        })
        .collect();
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = [[0; 2]; 2];
    for (i, ((c, v), lua)) in asked.iter().zip(&answers).enumerate() {
        assert_eq!(check(c, v), lua, "{c} on {:?}", String::from_utf8_lossy(v));
        n[i % 2][hits(lua)] += 1;
    }
    // neither answer is rare
    assert!(n.iter().flatten().all(|&n| n > 10_000), "{n:?}");

    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A check, a value in hex, CFM's Lua's answer.\n\
             # Written by tests/hidden.rs (CFM_WAF_LUA_RECORD=1).\n",
        );
        let mut seen = std::collections::HashSet::new();
        let mut n = std::collections::HashMap::new();
        for ((c, v), a) in asked.iter().zip(&answers) {
            let k = n.entry((c, a)).or_insert(0);
            if *k < 150 && v.len() < 420 && seen.insert((c, v)) {
                *k += 1;
                f.push_str(&format!("{c}\t{}\t{a}\n", hex(v)));
            }
        }
        let to = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/hidden.tsv");
        std::fs::write(to, f).unwrap();
    }
}

fn rules() -> RuleSet {
    let file = format!(
        r#"{{"version": 1, "engine_min": 1, "window": 32768, "rules": [{}]}}"#,
        [
            include_str!("fixtures/rule-431.json"),
            include_str!("fixtures/rule-436.json"),
        ]
        .join(",")
    );
    let set = RuleSet::load(file.as_bytes());
    assert_eq!(set.rules.len(), 2, "{}", set.summary());
    set
}

/// The tags of the rules that hit, `nil` when none does.
fn answer(set: &RuleSet, body: &[u8]) -> String {
    let (hits, nr) = set.eval(&Request {
        method: b"POST",
        headers: &[],
        raw: &body[..body.len().min(32768)],
        body_len: body.len() as u64,
        body: Body::Other,
        body_status: BodyStatus::Ok,
        whole: None,
    });
    assert!(nr.is_empty(), "{nr:?}");
    let tags: Vec<_> = hits.into_iter().map(|h| h.tag).collect();
    if tags.is_empty() {
        "nil".into()
    } else {
        tags.join(",")
    }
}

/// The two rules on whole bodies, one or more shapes in each, now and then
/// where the bytes they read end.
#[test]
fn the_rules_are_the_luas() {
    let set = rules();
    let mut g = Gen(0x43_1436);
    let asked: Vec<_> = (0..60_000)
        .map(|_| {
            let mut b = Vec::new();
            for _ in 0..1 + g.next(3) {
                let pad = [0, 0, 40, HEAD - 400 + g.next(420)][g.next(4)];
                b.extend(std::iter::repeat_n(b'.', pad));
                let c = CHECKS[g.next(2)];
                b.extend(value(&mut g, c));
            }
            ("rules_hidden", b)
        })
        .collect();
    let Some(answers) = lua::ask(&asked) else {
        return;
    };
    let mut n = std::collections::BTreeMap::new();
    let mut cut = 0;
    for ((_, b), lua) in asked.iter().zip(&answers) {
        let got = answer(&set, b);
        assert_eq!(&got, lua, "{:?}", String::from_utf8_lossy(b));
        // code that only the bytes past the head would show
        let all = CHECKS.iter().filter(|c| check(c, b) == "1").count();
        cut += usize::from(all > 0 && got == "nil");
        for tag in got.split(',') {
            *n.entry(tag.to_string()).or_insert(0) += 1;
        }
    }
    assert!(cut > 500, "{cut}");
    assert!(n.len() == 3 && n.values().all(|&n| n > 2_000), "{n:?}");
}

/// Code in a value's first bytes is code whatever follows them (`settled`): a
/// negated rule that sees no more than those says no, where it would not know
/// of bytes that hold none.
#[test]
fn a_cut_value() {
    let code = ["$t[1].$t[2].$t[3]", "strrev(hex2bin(gzdecode("];
    for (name, code) in CHECKS.iter().zip(code) {
        for (value, unread) in [(code.to_string(), false), (".".repeat(code.len()), true)] {
            let body = format!("f={value}...");
            let window = body.len() - 3;
            let file = format!(
                r#"{{"version": 1, "window": {window}, "rules": [{{"id": 1, "tag": "T", "where": [{{"t": "field"}}], "match": [{{"op": "check", "v": "{name}", "negate": true}}]}}]}}"#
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
            assert!(hits.is_empty(), "{name} {value}");
            assert_eq!(!nr.is_empty(), unread, "{name} {value}");
        }
    }
}

/// A value costs what it is long, whatever is in it (as in `checks.rs`): each of
/// these is what one of the reads is repeated over.
#[test]
fn a_value_costs_its_length() {
    let names = |f: &dyn Fn(usize) -> String| (0..1 << 16).map(f).collect::<String>();
    let mut values: Vec<String> = [
        ("$", ""),
        ("$a", ""),
        ("$a[1].", ""),
        ("$a[1].$a[2].", "$b[3]"),
        ("$a[1", ""),
        ("$a='s'.'y';", ""),
        ("$a='s'.", ""),
        ("$a(", ""),
        ("eval($a(", "\""),
        ("eval", ""),
        ("eval(", ""),
        ("call_user_func", ""),
        ("strrev", ""),
        ("strrev(hex2bin(", ""),
        ("base64_decod", ""),
        ("g", ""),
        ("\"", ""),
        ("'\"", ""),
    ]
    .iter()
    .map(|(s, end)| s.repeat((1 << 20) / s.len()) + end)
    .collect();
    for (head, fill) in [
        ("$", "a"),
        ("$a[", "1"),
        ("$a[1]", " "),
        ("$a='", "s"),
        ("$a=", " "),
        ("eval(", " "),
        ("eval($a(\"", "\n"),
        ("strrev", " "),
    ] {
        values.push(head.repeat(1 << 16) + &fill.repeat(1 << 20));
    }
    values.push(names(&|i| format!("$v{i}('s'.'y');")));
    values.push(names(&|i| format!("$v{i}='s'.'y';")) + "$a(");
    for v in values {
        for name in CHECKS {
            let t = std::time::Instant::now();
            check(name, v.as_bytes());
            let took = t.elapsed();
            let ns = took.as_nanos() as f64 / v.len() as f64;
            println!("{name} {:?} {took:?} {ns:.1} ns a byte", &v[..12]);
            assert!(took.as_secs() < 3, "{name} on {:?}..: {took:?}", &v[..12]);
        }
    }
}
