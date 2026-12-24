//! The transforms and validators against what each one has to equal:
//!
//! - `fixtures/coraza.tsv`: Coraza's own test vectors and its own answers;
//! - `fixtures/lua.tsv`: CFM's Lua, recorded. `tests/t/cfm_waf.t` runs its
//!   `lua_base64` lines through the edge's `ngx.decode_base64`;
//! - with `CFM_WAF_LUA=<a checkout of chrismfz/cfm>` (`make test-rust` sets it)
//!   the Lua itself, on made-up values: set, a missing `luajit` or checkout
//!   FAILS the test, it never skips. `CFM_WAF_LUA_RECORD=1` writes
//!   `fixtures/lua.tsv` anew.
use cfm_waf::tf::{lookup, Out};
use cfm_waf::{Body, BodyStatus, Part, Request, RuleSet};
use std::io::Write;
use std::process::{Command, Stdio};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

/// A transform's answer, in hex; `nil` when there is none.
fn ours(tf: &str, value: &[u8]) -> String {
    let out = match lookup(tf)
        .unwrap_or_else(|| panic!("no {tf}"))
        .apply(value, false)
    {
        Out::Same => value.to_vec(),
        Out::New(v) => {
            assert_ne!(v, value, "{tf}: new, and the same");
            v
        }
        Out::Undecodable => return "nil".into(),
    };
    // two entities take a byte more than their text, for five read
    assert!(out.len() <= value.len() + value.len() / 5, "{tf}: longer");
    hex(&out)
}

/// An operator on one value, `1` when it matches.
fn matches(op: &str, value: &[u8]) -> &'static str {
    let rules = format!(
        r#"{{"version": 1, "rules": [{{"id": 1, "tag": "T", "where": [{{"t": "field"}}], "match": [{op}]}}]}}"#
    );
    let set = RuleSet::load(rules.as_bytes());
    assert!(set.is_loaded(1), "{op}: {}", set.summary());
    let field = Part {
        file: false,
        name: b"a",
        filename: b"",
        ct: b"",
        class: "",
        start: 0,
        end: value.len(),
    };
    // a part has a delimiter behind it: an empty value starts in the body too
    let raw = [value, b"\r\n--b--"].concat();
    let (hits, nr) = set.eval(&Request {
        method: b"POST",
        headers: &[],
        raw: &raw,
        body_len: raw.len() as u64,
        body: Body::Parts(&[field]),
        body_status: BodyStatus::Ok,
        whole: None,
    });
    assert!(nr.is_empty());
    ["0", "1"][hits.len()]
}

#[test]
fn coraza() {
    let mut n = std::collections::BTreeMap::new();
    for l in include_str!("fixtures/coraza.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = l.split('\t').collect();
        let [name, param, value, want] = f[..] else {
            panic!("{l}")
        };
        let (param, value) = (String::from_utf8(unhex(param)).unwrap(), unhex(value));
        let got = match name {
            "validate_utf8" | "validate_urlenc" => {
                matches(&format!(r#"{{"op": "{name}"}}"#), &value).into()
            }
            "byte_range" | "rx" | "prefix" | "suffix" => {
                let p: String = param.bytes().map(|b| format!("\\u{b:04x}")).collect();
                matches(&format!(r#"{{"op": "{name}", "v": "{p}"}}"#), &value).into()
            }
            _ => ours(name, &value),
        };
        assert_eq!(
            got,
            want,
            "{name} {param:?} on {:?}",
            String::from_utf8_lossy(&value)
        );
        *n.entry(name).or_insert(0) += 1;
    }
    assert_eq!(n.len(), 11, "{n:?}");
}

/// The references a hand-written decoder gets wrong.
#[test]
fn html_entity_as_a_browser() {
    for (v, want) in [
        ("&#9x", "\tx"),
        ("&#9", "\t"),
        ("jav&#x9;ascript&colon;", "jav\tascript:"),
        ("&#x;", "&#x;"),
        ("&#;&#x&#", "&#;&#x&#"),
        ("&#4294967361;", "\u{fffd}"),
        ("&#x100000041;", "\u{fffd}"),
        ("&#0;&#xd800;", "\u{fffd}\u{fffd}"),
        ("&#000000000000060;", "<"),
        ("&#128;", "€"),
        ("&notit;&notin;&notin", "¬it;∉¬in"),
        ("&ltscript&gt", "<script>"),
        ("&amp;lt;", "&lt;"),
        ("&LT;&lT;", "<&lT;"),
        ("&&&lt", "&&<"),
        ("&nGt;", "≫\u{20d2}"),
    ] {
        assert_eq!(
            ours("html_entity", v.as_bytes()),
            hex(want.as_bytes()),
            "{v}"
        );
    }
}

const TWINS: [&str; 4] = [
    "lua_normalize",
    "json_unescape_ascii",
    "remove_sql_comments",
    "lua_base64",
];

#[test]
fn lua_recorded() {
    let mut n = [0; 4];
    for l in include_str!("fixtures/lua.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = l.split('\t').collect();
        let value = unhex(f[1]);
        assert_eq!(
            ours(f[0], &value),
            f[2],
            "{}: {:?}",
            f[0],
            String::from_utf8_lossy(&value)
        );
        n[TWINS.iter().position(|t| *t == f[0]).unwrap()] += 1;
    }
    assert!(n.iter().all(|&n| n >= 100), "{n:?}");
}

/// Values made of what the transforms look for: random bytes almost never hold
/// two of them in a row.
struct Gen(u64);

impl Gen {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }

    fn value(&mut self, tf: &str) -> Vec<u8> {
        let words: &[&[u8]] = match tf {
            "lua_normalize" => &[
                b"%", b"%2", b"25", b"%25", b"3C", b"3c", b"%3C", b"%00", b"%fF", b"+", b"A", b"z",
                b"%zz", b"\xff", b"\0",
            ],
            "json_unescape_ascii" => &[
                b"\\", b"u", b"\\u00", b"\\u0027", b"\\u007f", b"\\u007E", b"\\u003", b"\\u00e9",
                b"\\u0020", b"/", b"\"", b"n", b"7F", b"\\U0041", b"\0", b"\xc3",
            ],
            "remove_sql_comments" => &[
                b"/", b"*", b"/*", b"*/", b"/*!", b"-", b"--", b"\n", b"\r", b"a", b" ", b"\0",
                b"\xff",
            ],
            _ => &[
                b"PD9w", b"aHA=", b"=", b"==", b"A", b"+", b"/", b"zz", b"-", b"_", b" ", b"\n",
                b"9", b"QUJD", b"QUJDRA",
            ],
        };
        let mut v = Vec::new();
        for _ in 0..self.next(9) {
            if tf != "lua_base64" && self.next(12) == 0 {
                v.push(self.next(256) as u8);
            } else {
                v.extend_from_slice(words[self.next(words.len())]);
            }
        }
        v
    }
}

#[test]
fn lua_itself() {
    let Ok(cfm) = std::env::var("CFM_WAF_LUA") else {
        return;
    };
    let mut g = Gen(0x5eed);
    let mut asked = Vec::new();
    for i in 0..60_000 {
        let tf = TWINS[i % 3];
        asked.push((tf, g.value(tf)));
    }
    let input: String = asked
        .iter()
        .map(|(t, v)| format!("{t}\t{}\n", hex(v)))
        .collect();
    let mut child = Command::new("luajit")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/lua_twins.lua"))
        .arg(&cfm)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("CFM_WAF_LUA is set but `luajit` does not run");
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(out.status.success(), "lua_twins.lua failed on {cfm}");
    let answers: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(answers.len(), asked.len());
    let mut changed = [0; 3];
    for (i, ((tf, v), lua)) in asked.iter().zip(&answers).enumerate() {
        assert_eq!(
            &ours(tf, v),
            lua,
            "{tf} on {:?}",
            String::from_utf8_lossy(v)
        );
        changed[i % 3] += usize::from(*lua != hex(v));
    }
    // a run that changed nothing compared nothing
    assert!(changed.iter().all(|&n| n > 3000), "{changed:?}");

    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A transform, a value in hex, CFM's Lua's answer in hex (nil: none).\n\
             # Written by tests/transforms.rs (CFM_WAF_LUA_RECORD=1). lua_base64: this\n\
             # crate's answers, which tests/t/cfm_waf.t checks with ngx.decode_base64.\n",
        );
        let mut seen = std::collections::HashSet::new();
        let twins = asked
            .iter()
            .zip(&answers)
            .map(|((t, v), a)| (*t, v.clone(), a.to_string()));
        let b64 = (0..20_000).map(|_| {
            let v = g.value(TWINS[3]);
            let a = ours(TWINS[3], &v);
            (TWINS[3], v, a)
        });
        let mut n = std::collections::HashMap::new();
        for (t, v, a) in twins.chain(b64) {
            // as many that change as do not, or do not decode
            let k = n.entry((t, a == hex(&v), a == "nil")).or_insert(0);
            if *k < 150 && seen.insert((t, v.clone())) {
                *k += 1;
                f.push_str(&format!("{t}\t{}\t{a}\n", hex(&v)));
            }
        }
        std::fs::write(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lua.tsv"),
            f,
        )
        .unwrap();
    }
}
