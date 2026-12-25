#![no_main]
// The operators and transforms (engine 2). The input is `<pattern>\xff<value>`:
// - every transform answers, and no longer than its bound; what it left as it
//   was it says so;
// - `rx` with any pattern (`~`: one put together of `PIECES`) agrees with the plain matcher, or says it is too much;
// - a rules file with each operator and transform: a rule is hit or in `nr=`,
//   never both, and a smaller budget only takes answers away; the same rules,
//   each looking for its strings on its own (src/present.rs), answer the same;
// - a value cut where the bytes read end says what the whole one says, or
//   that it does not know; of a needle past them, nothing.
use cfm_waf::rx::{Found, Rx};
use cfm_waf::tf::{lookup, Out};
use cfm_waf::{Body, BodyStatus, Part, Request, RuleSet};
use libfuzzer_sys::fuzz_target;
use regex_automata::nfa::thompson::{self, pikevm::PikeVM};
use regex_automata::util::syntax;
use regex_automata::Input;
use std::sync::OnceLock;

/// What a pattern that starts with `~` is made of, one per byte: the look-arounds
/// among them are not found by chance.
const PIECES: [&str; 32] = [
    "a", "b", " ", "\\r", "\\n", "_", "\\xff", ".", "[ab]", "[^a]", "(?s:.)", "\\w", "\\s", "*", "?", "+",
    "|", "(?:", ")", "{2}", "^", "$", "\\b", "\\B", "\\b{start}", "\\b{end}", "\\b{start-half}",
    "\\b{end-half}", "(?m:^)", "(?m:$)", "(?mR:^)", "(?mR:$)",
];

const TFS: [&str; 12] = [
    "lowercase",
    "lua_normalize",
    "lua_base64",
    "json_unescape_ascii",
    "remove_sql_comments",
    "html_entity",
    "remove_nulls",
    "compress_ws",
    "cmdline",
    "escape_seq",
    "json_doc_unescape_ascii",
    "plus_to_space",
];

fn load(s: &'static OnceLock<RuleSet>, rules: &str) -> &'static RuleSet {
    s.get_or_init(|| {
        let s = RuleSet::load(rules.as_bytes());
        assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
        s
    })
}

/// One field of `value`.
fn ask(set: &RuleSet, value: &[u8], budget: Option<usize>) -> (Vec<u32>, Vec<u32>) {
    let part = [Part {
        file: false,
        name: b"f",
        filename: b"",
        ct: b"",
        class: "",
        start: 0,
        end: value.len(),
    }];
    // what follows a part
    let raw = [value, b"\r\n--b--"].concat();
    let req = Request {
        method: b"POST",
        headers: &[(b"X-A", value)],
        raw: &raw,
        body_len: raw.len() as u64,
        body: Body::Parts(&part),
        body_status: BodyStatus::Ok,
        whole: None,
    };
    let (hits, nr) = match budget {
        Some(b) => set.eval_within(&req, b),
        None => set.eval(&req),
    };
    assert!(hits.iter().all(|h| h.offset <= value.len() && !nr.contains(&h.id)));
    (hits.iter().map(|h| h.id).collect(), nr)
}

fn rx(p: &str, value: &[u8]) {
    let Ok(rx) = Rx::new(p) else { return };
    let plain = PikeVM::builder()
        .syntax(syntax::Config::new().unicode(false).utf8(false).nest_limit(50))
        .thompson(thompson::Config::new().utf8(false))
        .build(p)
        .expect("Rx took it");
    let mut c = plain.create_cache();
    // whether a match ends in the first `n` bytes of `s`, by what follows them
    let mut within = |s: &[u8], n: usize| plain.is_match(&mut c, Input::new(s).range(..n));
    let n = value.len();
    let whole = within(value, n);
    // again and again: the later ones find the transitions of the first
    for l in [1 << 14, usize::MAX, usize::MAX, 0] {
        let mut left = l;
        match rx.find(value, false, &mut left) {
            Found::No => assert!(!whole),
            // the first place where one ends
            Found::At(at) => {
                assert!(within(value, at));
                assert!(at == 0 || !within(value, at - 1));
            }
            Found::Unread => assert!(l < usize::MAX),
        }
        assert!(left <= l);
    }
    // more follows: only what holds whatever it is
    let then = [b'a', b'_', b' ', 0xff, b'\n', b'\r'].map(|b| within(&[value, &[b]].concat(), n));
    match rx.find(value, true, &mut usize::MAX.clone()) {
        Found::No => assert_eq!(then, [false; 6]),
        Found::At(at) => assert!(at <= n && then == [true; 6]),
        Found::Unread => assert!(rx.at_end || then.contains(&true) && then.contains(&false)),
    }
}

fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|&b| b == 0xff).unwrap_or(data.len());
    let (p, value) = (&data[..at], data.get(at + 1..).unwrap_or(b""));
    if let (true, Ok(p)) = (p.len() <= 256 && value.len() <= 4096, std::str::from_utf8(p)) {
        rx(p, value);
        if let Some(p) = p.strip_prefix('~') {
            let p: String = p.bytes().map(|b| PIECES[b as usize % 32]).collect();
            rx(&p, value);
        }
    }

    for name in TFS {
        match lookup(name).unwrap().apply(value, false) {
            Out::Same => {}
            Out::New(v) => assert!(v != value && v.len() <= value.len() + value.len() / 5, "{name}"),
            Out::Undecodable => assert_eq!(name, "lua_base64"),
        }
    }

    static ALL: OnceLock<RuleSet> = OnceLock::new();
    let all = load(&ALL, include_str!("../seeds/rules-ops.json"));
    let (hits, nr) = ask(all, value, None);
    assert!(nr.is_empty() || value.len() > 4096, "{nr:?}");
    static ALONE: OnceLock<RuleSet> = OnceLock::new();
    let alone = ALONE.get_or_init(|| RuleSet::load(include_bytes!("../seeds/rules-ops.json")).each_alone());
    if value.len() <= 4096 {
        assert_eq!(ask(alone, value, None), (hits.clone(), nr.clone()));
    }
    let (some, left) = ask(all, value, Some(p.len() * 64));
    assert!(some.iter().all(|i| hits.contains(i)));
    assert!(hits.iter().all(|i| some.contains(i) || left.contains(i)));

    // the same rules, reading everything and only the first `n` bytes: the
    // window cuts, as in the module (fewer bytes than it asks for are no cut:
    // nothing is said of them)
    static WHOLE: OnceLock<RuleSet> = OnceLock::new();
    static CUT: [OnceLock<RuleSet>; 48] = [const { OnceLock::new() }; 48];
    let rules = include_str!("../seeds/rules-cut.json");
    let n = p.len() % CUT.len();
    let cut = rules.replacen("\"rules\"", &format!("\"window\": {}, \"rules\"", n + 1), 1);
    let (whole, nr) = ask(load(&WHOLE, rules), value, None);
    if value.len() > 4096 || !nr.is_empty() {
        return;
    }
    let (some, left) = ask(load(&CUT[n], &cut), value, None);
    assert!(some.iter().all(|i| whole.contains(i)), "{some:?} {whole:?}");
    // the first ones speak of the whole value: its answer, or none
    assert!(whole.iter().all(|i| *i >= 60 || some.contains(i) || left.contains(i)));
});
