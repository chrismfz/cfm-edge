#![no_main]
// The operators and transforms (engine 2). The input is `<pattern>\xff<value>`:
// - every transform answers, and no longer than its bound; what it left as it
//   was it says so;
// - `rx` with any pattern agrees with the plain matcher, or says too much;
// - a rules file with each operator and transform: a rule is hit or in `nr=`,
//   never both, and a smaller budget only takes answers away;
// - a value cut where the bytes read end never says what the whole one denies.
use cfm_waf::rx::{Found, Rx};
use cfm_waf::tf::{lookup, Out};
use cfm_waf::{Body, BodyStatus, Part, Request, RuleSet};
use libfuzzer_sys::fuzz_target;
use regex_automata::nfa::thompson::{self, pikevm::PikeVM};
use regex_automata::util::syntax;
use std::sync::OnceLock;

const TFS: [&str; 10] = [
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
];

fn load(s: &'static OnceLock<RuleSet>, rules: &str) -> &'static RuleSet {
    s.get_or_init(|| {
        let s = RuleSet::load(rules.as_bytes());
        assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
        s
    })
}

/// One field of `value`, of which the first `n` bytes were read.
fn ask(set: &RuleSet, value: &[u8], n: usize, budget: Option<usize>) -> (Vec<u32>, Vec<u32>) {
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
        raw: if n < value.len() { &raw[..n] } else { &raw },
        body_len: raw.len() as u64,
        body: Body::Parts(&part),
        body_status: BodyStatus::Ok,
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
    let want = plain.find(&mut plain.create_cache(), value).map(|m| m.start());
    // twice: the second finds the states of the first
    for left in [usize::MAX, usize::MAX, 0] {
        let mut paid = 0;
        match rx.find(value, left, |n| paid = n) {
            Found::No => assert_eq!(want, None),
            Found::At(Some(at)) => assert_eq!(want, Some(at)),
            Found::At(None) => assert!(want.is_some()),
            Found::TooMuch => assert_eq!(left, 0),
        }
        assert!(paid <= left);
    }
}

fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|&b| b == 0xff).unwrap_or(data.len());
    let (p, value) = (&data[..at], data.get(at + 1..).unwrap_or(b""));
    if let (true, Ok(p)) = (p.len() <= 256 && value.len() <= 4096, std::str::from_utf8(p)) {
        rx(p, value);
    }

    for name in TFS {
        match lookup(name).unwrap().apply(value) {
            Out::Same => {}
            Out::New(v) => assert!(v != value && v.len() <= value.len() + value.len() / 5, "{name}"),
            Out::Undecodable => assert_eq!(name, "lua_base64"),
        }
    }

    static ALL: OnceLock<RuleSet> = OnceLock::new();
    let all = load(&ALL, include_str!("../seeds/rules-ops.json"));
    let (hits, nr) = ask(all, value, value.len(), None);
    assert!(nr.is_empty() || value.len() > 4096, "{nr:?}");
    let (some, left) = ask(all, value, value.len(), Some(p.len() * 64));
    assert!(some.iter().all(|i| hits.contains(i)));
    assert!(hits.iter().all(|i| some.contains(i) || left.contains(i)));

    static CUT: OnceLock<RuleSet> = OnceLock::new();
    let cut = load(&CUT, include_str!("../seeds/rules-cut.json"));
    let (whole, _) = ask(cut, value, value.len(), None);
    let (some, left) = ask(cut, value, p.len().min(value.len()), None);
    assert!(some.iter().all(|i| whole.contains(i)), "{some:?} {whole:?}");
    // the first ones ask about the value's start or end: No is the whole one's
    assert!(whole.iter().all(|i| *i >= 10 || some.contains(i) || left.contains(i)));
});
