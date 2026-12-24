#![no_main]
// The matcher: a fixed rules file (rule 416 and operator cases) against any
// request. The input is split on 0xff: method, then header name/value pairs,
// then the body's head. The line must stay one ASCII line whose fields never
// carry a space.
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const RULES: &str = include_str!("../seeds/rules-phase1.json");

fn set() -> &'static cfm_waf::RuleSet {
    static S: OnceLock<cfm_waf::RuleSet> = OnceLock::new();
    S.get_or_init(|| {
        let s = cfm_waf::RuleSet::load(RULES.as_bytes());
        assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
        s
    })
}

fuzz_target!(|data: &[u8]| {
    let mut it = data.split(|&b| b == 0xff);
    let method = it.next().unwrap_or(b"");
    let mut rest: Vec<&[u8]> = it.collect();
    let head = rest.pop().unwrap_or(b"");
    let hs: Vec<(&[u8], &[u8])> = rest.chunks(2).map(|c| (c[0], *c.get(1).unwrap_or(&&b""[..]))).collect();
    let status = match data.first().map(|b| b % 4) {
        Some(0) => cfm_waf::BodyStatus::Ok,
        Some(1) => cfm_waf::BodyStatus::Malformed,
        Some(2) => cfm_waf::BodyStatus::Unparsed,
        _ => cfm_waf::BodyStatus::Budget,
    };
    let req = cfm_waf::Request { method, headers: &hs, raw: head, body_len: head.len() as u64, body: cfm_waf::Body::Other, body_status: status, whole: None };
    let line = set().line(&req);
    assert!(line.is_ascii() && !line.contains('\n'));
    for f in line.split(' ').skip(3) {
        assert!(f.contains(':') && f.contains(";t="), "{f}");
    }
});
