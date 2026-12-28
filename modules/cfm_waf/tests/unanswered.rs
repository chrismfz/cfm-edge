//! `phase: unanswered`: a hit on the rules that could not say, for what the sender did and
//! never for what cfm-edge did not read (`src/unanswered.rs`).
use cfm_waf::{Asked, Body, BodyStatus, Hit, Part, Request, RuleSet};

fn load(rules: &[&str]) -> RuleSet {
    RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(",")).as_bytes())
}

fn all(rules: &[&str]) -> RuleSet {
    let s = load(rules);
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

fn it(mode: &str) -> String {
    format!(r#"{{"id": 614, "name": "rule_unanswered", "phase": "unanswered", "engine_min": 18, "tags": ["WAF_UNREAD"], {mode}}}"#)
}

const CHALLENGE: &str = r#""mode": "challenge_v2""#;

fn asked(id: u32, more: &str, op: &str) -> String {
    format!(r#"{{"id": {id}, "tag": "T", "phase": "request", {more} "where": [{{"t": "uri"}}], "match": [{op}]}}"#)
}

fn body(id: u32, more: &str, t: &str) -> String {
    format!(r#"{{"id": {id}, "tag": "T", {more} "where": [{{"t": "{t}"}}], "match": [{{"op": "pm", "v": "zz"}}]}}"#)
}

/// Its hit: the tag, the value, the number.
fn said(hits: &[Hit]) -> Option<(String, String, u32)> {
    let mut it = hits.iter().filter(|h| h.id == 614);
    let h = it.next()?;
    assert!(it.next().is_none());
    Some((h.tag.clone(), String::from_utf8_lossy(&h.value).into_owned(), h.number))
}

fn hit(tag: &str, value: &str, n: u32) -> Option<(String, String, u32)> {
    Some((tag.into(), value.into(), n))
}

const PM: &str = r#"{"op": "pm", "v": "zz"}"#;
const BLOCK: &str = r#""mode": "block","#;
const LOG: &str = r#""mode": "logonly","#;

#[test]
fn the_file() {
    let s = all(&[&it(CHALLENGE), &asked(1, "", PM)]);
    assert!(s.is_loaded(614) && s.loaded() == 2 && s.rules.is_empty() && s.request.len() == 1);
    let s = all(&[&it(r#""mode": "disabled""#)]);
    assert!(!s.is_loaded(614) && s.is_disabled(614) && s.loaded() == 1);
    all(&[&it(r#""mode": "block", "modes": {"FAULT": "logonly", "BODY": "challenge_click"}, "hold": true"#)]);
    let why = |r: &str| {
        let s = load(&[r]);
        assert!(s.error.is_none() && !s.is_loaded(614), "{}", s.summary());
        s.not_loaded[0].1.clone()
    };
    assert_eq!(
        why(&it(r#""mode": "block", "modes": {"PATH": "logonly"}"#)),
        "modes: PATH: phase unanswered says BUDGET, BODY, FAULT"
    );
    for more in [
        r#""tag": "T""#,
        r#""when": {"method": ["GET"]}"#,
        r#""where": [{"t": "uri"}]"#,
        r#""legs": []"#,
        r#""all_of": []"#,
        r#""scope": "whole""#,
    ] {
        assert!(why(&it(more)).starts_with("phase unanswered: no "), "{more}");
    }
    // one is enough; the second is left out
    let s = load(&[&it(CHALLENGE), &it(CHALLENGE).replace("614", "615").replace("rule_un", "rule_b_un")]);
    assert!(s.is_loaded(614) && !s.is_loaded(615));
    assert_eq!(s.not_loaded, [("615".to_string(), "phase unanswered: one rule at most".to_string())]);
}

#[test]
fn the_budget_of_a_request() {
    let long = vec![b'a'; 8192];
    let q = Asked { method: b"GET", uri: Some(&long), ..Asked::default() };
    let of = |rules: &[&str], n: usize| {
        let mut rules = rules.to_vec();
        let u = it(CHALLENGE);
        rules.push(&u);
        said(&all(&rules).ask_each(&q, n).hits)
    };
    let (block, log) = (asked(1, BLOCK, PM), asked(2, LOG, PM));
    assert_eq!(of(&[&block, &log], 1 << 20), None);
    assert_eq!(of(&[&block, &log], 100), hit("BUDGET", "1,2", 2));
    // whether the rule does anything is CFM's to say
    assert_eq!(of(&[&log], 100), hit("BUDGET", "2", 1));
    // without the rule nothing is said but the names
    let a = all(&[&block]).ask_each(&q, 100);
    assert!(a.hits.is_empty() && a.unread == [1]);
    // the names end where a value does
    let many: Vec<String> = (10_000..10_050).map(|i| asked(i, BLOCK, PM)).collect();
    let (_, v, n) = of(&many.iter().map(|r| &r[..]).collect::<Vec<_>>(), 100).unwrap();
    assert_eq!((v.len(), n), (59, 50));
    assert!(v.starts_with("10000,10001,") && v.ends_with(",10009"));
}

#[test]
fn a_fault() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        if !i.to_string().contains("on purpose") {
            hook(i)
        }
    }));
    const F: &str = r#"{"op": "check", "v": "test_fault"}"#;
    let ask = |s: &RuleSet, uri: &[u8]| said(&s.ask(&Asked { uri: Some(uri), ..Asked::default() }).hits);
    let s = all(&[&asked(1, BLOCK, F), &asked(2, BLOCK, PM), &it(CHALLENGE)]);
    assert_eq!(ask(&s, b"/"), None);
    for _ in 0..3 {
        assert_eq!(ask(&s, b"fault"), hit("FAULT", "1", 1));
    }
    // the rule is not run any more: that is no hit on every request
    assert_eq!(ask(&s, b"fault"), None);
    assert_eq!(ask(&s, b"/"), None);
    assert_eq!(s.ask(&Asked { uri: Some(b"/"), ..Asked::default() }).unread, [1]);
    // and a request that is spent on another one still is
    let long = vec![b'a'; 8192];
    let q = Asked { uri: Some(&long), ..Asked::default() };
    assert_eq!(said(&s.ask_each(&q, 100).hits), hit("BUDGET", "2", 1));
}

fn mp<'a>(raw: &'a [u8], b: Body<'a>) -> Request<'a> {
    const H: &[(&[u8], &[u8])] = &[(b"Content-Type", b"multipart/form-data; boundary=b")];
    Request { method: b"POST", headers: H, raw, body_len: raw.len() as u64, body: b, body_status: BodyStatus::Ok, whole: None }
}

#[test]
fn a_body() {
    let raw = b"--b\r\n\r\nabcdef";
    let ps = [Part { file: true, name: b"up", filename: b"", ct: b"", class: "text", start: 7, end: 13 }];
    let of = |rules: &[&str], q: &Request, n: usize| {
        let mut rules = rules.to_vec();
        let u = it(CHALLENGE);
        rules.push(&u);
        let (h, nr) = all(&rules).eval_within(q, n);
        (said(&h), nr)
    };
    let (block, log) = (body(1, BLOCK, "file"), body(2, LOG, "file"));
    const N: usize = 1 << 20;
    assert_eq!(of(&[&block, &log], &mp(raw, Body::Parts(&ps)), N), (None, vec![]));
    // PHP may read other parts
    assert_eq!(of(&[&block, &log], &mp(raw, Body::SomeParts(&ps)), N), (hit("BODY", "1,2", 2), vec![1, 2]));
    assert_eq!(of(&[&log], &mp(raw, Body::SomeParts(&ps)), N), (hit("BODY", "2", 1), vec![2]));
    // the work it may cost
    assert_eq!(of(&[&block], &mp(raw, Body::Parts(&ps)), 10), (hit("BUDGET", "1", 1), vec![1]));
    let whole = body(5, r#""mode": "block", "scope": "whole", "tf": ["lowercase"],"#, "file").replace("zz", "zzzzzz");
    // what cfm-edge did not read, or keep, or read under another type
    assert_eq!(of(&[&block], &mp(raw, Body::Unread), N), (None, vec![1]));
    assert_eq!(of(&[&whole], &mp(raw, Body::Parts(&ps)), N), (None, vec![5]));
    let mut q = mp(raw, Body::Parts(&ps));
    q.body_len = 99;
    assert_eq!(of(&[&block], &q, N), (None, vec![1]));
    assert_eq!(of(&[&body(6, BLOCK, "raw_head")], &q, N), (None, vec![6]));
    let mut q = mp(raw, Body::Parts(&ps));
    q.body_status = BodyStatus::Unread;
    assert_eq!(of(&[&body(7, BLOCK, "body_status")], &q, N), (None, vec![7]));
    // one rule's want of bytes says nothing of the next one
    let some = mp(raw, Body::SomeParts(&ps));
    assert_eq!(of(&[&whole, &block], &some, N), (hit("BODY", "1", 1), vec![5, 1]));
}

/// Two reasons: the one with the stronger mode, whichever comes first in the file.
#[test]
fn the_stronger_reason() {
    let raw = b"--b\r\n\r\nabcdef";
    let ps = [Part { file: true, name: b"up", filename: b"", ct: b"", class: "text", start: 7, end: 13 }];
    let q = mp(raw, Body::SomeParts(&ps));
    let rules = [body(1, BLOCK, "file"), body(2, BLOCK, "file"), body(3, BLOCK, "file")];
    let tag = |mode: &str, n: usize| {
        let s = all(&[&rules[0], &rules[1], &rules[2], &it(mode)]);
        said(&s.eval_within(&q, n).0).map(|h| h.0)
    };
    // a budget that ends behind the first rule
    let n = (0..1000).find(|&n| tag(r#""mode": "block", "modes": {"BUDGET": "logonly"}"#, n).as_deref() == Some("BODY")).unwrap();
    assert_eq!(tag(CHALLENGE, n).as_deref(), Some("BUDGET"));
    assert_eq!(tag(r#""mode": "challenge_v2", "modes": {"BODY": "challenge_click"}"#, n).as_deref(), Some("BODY"));
    assert_eq!(tag(r#""mode": "challenge_v2", "modes": {"BODY": "logonly"}"#, n).as_deref(), Some("BUDGET"));
    // the line holds it, last
    let s = all(&[&rules[0], &rules[1], &it(CHALLENGE)]);
    assert!(s.line(&q).ends_with(" done=1 nr=1,2 614:BODY;t=rules;k=1.2;o=2;past=0"), "{}", s.line(&q));
}
