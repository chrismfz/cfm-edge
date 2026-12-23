#![no_main]
// The body targets: a body through cfm_body's scanner, as the module feeds it,
// and then the engine. Whatever the body: the answer does not depend on how it
// was cut into chunks; every hit's offset is in the body, and the needle of a
// raw or a multipart hit stands there; a rule is in `nr=` or hit, never both; a
// smaller budget only takes answers away, and says so.
use cfm_body::markers::Needles;
use cfm_body::{Encoding, Limits, Policy, Range, Scanner};
use cfm_waf::{Body, BodyStatus, Hit, Part, Request, RuleSet};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const RULES: &str = include_str!("../seeds/rules-phase2.json");

fn set() -> &'static RuleSet {
    static S: OnceLock<RuleSet> = OnceLock::new();
    S.get_or_init(|| {
        let s = RuleSet::load(RULES.as_bytes());
        assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
        s
    })
}

fn needles() -> &'static Needles {
    static N: OnceLock<Needles> = OnceLock::new();
    N.get_or_init(Needles::new)
}

fn scan(ct: &[u8], body: &[u8], n: usize, upto: usize) -> (Encoding, Vec<Range>) {
    let mut s = Scanner::new(needles(), ct, Limits::default(), Policy::default()).with_ranges(upto as u64);
    for c in body.chunks(n) {
        s.feed(c);
    }
    let f = s.finish();
    (f.enc, f.ranges)
}

fuzz_target!(|data: &[u8]| {
    let Some((&k, body)) = data.split_first() else { return };
    let ct: &[u8] = match k % 4 {
        0 | 1 => b"multipart/form-data; boundary=b",
        2 => b"application/x-www-form-urlencoded",
        _ => b"text/plain",
    };
    let headers: &[(&[u8], &[u8])] = &[(b"Content-Type", ct)];
    let needs = set().needs(b"POST", headers);
    assert!(needs.parts && needs.capture == 512);
    let (enc, ranges) = scan(ct, body, body.len().max(1), needs.capture);
    assert_eq!(scan(ct, body, 1 + k as usize / 4, needs.capture), (enc, ranges.clone()));
    let parts: Vec<Part> = ranges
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
    let mut req = Request {
        method: b"POST",
        headers,
        raw: &body[..body.len().min(needs.capture)],
        body_len: body.len() as u64,
        body: match enc {
            Encoding::Multipart => Body::Parts(&parts),
            Encoding::Urlencoded => Body::Form,
            Encoding::Raw => Body::Other,
        },
        body_status: BodyStatus::Ok,
    };
    let (hits, nr) = set().eval(&req);
    assert!(nr.is_empty());
    if let Body::Parts(p) = req.body {
        // parts PHP may read otherwise: no other hit, and every rule that
        // hits no more, or that found nothing in them, is not reported
        let (some, nr) = set().eval(&Request { body: Body::SomeParts(p), ..req });
        assert!(some.iter().all(|h| hits.contains(h) && !nr.contains(&h.id)));
        assert!(hits.iter().all(|h| some.contains(h) || nr.contains(&h.id)));
        assert_eq!(some.len() + nr.len(), set().rules.len());
    }
    let line = set().line(&req);
    assert!(line.is_ascii() && !line.contains('\n'));
    for h in &hits {
        assert!(h.offset <= body.len());
        let at = body[h.offset..].to_ascii_lowercase();
        match h.tag.as_str() {
            "PHP_TAG" => assert!(at.starts_with(b"<?php") && h.offset + 5 <= 64),
            "SUPERGLOBAL" => assert!((at.starts_with(b"$_get") || at.starts_with(b"$_post")) && h.offset + 5 <= 200),
            "MVG" => assert!(at.starts_with(b"push") && h.offset + 4 <= 300),
            _ => {}
        }
    }
    // a budget: what it answers is the whole answer's, the rest is in nr=
    let ids = |v: &[Hit]| v.iter().map(|h| h.id).collect::<Vec<_>>();
    let (some, left) = set().eval_within(&req, usize::from(k) * 24);
    let mut rest = hits.iter();
    assert!(some.iter().all(|h| rest.any(|x| x == h)));
    assert!(ids(&some).iter().all(|i| !left.contains(i)));
    assert!(ids(&hits).iter().all(|i| ids(&some).contains(i) || left.contains(i)));
    // without the parser, the same or not reported
    req.body = Body::Unread;
    let (some, left) = set().eval(&req);
    assert!(some.iter().all(|h| hits.contains(h)));
    assert!(ids(&hits).iter().all(|i| ids(&some).contains(i) || left.contains(i)));
});
