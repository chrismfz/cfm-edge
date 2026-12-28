#![no_main]
// The body targets: a body through cfm_body's scanner, as the module feeds it,
// and then the engine. Whatever the body: the answer does not depend on how it
// was cut into chunks; every hit's offset is in the body, and the needle of a
// raw or a multipart hit stands there; a rule is in `nr=` or hit, never both; a
// smaller budget only takes answers away, and says so; the one look for every
// rule's strings (src/present.rs) changes none.
//
// And the rules that search the whole body as it streams past: the same however
// it is cut, and what a plain search of the values finds. (Those in base64 are the
// same however cut, too; tests/whole.rs compares them with plain decoding.)
use cfm_body::markers::Needles;
use cfm_body::{Encoding, Facts, Limits, Policy, Range, Scanner, Tap};
use cfm_waf::{form, Body, BodyStatus, Hit, Part, Request, RuleSet, Whole};
use libfuzzer_sys::fuzz_target;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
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

/// The same rules, each looking for its strings on its own.
fn alone() -> &'static RuleSet {
    static S: OnceLock<RuleSet> = OnceLock::new();
    S.get_or_init(|| RuleSet::load(RULES.as_bytes()).each_alone())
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

type Hits = Vec<(u32, bool, usize, Option<Vec<u8>>)>;

fn whole_set() -> &'static RuleSet {
    static S: OnceLock<RuleSet> = OnceLock::new();
    S.get_or_init(|| {
        let s = RuleSet::load(include_bytes!("../seeds/rules-whole.json"));
        assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
        s
    })
}

/// Its hits, `nr=`, the facts, and how many bytes of values the scanner told of.
fn search(ct: &[u8], body: &[u8], n: usize) -> (Hits, Vec<u32>, Facts, u64) {
    let set = whole_set();
    let headers: &[(&[u8], &[u8])] = &[(b"Content-Type", ct)];
    let w = Rc::new(RefCell::new(Whole::new(set, b"POST", headers).unwrap()));
    let tap = w.clone();
    let told = Rc::new(Cell::new(0));
    let count = told.clone();
    let limits = Limits { php_max_file_uploads: Limits::ALL_FILES, ..Limits::default() };
    let mut s = Scanner::new(needles(), ct, limits, Policy::default())
        .with_ranges(u64::MAX)
        .with_tap(move |t| match t {
            Tap::Part { inside, file, name, class } => tap.borrow_mut().part(inside, file, name, class.name()),
            Tap::Bytes { inside, at, bytes } => {
                count.set(count.get() + bytes.len() as u64);
                tap.borrow_mut().bytes(inside, at, bytes)
            }
        });
    for c in body.chunks(n) {
        s.feed(c);
        w.borrow_mut().raw(c);
    }
    let f = s.finish();
    w.borrow_mut().finish();
    let w = w.borrow();
    let (hits, nr) = set.eval(&Request {
        method: b"POST",
        headers,
        raw: b"",
        body_len: body.len() as u64,
        body: match f.enc {
            Encoding::Multipart if f.glued => Body::SomeParts(&[]),
            Encoding::Multipart => Body::Parts(&[]),
            Encoding::Urlencoded => Body::Form,
            Encoding::Raw => Body::Other,
        },
        body_status: BodyStatus::Ok,
        whole: Some(&w),
    });
    (hits.into_iter().map(|h| (h.id, h.past, h.offset, h.key)).collect(), nr, f, told.get())
}

/// (id, what a match needs, in what: file, class)
type Want = (u32, &'static [&'static [&'static [u8]]], fn(Option<bool>, &str) -> bool);
const WANT: [Want; 5] = [
    (1, &[&[b"<?php", b"eval("]], |f, _| f.is_none()),
    (2, &[&[b"$_get"], &[b"eval("], &[b"=eval"]], |f, _| f.is_none()),
    (3, &[&[b"<?php", b"$_get"]], |f, _| f == Some(true)),
    (4, &[&[b"$_get"], &[b"eval("]], |f, _| f == Some(false)),
    (5, &[&[b"eval("], &[b"$_get", b"<?php"]], |f, c| f == Some(true) && c != "text" && c != "php"),
];

fn whole(ct: &[u8], body: &[u8], n: usize) {
    let (hits, nr, f, told) = search(ct, body, body.len().max(1));
    let (cut, cut_nr, ..) = search(ct, body, n);
    assert_eq!((&cut, &cut_nr), (&hits, &nr));
    assert!(hits.iter().all(|h| h.2 <= body.len()));
    // the values: (file, class, name, bytes, where each ends)
    let mut vals = vec![(None, "", None, body.to_vec(), (1..=body.len()).collect::<Vec<_>>())];
    let key = |n: &[u8]| Some(n[..n.len().min(64)].to_vec());
    if f.enc == Encoding::Urlencoded {
        for p in form::pairs(body) {
            let (name, v) = (form::decode(p.name), form::decode(p.value).into_owned());
            if form::registers(&name) {
                let mut raw = p.value_at;
                let mut ends = Vec::new();
                while ends.len() < v.len() {
                    // an escape is one byte
                    let esc = body[raw] == b'%' && body.get(raw + 1..raw + 3).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
                    raw += if esc { 3 } else { 1 };
                    ends.push(raw);
                }
                vals.push((Some(false), "", key(&name), v, ends));
            }
        }
    }
    for r in &f.ranges {
        let (a, b) = (r.start as usize, r.end as usize);
        vals.push((Some(r.file), r.class.name(), key(&r.name), body[a..b].to_vec(), (a + 1..=b).collect()));
    }
    // an archive's bytes are not searched (or only from where PHP may begin
    // another part in it): then only that no hit is made up
    let all = f.enc == Encoding::Urlencoded || told == f.ranges.iter().map(|r| r.end - r.start).sum::<u64>();
    for (id, groups, of) in WANT {
        let mut at = Vec::new();
        for (file, _, name, v, ends) in vals.iter().filter(|v| of(v.0, v.1)) {
            let low = v.to_ascii_lowercase();
            let mut has = vec![false; groups.len()];
            for e in 5..=low.len() {
                let mut any = false;
                for (g, h) in groups.iter().zip(&mut has) {
                    let hit = g.iter().any(|n| low[..e].ends_with(n));
                    any |= hit;
                    *h |= hit;
                }
                if any && has.iter().all(|&h| h) {
                    at.push((ends[e - 1], name.clone()));
                }
            }
            assert!(file.is_none() == name.is_none());
        }
        for past in [false, true] {
            let first = at.iter().map(|a| a.0).filter(|&e| (e > 256) == past).min();
            let hit = hits.iter().find(|h| h.0 == id && h.1 == past);
            if let Some(h) = hit {
                assert!(at.contains(&(h.2, h.3.clone())), "rule {id}: {h:?}");
            }
            if all || id <= 2 {
                assert_eq!(hit.map(|h| h.2), first, "rule {id} past {past}");
            }
        }
        let near = hits.iter().any(|h| h.0 == id && !h.1);
        assert_eq!(nr.contains(&id), id > 2 && f.glued && f.enc == Encoding::Multipart && !near);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&k, body)) = data.split_first() else { return };
    let ct: &[u8] = match k % 4 {
        0 | 1 => b"multipart/form-data; boundary=b",
        2 => b"application/x-www-form-urlencoded",
        _ => b"text/plain",
    };
    whole(ct, body, 1 + k as usize / 4);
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
        whole: None,
    };
    let (hits, nr) = set().eval(&req);
    assert_eq!(alone().eval(&req), (hits.clone(), nr.clone()));
    assert!(nr.is_empty());
    if let Body::Parts(p) = req.body {
        // parts PHP may read otherwise: no other hit, and every rule that
        // hits no more, or that found nothing in them, is not reported
        let (some, nr) = set().eval(&Request { body: Body::SomeParts(p), ..req });
        assert!(some.iter().all(|h| hits.contains(h) && !nr.contains(&h.id)));
        assert!(hits.iter().all(|h| some.contains(h) || nr.contains(&h.id)));
        assert_eq!(some.len() + nr.len(), set().rules.len());
        assert_eq!(alone().eval(&Request { body: Body::SomeParts(p), ..req }), (some, nr));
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
